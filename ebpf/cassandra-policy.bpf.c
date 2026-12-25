// SPDX-License-Identifier: GPL-2.0
/*
 * CASSANDRA policy engine: one generic sensor, configured at run time from a Tetragon TracingPolicy.
 *
 * The loader opens this object once per hook (one function of one policy), tells libbpf which function
 * the program attaches to, and writes a `struct pol_hook` (see cassandra_policy.h) into the `hook` map:
 * how to read the function's arguments, which selectors decide whether a call matters, and what to do
 * about it (post an event, signal the process, or make the function fail). That is Tetragon's model:
 * every policy is its own set of sensors, so one can be loaded, replaced or removed (or fail to load)
 * without touching the others.
 *
 *   kprobe / kretprobe   observe any function; enforce with signals (Sigkill, Signal)
 *   fmod_ret             also Override: make the function return an error before it runs. The kernel only
 *                        allows this on security_* hooks and error-injectable functions, as for Tetragon.
 *
 * Selectors are evaluated in the kernel, in order; the first that matches decides. Within a selector
 * every filter must pass (PIDs, namespaces, capabilities, binaries, argument matches).
 *
 * Needs BTF and kernel 5.17+ (bpf_loop). It shares the ring buffer and the process-family maps with the
 * other objects; the loader points them at the same ones.
 */
#include "vmlinux_min.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#include "cassandra_policy.h"

#ifndef offsetof
#define offsetof(T, m) __builtin_offsetof(T, m)
#endif
#define AF_INET 2
#define AF_INET6 10
#define AF_UNIX 1

char LICENSE[] SEC("license") = "GPL";

/* ---- shared with the other objects (the loader reuses the fds) --------------------------------- */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);
} rb SEC(".maps");

/* Events one agent lost: the same map the other objects charge, so a lost policy event trips the loss guard too. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, struct cass_loss);
} agent_loss SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u32);
} tracked SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u32);
} gtracked SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, u64);
	__type(value, u32);
} cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, u32);
	__type(value, u64);
} stats SEC(".maps");

/* tgid -> bitmask of the matchPIDs selectors (followForks) this process descends from; kept by the fork handler */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u64);
} follow SEC(".maps");

/* ---- private to this hook ---------------------------------------------------------------------- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct pol_hook);
} hook SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct pol_event);
} scratch SEC(".maps");

struct raw_args {
	u64 v[8]; /* POL_RAW used; a power of two so a configured index can be masked into range */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct raw_args);
} rawbuf SEC(".maps");

/* an argument slot index kept in range (POL_MAX_ARGS is not a power of two, so it cannot be masked) */
#define ARGI(i) ((i) >= POL_MAX_ARGS ? 0 : (i))

#define PATH_HALF 1024
struct pathbuf {
	char b[PATH_HALF + 256];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct pathbuf);
} pathscratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct pol_arg);
} exescratch SEC(".maps");

/* arguments saved at entry for a return probe, keyed by thread */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, struct raw_args);
} saved SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, u64);
} rate SEC(".maps");

const volatile struct cass_cfg cfg = {};

static __always_inline void bump(u32 which)
{
	u64 *v = bpf_map_lookup_elem(&stats, &which);
	if (v)
		*v += 1;
}

/* ---- processes ---------------------------------------------------------------------------------- */

static __always_inline u32 ns_tgid(struct task_struct *task)
{
	struct pid *p = BPF_CORE_READ(task, group_leader, thread_pid);
	if (!p)
		return 0;
	u32 level = BPF_CORE_READ(p, level);
	unsigned long base = (unsigned long)p + bpf_core_field_offset(struct pid, numbers);
	for (u32 i = 0; i <= level && i < 8; i++) {
		struct upid *u = (struct upid *)(base + i * bpf_core_type_size(struct upid));
		if (BPF_CORE_READ(u, ns, ns.inum) == (u32)cfg.pidns_ino)
			return BPF_CORE_READ(u, nr);
	}
	return 0;
}

/* Is this a guarded process, and which agent does it belong to (same rules as the other objects)? */
static __always_inline int agent_root(u32 tgid, u32 global, u32 *root)
{
	u32 *r = bpf_map_lookup_elem(&tracked, &tgid);
	if (r) {
		*root = *r;
		return 1;
	}
	r = bpf_map_lookup_elem(&gtracked, &global);
	if (!r) {
		u64 cg = bpf_get_current_cgroup_id();
		r = cg ? bpf_map_lookup_elem(&cgroups, &cg) : 0;
	}
	if (!r)
		return 0;
	*root = *r;
	return 1;
}

static __always_inline void fill_proc(struct pol_proc *p, struct task_struct *t, u32 *ns_parent)
{
	const struct cred *cred = BPF_CORE_READ(t, cred);
	struct nsproxy *nsp = BPF_CORE_READ(t, nsproxy);
	struct task_struct *parent = BPF_CORE_READ(t, real_parent);

	p->ppid = parent ? ns_tgid(parent) : 0;
	*ns_parent = p->ppid;
	p->auid = bpf_core_field_exists(t->loginuid) ? BPF_CORE_READ(t, loginuid.val) : 0xffffffffu;
	p->cap_effective = BPF_CORE_READ(cred, cap_effective.val);
	p->cap_permitted = BPF_CORE_READ(cred, cap_permitted.val);
	p->cap_inheritable = BPF_CORE_READ(cred, cap_inheritable.val);
	p->start_ns = bpf_core_field_exists(t->start_boottime) ? BPF_CORE_READ(t, start_boottime) : 0;
	p->ns[NS_UTS] = BPF_CORE_READ(nsp, uts_ns, ns.inum);
	p->ns[NS_IPC] = BPF_CORE_READ(nsp, ipc_ns, ns.inum);
	p->ns[NS_MNT] = BPF_CORE_READ(nsp, mnt_ns, ns.inum);
	p->ns[NS_PID] = BPF_CORE_READ(nsp, pid_ns_for_children, ns.inum);
	p->ns[NS_NET] = BPF_CORE_READ(nsp, net_ns, ns.inum);
	p->ns[NS_CGROUP] = BPF_CORE_READ(nsp, cgroup_ns, ns.inum);
	p->ns[NS_USER] = BPF_CORE_READ(cred, user_ns, ns.inum);
	p->ns[NS_TIME] = 0;
}

/* ---- paths --------------------------------------------------------------------------------------- */

/*
 * The absolute path of (dentry, mnt) in the process's mount namespace, built from the dentry and mount
 * trees (bpf_d_path is only allowed on a handful of functions). Returns its length (at most
 * POL_ARG_STR - 1) after copying it, NUL terminated, into `out`.
 */
struct pctx {
	struct dentry *dentry;
	struct vfsmount *vfs;
	struct mount *mnt;
	char *buf;
	u32 pos;
};

/* One step up the path: prepend this component, or hop to the mountpoint when it is a mount's root. */
static long path_step(u64 i, void *data)
{
	struct pctx *c = data;
	struct dentry *dentry = c->dentry;
	struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
	struct vfsmount *vfs = c->vfs; /* not BPF_CORE_READ(c->vfs, ...): that would relocate our own struct */
	struct dentry *mroot = BPF_CORE_READ(vfs, mnt_root);

	(void)i;
	if (dentry == mroot || dentry == parent) {
		if (dentry != mroot)
			return 1; /* the root of a filesystem that is not mounted anywhere we can see */
		struct mount *mnt = c->mnt;
		struct mount *up = BPF_CORE_READ(mnt, mnt_parent);
		if (up == mnt)
			return 1;
		c->dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
		c->mnt = up;
		c->vfs = (struct vfsmount *)((char *)up + bpf_core_field_offset(struct mount, mnt));
		return 0;
	}
	u32 len = BPF_CORE_READ(dentry, d_name.len) & 0xff; /* names are at most 255 bytes */
	const unsigned char *name = BPF_CORE_READ(dentry, d_name.name);
	/* Masking on every step keeps the value range identical from one step to the next, which lets the verifier
	 * recognise a state it has seen instead of exploring every path again. */
	u32 pos = c->pos & (PATH_HALF - 1);
	if (pos < 257)
		return 1; /* out of room: keep what we have */
	pos -= len;
	bpf_probe_read_kernel(&c->buf[pos & (PATH_HALF - 1)], len, name);
	pos -= 1;
	c->buf[pos & (PATH_HALF - 1)] = '/';
	c->pos = pos;
	c->dentry = parent;
	return 0;
}

__attribute__((noinline)) int build_path(struct pol_arg *a, u64 dentry_p, u64 vfs_p)
{
	u32 zero = 0;
	if (!a)
		return -1;
	struct vfsmount *vfs = (struct vfsmount *)vfs_p;
	char *out = a->u.str;
	struct pathbuf *pb = bpf_map_lookup_elem(&pathscratch, &zero);
	if (!pb || !dentry_p || !vfs)
		return -1;
	struct pctx c = {
		.dentry = (struct dentry *)dentry_p,
		.vfs = vfs,
		.mnt = (struct mount *)((char *)vfs - bpf_core_field_offset(struct mount, mnt)),
		.buf = pb->b,
		.pos = PATH_HALF - 1,
	};
	pb->b[(PATH_HALF - 1) & (PATH_HALF - 1)] = 0;
	bpf_loop(48, path_step, &c, 0);
	u32 pos = c.pos;
	u32 n = PATH_HALF - 1 - pos;
	if (n == 0) {
		out[0] = '/';
		out[1] = 0;
		a->len = 1;
		return 1;
	}
	if (n > POL_ARG_STR - 1)
		n = POL_ARG_STR - 1;
	bpf_probe_read_kernel(out, n, &pb->b[pos & (PATH_HALF - 1)]);
	out[n & (POL_ARG_STR - 1)] = 0;
	a->len = (u16)n;
	return n;
}

static __always_inline int path_of_file(struct file *f, struct pol_arg *a)
{
	if (!f)
		return -1;
	return build_path(a, (u64)BPF_CORE_READ(f, f_path.dentry), (u64)BPF_CORE_READ(f, f_path.mnt));
}

/* ---- argument capture ----------------------------------------------------------------------------- */

static __always_inline void put_v4(u8 *dst, u32 be)
{
	__builtin_memset(dst, 0, 10);
	dst[10] = 0xff;
	dst[11] = 0xff;
	__builtin_memcpy(dst + 12, &be, 4);
}

static __always_inline void fill_sock(struct pol_sock *o, struct sock *sk)
{
	__builtin_memset(o, 0, sizeof(*o));
	if (!sk)
		return;
	u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
	o->family = fam;
	o->state = BPF_CORE_READ(sk, __sk_common.skc_state);
	o->protocol = (u8)BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol);
	o->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	o->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	o->cookie = (u64)sk;
	if (fam == AF_INET) {
		put_v4(o->saddr, BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
		put_v4(o->daddr, BPF_CORE_READ(sk, __sk_common.skc_daddr));
	} else if (fam == AF_INET6) {
		BPF_CORE_READ_INTO(&o->saddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO(&o->daddr, sk, __sk_common.skc_v6_daddr);
	}
	if (o->protocol == 6) { /* IPPROTO_TCP: the connection's byte counters */
		struct tcp_sock *tp = (struct tcp_sock *)sk;
		if (bpf_core_field_exists(tp->bytes_received))
			o->bytes_received = BPF_CORE_READ(tp, bytes_received);
		if (bpf_core_field_exists(tp->bytes_sent))
			o->bytes_sent = BPF_CORE_READ(tp, bytes_sent);
	}
}

/* User-ABI socket address layouts, declared plainly: they are not kernel structs to relocate by name. */
struct sa_in { u16 family; u16 port; u32 addr; };
struct sa_in6 { u16 family; u16 port; u32 flow; u8 addr[16]; };

static __always_inline void fill_sockaddr(struct pol_sa *o, u64 ptr, int user)
{
	union {
		u16 family;
		struct sa_in in;
		struct sa_in6 in6;
	} u;
	__builtin_memset(o, 0, sizeof(*o));
	if (!ptr)
		return;
	long rc = user ? bpf_probe_read_user(&u, sizeof(u.family), (void *)ptr)
		       : bpf_probe_read_kernel(&u, sizeof(u.family), (void *)ptr);
	if (rc)
		return;
	o->family = u.family;
	if (u.family == AF_INET) {
		rc = user ? bpf_probe_read_user(&u, sizeof(u.in), (void *)ptr) : bpf_probe_read_kernel(&u, sizeof(u.in), (void *)ptr);
		if (rc)
			return;
		o->port = bpf_ntohs(u.in.port);
		put_v4(o->addr, u.in.addr);
	} else if (u.family == AF_INET6) {
		rc = user ? bpf_probe_read_user(&u, sizeof(u.in6), (void *)ptr) : bpf_probe_read_kernel(&u, sizeof(u.in6), (void *)ptr);
		if (rc)
			return;
		o->port = bpf_ntohs(u.in6.port);
		__builtin_memcpy(o->addr, u.in6.addr, 16);
	} else if (u.family == AF_UNIX) {
		if (user)
			bpf_probe_read_user_str(o->path, sizeof(o->path), (void *)(ptr + 2));
		else
			bpf_probe_read_kernel_str(o->path, sizeof(o->path), (void *)(ptr + 2));
	}
}

static __always_inline void read_str(char *out, u16 *len, u64 ptr, int user)
{
	long n = 0;
	if (!ptr) {
		out[0] = 0;
		*len = 0;
		return;
	}
	if (user) {
		n = bpf_probe_read_user_str(out, POL_ARG_STR, (void *)ptr);
	} else {
		n = bpf_probe_read_kernel_str(out, POL_ARG_STR, (void *)ptr);
		if (n < 0)
			n = bpf_probe_read_user_str(out, POL_ARG_STR, (void *)ptr);
	}
	if (n <= 0) {
		out[0] = 0;
		*len = 0;
		return;
	}
	*len = (u16)(n - 1);
}

static __always_inline void fill_arg(const struct pol_hook *hk, struct pol_arg *a, int j, struct task_struct *task,
				      const u64 *raw, int user)
{
	const struct pol_arg_cfg *c = &hk->args[ARGI(j)];
	u64 v = raw[c->idx & 7];
	char *s = a->u.str;

	a->type = c->type;
	a->idx = (u8)j;
	a->len = 0;
	a->pad = 0;
	switch (c->type) {
	case PA_INT:
		a->u.num = c->size == 1 ? (s64)(s8)v : c->size == 2 ? (s64)(s16)v : c->size == 4 ? (s64)(s32)v : (s64)v;
		break;
	case PA_UINT:
		a->u.num = c->size == 1 ? (s64)(u8)v : c->size == 2 ? (s64)(u16)v : c->size == 4 ? (s64)(u32)v : (s64)v;
		break;
	case PA_STRING:
		read_str(s, &a->len, v, user);
		break;
	case PA_FILENAME: {
		u64 name = 0;
		if (v)
			bpf_probe_read_kernel(&name, sizeof(name), (void *)v); /* struct filename: name is first */
		read_str(s, &a->len, name, 0);
		break;
	}
	case PA_BPRM: {
		u64 name = 0;
		if (v)
			bpf_probe_read_kernel(&name, sizeof(name), (char *)v + bpf_core_field_offset(struct linux_binprm, filename));
		read_str(s, &a->len, name, 0);
		break;
	}
	case PA_FILE: {
		int n = path_of_file((struct file *)v, a);
		if (n < 0) {
			a->len = 0;
			s[0] = 0;
		}
		break;
	}
	case PA_PATH: {
		struct path *p = (struct path *)v;
		int n = p ? build_path(a, (u64)BPF_CORE_READ(p, dentry), (u64)BPF_CORE_READ(p, mnt)) : -1;
		if (n < 0) {
			a->len = 0;
			s[0] = 0;
		}
		break;
	}
	case PA_FD: {
		struct files_struct *files = BPF_CORE_READ(task, files);
		struct fdtable *fdt = BPF_CORE_READ(files, fdt);
		struct file **fds = BPF_CORE_READ(fdt, fd);
		struct file *f = 0;
		u32 fd = (u32)v;
		s[0] = 0;
		if (fds && (int)v >= 0 && fd < BPF_CORE_READ(fdt, max_fds))
			bpf_probe_read_kernel(&f, sizeof(f), &fds[fd]);
		int n = f ? path_of_file(f, a) : -1;
		if (n < 0) {
			a->len = 0;
			s[0] = 0;
		}
		break;
	}
	case PA_SOCK:
		fill_sock(&a->u.sock, (struct sock *)v);
		break;
	case PA_SOCKADDR:
		fill_sockaddr(&a->u.sa, v, user);
		break;
	case PA_CHARBUF: {
		u64 want = c->size_idx == 0xff ? c->size : raw[c->size_idx & 7];
		u32 n = want > POL_ARG_STR - 1 ? POL_ARG_STR - 1 : (u32)want;
		s[0] = 0;
		if (v && n) {
			long rc = user ? bpf_probe_read_user(s, n & (POL_ARG_STR - 1), (void *)v)
				       : bpf_probe_read_kernel(s, n & (POL_ARG_STR - 1), (void *)v);
			if (rc)
				n = 0;
			s[n & (POL_ARG_STR - 1)] = 0;
			a->len = (u16)n;
		}
		break;
	}
	default:
		a->u.num = 0;
	}
}

/* ---- matching -------------------------------------------------------------------------------------- */

static __always_inline int is_text(u8 t)
{
	return t == PA_STRING || t == PA_FD || t == PA_FILE || t == PA_PATH || t == PA_FILENAME || t == PA_BPRM ||
	       t == PA_CHARBUF;
}

/* mode 0: equal, 1: prefix, 2: postfix */
static __always_inline int str_match(const char *arg, u32 alen, const char *val, u32 vlen, int mode)
{
	if (vlen == 0 || vlen > POL_STR_LEN || alen < vlen || (mode == 0 && alen != vlen))
		return 0;
	u32 off = mode == 2 ? alen - vlen : 0;
	for (u32 k = 0; k < POL_STR_LEN; k++) {
		if (k >= vlen)
			break;
		if (arg[(off + k) & (POL_ARG_STR - 1)] != val[k])
			return 0;
	}
	return 1;
}

/*
 * The two string comparisons are global functions: the verifier checks each once, instead of once for every
 * place they are used (which, with the byte loops inside, exhausts its budget).
 */
__attribute__((noinline)) int match_text(struct pol_arg *a, struct pol_match *m, u32 k)
{
	if (!a || !m) /* the verifier treats a global function's pointer arguments as possibly null */
		return 0;
	k &= POL_MAX_VALS - 1;
	int mode = m->op == OP_EQ ? 0 : m->op == OP_PREFIX ? 1 : 2;
	return str_match(a->u.str, a->len, m->v.str[k], m->vlen[k], mode);
}

__attribute__((noinline)) int match_bin(struct pol_arg *exe, struct pol_sel *s, u32 k)
{
	if (!exe || !s)
		return 0;
	k &= POL_MAX_BIN - 1;
	int mode = s->bin_op == OP_PREFIX ? 1 : s->bin_op == OP_POSTFIX ? 2 : 0;
	return str_match(exe->u.str, exe->len, s->bin[k], s->bin_len[k], mode);
}

static __always_inline int cidr_match(const u8 *addr, const u8 *net, u32 bits)
{
	for (u32 k = 0; k < 16; k++) {
		if (bits <= k * 8)
			break;
		u32 rem = bits - k * 8;
		u8 mask = rem >= 8 ? 0xff : (u8)(0xff << (8 - rem));
		if ((addr[k] ^ net[k]) & mask)
			return 0;
	}
	return 1;
}

struct vctx {
	const struct pol_match *m;
	const struct pol_arg *a;
	int hit;
};

static long val_cb(u64 i, void *data)
{
	struct vctx *c = data;
	const struct pol_match *m = c->m;
	const struct pol_arg *a = c->a;
	u32 k = i & (POL_MAX_VALS - 1);
	int hit = 0;

	if (i >= m->nvals)
		return 1;
	if (is_text(a->type)) {
		hit = match_text((struct pol_arg *)a, (struct pol_match *)m, k);
	} else if (a->type == PA_SOCK) {
		const struct pol_sock *s = &a->u.sock;
		switch (m->op) {
		case OP_SADDR: hit = cidr_match(s->saddr, m->v.addr[k], m->vlen[k]); break;
		case OP_DADDR: hit = cidr_match(s->daddr, m->v.addr[k], m->vlen[k]); break;
		case OP_SPORT: hit = s->sport == m->v.num[k]; break;
		case OP_DPORT: hit = s->dport == m->v.num[k]; break;
		case OP_PROTOCOL: hit = s->protocol == m->v.num[k]; break;
		case OP_FAMILY: hit = s->family == m->v.num[k]; break;
		case OP_STATE: hit = s->state == m->v.num[k]; break;
		}
	} else if (a->type == PA_SOCKADDR) {
		const struct pol_sa *s = &a->u.sa;
		switch (m->op) {
		case OP_DADDR: hit = cidr_match(s->addr, m->v.addr[k], m->vlen[k]); break;
		case OP_DPORT: hit = s->port == m->v.num[k]; break;
		case OP_FAMILY: hit = s->family == m->v.num[k]; break;
		}
	} else {
		u64 x = (u64)a->u.num, y = m->v.num[k];
		switch (m->op) {
		case OP_EQ: hit = x == y; break;
		case OP_MASK: hit = (x & y) != 0; break;
		case OP_GT: hit = a->type == PA_INT ? (s64)x > (s64)y : x > y; break;
		case OP_LT: hit = a->type == PA_INT ? (s64)x < (s64)y : x < y; break;
		}
	}
	if (hit) {
		c->hit = 1;
		return 1;
	}
	return 0;
}

struct sctx {
	const struct pol_hook *hk;
	struct pol_event *ev;
	struct task_struct *task;
	u32 tgid;
	int exe_len;
	int matched;
	int fail;
	u32 which;
	const struct pol_sel *sel;
};

static long match_cb(u64 i, void *data)
{
	struct sctx *c = data;
	const struct pol_sel *s = c->sel;
	if (i >= s->nmatch)
		return 1;
	const struct pol_match *m = &s->match[i & (POL_MAX_MATCH - 1)];
	const struct pol_arg *a = &c->ev->arg[ARGI(m->arg)];
	int hit = 0;

	if (m->op == OP_SPORTPRIV || m->op == OP_DPORTPRIV) {
		u32 port = m->op == OP_SPORTPRIV ? a->u.sock.sport : (a->type == PA_SOCK ? a->u.sock.dport : a->u.sa.port);
		hit = port < 1024;
	} else {
		struct vctx v = { .m = m, .a = a, .hit = 0 };
		bpf_loop(m->nvals, val_cb, &v, 0);
		hit = v.hit;
	}
	if (hit == (m->neg ? 1 : 0)) {
		c->fail = 1;
		return 1;
	}
	return 0;
}

static __always_inline int exe_path(struct sctx *c, struct pol_arg **s, int *len)
{
	u32 zero = 0;
	struct pol_arg *e = bpf_map_lookup_elem(&exescratch, &zero);
	if (!e)
		return -1;
	if (c->exe_len == -2) {
		struct task_struct *t = c->task; /* BPF_CORE_READ on c->task would relocate our own struct */
		struct mm_struct *mm = BPF_CORE_READ(t, mm);
		struct file *f = mm ? BPF_CORE_READ(mm, exe_file) : 0;
		c->exe_len = f ? path_of_file(f, e) : -1;
	}
	*s = e;
	*len = c->exe_len;
	return c->exe_len < 0 ? -1 : 0;
}

static __always_inline int sel_passes(struct sctx *c, const struct pol_sel *s)
{
	struct pol_event *ev = c->ev;

	if (s->npids || s->pid_follow) {
		int in = 0;
		for (int i = 0; i < POL_MAX_PIDS; i++) {
			if (i >= s->npids)
				break;
			if (s->pids[i] == c->tgid)
				in = 1;
		}
		if (!in && s->follow_bit) {
			u64 *f = bpf_map_lookup_elem(&follow, &c->tgid);
			if (f && (*f & s->follow_bit))
				in = 1;
		}
		if (in == (s->pid_neg ? 1 : 0))
			return 0;
	}
	for (int i = 0; i < POL_MAX_NS; i++) {
		if (i >= s->nns)
			break;
		const struct pol_ns_match *n = &s->ns[i];
		u32 cur = ev->proc.ns[n->type & (NS_MAX - 1)];
		int in = 0;
		for (int k = 0; k < POL_MAX_NSVALS; k++) {
			if (k >= n->nvals)
				break;
			if (n->val[k] == cur)
				in = 1;
		}
		if (in == (n->neg ? 1 : 0))
			return 0;
	}
	if (s->has_caps) {
		u64 have = s->caps_set == 1 ? ev->proc.cap_permitted : s->caps_set == 2 ? ev->proc.cap_inheritable
										       : ev->proc.cap_effective;
		int any = (have & s->caps_mask) != 0;
		if (any == (s->caps_neg ? 1 : 0))
			return 0;
	}
	if (s->nbins) {
		struct pol_arg *exe = 0;
		int elen = 0;
		int hit = 0;
		if (!exe_path(c, &exe, &elen)) {
			for (int i = 0; i < POL_MAX_BIN; i++) {
				if (i >= s->nbins)
					break;
				if (match_bin(exe, (struct pol_sel *)s, i))
					hit = 1;
			}
		}
		if (hit == (s->bin_neg ? 1 : 0))
			return 0;
	}
	if (s->nmatch) {
		c->sel = s;
		c->fail = 0;
		bpf_loop(s->nmatch, match_cb, c, 0);
		if (c->fail)
			return 0;
	}
	return 1;
}

static long sel_cb(u64 i, void *data)
{
	struct sctx *c = data;
	if (i >= c->hk->nsel)
		return 1;
	const struct pol_sel *s = &c->hk->sel[i & (POL_MAX_SEL - 1)];
	if (sel_passes(c, s)) {
		c->matched = 1;
		c->which = (u32)i;
		return 1;
	}
	return 0;
}

/* ---- one call ---------------------------------------------------------------------------------------- */

/* Returns the value to make the function return (fmod_ret), or 0. */
static __always_inline int run(u64 *raw, int user, int may_override)
{
	u32 zero = 0;
	const struct pol_hook *hk = bpf_map_lookup_elem(&hook, &zero);
	struct pol_event *ev = bpf_map_lookup_elem(&scratch, &zero);
	if (!hk || !ev)
		return 0;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	u64 id = bpf_get_current_pid_tgid();
	u32 tgid = ns_tgid(task);
	u32 root = 0;
	if (!tgid || tgid == cfg.self_pid)
		return 0;
	if (!agent_root(tgid, id >> 32, &root) && !(hk->flags & PF_NODE))
		return 0;

	u32 ppid;
	fill_proc(&ev->proc, task, &ppid);
	for (int j = 0; j < POL_MAX_ARGS; j++) {
		if (j >= hk->nargs)
			break;
		fill_arg(hk, &ev->arg[j], j, task, raw, user);
	}

	struct sctx c = { .hk = hk, .ev = ev, .task = task, .tgid = tgid, .exe_len = -2, .matched = 0, .which = 0xff };
	if (hk->nsel) {
		bpf_loop(hk->nsel, sel_cb, &c, 0);
		if (!c.matched)
			return 0;
	}

	u32 acts = 0;
	s32 sig = 0, err = 0;
	u32 post = 1;
	if (c.which != 0xff) {
		const struct pol_sel *s = &hk->sel[c.which & (POL_MAX_SEL - 1)];
		acts = s->actions;
		sig = s->signal;
		err = s->override_err;
		if (s->rate_sec) {
			u64 key = ((u64)tgid << 8) | c.which;
			u64 now = bpf_ktime_get_ns();
			u64 *last = bpf_map_lookup_elem(&rate, &key);
			if (last && now - *last < (u64)s->rate_sec * 1000000000ULL)
				post = 0;
			else
				bpf_map_update_elem(&rate, &key, &now, BPF_ANY);
		}
	}
	if (acts & ACT_NOPOST)
		post = 0;
	if (!may_override)
		acts &= ~ACT_OVERRIDE;

	u32 acted = 0;
	if (acts & ACT_SIGKILL) {
		bpf_send_signal(9);
		acted |= ACT_SIGKILL;
	}
	if ((acts & ACT_SIGNAL) && sig > 0 && sig < 65) {
		bpf_send_signal(sig);
		acted |= ACT_SIGNAL;
	}
	if ((acts & ACT_OVERRIDE) && err)
		acted |= ACT_OVERRIDE;

	if (post || acted) {
		ev->h.ts_ns = bpf_ktime_get_ns();
		ev->h.cgroup_id = bpf_get_current_cgroup_id();
		ev->h.a0 = ev->h.a1 = 0;
		ev->h.pid = tgid;
		ev->h.tid = (u32)id;
		ev->h.uid = (u32)bpf_get_current_uid_gid();
		ev->h.root = root;
		ev->h.hpid = (u32)(id >> 32);
		ev->h.type = EV_POLICY;
		ev->h.family = ev->h.port = 0;
		ev->h.pad = HF_HARD | (acted ? HF_DENIED : 0);
		bpf_get_current_comm(ev->h.comm, sizeof(ev->h.comm));
		ev->hook_id = hk->hook_id;
		ev->sel = (u8)c.which;
		ev->acted = (u8)acted;
		ev->nargs = hk->nargs > POL_MAX_ARGS ? POL_MAX_ARGS : hk->nargs;
		ev->ret = (s64)raw[POL_RET];
		u32 n = ev->nargs;
		if (bpf_ringbuf_output(&rb, ev, offsetof(struct pol_event, arg) + n * sizeof(struct pol_arg), 0)) {
			bump(STAT_DROPPED);
			if (root) {
				struct cass_loss *l = bpf_map_lookup_elem(&agent_loss, &root);
				if (!l) {
					struct cass_loss zero = {};
					bpf_map_update_elem(&agent_loss, &root, &zero, BPF_NOEXIST);
					l = bpf_map_lookup_elem(&agent_loss, &root);
				}
				if (l)
					__sync_fetch_and_add(&l->ringfull, 1);
			}
		} else
			bump(STAT_EMITTED);
	}
	return (acted & ACT_OVERRIDE) ? err : 0;
}

static __always_inline u64 *raw_slot(void)
{
	u32 zero = 0;
	struct raw_args *r = bpf_map_lookup_elem(&rawbuf, &zero);
	return r ? r->v : 0;
}

/* ---- entry points ------------------------------------------------------------------------------------ */

/*
 * The six syscall arguments out of the struct pt_regs a syscall wrapper (__x64_sys_*) receives. The offsets
 * are the kernel ABI (they cannot change without breaking user space); reading them by offset avoids a CO-RE
 * relocation by name, because the kernel names the registers differently from the user-space header.
 */
static __always_inline void syscall_args(u64 *raw, u64 regs)
{
#if defined(__TARGET_ARCH_x86)
	static const u16 off[6] = { 112 /* di */, 104 /* si */, 96 /* dx */, 56 /* r10 */, 72 /* r8 */, 64 /* r9 */ };
#elif defined(__TARGET_ARCH_arm64)
	static const u16 off[6] = { 0, 8, 16, 24, 32, 40 };
#else
#error "policy syscall hooks need the register offsets of this architecture"
#endif
	for (int i = 0; i < 6; i++) {
		u64 v = 0;
		if (regs)
			bpf_probe_read_kernel(&v, sizeof(v), (void *)(regs + off[i]));
		raw[i] = v;
	}
}

/* The arguments of a function (or syscall wrapper) from the registers at a kprobe. */
static __always_inline void regs_args(u64 *raw, struct pt_regs *ctx, int syscall)
{
	if (syscall) {
		syscall_args(raw, PT_REGS_PARM1(ctx));
	} else {
		raw[0] = PT_REGS_PARM1(ctx);
		raw[1] = PT_REGS_PARM2(ctx);
		raw[2] = PT_REGS_PARM3(ctx);
		raw[3] = PT_REGS_PARM4(ctx);
		raw[4] = PT_REGS_PARM5(ctx);
		raw[5] = PT_REGS_PARM6(ctx);
	}
	raw[POL_RET] = 0;
}

static __always_inline const struct pol_hook *the_hook(void)
{
	u32 zero = 0;
	return bpf_map_lookup_elem(&hook, &zero);
}

/* A plain kprobe: observe, and signal. */
SEC("kprobe")
int pol_kprobe(struct pt_regs *ctx)
{
	const struct pol_hook *hk = the_hook();
	u64 *raw = raw_slot();
	if (!hk || !raw)
		return 0;
	int sys = (hk->flags & PF_SYSCALL) != 0;
	regs_args(raw, ctx, sys);
	run(raw, sys, 0);
	return 0;
}

/* The entry half of a return probe: remember the arguments until the function returns. */
SEC("kprobe")
int pol_save(struct pt_regs *ctx)
{
	const struct pol_hook *hk = the_hook();
	u64 *raw = raw_slot();
	if (!hk || !raw)
		return 0;
	u64 id = bpf_get_current_pid_tgid();
	int sys = (hk->flags & PF_SYSCALL) != 0;
	regs_args(raw, ctx, sys);
	bpf_map_update_elem(&saved, &id, raw, BPF_ANY);
	return 0;
}

SEC("kretprobe")
int pol_kretprobe(struct pt_regs *ctx)
{
	const struct pol_hook *hk = the_hook();
	u64 *raw = raw_slot();
	u64 id = bpf_get_current_pid_tgid();
	if (!hk || !raw)
		return 0;
	struct raw_args *s = bpf_map_lookup_elem(&saved, &id);
	if (!s)
		return 0;
	for (int i = 0; i < POL_RET; i++)
		raw[i] = s->v[i];
	bpf_map_delete_elem(&saved, &id);
	raw[POL_RET] = PT_REGS_RC(ctx);
	run(raw, (hk->flags & PF_SYSCALL) != 0, 0);
	return 0;
}

/*
 * fmod_ret: the function has not run yet; a non-zero return value skips it and is returned in its place.
 * The verifier checks every ctx[] slot read against the target's real argument count, so there is one
 * program per count and the loader enables the right one.
 */
static __always_inline int fmod_run(u64 *ctx, int n)
{
	const struct pol_hook *hk = the_hook();
	u64 *raw = raw_slot();
	if (!hk || !raw)
		return 0;
	__builtin_memset(raw, 0, sizeof(struct raw_args));
	if (n > 0) raw[0] = ctx[0];
	if (n > 1) raw[1] = ctx[1];
	if (n > 2) raw[2] = ctx[2];
	if (n > 3) raw[3] = ctx[3];
	if (n > 4) raw[4] = ctx[4];
	if (n > 5) raw[5] = ctx[5];
	if (hk->flags & PF_SYSCALL) {
		syscall_args(raw, raw[0]);
	}
	return run(raw, (hk->flags & PF_SYSCALL) != 0, 1);
}

#define POL_FMOD(N) \
	SEC("fmod_ret") int pol_fmod_##N(u64 *ctx) { return fmod_run(ctx, N); }
POL_FMOD(0)
POL_FMOD(1)
POL_FMOD(2)
POL_FMOD(3)
POL_FMOD(4)
POL_FMOD(5)
POL_FMOD(6)
