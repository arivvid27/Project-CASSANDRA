// SPDX-License-Identifier: GPL-2.0
/*
 * CASSANDRA hardened kernel sensors.
 *
 * cassandra.bpf.c watches syscall *entry* and copies strings out of user memory. That is easy to
 * get around: the agent can change the path after the probe has read it (TOCTOU), use a relative
 * path, a symlink, /proc/self/fd, a bind mount, openat2, or do the open through io_uring, which
 * never enters those syscalls at all.
 *
 * This object hooks the kernel's own security functions instead, the way Tetragon does. They run
 * after the kernel has copied and resolved its arguments, and every route to the operation goes
 * through them:
 *
 *   security_file_open       every open of a file: open*, io_uring, compat, and execve's own open
 *                            of the binary (so also every program execution, by its resolved path)
 *   security_socket_connect  every connect, with the kernel's own copy of the address
 *   commit_creds             every credential change, however it was reached (setuid*, exploits)
 *
 * Paths come from bpf_d_path() on the struct file, so they are the resolved, absolute path in the
 * agent's mount namespace, not whatever string the agent passed in.
 *
 * Unlike the tracepoint object, these programs can also *act* in the kernel, synchronously, before
 * the syscall returns: a path in the `deny_paths` trie makes the open fail with -EACCES and
 * SIGSTOPs the whole process, so the data is never read, instead of CASSANDRA noticing afterwards.
 * Enforcement is off until the loader sets ctl[CTL_ENFORCE]; observation alone never alters a call.
 *
 * It shares its maps (ring buffer, tracked, gtracked, cgroups, stats, ctl) with cassandra.bpf.c;
 * the loader points both objects at the same ones. Needs BTF (CONFIG_DEBUG_INFO_BTF) and a kernel
 * with fmod_ret on security_* functions (5.7+); cassandra.bpf.c remains the portable fallback.
 */
#include "vmlinux_min.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#include "cassandra_event.h"

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define EACCES 13
#define SIGSTOP 19
#define O_ACCMODE 3
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_APPEND 02000
#define FMODE_EXEC_FLAG 0x20 /* __FMODE_EXEC: set in f_flags by the kernel for the open that execve does */

char LICENSE[] SEC("license") = "GPL";

/* ---- maps shared with cassandra.bpf.c (same names, same shapes; the loader reuses the fds) --- */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);
} rb SEC(".maps");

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

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, CTL_MAX);
	__type(key, u32);
	__type(value, u32);
} ctl SEC(".maps");

#include "cassandra_loss.h"

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, struct cass_event);
} pending_open SEC(".maps");

/* ---- maps private to this object ---------------------------------------------------------- */

/*
 * Path prefixes that must not be opened or executed. A longest-prefix-match trie over the bytes of
 * the resolved path, so "/home/u/.ssh/" matches everything under it. The loader stores directory
 * prefixes with a trailing '/'; a bare file name matches any path that starts with it.
 */
struct path_key {
	u32 prefixlen; /* in bits */
	char path[CASS_PATH_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, struct path_key);
	__type(value, u32); /* 1 = open denied, 2 = exec denied, 3 = both */
} deny_paths SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct path_key);
} key_scratch SEC(".maps");

/* Tasks already stopped by an in-kernel denial: one SIGSTOP and one event each, not a storm. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u64);
} stopped SEC(".maps");

/* Last time each agent opened each file (by inode) in each access class: a loop re-opening one file is one
 * event per second, not thousands. The count of the rest is in STAT_COALESCED. Shared with the other object so
 * that the loader can size and share it like the other maps. */
struct open_key {
	u32 root;
	u32 dev;
	u64 ino;
	u32 name; /* hash of the file's name: an inode number is reused once a file is deleted */
	u32 cls; /* 0 read-only, 1 write */
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct open_key);
	__type(value, u64);
} open_seen SEC(".maps");
#define COALESCE_NS 1000000000ULL

const volatile struct cass_cfg cfg = {};

static __always_inline void bump(u32 which)
{
	u64 *v = bpf_map_lookup_elem(&stats, &which);
	if (v)
		*v += 1;
}

static __always_inline u32 ctl_get(u32 which)
{
	u32 *v = bpf_map_lookup_elem(&ctl, &which);
	return v ? *v : 0;
}

/* Same contract as resolve() in cassandra.bpf.c: is this a guarded process, and which agent? */
static __always_inline int resolve(u32 *tgid, u32 *tid, u32 *root)
{
	struct bpf_pidns_info ns = {};
	u32 global = bpf_get_current_pid_tgid() >> 32;
	if (bpf_get_ns_current_pid_tgid(cfg.pidns_dev, cfg.pidns_ino, &ns, sizeof(ns)))
		return 0;
	if (ns.tgid == cfg.self_pid)
		return 0;
	*tgid = ns.tgid;
	*tid = ns.pid;
	u32 *r = bpf_map_lookup_elem(&tracked, tgid);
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
	u32 owner = *r;
	*root = owner;
	bpf_map_update_elem(&tracked, tgid, &owner, BPF_ANY);
	return 1;
}

static __always_inline struct cass_event *begin(u16 type, u32 pid, u32 tid, u32 root, u16 flags, int cls)
{
	if (!admit(root, cls)) {
		loss_note(root, 0);
		return 0;
	}
	struct cass_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		RING_FULL(root);
		return 0;
	}
	__builtin_memset(&e->h, 0, sizeof(e->h));
	e->s1[0] = 0;
	e->s2[0] = 0;
	e->h.ts_ns = bpf_ktime_get_ns();
	e->h.cgroup_id = bpf_get_current_cgroup_id();
	e->h.pid = pid;
	e->h.tid = tid;
	e->h.root = root;
	e->h.uid = (u32)bpf_get_current_uid_gid();
	e->h.type = type;
	e->h.pad = flags | HF_HARD;
	bpf_get_current_comm(e->h.comm, sizeof(e->h.comm));
	return e;
}

static __always_inline void finish(struct cass_event *e)
{
	bpf_ringbuf_submit(e, 0);
	bump(STAT_EMITTED);
}

/* Cheap in-kernel drop of the loudest benign reads, on the *resolved* path. */
static __always_inline int benign_path(const char *p)
{
	return (p[0] == '/' && p[1] == 'u' && p[2] == 's' && p[3] == 'r' && p[4] == '/' &&
		((p[5] == 'l' && p[6] == 'i' && p[7] == 'b') || (p[5] == 's' && p[6] == 'h' && p[7] == 'a'))) ||
	       (p[0] == '/' && p[1] == 'l' && p[2] == 'i' && p[3] == 'b') ||
	       (p[0] == '/' && p[1] == 'e' && p[2] == 't' && p[3] == 'c' && p[4] == '/' && p[5] == 'l' &&
		p[6] == 'd' && p[7] == '.') ||
	       (p[0] == '/' && p[1] == 'd' && p[2] == 'e' && p[3] == 'v' && p[4] == '/' &&
		(p[5] == 'n' || p[5] == 'u' || p[5] == 'z' || p[5] == 't')) ||
	       (p[0] == '/' && p[1] == 's' && p[2] == 'y' && p[3] == 's' && p[4] == '/') ||
	       (p[0] == '/' && p[1] == 'p' && p[2] == 'r' && p[3] == 'o' && p[4] == 'c' && p[5] == '/' &&
		p[6] == 's' && p[7] == 'e' && p[8] == 'l' && p[9] == 'f');
}

/*
 * Resolve `path` into the scratch key and look it up in deny_paths. Returns the rule bits (0: not
 * denied). The key buffer is zeroed first because the trie compares whole bytes up to prefixlen.
 */
static __always_inline u32 resolve_path(struct file *file, struct path_key **keyp, long *len)
{
	u32 zero = 0;
	struct path_key *k = bpf_map_lookup_elem(&key_scratch, &zero);
	if (!k)
		return 0;
	__builtin_memset(k->path, 0, sizeof(k->path));
	long n = bpf_d_path(&file->f_path, k->path, sizeof(k->path)); /* needs the trusted pointer, not a copy */
	*keyp = k;
	*len = n;
	if (n <= 1)
		return 0;
	k->prefixlen = sizeof(k->path) * 8;
	u32 *rule = bpf_map_lookup_elem(&deny_paths, k);
	return rule ? *rule : 0;
}

/*
 * The enforcement step shared by every hook: stop the whole process now and tell the loader.
 * Returns the error to hand back to the syscall (-EACCES) when enforcement is on and the rule
 * applies, else 0. Called in the context of the task that is about to do the thing.
 */
static __always_inline int enforce(u32 pid, u32 rule_hit)
{
	if (!rule_hit || !ctl_get(CTL_ENFORCE))
		return 0;
	u32 key = bpf_get_current_pid_tgid() >> 32;
	u64 now = bpf_ktime_get_ns();
	u64 *last = bpf_map_lookup_elem(&stopped, &key);
	if (!last || now - *last > 5000000000ULL) {
		bpf_map_update_elem(&stopped, &key, &now, BPF_ANY);
		bpf_send_signal(SIGSTOP); /* whole thread group; delivered on return to user mode */
	}
	return -EACCES;
}

/* ---- security_file_open: every open, however it was requested ------------------------------ */

SEC("fmod_ret/security_file_open")
int BPF_PROG(hard_file_open, struct file *file, int ret)
{
	if (ret)
		return ret; /* another hook already refused it */
	u32 pid, tid, root;
	if (!resolve(&pid, &tid, &root))
		return 0;
	/* This open got as far as the kernel's file layer: report it here, from the resolved file, and
	 * tell the syscall-entry probe not to report it again (see pending_open in cassandra.bpf.c). */
	u64 id = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&pending_open, &id);

	struct path_key *k = 0;
	long n = 0;
	u32 rule = resolve_path(file, &k, &n);
	if (!k || n <= 1)
		return 0;

	u32 flags = BPF_CORE_READ(file, f_flags);
	/* execve opens the binary through this same function, flagged __FMODE_EXEC: an exec is judged
	 * by the exec rule, a plain open by the open rule, and the path is the one the kernel will run. */
	int is_exec = (flags & FMODE_EXEC_FLAG) != 0;
	u32 hit = is_exec ? (rule & 2) : (rule & 1);
	int write = !is_exec && ((flags & O_ACCMODE) != 0 || (flags & (O_CREAT | O_TRUNC | O_APPEND)));
	if (is_exec && !hit)
		return 0; /* execs are reported with their argv by the tracepoint probe */
	if (!is_exec && !write && !hit && benign_path(k->path)) {
		bump(STAT_FILTERED);
		return 0;
	}
	if (!is_exec && !hit) { /* never coalesce anything on the deny list, or an exec */
		struct inode *inode = BPF_CORE_READ(file, f_inode);
		struct open_key ok = {};
		ok.root = root;
		ok.cls = write ? 1 : 0;
		ok.ino = BPF_CORE_READ(inode, i_ino);
		ok.name = BPF_CORE_READ(file, f_path.dentry, d_name.hash);
		struct super_block *sb = BPF_CORE_READ(inode, i_sb);
		ok.dev = BPF_CORE_READ(sb, s_dev);
		u64 now = bpf_ktime_get_ns();
		u64 *last = bpf_map_lookup_elem(&open_seen, &ok);
		if (last && ok.ino && now - *last < COALESCE_NS) {
			bump(STAT_COALESCED);
			return 0;
		}
		bpf_map_update_elem(&open_seen, &ok, &now, BPF_ANY);
	}
	int denied = hit && ctl_get(CTL_ENFORCE);
	int err = enforce(pid, hit);
	struct cass_event *e = begin(is_exec ? EV_EXEC_HARD : EV_OPEN, pid, tid, root, denied ? HF_DENIED : 0,
			       is_exec || hit ? CLS_CRITICAL : write ? CLS_NORMAL : CLS_BULK);
	if (e) {
		e->h.a0 = flags;
		e->h.a1 = BPF_CORE_READ(file, f_mode);
		bpf_probe_read_kernel_str(e->s1, sizeof(e->s1), k->path);
		finish(e);
	}
	return err;
}

/* ---- security_socket_connect: the kernel's own copy of the address ------------------------- */

SEC("fmod_ret/security_socket_connect")
int BPF_PROG(hard_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	if (ret)
		return ret;
	u32 pid, tid, root;
	if (!resolve(&pid, &tid, &root))
		return 0;
	u16 family = BPF_CORE_READ(address, sa_family);
	if (family != AF_INET && family != AF_INET6 && family != AF_UNIX)
		return 0;
	struct cass_event *e = begin(EV_CONNECT, pid, tid, root, 0, CLS_CRITICAL);
	if (!e)
		return 0;
	e->h.family = family;
	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)address;
		e->h.port = bpf_ntohs(BPF_CORE_READ(in, sin_port));
		bpf_probe_read_kernel(e->h.addr, 4, &in->sin_addr);
	} else if (family == AF_INET6) {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)address;
		e->h.port = bpf_ntohs(BPF_CORE_READ(in6, sin6_port));
		bpf_probe_read_kernel(e->h.addr, 16, &in6->sin6_addr);
	} else {
		struct sockaddr_un *un = (struct sockaddr_un *)address;
		bpf_probe_read_kernel_str(e->s1, sizeof(e->s1), un->sun_path);
	}
	finish(e);
	return 0;
}

/* ---- commit_creds: every credential change, however the process got there ------------------ */

SEC("kprobe/commit_creds")
int BPF_KPROBE(hard_commit_creds, struct cred *new)
{
	u32 pid, tid, root;
	if (!resolve(&pid, &tid, &root))
		return 0;
	u32 old_euid = (u32)bpf_get_current_uid_gid();
	u32 new_euid = BPF_CORE_READ(new, euid.val);
	u64 new_caps = BPF_CORE_READ(new, cap_effective.val);
	/* Only a change that gains something: a new uid of 0 from a non-root one, or a task that
	 * ends up holding CAP_SYS_ADMIN (bit 21) it did not hold as this uid. */
	int to_root = new_euid == 0 && old_euid != 0;
	int admin = (new_caps >> 21) & 1;
	if (!to_root && !(admin && old_euid != 0))
		return 0;
	struct cass_event *e = begin(EV_SETUID, pid, tid, root, 0, CLS_CRITICAL);
	if (!e)
		return 0;
	e->h.a0 = new_euid;
	e->h.a1 = new_caps;
	finish(e);
	return 0;
}
