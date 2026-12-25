// SPDX-License-Identifier: GPL-2.0
/*
 * CASSANDRA kernel telemetry: what a guarded agent really does.
 *
 * Only syscall tracepoints plus sched_process_fork are used, so no vmlinux.h is needed and
 * the programs are portable across kernels >= 5.8 (ring buffer). Events are emitted only for
 * processes in the `tracked` map (roots registered by the loader and, via fork, their
 * descendants) or whose cgroup is in the `cgroups` map.
 */
#include <linux/types.h>
#include <linux/bpf.h>
#include <asm/ptrace.h> /* struct pt_regs for the uprobe argument macros */
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#include "cassandra_event.h"

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define O_ACCMODE 3
#define O_CREAT 0100
#define O_TRUNC 01000

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);
} rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u32); /* root agent pid */
} tracked SEC(".maps");

/* Children seen at fork, keyed by their global pid; promoted into `tracked` on first syscall. */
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

/* ctl[CTL_PAYLOAD]: inspect write()/send payloads for DNS queries and TLS SNI (the loader sets it; "payload off"
 * clears it). ctl[CTL_HARD]: cassandra-hard.bpf.o is attached, so the open and connect probes below stand down
 * (it sees the same calls with kernel-resolved arguments). ctl[CTL_ENFORCE] belongs to the hard object. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, CTL_MAX);
	__type(key, u32);
	__type(value, u32);
} ctl SEC(".maps");

#include "cassandra_loss.h"

/* Per-CPU scratch for payload parsing: the buffer, then the DNS name being assembled. */
#define SCRATCH_LEN 512
struct scratch {
	u8 b[1024 + 256]; /* index masked with 1023; a name copy of up to 255 bytes may start at 1023 */
	u8 name[256];
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u64);
} io_seen SEC(".maps"); /* processes already reported using io_uring_enter */

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u64);
} tls_last SEC(".maps"); /* rate limit for TLS read/write events */

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} tls_ex_args SEC(".maps"); /* SSL_read_ex: where the byte count will be written */

/* Layouts of the tracepoint contexts (see the "format" file of each tracepoint under /sys/kernel/tracing/events). */
struct sys_enter_ctx {
	u64 common;
	int nr;
	int pad;
	unsigned long args[6];
};

/* The sched_process_fork record changed layout between kernels (comm was char[16], now a
 * __data_loc); the loader reads the real offset from tracefs and passes it in. */
const volatile struct cass_cfg cfg = {};

static __always_inline void bump(u32 which)
{
	u64 *v = bpf_map_lookup_elem(&stats, &which);
	if (v)
		*v += 1;
}

/*
 * Is the current process guarded? On success tgid and tid hold its pids in the loader's PID
 * namespace (what the operator knows); `tracked` is keyed by those, `gtracked` by global pids.
 */
static __always_inline int resolve_any(u32 *tgid, u32 *tid, u32 *root)
{
	struct bpf_pidns_info ns = {};
	u32 global = bpf_get_current_pid_tgid() >> 32;
	if (bpf_get_ns_current_pid_tgid(cfg.pidns_dev, cfg.pidns_ino, &ns, sizeof(ns)))
		return 0; /* not visible from the loader's namespace */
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
	if (!r) {
		u32 which = CTL_NODE;
		u32 *node = bpf_map_lookup_elem(&ctl, &which);
		if (!node || !*node)
			return 0;
		*root = 0; /* a process that is not a guarded agent: node-wide mode, observe only */
		return 1;
	}
	u32 owner = *r;
	*root = owner;
	bpf_map_update_elem(&tracked, tgid, &owner, BPF_ANY);
	return 1;
}

/* A guarded agent only (never a node-wide process): everything that tracks, parks, parses or enforces. */
static __always_inline int resolve(u32 *tgid, u32 *tid, u32 *root)
{
	return resolve_any(tgid, tid, root) && *root;
}

/* The event types a process that is not a guarded agent may report in node-wide mode. */
static __always_inline int node_type_ok(u16 type)
{
	return type == EV_SETUID || type == EV_PTRACE || type == EV_MOUNT || type == EV_MODULE || type == EV_BPF ||
	       type == EV_PROC_VM_WRITE || type == EV_MEMFD || type == EV_UNSHARE || type == EV_SETNS ||
	       type == EV_CONNECT || type == EV_CHROOT || type == EV_SETGID || type == EV_CAPSET || type == EV_KEXEC;
}

static __always_inline void fill_hdr(struct cass_hdr *h, u16 type, u32 pid, u32 tid, u32 root)
{
	h->ts_ns = bpf_ktime_get_ns();
	h->cgroup_id = bpf_get_current_cgroup_id();
	h->pid = pid;
	h->tid = tid;
	h->root = root;
	h->hpid = (u32)(bpf_get_current_pid_tgid() >> 32);
	h->uid = (u32)bpf_get_current_uid_gid();
	h->type = type;
	bpf_get_current_comm(h->comm, sizeof(h->comm));
}

static __always_inline int hard_active(void)
{
	u32 key = CTL_HARD, *v = bpf_map_lookup_elem(&ctl, &key);
	return v && *v;
}

/* `cls` (CLS_*) says how a lost event is weighed: critical events are always emitted, others can be shed. */
static __always_inline struct cass_event *begin(u16 type, u32 *pid_out, int cls)
{
	u32 pid, tid, root;
	if (!resolve_any(&pid, &tid, &root))
		return 0;
	if (!root) { /* node-wide mode: not an agent. A few event types only, observe only, first to be shed */
		if (!node_type_ok(type) || !node_admit())
			return 0;
	} else {
		if (type == EV_CONNECT && hard_active())
			return 0; /* security_socket_connect reports it from the kernel's own copy of the address */
		if (!admit(root, cls)) {
			loss_note(root, 0);
			return 0;
		}
	}
	struct cass_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		if (root)
			RING_FULL(root);
		return 0;
	}
	__builtin_memset(&e->h, 0, sizeof(e->h));
	e->s1[0] = 0;
	e->s2[0] = 0;
	fill_hdr(&e->h, type, pid, tid, root);
	if (pid_out)
		*pid_out = pid;
	return e;
}

static __always_inline void finish(struct cass_event *e)
{
	bpf_ringbuf_submit(e, 0);
	bump(STAT_EMITTED);
}

static __always_inline void read_sockaddr(struct cass_event *e, const void *uaddr, u32 len)
{
	u16 family = 0;
	if (!uaddr || len < 2 || bpf_probe_read_user(&family, sizeof(family), uaddr))
		return;
	e->h.family = family;
	if (family == AF_INET) {
		u16 port = 0;
		bpf_probe_read_user(&port, sizeof(port), uaddr + 2);
		e->h.port = bpf_ntohs(port);
		bpf_probe_read_user(e->h.addr, 4, uaddr + 4);
	} else if (family == AF_INET6) {
		u16 port = 0;
		bpf_probe_read_user(&port, sizeof(port), uaddr + 2);
		e->h.port = bpf_ntohs(port);
		bpf_probe_read_user(e->h.addr, 16, uaddr + 8);
	} else if (family == AF_UNIX) {
		bpf_probe_read_user_str(e->s1, sizeof(e->s1), uaddr + 2);
	}
}

/* Cheap in-kernel drop of the loudest benign opens: read-only access to shared libraries etc. */
static __always_inline int benign_path(const char *p)
{
	return (p[0] == '/' && p[1] == 'u' && p[2] == 's' && p[3] == 'r' && p[4] == '/' &&
		((p[5] == 'l' && p[6] == 'i' && p[7] == 'b') || (p[5] == 's' && p[6] == 'h' && p[7] == 'a'))) ||
	       (p[0] == '/' && p[1] == 'l' && p[2] == 'i' && p[3] == 'b') ||
	       (p[0] == '/' && p[1] == 'e' && p[2] == 't' && p[3] == 'c' && p[4] == '/' && p[5] == 'l' &&
		p[6] == 'd' && p[7] == '.') ||
	       (p[0] == '/' && p[1] == 'd' && p[2] == 'e' && p[3] == 'v' && p[4] == '/' &&
		(p[5] == 'n' || p[5] == 'u' || p[5] == 'z' || p[5] == 't'));
}

/* ---- process lifecycle ------------------------------------------------------------------ */

SEC("tracepoint/sched/sched_process_fork")
int on_fork(void *ctx)
{
	u32 parent, tid, root;
	int child = 0;
	if (!cfg.fork_child_off || bpf_probe_read_kernel(&child, sizeof(child), ctx + cfg.fork_child_off) || child <= 0)
		return 0;
	if (!resolve(&parent, &tid, &root))
		return 0;
	u32 child_global = child;
	bpf_map_update_elem(&gtracked, &child_global, &root, BPF_ANY); /* tracking never depends on the event below */
	if (!admit(root, CLS_NORMAL))
		return 0; /* the fork event is informational: shed it under pressure */
	struct cass_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		RING_FULL(root);
		return 0;
	}
	__builtin_memset(&e->h, 0, sizeof(e->h));
	e->s1[0] = 0;
	e->s2[0] = 0;
	fill_hdr(&e->h, EV_FORK, parent, tid, root);
	finish(e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_exit_group")
int on_exit_group(struct sys_enter_ctx *ctx)
{
	u32 global = bpf_get_current_pid_tgid() >> 32;
	u32 pid = 0;
	struct cass_event *e = begin(EV_EXIT, &pid, CLS_CRITICAL);
	if (e) {
		e->h.a0 = ctx->args[0];
		finish(e);
		bpf_map_delete_elem(&tracked, &pid);
	}
	bpf_map_delete_elem(&gtracked, &global);
	return 0;
}

static __always_inline int do_exec(const char *filename, const char *const *argv)
{
	u32 pid, tid, root;
	if (!resolve_any(&pid, &tid, &root))
		return 0;
	if (!root && !node_admit())
		return 0; /* node-wide mode: every exec on the host is reported, until the buffer is under pressure */
	struct cass_exec_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		if (root)
			RING_FULL(root);
		return 0;
	}
	__builtin_memset(&e->h, 0, sizeof(e->h));
	fill_hdr(&e->h, EV_EXEC, pid, tid, root);
	e->s1[0] = 0;
	bpf_probe_read_user_str(e->s1, sizeof(e->s1), filename);

	u32 off = 0;
	e->argv[0] = 0;
#pragma unroll
	for (int i = 0; i < 24; i++) {
		const char *arg = 0;
		if (bpf_probe_read_user(&arg, sizeof(arg), &argv[i]) || !arg)
			break;
		if (off > CASS_ARGV_LEN - CASS_ARG_CHUNK)
			break;
		long n = bpf_probe_read_user_str(&e->argv[off], CASS_ARG_CHUNK, arg);
		if (n <= 0)
			break;
		off += n; /* includes the NUL separator */
	}
	e->h.a0 = off;
	bpf_ringbuf_submit(e, 0);
	bump(STAT_EMITTED);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int on_execve(struct sys_enter_ctx *ctx)
{
	return do_exec((const char *)ctx->args[0], (const char *const *)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int on_execveat(struct sys_enter_ctx *ctx)
{
	return do_exec((const char *)ctx->args[1], (const char *const *)ctx->args[2]);
}

/* ---- files ------------------------------------------------------------------------------ */

/*
 * With the hard layer attached, opens are reported by security_file_open with the resolved path. An
 * open that fails earlier (no such file, permission denied on the directory) never gets there, yet
 * an agent hunting for credential files that are not there is exactly what we want to see. So the
 * entry probe parks its event here; the hard hook deletes it when the open really happens; the exit
 * probe emits whatever is still parked, i.e. the failed attempts. One report per open either way.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, struct cass_event);
} pending_open SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct cass_event);
} open_scratch SEC(".maps");

static __always_inline int benign_path(const char *p);

static __always_inline int park_open(const char *filename, long flags, long mode)
{
	u32 zero = 0, pid, tid, root;
	struct cass_event *e = bpf_map_lookup_elem(&open_scratch, &zero);
	if (!e || !resolve(&pid, &tid, &root))
		return 0;
	__builtin_memset(&e->h, 0, sizeof(e->h));
	fill_hdr(&e->h, EV_OPEN, pid, tid, root);
	e->s1[0] = 0;
	e->s2[0] = 0;
	bpf_probe_read_user_str(e->s1, sizeof(e->s1), filename);
	e->h.a0 = flags;
	e->h.a1 = mode;
	e->h.pad = HF_FAILED;
	if ((flags & O_ACCMODE) == 0 && !(flags & (O_CREAT | O_TRUNC)) && benign_path(e->s1))
		return 0;
	u64 id = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&pending_open, &id, e, BPF_ANY);
	return 0;
}

static __always_inline int do_open(const char *filename, long flags, long mode)
{
	if (hard_active())
		return park_open(filename, flags, mode);
	int cls = (flags & O_ACCMODE) == 0 && !(flags & (O_CREAT | O_TRUNC)) ? CLS_BULK : CLS_NORMAL;
	struct cass_event *e = begin(EV_OPEN, 0, cls);
	if (!e)
		return 0;
	bpf_probe_read_user_str(e->s1, sizeof(e->s1), filename);
	e->h.a0 = flags;
	e->h.a1 = mode;
	if ((flags & O_ACCMODE) == 0 && !(flags & (O_CREAT | O_TRUNC)) && benign_path(e->s1)) {
		bpf_ringbuf_discard(e, 0);
		bump(STAT_FILTERED);
		return 0;
	}
	finish(e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int on_openat(struct sys_enter_ctx *ctx)
{
	return do_open((const char *)ctx->args[1], ctx->args[2], ctx->args[3]);
}

SEC("tracepoint/syscalls/sys_enter_open")
int on_open(struct sys_enter_ctx *ctx)
{
	return do_open((const char *)ctx->args[0], ctx->args[1], ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int on_openat2(struct sys_enter_ctx *ctx)
{
	struct { u64 flags; u64 mode; u64 resolve; } how = {};
	bpf_probe_read_user(&how, sizeof(how), (void *)ctx->args[2]);
	return do_open((const char *)ctx->args[1], how.flags, how.mode);
}

struct sys_exit_ctx {
	u64 common;
	int nr;
	int pad;
	long ret;
};

/* The open ended: if its parked event is still there, the kernel never reached security_file_open. */
static __always_inline int open_exit(long ret)
{
	u64 id = bpf_get_current_pid_tgid();
	struct cass_event *e = bpf_map_lookup_elem(&pending_open, &id);
	if (!e)
		return 0;
	/* Only now is the event actually emitted (the hard hook claims the successful ones), so this is where a
	 * read-only open is charged to the agent's rate: parking it must not cost a token. */
	long fl = e->h.a0;
	if (!admit(e->h.root, (fl & O_ACCMODE) == 0 && !(fl & (O_CREAT | O_TRUNC)) ? CLS_BULK : CLS_NORMAL)) {
		loss_note(e->h.root, 0);
		bpf_map_delete_elem(&pending_open, &id);
		return 0;
	}
	if (ret < 0) { /* failed: report the attempt */
		struct cass_event *out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
		if (out) {
			__builtin_memcpy(out, e, sizeof(*out));
			out->h.port = (u16)(-ret);
			bpf_ringbuf_submit(out, 0);
			bump(STAT_EMITTED);
		} else {
			RING_FULL(e->h.root);
		}
	}
	/* ret >= 0 with the event still parked: the hard hook was not there to claim it (not attached
	 * for this call, e.g. a path it did not handle). Report it as an ordinary open. */
	else {
		struct cass_event *out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
		if (out) {
			__builtin_memcpy(out, e, sizeof(*out));
			out->h.pad = 0;
			bpf_ringbuf_submit(out, 0);
			bump(STAT_EMITTED);
		} else {
			RING_FULL(e->h.root);
		}
	}
	bpf_map_delete_elem(&pending_open, &id);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int on_openat_exit(struct sys_exit_ctx *ctx) { return open_exit(ctx->ret); }

SEC("tracepoint/syscalls/sys_exit_open")
int on_open_exit(struct sys_exit_ctx *ctx) { return open_exit(ctx->ret); }

SEC("tracepoint/syscalls/sys_exit_openat2")
int on_openat2_exit(struct sys_exit_ctx *ctx) { return open_exit(ctx->ret); }

static __always_inline int one_path(u16 type, const char *path, long a0)
{
	struct cass_event *e = begin(type, 0, CLS_NORMAL);
	if (!e)
		return 0;
	bpf_probe_read_user_str(e->s1, sizeof(e->s1), path);
	e->h.a0 = a0;
	finish(e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_unlink")
int on_unlink(struct sys_enter_ctx *ctx) { return one_path(EV_UNLINK, (const char *)ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int on_unlinkat(struct sys_enter_ctx *ctx) { return one_path(EV_UNLINK, (const char *)ctx->args[1], ctx->args[2]); }

SEC("tracepoint/syscalls/sys_enter_chmod")
int on_chmod(struct sys_enter_ctx *ctx) { return one_path(EV_CHMOD, (const char *)ctx->args[0], ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_fchmodat")
int on_fchmodat(struct sys_enter_ctx *ctx) { return one_path(EV_CHMOD, (const char *)ctx->args[1], ctx->args[2]); }

static __always_inline int two_paths(u16 type, const char *a, const char *b)
{
	struct cass_event *e = begin(type, 0, CLS_NORMAL);
	if (!e)
		return 0;
	bpf_probe_read_user_str(e->s1, sizeof(e->s1), a);
	bpf_probe_read_user_str(e->s2, sizeof(e->s2), b);
	finish(e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_rename")
int on_rename(struct sys_enter_ctx *ctx) { return two_paths(EV_RENAME, (const char *)ctx->args[0], (const char *)ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_renameat")
int on_renameat(struct sys_enter_ctx *ctx) { return two_paths(EV_RENAME, (const char *)ctx->args[1], (const char *)ctx->args[3]); }

SEC("tracepoint/syscalls/sys_enter_renameat2")
int on_renameat2(struct sys_enter_ctx *ctx) { return two_paths(EV_RENAME, (const char *)ctx->args[1], (const char *)ctx->args[3]); }

/* ---- network ---------------------------------------------------------------------------- */

static __always_inline int sock_event(u16 type, const void *uaddr, u32 len, long a0)
{
	struct cass_event *e = begin(type, 0, type == EV_CONNECT ? CLS_CRITICAL : CLS_NORMAL);
	if (!e)
		return 0;
	read_sockaddr(e, uaddr, len);
	e->h.a0 = a0;
	finish(e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int on_connect(struct sys_enter_ctx *ctx) { return sock_event(EV_CONNECT, (void *)ctx->args[1], ctx->args[2], 0); }

SEC("tracepoint/syscalls/sys_enter_bind")
int on_bind(struct sys_enter_ctx *ctx) { return sock_event(EV_BIND, (void *)ctx->args[1], ctx->args[2], 0); }

static __always_inline void inspect_payload(const void *buf, u64 len);

SEC("tracepoint/syscalls/sys_enter_sendto")
int on_sendto(struct sys_enter_ctx *ctx)
{
	inspect_payload((const void *)ctx->args[1], ctx->args[2]);
	if (!ctx->args[4]) /* connected socket: the connect event already named the peer */
		return 0;
	return sock_event(EV_SENDTO, (void *)ctx->args[4], ctx->args[5], ctx->args[2]);
}

/* sendmsg/sendmmsg carry the destination (and the payload) inside a struct msghdr. */
static __always_inline int do_sendmsg(const void *msg)
{
	void *name = 0, *iov = 0;
	int namelen = 0;
	u64 iovlen = 0;
	if (!msg || bpf_probe_read_user(&name, sizeof(name), msg))
		return 0;
	bpf_probe_read_user(&namelen, sizeof(namelen), msg + 8);
	bpf_probe_read_user(&iov, sizeof(iov), msg + 16);
	bpf_probe_read_user(&iovlen, sizeof(iovlen), msg + 24);
	if (iov && iovlen) {
		struct { void *base; u64 len; } v = {};
		if (!bpf_probe_read_user(&v, sizeof(v), iov))
			inspect_payload(v.base, v.len);
	}
	if (!name) /* connected socket */
		return 0;
	return sock_event(EV_SENDTO, name, namelen, -1); /* payload size unknown here */
}

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int on_sendmsg(struct sys_enter_ctx *ctx) { return do_sendmsg((const void *)ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_sendmmsg")
int on_sendmmsg(struct sys_enter_ctx *ctx) { return do_sendmsg((const void *)ctx->args[1]); } /* first message */

SEC("tracepoint/syscalls/sys_enter_write")
int on_write(struct sys_enter_ctx *ctx)
{
	inspect_payload((const void *)ctx->args[1], ctx->args[2]);
	return 0;
}

/* ---- payload inspection: DNS names and TLS SNI ------------------------------------------- */

/* The mask must survive optimisation (the verifier cannot always re-derive "off < n" itself). */
static __always_inline u32 at(const struct scratch *sc, u32 i)
{
	asm volatile("" : "+r"(i)); /* hide what the compiler knows about i, so the mask below is kept */
	i &= 1023;
	return sc->b[i];
}
#define B(i) at(sc, (i))

static __always_inline const void *at_ptr(const struct scratch *sc, u32 i)
{
	asm volatile("" : "+r"(i));
	i &= 1023;
	return &sc->b[i];
}

static __always_inline void emit_name(u16 type, u32 pid, u32 tid, u32 root, const void *name, int from_scratch_b, u32 len)
{
	if (!admit(root, CLS_BULK)) {
		loss_note(root, 0);
		return;
	}
	struct cass_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		RING_FULL(root);
		return;
	}
	__builtin_memset(&e->h, 0, sizeof(e->h));
	e->s2[0] = 0;
	fill_hdr(&e->h, type, pid, tid, root);
	len &= 0xff;
	if (from_scratch_b)
		bpf_probe_read_kernel(e->s1, len, name);
	else
		bpf_probe_read_kernel(e->s1, CASS_PATH_LEN, name);
	e->s1[len & 0xff] = 0;
	e->h.a0 = len;
	finish(e);
}

static __always_inline void parse_sni(struct scratch *sc, u32 n, u32 pid, u32 tid, u32 root)
{
	u32 off = 43; /* record header 5 + handshake header 4 + version 2 + random 32 */
	if (off + 1 > n)
		return;
	u32 sid = B(off);
	if (sid > 32)
		return;
	off += 1 + sid;
	if (off + 2 > n)
		return;
	u32 cs = (B(off) << 8) | B(off + 1);
	if (cs > 512)
		return;
	off += 2 + cs;
	if (off + 1 > n)
		return;
	u32 cm = B(off);
	if (cm > 16)
		return;
	off += 1 + cm + 2; /* + extensions length */
#pragma unroll
	for (int i = 0; i < 12; i++) {
		if (off + 4 > n)
			return;
		u32 type = (B(off) << 8) | B(off + 1);
		u32 elen = (B(off + 2) << 8) | B(off + 3);
		off += 4;
		if (type == 0) { /* server_name: list length 2, name type 1, name length 2, name */
			if (off + 5 > n)
				return;
			u32 nlen = (B(off + 3) << 8) | B(off + 4);
			off += 5;
			if (nlen == 0 || nlen > 253 || off + nlen > n)
				return;
			emit_name(EV_SNI, pid, tid, root, at_ptr(sc, off), 1, nlen);
			return;
		}
		off += elen;
	}
}

static __always_inline void parse_dns(struct scratch *sc, u32 n, u32 pid, u32 tid, u32 root)
{
	if ((B(2) & 0x80) || (B(2) & 0x78)) /* a response, or not a standard query */
		return;
	if (B(4) != 0 || B(5) != 1 || B(6) || B(7) || B(8) || B(9)) /* exactly one question, no answers */
		return;
	u32 remaining = 0, w = 0;
#pragma unroll
	for (int i = 0; i < 250; i++) {
		if (12 + i >= (int)n)
			return;
		u8 c = sc->b[12 + i];
		if (remaining == 0) {
			if (c == 0) {
				if (w == 0)
					return;
				sc->name[w & 0xff] = 0;
				emit_name(EV_DNS, pid, tid, root, sc->name, 0, w);
				return;
			}
			if (c > 63)
				return;
			if (w) {
				sc->name[w & 0xff] = '.';
				w++;
			}
			remaining = c;
		} else {
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
				return;
			sc->name[w & 0xff] = c;
			w++;
			remaining--;
		}
	}
}

static __always_inline void inspect_payload(const void *buf, u64 len)
{
	u32 key = 0;
	u32 *on = bpf_map_lookup_elem(&ctl, &key);
	if (!on || !*on || !buf || len < 20)
		return;
	u32 pid, tid, root;
	if (!resolve(&pid, &tid, &root))
		return;
	struct scratch *sc = bpf_map_lookup_elem(&scratch_map, &key);
	if (!sc)
		return;
	u32 n = len > SCRATCH_LEN ? SCRATCH_LEN : (u32)len;
	if (n < 20 || bpf_probe_read_user(sc->b, n, buf))
		return;
	if (sc->b[0] == 0x16 && sc->b[1] == 0x03 && sc->b[5] == 0x01)
		parse_sni(sc, n, pid, tid, root);
	else
		parse_dns(sc, n, pid, tid, root);
}

/* ---- TLS plaintext boundary (uprobes on libssl; attached by the loader) ------------------- */

static __always_inline int tls_event(u16 type, long bytes)
{
	u32 pid, tid, root;
	if (bytes <= 0 || !resolve(&pid, &tid, &root))
		return 0;
	u32 key = type == EV_TLS_WRITE ? pid * 2 + 1 : pid * 2;
	u64 now = bpf_ktime_get_ns();
	u64 *last = bpf_map_lookup_elem(&tls_last, &key);
	if (last && now - *last < 250000000ULL)
		return 0;
	bpf_map_update_elem(&tls_last, &key, &now, BPF_ANY);
	if (!admit(root, CLS_BULK)) {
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
	fill_hdr(&e->h, type, pid, tid, root);
	e->h.a0 = bytes;
	finish(e);
	return 0;
}

SEC("uretprobe")
int tls_read_ret(struct pt_regs *ctx) { return tls_event(EV_TLS_READ, PT_REGS_RC(ctx)); }

SEC("uprobe")
int tls_read_ex_enter(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u64 ptr = PT_REGS_PARM4(ctx);
	bpf_map_update_elem(&tls_ex_args, &id, &ptr, BPF_ANY);
	return 0;
}

SEC("uretprobe")
int tls_read_ex_ret(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u64 *ptr = bpf_map_lookup_elem(&tls_ex_args, &id);
	if (!ptr)
		return 0;
	u64 where = *ptr, got = 0;
	bpf_map_delete_elem(&tls_ex_args, &id);
	if (PT_REGS_RC(ctx) != 1 || bpf_probe_read_user(&got, sizeof(got), (void *)where))
		return 0;
	return tls_event(EV_TLS_READ, (long)got);
}

SEC("uprobe")
int tls_write(struct pt_regs *ctx) { return tls_event(EV_TLS_WRITE, PT_REGS_PARM3(ctx)); }

/* ---- privilege and evasion -------------------------------------------------------------- */

static __always_inline int num_event(u16 type, long a0, long a1)
{
	struct cass_event *e = begin(type, 0, CLS_CRITICAL);
	if (!e)
		return 0;
	e->h.a0 = a0;
	e->h.a1 = a1;
	finish(e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_setuid")
int on_setuid(struct sys_enter_ctx *ctx) { return num_event(EV_SETUID, ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_setresuid")
int on_setresuid(struct sys_enter_ctx *ctx) { return num_event(EV_SETUID, ctx->args[1], ctx->args[0]); }

SEC("tracepoint/syscalls/sys_enter_ptrace")
int on_ptrace(struct sys_enter_ctx *ctx) { return num_event(EV_PTRACE, ctx->args[0], ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_bpf")
int on_bpf(struct sys_enter_ctx *ctx) { return num_event(EV_BPF, ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_init_module")
int on_init_module(struct sys_enter_ctx *ctx) { return num_event(EV_MODULE, ctx->args[1], 0); }

SEC("tracepoint/syscalls/sys_enter_finit_module")
int on_finit_module(struct sys_enter_ctx *ctx) { return num_event(EV_MODULE, ctx->args[0], 1); }

SEC("tracepoint/syscalls/sys_enter_process_vm_writev")
int on_process_vm_writev(struct sys_enter_ctx *ctx) { return num_event(EV_PROC_VM_WRITE, ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_unshare")
int on_unshare(struct sys_enter_ctx *ctx) { return num_event(EV_UNSHARE, ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_setns")
int on_setns(struct sys_enter_ctx *ctx) { return num_event(EV_SETNS, ctx->args[1], 0); }

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int on_memfd(struct sys_enter_ctx *ctx) { return one_path(EV_MEMFD, (const char *)ctx->args[0], ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_mount")
int on_mount(struct sys_enter_ctx *ctx) { return two_paths(EV_MOUNT, (const char *)ctx->args[0], (const char *)ctx->args[1]); }

/* ---- io_uring: I/O submitted without going through openat/connect/sendto -------------------- */

SEC("tracepoint/syscalls/sys_enter_io_uring_setup")
int on_uring_setup(struct sys_enter_ctx *ctx) { return num_event(EV_IO_URING, 0, ctx->args[0]); }

SEC("tracepoint/syscalls/sys_enter_io_uring_register")
int on_uring_register(struct sys_enter_ctx *ctx) { return num_event(EV_IO_URING, 2, ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_io_uring_enter")
int on_uring_enter(struct sys_enter_ctx *ctx)
{
	u32 pid, tid, root;
	if (!resolve(&pid, &tid, &root) || bpf_map_lookup_elem(&io_seen, &pid))
		return 0; /* not guarded, or already reported: enter is called for every submission */
	u64 now = bpf_ktime_get_ns();
	bpf_map_update_elem(&io_seen, &pid, &now, BPF_ANY);
	return num_event(EV_IO_URING, 1, ctx->args[1]);
}

/* ---- wider coverage: signals, links, device nodes, roots, sockets, credentials ----------------------- */

SEC("tracepoint/syscalls/sys_enter_kill")
int on_kill(struct sys_enter_ctx *ctx) { return num_event(EV_KILL, ctx->args[1], ctx->args[0]); }

SEC("tracepoint/syscalls/sys_enter_tkill")
int on_tkill(struct sys_enter_ctx *ctx) { return num_event(EV_KILL, ctx->args[1], ctx->args[0]); }

SEC("tracepoint/syscalls/sys_enter_tgkill")
int on_tgkill(struct sys_enter_ctx *ctx) { return num_event(EV_KILL, ctx->args[2], ctx->args[0]); }

SEC("tracepoint/syscalls/sys_enter_symlink")
int on_symlink(struct sys_enter_ctx *ctx) { return two_paths(EV_SYMLINK, (const char *)ctx->args[0], (const char *)ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_symlinkat")
int on_symlinkat(struct sys_enter_ctx *ctx) { return two_paths(EV_SYMLINK, (const char *)ctx->args[0], (const char *)ctx->args[2]); }

SEC("tracepoint/syscalls/sys_enter_link")
int on_link(struct sys_enter_ctx *ctx) { return two_paths(EV_LINK, (const char *)ctx->args[0], (const char *)ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_linkat")
int on_linkat(struct sys_enter_ctx *ctx) { return two_paths(EV_LINK, (const char *)ctx->args[1], (const char *)ctx->args[3]); }

SEC("tracepoint/syscalls/sys_enter_truncate")
int on_truncate(struct sys_enter_ctx *ctx) { return one_path(EV_TRUNCATE, (const char *)ctx->args[0], ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_mknod")
int on_mknod(struct sys_enter_ctx *ctx) { return one_path(EV_MKNOD, (const char *)ctx->args[0], ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_mknodat")
int on_mknodat(struct sys_enter_ctx *ctx) { return one_path(EV_MKNOD, (const char *)ctx->args[1], ctx->args[2]); }

SEC("tracepoint/syscalls/sys_enter_chown")
int on_chown(struct sys_enter_ctx *ctx) { return one_path(EV_CHOWN, (const char *)ctx->args[0], ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_fchownat")
int on_fchownat(struct sys_enter_ctx *ctx) { return one_path(EV_CHOWN, (const char *)ctx->args[1], ctx->args[2]); }

SEC("tracepoint/syscalls/sys_enter_chroot")
int on_chroot(struct sys_enter_ctx *ctx) { return one_path(EV_CHROOT, (const char *)ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_pivot_root")
int on_pivot_root(struct sys_enter_ctx *ctx)
{
	struct cass_event *e = begin(EV_CHROOT, 0, CLS_CRITICAL);
	if (!e)
		return 0;
	bpf_probe_read_user_str(e->s1, sizeof(e->s1), (const char *)ctx->args[0]);
	bpf_probe_read_user_str(e->s2, sizeof(e->s2), (const char *)ctx->args[1]);
	e->h.a0 = 1;
	finish(e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_socket")
int on_socket(struct sys_enter_ctx *ctx)
{
	long domain = ctx->args[0], type = ctx->args[1] & 0xf; /* low bits: SOCK_*; the rest are flags */
	if (domain != 17 /* AF_PACKET */ && domain != 16 /* AF_NETLINK */ && type != 3 /* SOCK_RAW */)
		return 0; /* ordinary TCP/UDP/unix sockets are seen at connect/bind; raw ones read or forge the network */
	return num_event(EV_SOCKET, domain, type);
}

SEC("tracepoint/syscalls/sys_enter_listen")
int on_listen(struct sys_enter_ctx *ctx) { return num_event(EV_LISTEN, ctx->args[0], ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_accept")
int on_accept(struct sys_enter_ctx *ctx) { return num_event(EV_ACCEPT, ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_accept4")
int on_accept4(struct sys_enter_ctx *ctx) { return num_event(EV_ACCEPT, ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_keyctl")
int on_keyctl(struct sys_enter_ctx *ctx) { return num_event(EV_KEYCTL, ctx->args[0], ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_setreuid")
int on_setreuid(struct sys_enter_ctx *ctx) { return num_event(EV_SETUID, ctx->args[1], 0); }

SEC("tracepoint/syscalls/sys_enter_setgid")
int on_setgid(struct sys_enter_ctx *ctx) { return num_event(EV_SETGID, ctx->args[0], 0); }

SEC("tracepoint/syscalls/sys_enter_setresgid")
int on_setresgid(struct sys_enter_ctx *ctx) { return num_event(EV_SETGID, ctx->args[1], 0); }

SEC("tracepoint/syscalls/sys_enter_capset")
int on_capset(struct sys_enter_ctx *ctx) { return num_event(EV_CAPSET, 0, 0); }

SEC("tracepoint/syscalls/sys_enter_perf_event_open")
int on_perf_event_open(struct sys_enter_ctx *ctx) { return num_event(EV_PERF_EVENT, 0, ctx->args[1]); }

SEC("tracepoint/syscalls/sys_enter_kexec_load")
int on_kexec_load(struct sys_enter_ctx *ctx) { return num_event(EV_KEXEC, 0, 0); }

SEC("tracepoint/syscalls/sys_enter_kexec_file_load")
int on_kexec_file_load(struct sys_enter_ctx *ctx) { return num_event(EV_KEXEC, 1, 0); }
