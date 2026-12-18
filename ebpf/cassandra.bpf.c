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
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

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
static __always_inline int resolve(u32 *tgid, u32 *tid, u32 *root)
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
	if (!r)
		return 0;
	u32 owner = *r;
	*root = owner;
	bpf_map_update_elem(&tracked, tgid, &owner, BPF_ANY);
	return 1;
}

static __always_inline void fill_hdr(struct cass_hdr *h, u16 type, u32 pid, u32 tid, u32 root)
{
	h->ts_ns = bpf_ktime_get_ns();
	h->cgroup_id = bpf_get_current_cgroup_id();
	h->pid = pid;
	h->tid = tid;
	h->root = root;
	h->uid = (u32)bpf_get_current_uid_gid();
	h->type = type;
	bpf_get_current_comm(h->comm, sizeof(h->comm));
}

static __always_inline struct cass_event *begin(u16 type, u32 *pid_out)
{
	u32 pid, tid, root;
	if (!resolve(&pid, &tid, &root))
		return 0;
	struct cass_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bump(STAT_DROPPED);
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
	bpf_map_update_elem(&gtracked, &child_global, &root, BPF_ANY);
	struct cass_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bump(STAT_DROPPED);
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
	struct cass_event *e = begin(EV_EXIT, &pid);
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
	if (!resolve(&pid, &tid, &root))
		return 0;
	struct cass_exec_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bump(STAT_DROPPED);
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

static __always_inline int do_open(const char *filename, long flags, long mode)
{
	struct cass_event *e = begin(EV_OPEN, 0);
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

static __always_inline int one_path(u16 type, const char *path, long a0)
{
	struct cass_event *e = begin(type, 0);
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
	struct cass_event *e = begin(type, 0);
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
	struct cass_event *e = begin(type, 0);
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

SEC("tracepoint/syscalls/sys_enter_sendto")
int on_sendto(struct sys_enter_ctx *ctx)
{
	if (!ctx->args[4]) /* connected socket: the connect event already named the peer */
		return 0;
	return sock_event(EV_SENDTO, (void *)ctx->args[4], ctx->args[5], ctx->args[2]);
}

/* ---- privilege and evasion -------------------------------------------------------------- */

static __always_inline int num_event(u16 type, long a0, long a1)
{
	struct cass_event *e = begin(type, 0);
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
