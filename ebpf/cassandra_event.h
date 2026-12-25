/* Wire format shared by the BPF programs and the userspace loader. */
#ifndef CASSANDRA_EVENT_H
#define CASSANDRA_EVENT_H

#ifdef __BPF__
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;
typedef signed char s8;
typedef short s16;
typedef int s32;
#else
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
#endif

enum cass_event_type {
	EV_EXEC = 1,
	EV_FORK,
	EV_EXIT,
	EV_OPEN,
	EV_UNLINK,
	EV_RENAME,
	EV_CHMOD,
	EV_CONNECT,
	EV_BIND,
	EV_SENDTO,
	EV_SETUID,
	EV_PTRACE,
	EV_MOUNT,
	EV_MODULE,
	EV_BPF,
	EV_PROC_VM_WRITE,
	EV_MEMFD,
	EV_UNSHARE,
	EV_SETNS,
	EV_IO_URING, /* a0: 0 setup, 1 first enter, 2 register; a1: entries / opcode */
	EV_DNS, /* s1: the name in a plaintext DNS query */
	EV_SNI, /* s1: the Server Name Indication of a TLS ClientHello */
	EV_TLS_READ, /* a0: bytes received over TLS (uprobe on SSL_read), rate limited */
	EV_TLS_WRITE, /* a0: bytes sent over TLS (uprobe on SSL_write), rate limited */
	EV_EXEC_HARD, /* s1: resolved binary of an exec that hit the exec deny list (hard layer) */
	EV_KILL, /* a0: signal, a1: target pid (kill, tkill, tgkill) */
	EV_SYMLINK, /* s1: what the link points at, s2: the link */
	EV_LINK, /* s1: existing file, s2: the new hard link */
	EV_TRUNCATE, /* s1: path, a0: new length */
	EV_MKNOD, /* s1: path, a0: mode (device nodes, fifos) */
	EV_CHROOT, /* s1: new root; a0: 0 chroot, 1 pivot_root (s2: where the old root goes) */
	EV_CHOWN, /* s1: path, a0: new owner uid */
	EV_SOCKET, /* a0: domain, a1: type (raw and packet sockets read the network) */
	EV_LISTEN, /* a0: fd, a1: backlog */
	EV_ACCEPT, /* a0: listening fd */
	EV_KEYCTL, /* a0: operation, a1: key */
	EV_SETGID, /* a0: the new group id (setgid, setresgid, setregid) */
	EV_CAPSET, /* capset(): the process changed its capabilities */
	EV_PERF_EVENT, /* perf_event_open(): a0: type, a1: pid observed */
	EV_KEXEC, /* kexec_load / kexec_file_load: replace the running kernel */
	EV_POLICY, /* an event from a TracingPolicy hook: see cassandra_policy.h */
};

/* cass_hdr.pad: where an event came from and what the kernel did about it. */
#define HF_HARD 0x1 /* from cassandra-hard.bpf.o: arguments as the kernel resolved them */
#define HF_DENIED 0x2 /* the call was refused (-EACCES) and the process stopped, in the kernel */
#define HF_FAILED 0x4 /* an open that failed before the kernel reached the file (errno in cass_hdr.port) */

/* Indices into the shared `ctl` map. */
enum cass_ctl {
	CTL_PAYLOAD, /* inspect write()/send payloads for DNS and SNI */
	CTL_ENFORCE, /* hard layer: refuse and SIGSTOP on a deny-list hit (off: observe only) */
	CTL_HARD, /* the hard layer is attached: the tracepoint open/connect probes stand down */
	CTL_RATE, /* bulk events per second each agent may emit (0: unlimited); see cassandra_loss.h */
	CTL_NODE, /* node-wide mode: events/s allowed for processes that are not guarded agents (0: off); see docs */
	CTL_NET_DEFAULT, /* hard layer: 1 refuses every address that no allow rule covers (loopback excepted) */
	CTL_MAX,
};

enum cass_stat {
	STAT_EMITTED,
	STAT_DROPPED, /* ring buffer full */
	STAT_FILTERED, /* benign read-only opens dropped in the kernel */
	STAT_COALESCED, /* repeats of an open by the same agent of the same file within a second, counted not sent */
	STAT_MAX,
};

/* Events one agent lost, by cause. Read by the loader, which reports them so the userspace can react. */
struct cass_loss {
	u64 ringfull; /* the ring buffer was full: an event of any kind (even an exec) is gone */
	u64 limited; /* the agent exceeded its bulk rate (CTL_RATE): only read-only opens, payload and TLS events */
};

/* Written into the object's .rodata by the loader before the programs are loaded. */
struct cass_cfg {
	u64 pidns_dev; /* the loader's PID namespace: pids are reported and tracked as it sees them */
	u64 pidns_ino;
	u32 self_pid; /* the loader itself, never reported */
	u32 fork_child_off; /* offset of child_pid in the sched_process_fork record on this kernel */
};

/* Network rules (net_rules trie) and filesystem rules (fs_rules, deny_paths). */
#define NET_DENY 1
#define NET_ALLOW 2
#define RULE_OPEN 1 /* no open, and no delete, rename, link or other change */
#define RULE_EXEC 2
#define RULE_WRITE 4 /* reading stays allowed; no write, delete, rename, link or other change */
#define RULE_CHANGES (RULE_OPEN | RULE_WRITE)

#define CASS_NAME_LEN 64
/* One directory entry named by (parent directory, name): it need not exist yet, and survives being replaced. */
struct cass_fs_key {
	u64 ino; /* of the parent directory */
	u32 dev; /* of the parent directory, as the kernel encodes it (major << 20 | minor) */
	u32 pad;
	char name[CASS_NAME_LEN];
};

struct cass_net_key {
	u32 prefixlen;
	u8 addr[16]; /* IPv4 as ::ffff:a.b.c.d */
};

#define CASS_PATH_LEN 256
#define CASS_ARGV_LEN 1024
#define CASS_ARG_CHUNK 128

struct cass_hdr {
	u64 ts_ns;
	u64 cgroup_id;
	s64 a0;
	s64 a1;
	u32 pid; /* tgid */
	u32 tid;
	u32 uid;
	u32 root; /* the guarded agent (root pid) this process belongs to */
	u32 hpid; /* tgid as the kernel numbers it (what Tetragon reports), whatever PID namespace we run in */
	u16 type;
	u16 family; /* AF_* for network events */
	u16 port; /* host byte order */
	u16 pad;
	u8 addr[16];
	char comm[16];
};

struct cass_event { /* every event except exec */
	struct cass_hdr h;
	char s1[CASS_PATH_LEN];
	char s2[CASS_PATH_LEN];
};

struct cass_exec_event {
	struct cass_hdr h;
	char s1[CASS_PATH_LEN]; /* filename */
	char argv[CASS_ARGV_LEN]; /* arguments joined by NUL */
};

#endif
