/* Wire format of the policy engine (cassandra-policy.bpf.c): the per-hook configuration the supervisor
 * compiles from a Tetragon TracingPolicy, and the event the engine emits. Shared by the BPF object, the
 * loader and (as a documented layout, checked by the `layout` command) the Python compiler. */
#ifndef CASSANDRA_POLICY_H
#define CASSANDRA_POLICY_H

#include "cassandra_event.h"

#define POL_MAX_ARGS 5
#define POL_MAX_SEL 4 /* selectors per hook */
#define POL_MAX_MATCH 4 /* argument matches per selector */
#define POL_MAX_VALS 16 /* values per match */
#define POL_STR_LEN 96 /* longest string a selector compares against */
#define POL_ARG_STR 256 /* longest string an event carries */
#define POL_MAX_BIN 4 /* binaries per selector */
#define POL_MAX_NS 4 /* namespace matches per selector */
#define POL_MAX_NSVALS 4
#define POL_MAX_PIDS 8
#define POL_RAW 7 /* raw[0..5] the function's arguments, raw[6] its return value */
#define POL_RET 6 /* index of the return value in raw[] */

enum pol_arg_type {
	PA_NOP,
	PA_INT, /* signed, `size` bytes wide */
	PA_UINT,
	PA_STRING, /* char * */
	PA_FD, /* a file descriptor, shown as the path it refers to */
	PA_FILE, /* struct file * */
	PA_PATH, /* struct path * */
	PA_SOCK, /* struct sock * */
	PA_SOCKADDR, /* struct sockaddr * */
	PA_CHARBUF, /* a buffer whose length is another argument (or the return value) */
	PA_FILENAME, /* struct filename * */
	PA_BPRM, /* struct linux_binprm *: the file being executed */
};

enum pol_op {
	OP_NONE,
	OP_EQ,
	OP_PREFIX,
	OP_POSTFIX,
	OP_MASK,
	OP_GT,
	OP_LT,
	OP_SADDR,
	OP_DADDR,
	OP_SPORT,
	OP_DPORT,
	OP_SPORTPRIV,
	OP_DPORTPRIV,
	OP_PROTOCOL,
	OP_FAMILY,
	OP_STATE,
};

/* Selector actions the kernel carries out (Post, the default, is "not NOPOST"). */
#define ACT_SIGKILL 0x1
#define ACT_SIGNAL 0x2
#define ACT_OVERRIDE 0x4
#define ACT_NOPOST 0x8

/* How this hook's function is attached. */
enum pol_mode {
	PM_KPROBE,
	PM_KRETPROBE,
	PM_FMOD, /* fmod_ret: the only mode that can override the function's result */
};

#define PF_SYSCALL 0x1 /* arguments are in the pt_regs the function receives (a syscall wrapper) */
#define PF_NODE 0x2 /* applies to every process, not only guarded agents */
#define PF_HAS_BIN 0x4 /* some selector matches binaries: resolve the executable path */

struct pol_arg_cfg {
	u8 type; /* enum pol_arg_type */
	u8 idx; /* index into raw[]; POL_RET for the return value */
	u8 size; /* integer width in bytes (1, 2, 4, 8) */
	u8 size_idx; /* PA_CHARBUF: raw[] index of the length; 0xff: use `size` */
};

struct pol_match {
	u8 arg; /* position in the hook's args[] */
	u8 op; /* enum pol_op */
	u8 neg; /* the result is inverted: Not* operators */
	u8 nvals;
	u8 vlen[POL_MAX_VALS]; /* string length, or CIDR prefix length in bits */
	union {
		u64 num[POL_MAX_VALS];
		u8 addr[POL_MAX_VALS][16]; /* IPv4 as ::ffff:a.b.c.d */
		char str[POL_MAX_VALS][POL_STR_LEN];
	} v;
};

struct pol_ns_match {
	u8 type; /* index into pol_proc.ns */
	u8 neg;
	u8 nvals;
	u8 pad;
	u32 val[POL_MAX_NSVALS];
};

struct pol_sel {
	/* matchPIDs */
	u8 npids;
	u8 pid_neg;
	u8 pid_follow; /* also processes descended from one of the pids */
	u8 nns;
	u32 pids[POL_MAX_PIDS];
	u64 follow_bit; /* the bit this selector owns in follow[tgid] */
	struct pol_ns_match ns[POL_MAX_NS];
	/* matchCapabilities */
	u8 has_caps;
	u8 caps_neg;
	u8 caps_set; /* 0 effective, 1 permitted, 2 inheritable */
	u8 nbins;
	u64 caps_mask;
	/* matchBinaries */
	u8 bin_op; /* OP_EQ / OP_PREFIX / OP_POSTFIX */
	u8 bin_neg;
	u8 nmatch;
	u8 pad0;
	u8 bin_len[POL_MAX_BIN];
	char bin[POL_MAX_BIN][POL_STR_LEN];
	struct pol_match match[POL_MAX_MATCH];
	/* matchActions */
	u32 actions; /* ACT_* */
	s32 signal; /* ACT_SIGNAL: the signal number */
	s32 override_err; /* ACT_OVERRIDE: the value the function returns */
	u32 rate_sec; /* at most one event per process per this many seconds (0: no limit) */
};

struct pol_hook {
	u32 hook_id; /* identifies the hook in events */
	u8 mode; /* enum pol_mode */
	u8 flags; /* PF_* */
	u8 nargs; /* entries used in args[] */
	u8 nsel; /* 0: every call matches and is posted */
	u8 raw_args; /* how many of the function's arguments to capture (kretprobe saves them at entry) */
	u8 pad[3];
	struct pol_arg_cfg args[POL_MAX_ARGS];
	struct pol_sel sel[POL_MAX_SEL];
};

/* ---- events ------------------------------------------------------------------------------- */

struct pol_sock {
	u16 family;
	u8 protocol;
	u8 state;
	u16 sport; /* host order */
	u16 dport;
	u8 saddr[16]; /* IPv4 as ::ffff:a.b.c.d */
	u8 daddr[16];
	u64 bytes_received; /* TCP: totals so far; 0 where the kernel does not count them */
	u64 bytes_sent;
	u64 cookie;
};

struct pol_sa {
	u16 family;
	u16 port;
	u8 addr[16];
	char path[108]; /* AF_UNIX */
};

struct pol_arg {
	u8 type; /* enum pol_arg_type */
	u8 idx; /* position in args[] */
	u16 len; /* bytes used of u.str */
	u32 pad;
	union {
		s64 num;
		char str[POL_ARG_STR];
		struct pol_sock sock;
		struct pol_sa sa;
	} u;
};

enum pol_ns { NS_UTS, NS_IPC, NS_MNT, NS_PID, NS_NET, NS_CGROUP, NS_USER, NS_TIME, NS_MAX };

/* What the kernel knows about the process at the moment of the call (Tetragon's process context). */
struct pol_proc {
	u32 ppid; /* namespace tgid of the parent */
	u32 auid; /* login uid (audit), 0xffffffff when unset */
	u64 cap_effective;
	u64 cap_permitted;
	u64 cap_inheritable;
	u64 start_ns; /* boottime the process started */
	u32 ns[NS_MAX];
};

struct pol_event {
	struct cass_hdr h; /* type EV_POLICY */
	u32 hook_id;
	u8 sel; /* which selector matched; 0xff when the hook has none */
	u8 acted; /* ACT_* the kernel did */
	u8 nargs;
	u8 pad;
	s64 ret; /* the function's return value (return probes), else 0 */
	struct pol_proc proc;
	struct pol_arg arg[POL_MAX_ARGS];
};

#endif
