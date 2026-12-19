// SPDX-License-Identifier: GPL-2.0
/*
 * cassandra-ebpf: loads the CASSANDRA kernel probes and streams events as JSON lines.
 *
 * It is the only component that needs privileges (CAP_BPF + CAP_PERFMON, or root); the Python
 * side reads its stdout and writes control commands to its stdin, one per line:
 *
 *   add <pid>        start tracking a process tree          del <pid>      stop tracking it
 *   cgroup <pid> <path>  track every process in a cgroup (v2) as agent <pid>   quit   exit
 *
 * Output (stdout, one JSON object per line): {"type":"ready",...}, {"type":"stats",...},
 * {"type":"warn","msg":...}, {"type":"error","msg":...}, and one {"ev":"<name>",...} per event.
 * EOF on stdin (the parent died) or SIGTERM ends it, detaching every probe.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <linux/capability.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "cassandra_event.h"

static volatile sig_atomic_t stop;
static struct bpf_map *tracked_map, *cgroups_map, *stats_map;

static void on_signal(int sig) { (void)sig; stop = 1; }

static void say(const char *type, const char *fmt, ...);

#ifndef CAP_BPF
#define CAP_BPF 39
#endif
#ifndef CAP_PERFMON
#define CAP_PERFMON 38
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_LOWER 3
#endif

/*
 * Once the probes are attached the helper needs only CAP_BPF (map updates) and CAP_PERFMON.
 * Everything else the service was granted (CAP_KILL, CAP_SYS_PTRACE: the supervisor's) or that a
 * root user holds is dropped from every set, and the bounding set where we are allowed to, so a bug
 * parsing events cannot be turned into anything else. Dropping never raises a privilege.
 */
static void drop_extra_caps(void)
{
	const unsigned long long keep = (1ULL << CAP_BPF) | (1ULL << CAP_PERFMON);
	struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct data[2];

	if (syscall(SYS_capget, &hdr, data))
		return;
	for (int cap = 0; cap < 64; cap++) {
		if (keep >> cap & 1)
			continue;
		prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, cap, 0, 0);
		prctl(PR_CAPBSET_DROP, cap, 0, 0, 0); /* EPERM without CAP_SETPCAP, EINVAL past the last cap */
	}
	for (int w = 0; w < 2; w++) {
		unsigned mask = (unsigned)(keep >> (32 * w));
		data[w].effective &= mask;
		data[w].permitted &= mask;
		data[w].inheritable &= mask;
	}
	hdr.version = _LINUX_CAPABILITY_VERSION_3;
	hdr.pid = 0;
	if (syscall(SYS_capset, &hdr, data))
		say("warn", "could not drop extra capabilities: %s", strerror(errno));
}

static void json_str(FILE *f, const char *s, size_t max)
{
	fputc('"', f);
	for (size_t i = 0; i < max && s[i]; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '"' || c == '\\')
			fprintf(f, "\\%c", c);
		else if (c < 0x20 || c == 0x7f)
			fprintf(f, "\\u%04x", c);
		else
			fputc(c, f);
	}
	fputc('"', f);
}

static void say(const char *type, const char *fmt, ...)
{
	char msg[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	printf("{\"type\":\"%s\",\"msg\":", type);
	json_str(stdout, msg, sizeof(msg));
	puts("}");
	fflush(stdout);
}

static const char *ev_name(unsigned t)
{
	static const char *const names[] = {
		[EV_EXEC] = "exec", [EV_FORK] = "fork", [EV_EXIT] = "exit", [EV_OPEN] = "open",
		[EV_UNLINK] = "unlink", [EV_RENAME] = "rename", [EV_CHMOD] = "chmod",
		[EV_CONNECT] = "connect", [EV_BIND] = "bind", [EV_SENDTO] = "sendto",
		[EV_SETUID] = "setuid", [EV_PTRACE] = "ptrace", [EV_MOUNT] = "mount",
		[EV_MODULE] = "module", [EV_BPF] = "bpf", [EV_PROC_VM_WRITE] = "process_vm_writev",
		[EV_MEMFD] = "memfd_create", [EV_UNSHARE] = "unshare", [EV_SETNS] = "setns",
	};
	return t < sizeof(names) / sizeof(names[0]) && names[t] ? names[t] : "unknown";
}

static void print_hdr(const struct cass_hdr *h)
{
	printf("{\"ev\":\"%s\",\"ts\":%llu,\"pid\":%u,\"tid\":%u,\"root\":%u,\"uid\":%u,\"cgroup\":%llu,\"comm\":",
	       ev_name(h->type), (unsigned long long)h->ts_ns, h->pid, h->tid, h->root, h->uid,
	       (unsigned long long)h->cgroup_id);
	json_str(stdout, h->comm, sizeof(h->comm));
}

static void print_addr(const struct cass_hdr *h)
{
	char buf[INET6_ADDRSTRLEN] = "";
	if (h->family == 2)
		inet_ntop(AF_INET, h->addr, buf, sizeof(buf));
	else if (h->family == 10)
		inet_ntop(AF_INET6, h->addr, buf, sizeof(buf));
	printf(",\"family\":%u,\"addr\":\"%s\",\"port\":%u", h->family, buf, h->port);
}

static int on_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	const struct cass_hdr *h = data;
	if (size < sizeof(*h))
		return 0;
	print_hdr(h);

	if (h->type == EV_EXEC && size >= sizeof(struct cass_exec_event)) {
		const struct cass_exec_event *e = data;
		printf(",\"file\":");
		json_str(stdout, e->s1, sizeof(e->s1));
		printf(",\"argv\":[");
		size_t used = (size_t)h->a0 < sizeof(e->argv) ? (size_t)h->a0 : sizeof(e->argv);
		for (size_t i = 0, first = 1; i < used;) {
			if (!first)
				putchar(',');
			first = 0;
			json_str(stdout, e->argv + i, used - i);
			i += strnlen(e->argv + i, used - i) + 1;
		}
		putchar(']');
	} else if (size >= sizeof(struct cass_event)) {
		const struct cass_event *e = data;
		switch (h->type) {
		case EV_CONNECT:
		case EV_BIND:
		case EV_SENDTO:
			print_addr(h);
			if (e->s1[0]) {
				printf(",\"path\":");
				json_str(stdout, e->s1, sizeof(e->s1));
			}
			if (h->type == EV_SENDTO)
				printf(",\"bytes\":%lld", (long long)h->a0);
			break;
		case EV_OPEN:
			printf(",\"path\":");
			json_str(stdout, e->s1, sizeof(e->s1));
			printf(",\"flags\":%lld,\"mode\":%lld", (long long)h->a0, (long long)h->a1);
			break;
		case EV_UNLINK:
		case EV_CHMOD:
		case EV_MEMFD:
			printf(",\"path\":");
			json_str(stdout, e->s1, sizeof(e->s1));
			printf(",\"arg\":%lld", (long long)h->a0);
			break;
		case EV_RENAME:
		case EV_MOUNT:
			printf(",\"path\":");
			json_str(stdout, e->s1, sizeof(e->s1));
			printf(",\"path2\":");
			json_str(stdout, e->s2, sizeof(e->s2));
			break;
		default:
			printf(",\"a0\":%lld,\"a1\":%lld", (long long)h->a0, (long long)h->a1);
		}
	}
	puts("}");
	return 0;
}

static void emit_stats(void)
{
	int ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0)
		return;
	unsigned long long total[STAT_MAX] = {0};
	unsigned long long *vals = calloc((size_t)ncpu, sizeof(*vals));
	if (!vals)
		return;
	for (__u32 k = 0; k < STAT_MAX; k++) {
		if (bpf_map__lookup_elem(stats_map, &k, sizeof(k), vals, (size_t)ncpu * sizeof(*vals), 0))
			continue;
		for (int c = 0; c < ncpu; c++)
			total[k] += vals[c];
	}
	free(vals);
	printf("{\"type\":\"stats\",\"emitted\":%llu,\"dropped\":%llu,\"filtered\":%llu}\n",
	       total[STAT_EMITTED], total[STAT_DROPPED], total[STAT_FILTERED]);
	fflush(stdout);
}

static int track_pid(unsigned pid, int add)
{
	__u32 key = pid;
	if (add) /* a root agent is its own owner */
		return bpf_map__update_elem(tracked_map, &key, sizeof(key), &key, sizeof(key), BPF_ANY);
	return bpf_map__delete_elem(tracked_map, &key, sizeof(key), 0);
}

static int track_cgroup(const char *path, unsigned root)
{
	struct stat st;
	if (stat(path, &st))
		return -errno;
	__u64 id = st.st_ino; /* the cgroup v2 id is the inode number of its directory */
	__u32 owner = root;
	return bpf_map__update_elem(cgroups_map, &id, sizeof(id), &owner, sizeof(owner), BPF_ANY);
}

static void handle_command(char *line)
{
	line[strcspn(line, "\r\n")] = 0;
	unsigned pid;
	int rc;
	if (sscanf(line, "add %u", &pid) == 1) {
		if ((rc = track_pid(pid, 1)))
			say("error", "add %u failed: %s", pid, strerror(-rc));
	} else if (sscanf(line, "del %u", &pid) == 1) {
		track_pid(pid, 0);
	} else if (!strncmp(line, "cgroup ", 7)) {
		/* "cgroup <root-pid> <path>": the path may contain spaces, the pid may not */
		char *sp = strchr(line + 7, ' ');
		if (!sp || (rc = track_cgroup(sp + 1, (unsigned)strtoul(line + 7, NULL, 10))))
			say("error", "cgroup command failed: %s", sp ? strerror(-rc) : "usage: cgroup <root-pid> <path>");
	} else if (!strcmp(line, "quit")) {
		stop = 1;
	} else if (*line) {
		say("error", "unknown command: %s", line);
	}
}

/* The probes read tracepoint contexts by fixed offset; refuse to run if this kernel differs. */
static int field_offset(const char *event_dir, const char *field)
{
	char path[256], line[512], pat[96];
	snprintf(path, sizeof(path), "/sys/kernel/tracing/events/%s/format", event_dir);
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	snprintf(pat, sizeof(pat), " %s;", field);
	int off = -1;
	while (fgets(line, sizeof(line), f)) {
		char *p = strstr(line, pat);
		char *o = strstr(line, "offset:");
		if (p && o) {
			off = atoi(o + 7);
			break;
		}
	}
	fclose(f);
	return off;
}

static int check_layout(struct cass_cfg *cfg)
{
	int child = field_offset("sched/sched_process_fork", "child_pid");
	if (child < 0) {
		say("error", "cannot read tracefs (/sys/kernel/tracing); run the loader as root");
		return -1;
	}
	cfg->fork_child_off = (__u32)child;
	/* Syscall tracepoint records: __syscall_nr at 8, first argument at 16, on every kernel >= 5.8. */
	if (field_offset("syscalls/sys_enter_openat", "__syscall_nr") != 8 ||
	    field_offset("syscalls/sys_enter_openat", "dfd") != 16) {
		say("error", "unexpected syscall tracepoint layout on this kernel");
		return -1;
	}
	return 0;
}

static int is_essential(const char *name)
{
	static const char *const need[] = { "on_fork", "on_execve", "on_openat", "on_connect", "on_exit_group" };
	for (unsigned i = 0; i < sizeof(need) / sizeof(need[0]); i++)
		if (!strcmp(name, need[i]))
			return 1;
	return 0;
}

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	char buf[512];
	vsnprintf(buf, sizeof(buf), fmt, ap);
	buf[strcspn(buf, "\n")] = 0;
	say(level == LIBBPF_WARN ? "warn" : "info", "libbpf: %s", buf);
	return 0;
}

static void usage(void)
{
	fprintf(stderr, "usage: cassandra-ebpf [--obj FILE (development only)] [--pid N]... [--cgroup PATH=ROOT_PID]... [--check]\n");
}

int main(int argc, char **argv)
{
	/* The probe object is looked up beside this binary, so a sudoers rule for the binary alone
	 * (no arguments) cannot be turned into "load any BPF program". --obj exists for development. */
	char default_obj[4096] = "cassandra.bpf.o";
	ssize_t exe_len = readlink("/proc/self/exe", default_obj, sizeof(default_obj) - 32);
	if (exe_len > 0) {
		default_obj[exe_len] = 0;
		char *slash = strrchr(default_obj, '/');
		strcpy(slash ? slash + 1 : default_obj, "cassandra.bpf.o");
	}
	const char *obj_path = default_obj;
	unsigned pids[64];
	const char *cgs[64];
	unsigned cg_roots[64];
	int npid = 0, ncg = 0, check_only = 0;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--obj") && i + 1 < argc)
			obj_path = argv[++i];
		else if (!strcmp(argv[i], "--pid") && i + 1 < argc && npid < 64)
			pids[npid++] = (unsigned)strtoul(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--cgroup") && i + 1 < argc && ncg < 64) {
			/* PATH=ROOT_PID */
			char *arg = argv[++i], *eq = strrchr(arg, '=');
			if (!eq) {
				usage();
				return 2;
			}
			*eq = 0;
			cgs[ncg] = arg;
			cg_roots[ncg++] = (unsigned)strtoul(eq + 1, NULL, 10);
		}
		else if (!strcmp(argv[i], "--check"))
			check_only = 1;
		else {
			usage();
			return 2;
		}
	}

	setvbuf(stdout, NULL, _IOLBF, 0);
	prctl(PR_SET_PDEATHSIG, SIGTERM);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	signal(SIGPIPE, SIG_IGN);
	libbpf_set_print(libbpf_print);

	struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
	setrlimit(RLIMIT_MEMLOCK, &rl); /* needed on kernels < 5.11; harmless otherwise */

	struct cass_cfg cfg = {0};
	struct stat ns;
	if (stat("/proc/self/ns/pid", &ns)) {
		say("error", "cannot stat /proc/self/ns/pid: %s", strerror(errno));
		return 3;
	}
	cfg.pidns_dev = ns.st_dev;
	cfg.pidns_ino = ns.st_ino;
	cfg.self_pid = (__u32)getpid();
	if (check_layout(&cfg))
		return 3;

	struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		say("error", "cannot open %s: %s", obj_path, strerror(errno));
		return 3;
	}
	struct bpf_map *rodata = bpf_object__find_map_by_name(obj, ".rodata");
	if (!rodata || bpf_map__value_size(rodata) != sizeof(cfg) ||
	    bpf_map__set_initial_value(rodata, &cfg, sizeof(cfg))) {
		say("error", "cannot configure the probes (.rodata layout)");
		return 3;
	}
	int rc = bpf_object__load(obj);
	if (rc) {
		say("error", "load failed: %s (need CAP_BPF+CAP_PERFMON or root)", strerror(-rc));
		return 3;
	}
	tracked_map = bpf_object__find_map_by_name(obj, "tracked");
	cgroups_map = bpf_object__find_map_by_name(obj, "cgroups");
	stats_map = bpf_object__find_map_by_name(obj, "stats");
	struct bpf_map *rb_map = bpf_object__find_map_by_name(obj, "rb");
	if (!tracked_map || !cgroups_map || !stats_map || !rb_map) {
		say("error", "object is missing a required map");
		return 3;
	}

	int attached = 0;
	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj) {
		struct bpf_link *link = bpf_program__attach(prog);
		if (!link) {
			if (is_essential(bpf_program__name(prog))) {
				say("error", "cannot attach essential probe %s: %s", bpf_program__name(prog),
				    strerror(errno));
				return 3;
			}
			say("warn", "probe %s not attached (%s)", bpf_program__name(prog), strerror(errno));
		} else {
			attached++;
		}
	}

	for (int i = 0; i < npid; i++)
		if (track_pid(pids[i], 1))
			say("error", "cannot track pid %u", pids[i]);
	for (int i = 0; i < ncg; i++)
		if ((rc = track_cgroup(cgs[i], cg_roots[i])))
			say("error", "cannot track cgroup %s: %s", cgs[i], strerror(-rc));

	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(rb_map), on_event, NULL, NULL);
	if (!rb) {
		say("error", "cannot open ring buffer");
		return 3;
	}
	drop_extra_caps();
	printf("{\"type\":\"ready\",\"probes\":%d,\"pid\":%d}\n", attached, getpid());
	if (check_only)
		return 0;

	char cmd[512];
	int cmd_len = 0;
	time_t last_stats = time(NULL);
	while (!stop) {
		int n = ring_buffer__poll(rb, 100);
		if (n < 0 && n != -EINTR) {
			say("error", "ring buffer poll failed: %s", strerror(-n));
			break;
		}
		struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
		if (poll(&pfd, 1, 0) > 0) {
			char c;
			ssize_t r;
			while ((r = read(STDIN_FILENO, &c, 1)) == 1) {
				if (c == '\n' || cmd_len == (int)sizeof(cmd) - 1) {
					cmd[cmd_len] = 0;
					cmd_len = 0;
					handle_command(cmd);
				} else {
					cmd[cmd_len++] = c;
				}
				struct pollfd again = { .fd = STDIN_FILENO, .events = POLLIN };
				if (poll(&again, 1, 0) <= 0)
					break;
			}
			if (r == 0)
				break; /* parent closed our stdin or died */
		}
		if (time(NULL) != last_stats) {
			last_stats = time(NULL);
			emit_stats();
		}
	}
	ring_buffer__poll(rb, 0);
	emit_stats();
	ring_buffer__free(rb);
	bpf_object__close(obj);
	return 0;
}
