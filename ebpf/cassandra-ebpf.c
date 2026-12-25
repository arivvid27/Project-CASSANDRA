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
#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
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
#include <sys/mount.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>
#include <bpf/btf.h>

#include "cassandra_event.h"
#include "cassandra_policy.h"

static volatile sig_atomic_t stop;
static struct bpf_map *tracked_map, *cgroups_map, *stats_map, *ctl_map, *loss_map;

/* Bulk events per second one agent may emit before the rest are counted and dropped (0: unlimited). */
#define DEFAULT_RATE 20000u
static struct bpf_object *g_obj, *g_hard;
static struct bpf_map *deny_map; /* deny_paths of the hard object; NULL when it is not loaded */
static int hard_attached;
static struct bpf_map *fs_map, *net_map, *protected_map;
static unsigned self_pid;
static int persisting; /* "persist on": new sensors are pinned as they load */
static void pin_policy_links(int *pinned);

/* Every attached tracepoint/security link, so "persist on" can pin them and outlive this process. */
#define PIN_DIR "/sys/fs/bpf/cassandra"
static struct { struct bpf_link *link; const char *name; } links[128];
static int nlinks;

/* Detaching a trampoline-based probe waits for an RCU grace period in the kernel (about a second on some
 * kernels); doing them one after another made shutdown take longer than a minute with many probes. */
static void *destroy_link(void *link)
{
	bpf_link__destroy(link);
	return NULL;
}

static void detach_all(void)
{
	pthread_t tid[sizeof(links) / sizeof(links[0])];
	int started = 0;

	for (int i = 0; i < nlinks; i++) {
		if (pthread_create(&tid[started], NULL, destroy_link, links[i].link) == 0)
			started++;
		else
			bpf_link__destroy(links[i].link);
	}
	for (int i = 0; i < started; i++)
		pthread_join(tid[i], NULL);
	nlinks = 0;
}

static void keep_link(struct bpf_link *link, const char *name)
{
	if (nlinks < (int)(sizeof(links) / sizeof(links[0]))) {
		links[nlinks].link = link;
		links[nlinks++].name = name;
	}
}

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
	static char msg[1 << 22]; /* libbpf passes the whole verifier log as one message */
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
		[EV_IO_URING] = "io_uring", [EV_DNS] = "dns", [EV_SNI] = "sni",
		[EV_TLS_READ] = "tls_read", [EV_TLS_WRITE] = "tls_write", [EV_EXEC_HARD] = "exec_hard",
		[EV_KILL] = "kill", [EV_SYMLINK] = "symlink", [EV_LINK] = "link", [EV_TRUNCATE] = "truncate",
		[EV_MKNOD] = "mknod", [EV_CHROOT] = "chroot", [EV_CHOWN] = "chown", [EV_SOCKET] = "socket",
		[EV_LISTEN] = "listen", [EV_ACCEPT] = "accept", [EV_KEYCTL] = "keyctl", [EV_SETGID] = "setgid",
		[EV_CAPSET] = "capset", [EV_PERF_EVENT] = "perf_event_open", [EV_KEXEC] = "kexec",
		[EV_POLICY] = "policy",
	};
	return t < sizeof(names) / sizeof(names[0]) && names[t] ? names[t] : "unknown";
}

static void print_hdr(const struct cass_hdr *h)
{
	printf("{\"ev\":\"%s\",\"ts\":%llu,\"pid\":%u,\"tid\":%u,\"root\":%u,\"hpid\":%u,\"uid\":%u,\"cgroup\":%llu,\"comm\":",
	       ev_name(h->type), (unsigned long long)h->ts_ns, h->pid, h->tid, h->root, h->hpid, h->uid,
	       (unsigned long long)h->cgroup_id);
	json_str(stdout, h->comm, sizeof(h->comm));
	if (h->pad & HF_HARD)
		printf(",\"hard\":true");
	if (h->pad & HF_DENIED)
		printf(",\"denied\":true");
	if (h->pad & HF_FAILED)
		printf(",\"failed\":%u", h->port);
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

static const char *const pol_type_names[] = {
	[PA_NOP] = "nop", [PA_INT] = "int", [PA_UINT] = "uint", [PA_STRING] = "string", [PA_FD] = "fd",
	[PA_FILE] = "file", [PA_PATH] = "path", [PA_SOCK] = "sock", [PA_SOCKADDR] = "sockaddr",
	[PA_CHARBUF] = "char_buf", [PA_FILENAME] = "filename", [PA_BPRM] = "linux_binprm",
};
static const char *const pol_ns_names[NS_MAX] = { "uts", "ipc", "mnt", "pid", "net", "cgroup", "user", "time" };

static void print_ip(const unsigned char *a)
{
	char buf[INET6_ADDRSTRLEN] = "";
	static const unsigned char v4[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
	if (!memcmp(a, v4, sizeof(v4)))
		inet_ntop(AF_INET, a + 12, buf, sizeof(buf));
	else
		inet_ntop(AF_INET6, a, buf, sizeof(buf));
	printf("\"%s\"", buf);
}

static void print_policy_event(const void *data, size_t size)
{
	const struct pol_event *e = data;
	if (size < offsetof(struct pol_event, arg))
		return;
	unsigned nargs = e->nargs > POL_MAX_ARGS ? POL_MAX_ARGS : e->nargs;
	if (size < offsetof(struct pol_event, arg) + nargs * sizeof(struct pol_arg))
		nargs = 0;
	printf(",\"hook\":%u,\"sel\":%d,\"acted\":%u,\"ret\":%lld", e->hook_id, e->sel == 0xff ? -1 : e->sel,
	       e->acted, (long long)e->ret);
	printf(",\"ppid\":%u,\"auid\":%u,\"caps\":{\"effective\":\"%llx\",\"permitted\":\"%llx\",\"inheritable\":\"%llx\"}",
	       e->proc.ppid, e->proc.auid, (unsigned long long)e->proc.cap_effective,
	       (unsigned long long)e->proc.cap_permitted, (unsigned long long)e->proc.cap_inheritable);
	printf(",\"start_ns\":%llu,\"ns\":{", (unsigned long long)e->proc.start_ns);
	for (int i = 0; i < NS_MAX; i++)
		printf("%s\"%s\":%u", i ? "," : "", pol_ns_names[i], e->proc.ns[i]);
	printf("},\"args\":[");
	for (unsigned i = 0; i < nargs; i++) {
		const struct pol_arg *a = &e->arg[i];
		const char *tn = a->type < sizeof(pol_type_names) / sizeof(pol_type_names[0]) && pol_type_names[a->type]
					 ? pol_type_names[a->type] : "unknown";
		printf("%s{\"i\":%u,\"t\":\"%s\"", i ? "," : "", a->idx, tn);
		switch (a->type) {
		case PA_INT:
			printf(",\"v\":%lld", (long long)a->u.num);
			break;
		case PA_UINT:
			printf(",\"v\":%llu", (unsigned long long)a->u.num);
			break;
		case PA_STRING: case PA_FD: case PA_FILE: case PA_PATH: case PA_FILENAME: case PA_BPRM: case PA_CHARBUF:
			printf(",\"v\":");
			json_str(stdout, a->u.str, a->len < POL_ARG_STR ? a->len : POL_ARG_STR);
			break;
		case PA_SOCK:
			printf(",\"family\":%u,\"protocol\":%u,\"state\":%u,\"sport\":%u,\"dport\":%u,\"saddr\":",
			       a->u.sock.family, a->u.sock.protocol, a->u.sock.state, a->u.sock.sport, a->u.sock.dport);
			print_ip(a->u.sock.saddr);
			printf(",\"daddr\":");
			print_ip(a->u.sock.daddr);
			printf(",\"bytes_received\":%llu,\"bytes_sent\":%llu,\"cookie\":%llu",
			       (unsigned long long)a->u.sock.bytes_received, (unsigned long long)a->u.sock.bytes_sent,
			       (unsigned long long)a->u.sock.cookie);
			break;
		case PA_SOCKADDR:
			printf(",\"family\":%u,\"port\":%u,\"addr\":", a->u.sa.family, a->u.sa.port);
			if (a->u.sa.family == AF_INET || a->u.sa.family == AF_INET6)
				print_ip(a->u.sa.addr);
			else
				printf("\"\"");
			if (a->u.sa.family == 1) {
				printf(",\"path\":");
				json_str(stdout, a->u.sa.path, sizeof(a->u.sa.path));
			}
			break;
		}
		putchar('}');
	}
	putchar(']');
}

static int on_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	const struct cass_hdr *h = data;
	if (size < sizeof(*h))
		return 0;
	print_hdr(h);
	if (h->type == EV_POLICY) {
		print_policy_event(data, size);
		puts("}");
		return 0;
	}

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
			if (h->type == EV_SENDTO && h->a0 >= 0)
				printf(",\"bytes\":%lld", (long long)h->a0);
			break;
		case EV_EXEC_HARD:
			printf(",\"path\":");
			json_str(stdout, e->s1, sizeof(e->s1));
			break;
		case EV_OPEN:
			printf(",\"path\":");
			json_str(stdout, e->s1, sizeof(e->s1));
			printf(",\"flags\":%lld,\"mode\":%lld", (long long)h->a0, (long long)h->a1);
			break;
		case EV_UNLINK:
		case EV_CHMOD:
		case EV_MEMFD:
		case EV_TRUNCATE:
		case EV_MKNOD:
		case EV_CHOWN:
			printf(",\"path\":");
			json_str(stdout, e->s1, sizeof(e->s1));
			printf(",\"arg\":%lld", (long long)h->a0);
			break;
		case EV_CHROOT: /* a0: 0 chroot, 1 pivot_root */
			printf(",\"path\":");
			json_str(stdout, e->s1, sizeof(e->s1));
			printf(",\"path2\":");
			json_str(stdout, e->s2, sizeof(e->s2));
			printf(",\"a0\":%lld", (long long)h->a0);
			break;
		case EV_DNS:
		case EV_SNI:
			printf(",\"name\":");
			json_str(stdout, e->s1, sizeof(e->s1));
			break;
		case EV_RENAME:
		case EV_MOUNT:
		case EV_SYMLINK:
		case EV_LINK:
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
	printf("{\"type\":\"stats\",\"emitted\":%llu,\"dropped\":%llu,\"filtered\":%llu,\"coalesced\":%llu}\n",
	       total[STAT_EMITTED], total[STAT_DROPPED], total[STAT_FILTERED], total[STAT_COALESCED]);
	fflush(stdout);
}

/* Per-agent losses (cumulative), for agents that have any: the userspace freezes an agent that lost events. */
static void emit_loss(void)
{
	if (!loss_map)
		return;
	__u32 key, next;
	int have = bpf_map__get_next_key(loss_map, NULL, &key, sizeof(key)) == 0;
	while (have) {
		struct cass_loss l;
		if (!bpf_map__lookup_elem(loss_map, &key, sizeof(key), &l, sizeof(l), 0) && (l.ringfull || l.limited))
			printf("{\"type\":\"loss\",\"root\":%u,\"ringfull\":%llu,\"limited\":%llu}\n", key,
			       (unsigned long long)l.ringfull, (unsigned long long)l.limited);
		have = bpf_map__get_next_key(loss_map, &key, &next, sizeof(key)) == 0;
		key = next;
	}
	fflush(stdout);
}

static void set_rate(unsigned rate)
{
	__u32 key = CTL_RATE;
	bpf_map__update_elem(ctl_map, &key, sizeof(key), &rate, sizeof(rate), BPF_ANY);
}

static int track_member(unsigned pid, unsigned root)
{
	__u32 key = pid, owner = root;
	return bpf_map__update_elem(tracked_map, &key, sizeof(key), &owner, sizeof(owner), BPF_ANY);
}

struct proc_pair {
	unsigned pid, ppid;
	int member;
};

/*
 * Processes that were already running when their agent was added: the fork probes never saw them,
 * so walk /proc for descendants. Repeated until a pass finds nothing new, because the tree may be
 * forking while it is read (anything forked by a tracked process is added by the kernel anyway).
 */
static void track_descendants(unsigned root)
{
	for (int pass = 0; pass < 4; pass++) {
		struct proc_pair *p = NULL;
		size_t n = 0, cap = 0;
		DIR *d = opendir("/proc");
		if (!d)
			return;
		struct dirent *de;
		while ((de = readdir(d))) {
			char *end, path[64], buf[512];
			unsigned pid = (unsigned)strtoul(de->d_name, &end, 10);
			if (*end || !pid || pid == self_pid)
				continue;
			snprintf(path, sizeof(path), "/proc/%u/stat", pid);
			FILE *f = fopen(path, "r");
			if (!f)
				continue;
			size_t got = fread(buf, 1, sizeof(buf) - 1, f);
			fclose(f);
			buf[got] = 0;
			char *close_paren = strrchr(buf, ')');
			unsigned ppid;
			if (!close_paren || sscanf(close_paren + 1, " %*c %u", &ppid) != 1)
				continue;
			if (n == cap) {
				cap = cap ? cap * 2 : 512;
				struct proc_pair *grown = realloc(p, cap * sizeof(*p));
				if (!grown)
					break;
				p = grown;
			}
			p[n++] = (struct proc_pair){ pid, ppid, pid == root };
		}
		closedir(d);
		int found = 0, grew = 1;
		while (grew) {
			grew = 0;
			for (size_t i = 0; i < n; i++) {
				if (p[i].member)
					continue;
				for (size_t j = 0; j < n; j++) {
					if (p[j].member && p[j].pid == p[i].ppid) {
						p[i].member = grew = 1;
						break;
					}
				}
			}
		}
		for (size_t i = 0; i < n; i++) {
			__u32 key = p[i].pid, owner;
			if (!p[i].member || !bpf_map__lookup_elem(tracked_map, &key, sizeof(key), &owner, sizeof(owner), 0))
				continue;
			if (!track_member(p[i].pid, root))
				found++;
		}
		free(p);
		if (!found)
			return;
	}
}

static int track_pid(unsigned pid, int add)
{
	__u32 key = pid;
	if (!add)
		return bpf_map__delete_elem(tracked_map, &key, sizeof(key), 0);
	int rc = track_member(pid, pid); /* a root agent is its own owner; first, so new forks are covered */
	if (!rc)
		track_descendants(pid);
	return rc;
}

static int track_cgroup(const char *path, unsigned root)
{
	struct stat st;
	if (stat(path, &st))
		return -errno;
	__u64 id = st.st_ino; /* the cgroup v2 id is the inode number of its directory */
	__u32 owner = root;
	int rc = bpf_map__update_elem(cgroups_map, &id, sizeof(id), &owner, sizeof(owner), BPF_ANY);
	if (rc)
		return rc;
	char procs[4096];
	snprintf(procs, sizeof(procs), "%s/cgroup.procs", path);
	FILE *f = fopen(procs, "r");
	if (f) {
		unsigned pid;
		while (fscanf(f, "%u", &pid) == 1)
			if (pid != self_pid)
				track_member(pid, root);
		fclose(f);
	}
	return 0;
}

/* Everything the kernel knows to belong to one agent, including processes that detached from its tree. */
static void emit_members(unsigned root)
{
	__u32 key, next, owner;
	printf("{\"type\":\"members\",\"root\":%u,\"pids\":[", root);
	/* Without the hard layer's exit hook the map can name processes that are gone: claim nothing. */
	int have = hard_attached && !bpf_map__get_next_key(tracked_map, NULL, &key, sizeof(key));
	int first = 1;
	for (int i = 0; have && i < 65536; i++) {
		if (!bpf_map__lookup_elem(tracked_map, &key, sizeof(key), &owner, sizeof(owner), 0) && owner == root) {
			printf("%s%u", first ? "" : ",", key);
			first = 0;
		}
		have = !bpf_map__get_next_key(tracked_map, &key, &next, sizeof(key));
		key = next;
	}
	puts("]}");
	fflush(stdout);
}

static int protect_pid(unsigned pid)
{
	__u32 key = pid, on = 1;
	if (!protected_map)
		return -ENOENT;
	return bpf_map__update_elem(protected_map, &key, sizeof(key), &on, sizeof(on), BPF_ANY);
}

/* Remove every pin, ours or a previous run's. The kernel detaches a program once nothing holds its link. */
static int unpin_all(void)
{
	DIR *d = opendir(PIN_DIR);
	if (!d)
		return 0;
	int n = 0;
	struct dirent *de;
	while ((de = readdir(d))) {
		char path[512];
		if (de->d_name[0] == '.')
			continue;
		snprintf(path, sizeof(path), PIN_DIR "/%s", de->d_name);
		if (!unlink(path))
			n++;
	}
	closedir(d);
	return n;
}

static void persist(int on)
{
	int removed = unpin_all(), pinned = 0;
	if (on) {
		if (mkdir(PIN_DIR, 0700) && errno != EEXIST) {
			say("error", "persist: cannot create %s: %s (is bpffs mounted, and is the helper root?)", PIN_DIR,
			    strerror(errno));
			return;
		}
		for (int i = 0; i < nlinks; i++) {
			char path[512];
			snprintf(path, sizeof(path), PIN_DIR "/%s", links[i].name);
			int rc = bpf_link__pin(links[i].link, path);
			if (rc)
				say("error", "persist: cannot pin %s: %s", links[i].name, strerror(-rc));
			else
				pinned++;
		}
		pin_policy_links(&pinned);
	}
	persisting = on;
	printf("{\"type\":\"persist\",\"pinned\":%d,\"removed\":%d}\n", pinned, removed);
	fflush(stdout);
}

/* Pinning needs bpffs, and mounting it needs privilege that is dropped once the probes are attached. */
static void mount_bpffs(void)
{
	struct statfs fs;
	if (statfs("/sys/fs/bpf", &fs) || (unsigned long)fs.f_type == BPF_FS_MAGIC)
		return;
	if (mount("bpf", "/sys/fs/bpf", "bpf", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0700"))
		return; /* "persist on" reports it */
}

/*
 * TLS plaintext boundary: uprobes on OpenSSL's SSL_read/SSL_write (and the _ex variants) in a given
 * library or binary. They fire for every process using it; the probes keep only guarded agents.
 * Returns how many probes were attached.
 */
static const struct { const char *prog, *func; int ret; } tls_targets[] = {
	{ "tls_read_ret", "SSL_read", 1 },
	{ "tls_read_ex_enter", "SSL_read_ex", 0 },
	{ "tls_read_ex_ret", "SSL_read_ex", 1 },
	{ "tls_write", "SSL_write", 0 },
	{ "tls_write", "SSL_write_ex", 0 },
};

static int attach_tls(const char *path)
{
	int n = 0;
	for (unsigned i = 0; i < sizeof(tls_targets) / sizeof(tls_targets[0]); i++) {
		struct bpf_program *prog = bpf_object__find_program_by_name(g_obj, tls_targets[i].prog);
		if (!prog)
			continue;
		LIBBPF_OPTS(bpf_uprobe_opts, opts, .func_name = tls_targets[i].func, .retprobe = tls_targets[i].ret);
		struct bpf_link *link = bpf_program__attach_uprobe_opts(prog, -1, path, 0, &opts);
		if (link)
			n++;
	}
	return n;
}

static void attach_default_tls(void)
{
	static const char *const libs[] = {
		"/usr/lib/x86_64-linux-gnu/libssl.so.3", "/lib/x86_64-linux-gnu/libssl.so.3",
		"/usr/lib/aarch64-linux-gnu/libssl.so.3", "/usr/lib64/libssl.so.3", "/usr/lib/libssl.so.3",
		"/usr/lib/x86_64-linux-gnu/libssl.so.1.1", "/usr/lib64/libssl.so.1.1",
	};
	int total = 0;
	for (unsigned i = 0; i < sizeof(libs) / sizeof(libs[0]); i++) {
		struct stat st;
		if (!stat(libs[i], &st))
			total += attach_tls(libs[i]);
	}
	if (!total)
		say("warn", "no libssl found: TLS taint tracking is off (name more with: uprobe <path>)");
}

/* Key of the hard object's deny_paths LPM trie: a prefix length in bits, then the path bytes. */
struct deny_key {
	__u32 prefixlen;
	char path[CASS_PATH_LEN];
};

/* rule 0 removes the prefix. A prefix is matched bytewise, so directories should end in '/'. */
static int set_deny(const char *prefix, __u32 rule)
{
	size_t n = strlen(prefix);
	if (!n || n >= CASS_PATH_LEN || prefix[0] != '/')
		return -EINVAL;
	struct deny_key k = { .prefixlen = (__u32)n * 8 };
	memcpy(k.path, prefix, n);
	if (!rule)
		return bpf_map__delete_elem(deny_map, &k, sizeof(k), 0);
	return bpf_map__update_elem(deny_map, &k, sizeof(k), &rule, sizeof(rule), BPF_ANY);
}

/*
 * The delete/rename/truncate side of an open or write rule: the entry, named by (parent directory
 * inode, name), and everything under it. Returns -ENOENT when the parent does not exist yet, and so
 * there is nothing to protect.
 */
static int set_fs_rule(const char *path, __u32 rule)
{
	char buf[CASS_PATH_LEN];
	size_t n = strlen(path);
	if (!n || n >= sizeof(buf) || path[0] != '/')
		return -EINVAL;
	memcpy(buf, path, n + 1);
	while (n > 1 && buf[n - 1] == '/')
		buf[--n] = 0;
	char *slash = strrchr(buf, '/');
	const char *name = slash + 1;
	if (!*name || strlen(name) >= CASS_NAME_LEN)
		return -ENAMETOOLONG;
	struct cass_fs_key k = {0};
	strcpy(k.name, name);
	*slash = 0;
	struct stat st;
	if (stat(*buf ? buf : "/", &st))
		return -errno;
	k.ino = st.st_ino;
	k.dev = (__u32)(major(st.st_dev) << 20 | minor(st.st_dev));
	if (!rule)
		return bpf_map__delete_elem(fs_map, &k, sizeof(k), 0);
	return bpf_map__update_elem(fs_map, &k, sizeof(k), &rule, sizeof(rule), BPF_ANY);
}

/* "<addr>[/len]" into the trie key; IPv4 is stored mapped into IPv6, as the kernel side looks it up. */
static int parse_cidr(const char *text, struct cass_net_key *k)
{
	char buf[INET6_ADDRSTRLEN + 8];
	if (strlen(text) >= sizeof(buf))
		return -EINVAL;
	strcpy(buf, text);
	char *slash = strchr(buf, '/'), *end = NULL;
	long len = -1;
	if (slash) {
		*slash = 0;
		len = strtol(slash + 1, &end, 10);
		if (end == slash + 1 || *end || len < 0)
			return -EINVAL;
	}
	memset(k, 0, sizeof(*k));
	if (inet_pton(AF_INET, buf, k->addr + 12) == 1) {
		k->addr[10] = k->addr[11] = 0xff;
		if (len > 32)
			return -EINVAL;
		k->prefixlen = 96 + (len < 0 ? 32 : (__u32)len);
	} else if (inet_pton(AF_INET6, buf, k->addr) == 1) {
		if (len > 128)
			return -EINVAL;
		k->prefixlen = len < 0 ? 128 : (__u32)len;
	} else {
		return -EINVAL;
	}
	return 0;
}

static void net_command(const char *args)
{
	struct cass_net_key k;
	if (!net_map) {
		say("error", "net: the hard kernel layer is not loaded");
	} else if (!strcmp(args, "default deny") || !strcmp(args, "default allow")) {
		__u32 key = CTL_NET_DEFAULT, on = args[8] == 'd';
		bpf_map__update_elem(ctl_map, &key, sizeof(key), &on, sizeof(on), BPF_ANY);
	} else if (!strncmp(args, "deny ", 5) && !parse_cidr(args + 5, &k)) {
		__u32 v = NET_DENY;
		if (bpf_map__update_elem(net_map, &k, sizeof(k), &v, sizeof(v), BPF_ANY))
			say("error", "net %s failed", args);
	} else if (!strncmp(args, "allow ", 6) && !parse_cidr(args + 6, &k)) {
		__u32 v = NET_ALLOW;
		if (bpf_map__update_elem(net_map, &k, sizeof(k), &v, sizeof(v), BPF_ANY))
			say("error", "net %s failed", args);
	} else {
		say("error", "usage: net deny|allow <address[/len]> | net default deny|allow");
	}
}

/* ---- policies: one sensor per hook of a TracingPolicy ----------------------------------------------- */

#define MAX_POLICIES 64
#define MAX_HOOKS 32
struct hook_inst {
	struct bpf_object *obj;
	struct bpf_link *link[2];
	int nlink;
};
struct policy {
	char name[64];
	struct hook_inst hook[MAX_HOOKS];
	int nhook;
};
static struct policy policies[MAX_POLICIES];
static int npolicies;
static char policy_obj_path[4096];
static void *policy_obj_buf; /* read at startup: the helper cannot open files after it drops its capabilities */
static size_t policy_obj_len;
static struct cass_cfg g_cfg;
static char last_libbpf[512];
static int last_libbpf_sticky;
static struct btf *vmlinux_btf;

static int hex_decode(const char *hex, void *out, size_t n)
{
	if (strlen(hex) != n * 2)
		return -1;
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (sscanf(hex + 2 * i, "%2x", &v) != 1)
			return -1;
		((unsigned char *)out)[i] = (unsigned char)v;
	}
	return 0;
}

/* How many arguments the kernel function takes, from its BTF; -1 when it has no BTF (fmod_ret needs it). */
static int func_nargs(const char *func)
{
	if (!vmlinux_btf && !(vmlinux_btf = btf__load_vmlinux_btf()))
		return -1;
	int id = btf__find_by_name_kind(vmlinux_btf, func, BTF_KIND_FUNC);
	if (id < 0)
		return -1;
	const struct btf_type *t = btf__type_by_id(vmlinux_btf, id);
	const struct btf_type *proto = t ? btf__type_by_id(vmlinux_btf, t->type) : NULL;
	return proto ? (int)btf_vlen(proto) : -1;
}

static void hook_result(const char *policy, const char *func, unsigned id, int rc, const char *why)
{
	printf("{\"type\":\"hook\",\"policy\":");
	json_str(stdout, policy, strlen(policy));
	printf(",\"func\":");
	json_str(stdout, func, strlen(func));
	printf(",\"id\":%u,\"ok\":%s", id, rc ? "false" : "true");
	if (rc) {
		printf(",\"error\":");
		json_str(stdout, why, strlen(why));
	}
	puts("}");
	fflush(stdout);
}

static void pin_hook_links(const struct policy *p, int hi)
{
	for (int k = 0; k < p->hook[hi].nlink; k++) {
		char path[512];
		snprintf(path, sizeof(path), PIN_DIR "/policy-%s-%d-%d", p->name, hi, k);
		bpf_link__pin(p->hook[hi].link[k], path);
	}
}

static void pin_policy_links(int *pinned)
{
	for (int i = 0; i < npolicies; i++)
		for (int k = 0; k < policies[i].nhook; k++) {
			pin_hook_links(&policies[i], k);
			*pinned += policies[i].hook[k].nlink;
		}
}

static void drop_hook(struct hook_inst *h)
{
	for (int k = 0; k < h->nlink; k++)
		if (h->link[k])
			bpf_link__destroy(h->link[k]);
	if (h->obj)
		bpf_object__close(h->obj);
	memset(h, 0, sizeof(*h));
}

static struct policy *find_policy(const char *name, int create)
{
	for (int i = 0; i < npolicies; i++)
		if (!strcmp(policies[i].name, name))
			return &policies[i];
	if (!create || npolicies >= MAX_POLICIES)
		return NULL;
	struct policy *p = &policies[npolicies++];
	memset(p, 0, sizeof(*p));
	snprintf(p->name, sizeof(p->name), "%s", name);
	return p;
}

/* "hook <policy> <function> <hex of struct pol_hook>": load and attach one sensor. */
static void hook_command(char *args)
{
	char policy[64], func[128], err[640] = "";
	int off = 0;
	struct pol_hook hk;
	struct bpf_object *obj = NULL;
	struct hook_inst inst = {0};
	int rc = -EINVAL;
	unsigned id = 0;
	struct policy *p = NULL;

	if (sscanf(args, "%63s %127s %n", policy, func, &off) < 2 || !off) {
		say("error", "usage: hook <policy> <function> <hex>");
		return;
	}
	if (hex_decode(args + off, &hk, sizeof(hk))) {
		hook_result(policy, func, 0, -1, "malformed hook configuration (wrong size for this helper)");
		return;
	}
	id = hk.hook_id;
	if (!policy_obj_buf || !hard_attached) {
		hook_result(policy, func, id, -1, "policies need the hard kernel layer (BTF) and cassandra-policy.bpf.o");
		return;
	}
	p = find_policy(policy, 1);
	if (!p || p->nhook >= MAX_HOOKS) {
		hook_result(policy, func, id, -1, "too many policies or hooks");
		return;
	}
	last_libbpf[0] = 0;
	last_libbpf_sticky = 0;
	obj = bpf_object__open_mem(policy_obj_buf, policy_obj_len, NULL);
	if (!obj) {
		snprintf(err, sizeof(err), "cannot open the policy object: %s", strerror(errno));
		goto fail;
	}
	struct bpf_map *rodata = bpf_object__find_map_by_name(obj, ".rodata");
	if (!rodata || bpf_map__value_size(rodata) != sizeof(g_cfg) || bpf_map__set_initial_value(rodata, &g_cfg, sizeof(g_cfg))) {
		snprintf(err, sizeof(err), "policy object layout mismatch");
		goto fail;
	}
	static const char *const shared[] = { "rb", "tracked", "gtracked", "cgroups", "stats", "agent_loss" };
	for (unsigned i = 0; i < sizeof(shared) / sizeof(shared[0]); i++) {
		struct bpf_map *mine = bpf_object__find_map_by_name(obj, shared[i]);
		struct bpf_map *theirs = bpf_object__find_map_by_name(g_obj, shared[i]);
		if (!mine || !theirs || bpf_map__reuse_fd(mine, bpf_map__fd(theirs))) {
			snprintf(err, sizeof(err), "cannot share map %s", shared[i]);
			goto fail;
		}
	}
	{
		struct bpf_map *mine = bpf_object__find_map_by_name(obj, "follow");
		struct bpf_map *theirs = g_hard ? bpf_object__find_map_by_name(g_hard, "follow") : NULL;
		if (mine && theirs && bpf_map__reuse_fd(mine, bpf_map__fd(theirs))) {
			snprintf(err, sizeof(err), "cannot share map follow");
			goto fail;
		}
	}
	char want[2][32] = { "", "" };
	switch (hk.mode) {
	case PM_KPROBE:
		snprintf(want[0], sizeof(want[0]), "pol_kprobe");
		break;
	case PM_KRETPROBE:
		snprintf(want[0], sizeof(want[0]), "pol_save");
		snprintf(want[1], sizeof(want[1]), "pol_kretprobe");
		break;
	case PM_FMOD: {
		int n = func_nargs(func);
		if (n < 0 || n > 6) {
			snprintf(err, sizeof(err), "%s has no BTF prototype this kernel can attach to (Override needs a security_* hook or an error-injectable function)", func);
			goto fail;
		}
		snprintf(want[0], sizeof(want[0]), "pol_fmod_%d", n);
		break;
	}
	default:
		snprintf(err, sizeof(err), "unknown hook mode %u", hk.mode);
		goto fail;
	}
	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj) {
		const char *name = bpf_program__name(prog);
		int use = !strcmp(name, want[0]) || (want[1][0] && !strcmp(name, want[1]));
		bpf_program__set_autoload(prog, use);
		if (use && hk.mode == PM_FMOD && (rc = bpf_program__set_attach_target(prog, 0, func))) {
			snprintf(err, sizeof(err), "%s cannot be hooked: %s", func, strerror(-rc));
			goto fail;
		}
	}
	rc = bpf_object__load(obj);
	if (rc) {
		snprintf(err, sizeof(err), "load failed: %s%s%s", strerror(-rc), last_libbpf[0] ? ": " : "", last_libbpf);
		goto fail;
	}
	struct bpf_map *hook_map = bpf_object__find_map_by_name(obj, "hook");
	__u32 zero = 0;
	if (!hook_map || bpf_map__update_elem(hook_map, &zero, sizeof(zero), &hk, sizeof(hk), BPF_ANY)) {
		snprintf(err, sizeof(err), "cannot write the hook configuration");
		goto fail;
	}
	bpf_object__for_each_program(prog, obj) {
		const char *name = bpf_program__name(prog);
		if (!bpf_program__autoload(prog))
			continue;
		struct bpf_link *link;
		if (hk.mode == PM_FMOD)
			link = bpf_program__attach(prog);
		else
			link = bpf_program__attach_kprobe(prog, !strcmp(name, "pol_kretprobe"), func);
		rc = libbpf_get_error(link);
		if (rc) {
			snprintf(err, sizeof(err), "cannot attach to %s: %s%s%s", func, strerror(-rc),
				 last_libbpf[0] ? ": " : "", last_libbpf);
			goto fail;
		}
		if (inst.nlink < 2)
			inst.link[inst.nlink++] = link;
	}
	inst.obj = obj;
	p->hook[p->nhook] = inst;
	if (persisting)
		pin_hook_links(p, p->nhook);
	p->nhook++;
	hook_result(policy, func, id, 0, "");
	return;
fail:
	for (int k = 0; k < inst.nlink; k++)
		bpf_link__destroy(inst.link[k]);
	if (obj)
		bpf_object__close(obj);
	if (p && !p->nhook && p == &policies[npolicies - 1])
		npolicies--; /* a policy with nothing loaded is not a policy */
	hook_result(policy, func, id, rc ? rc : -1, err[0] ? err : "failed");
}

static void *drop_hook_thread(void *h)
{
	drop_hook(h);
	return NULL;
}

/* "unpolicy <name>": remove every sensor of one policy; the rest keep running. */
static void unpolicy_command(const char *name)
{
	struct policy *p = find_policy(name, 0);
	printf("{\"type\":\"unpolicy\",\"policy\":");
	json_str(stdout, name, strlen(name));
	if (!p) {
		puts(",\"removed\":0}");
		fflush(stdout);
		return;
	}
	pthread_t tid[MAX_HOOKS];
	int started = 0, removed = p->nhook;
	for (int i = 0; i < p->nhook; i++) {
		char path[512];
		for (int k = 0; k < p->hook[i].nlink; k++) {
			snprintf(path, sizeof(path), PIN_DIR "/policy-%s-%d-%d", p->name, i, k);
			unlink(path);
		}
		if (pthread_create(&tid[started], NULL, drop_hook_thread, &p->hook[i]) == 0)
			started++;
		else
			drop_hook(&p->hook[i]);
	}
	for (int i = 0; i < started; i++)
		pthread_join(tid[i], NULL);
	*p = policies[--npolicies];
	printf(",\"removed\":%d}\n", removed);
	fflush(stdout);
}

static void drop_all_policies(void)
{
	pthread_t tid[512];
	int started = 0, cap = (int)(sizeof(tid) / sizeof(tid[0]));
	for (int i = 0; i < npolicies; i++)
		for (int k = 0; k < policies[i].nhook; k++) {
			if (started < cap && pthread_create(&tid[started], NULL, drop_hook_thread, &policies[i].hook[k]) == 0)
				started++;
			else
				drop_hook(&policies[i].hook[k]);
		}
	for (int i = 0; i < started; i++)
		pthread_join(tid[i], NULL);
	npolicies = 0;
}

static void follow_set(struct bpf_map *m, unsigned pid, __u64 bit)
{
	__u32 key = pid;
	__u64 v = 0;
	bpf_map__lookup_elem(m, &key, sizeof(key), &v, sizeof(v), 0);
	v |= bit;
	bpf_map__update_elem(m, &key, sizeof(key), &v, sizeof(v), BPF_ANY);
}

/* follow add <bit> <pid>: the process and everything under it carry selector bit <bit> (0-63).
 * follow clear <bit>: nobody carries it any more. */
static void follow_command(const char *args)
{
	unsigned bit, pid;
	struct bpf_map *m = g_hard ? bpf_object__find_map_by_name(g_hard, "follow") : NULL;
	if (!m) {
		say("error", "follow: the hard kernel layer is not loaded");
		return;
	}
	if (sscanf(args, "add %u %u", &bit, &pid) == 2 && bit < 64) {
		/* the process, then what already descends from it: the fork hook only sees later forks */
		follow_set(m, pid, 1ULL << bit);
		for (int pass = 0; pass < 4; pass++) {
			DIR *d = opendir("/proc");
			struct dirent *de;
			int added = 0;
			while (d && (de = readdir(d))) {
				char *end, path[64], buf[512];
				unsigned c = (unsigned)strtoul(de->d_name, &end, 10), pp;
				if (*end || !c)
					continue;
				snprintf(path, sizeof(path), "/proc/%u/stat", c);
				FILE *f = fopen(path, "r");
				if (!f)
					continue;
				size_t got = fread(buf, 1, sizeof(buf) - 1, f);
				fclose(f);
				buf[got] = 0;
				char *cp = strrchr(buf, ')');
				if (!cp || sscanf(cp + 1, " %*c %u", &pp) != 1)
					continue;
				__u32 pk = pp, ck = c;
				__u64 pv = 0, cv = 0;
				if (bpf_map__lookup_elem(m, &pk, sizeof(pk), &pv, sizeof(pv), 0) || !(pv & (1ULL << bit)))
					continue;
				bpf_map__lookup_elem(m, &ck, sizeof(ck), &cv, sizeof(cv), 0);
				if (!(cv & (1ULL << bit))) {
					follow_set(m, c, 1ULL << bit);
					added = 1;
				}
			}
			if (d)
				closedir(d);
			if (!added)
				break;
		}
	} else if (sscanf(args, "clear %u", &bit) == 1 && bit < 64) {
		__u32 key, next;
		__u64 v;
		int have = !bpf_map__get_next_key(m, NULL, &key, sizeof(key));
		while (have) {
			have = !bpf_map__get_next_key(m, &key, &next, sizeof(key));
			if (!bpf_map__lookup_elem(m, &key, sizeof(key), &v, sizeof(v), 0) && (v & (1ULL << bit))) {
				v &= ~(1ULL << bit);
				if (v)
					bpf_map__update_elem(m, &key, sizeof(key), &v, sizeof(v), BPF_ANY);
				else
					bpf_map__delete_elem(m, &key, sizeof(key), 0);
			}
			key = next;
		}
	} else {
		say("error", "usage: follow add <bit> <pid> | follow clear <bit>");
	}
}

static void layout_command(void)
{
	printf("{\"type\":\"layout\",\"pol_hook\":%zu,\"pol_arg_cfg\":%zu,\"pol_sel\":%zu,\"pol_match\":%zu,"
	       "\"pol_ns_match\":%zu,\"pol_event\":%zu,\"pol_arg\":%zu,\"pol_proc\":%zu,"
	       "\"off_hook_args\":%zu,\"off_hook_sel\":%zu,\"off_sel_pids\":%zu,\"off_sel_follow_bit\":%zu,"
	       "\"off_sel_ns\":%zu,\"off_sel_caps_mask\":%zu,\"off_sel_bin_len\":%zu,\"off_sel_bin\":%zu,"
	       "\"off_sel_match\":%zu,\"off_sel_actions\":%zu,\"off_match_vlen\":%zu,\"off_match_v\":%zu,"
	       "\"off_arg_u\":%zu,\"off_event_arg\":%zu,\"off_event_proc\":%zu}\n",
	       sizeof(struct pol_hook), sizeof(struct pol_arg_cfg), sizeof(struct pol_sel), sizeof(struct pol_match),
	       sizeof(struct pol_ns_match), sizeof(struct pol_event), sizeof(struct pol_arg), sizeof(struct pol_proc),
	       offsetof(struct pol_hook, args), offsetof(struct pol_hook, sel), offsetof(struct pol_sel, pids),
	       offsetof(struct pol_sel, follow_bit), offsetof(struct pol_sel, ns), offsetof(struct pol_sel, caps_mask),
	       offsetof(struct pol_sel, bin_len), offsetof(struct pol_sel, bin), offsetof(struct pol_sel, match),
	       offsetof(struct pol_sel, actions), offsetof(struct pol_match, vlen), offsetof(struct pol_match, v),
	       offsetof(struct pol_arg, u), offsetof(struct pol_event, arg), offsetof(struct pol_event, proc));
	fflush(stdout);
}

/*
 * The hard object (hooks on kernel security functions) is optional: it needs BTF and kernel
 * support, so a failure here is a warning and CASSANDRA keeps the tracepoint probes, which are
 * portable. On success the open/connect tracepoint probes are told to stand down (CTL_HARD) so
 * each call is reported once, with the kernel-resolved arguments.
 */
static int load_hard_object(const char *path, struct bpf_object *main_obj, const struct cass_cfg *cfg,
			    int path_hooks)
{
	static const char *const shared[] = { "rb", "tracked", "gtracked", "cgroups", "stats", "ctl", "pending_open", "agent_loss", "agent_rate" };
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	if (!obj) {
		say("warn", "hard kernel layer not loaded: cannot open %s: %s", path, strerror(errno));
		return 0;
	}
	struct bpf_map *rodata = bpf_object__find_map_by_name(obj, ".rodata");
	if (!rodata || bpf_map__value_size(rodata) != sizeof(*cfg) ||
	    bpf_map__set_initial_value(rodata, cfg, sizeof(*cfg))) {
		say("warn", "hard kernel layer not loaded: .rodata layout");
		bpf_object__close(obj);
		return 0;
	}
	for (unsigned i = 0; i < sizeof(shared) / sizeof(shared[0]); i++) {
		struct bpf_map *mine = bpf_object__find_map_by_name(obj, shared[i]);
		struct bpf_map *theirs = bpf_object__find_map_by_name(main_obj, shared[i]);
		if (!mine || !theirs || bpf_map__reuse_fd(mine, bpf_map__fd(theirs))) {
			say("warn", "hard kernel layer not loaded: cannot share map %s", shared[i]);
			bpf_object__close(obj);
			return 0;
		}
	}
	struct bpf_program *prog;
	if (!path_hooks)
		bpf_object__for_each_program(prog, obj)
			if (!strncmp(bpf_program__name(prog), "hard_path_", 10))
				bpf_program__set_autoload(prog, false);
	int rc = bpf_object__load(obj);
	if (rc) {
		say("warn", "hard kernel layer not loaded: %s (continuing with the tracepoint probes)", strerror(-rc));
		bpf_object__close(obj);
		return 0;
	}
	int n = 0, have_open = 0;
	bpf_object__for_each_program(prog, obj) {
		if (!bpf_program__autoload(prog))
			continue;
		struct bpf_link *link = bpf_program__attach(prog);
		if (!link) {
			say("warn", "hard probe %s not attached (%s)", bpf_program__name(prog), strerror(errno));
			continue;
		}
		n++;
		keep_link(link, bpf_program__name(prog));
		if (!strcmp(bpf_program__name(prog), "hard_file_open"))
			have_open = 1;
	}
	g_hard = obj;
	deny_map = bpf_object__find_map_by_name(obj, "deny_paths");
	fs_map = bpf_object__find_map_by_name(obj, "fs_rules");
	net_map = bpf_object__find_map_by_name(obj, "net_rules");
	protected_map = bpf_object__find_map_by_name(obj, "protected");
	if (have_open) {
		__u32 key = CTL_HARD, on = 1;
		bpf_map__update_elem(ctl_map, &key, sizeof(key), &on, sizeof(on), BPF_ANY);
		hard_attached = n;
	} else {
		say("warn", "security_file_open is not attached: the tracepoint probes keep reporting opens");
	}
	return n;
}

/* Kernels without CONFIG_SECURITY_PATH have no delete/rename hooks: keep the rest of the layer. */
static int load_hard(const char *path, struct bpf_object *main_obj, const struct cass_cfg *cfg)
{
	int n = load_hard_object(path, main_obj, cfg, 1);
	if (!n) {
		say("warn", "retrying the hard kernel layer without the delete/rename hooks");
		n = load_hard_object(path, main_obj, cfg, 0);
	}
	return n;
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
	} else if (!strncmp(line, "payload ", 8)) {
		__u32 key = 0, on = !strcmp(line + 8, "on");
		bpf_map__update_elem(ctl_map, &key, sizeof(key), &on, sizeof(on), BPF_ANY);
	} else if (sscanf(line, "members %u", &pid) == 1) {
		emit_members(pid);
	} else if (sscanf(line, "protect %u", &pid) == 1) {
		if ((rc = protect_pid(pid)))
			say("error", "protect %u failed: %s", pid, strerror(-rc));
	} else if (!strcmp(line, "persist on") || !strcmp(line, "persist off")) {
		persist(line[9] == 'n');
	} else if (!strncmp(line, "net ", 4)) {
		net_command(line + 4);
	} else if (!strncmp(line, "deny ", 5)) {
		/* "deny open|exec|write|both <path-prefix>": refuse it in the kernel (needs "enforce on") */
		char kind[8];
		int off = 0;
		__u32 rule = 0;
		if (sscanf(line + 5, "%7s %n", kind, &off) >= 1 && off && line[5 + off])
			rule = !strcmp(kind, "open") ? RULE_OPEN : !strcmp(kind, "exec") ? RULE_EXEC :
			       !strcmp(kind, "write") ? RULE_WRITE : !strcmp(kind, "both") ? RULE_OPEN | RULE_EXEC : 0;
		if (!rule) {
			say("error", "usage: deny open|exec|write|both <path-prefix>");
		} else if (!deny_map) {
			say("error", "deny: the hard kernel layer is not loaded");
		} else if ((rc = set_deny(line + 5 + off, rule))) {
			say("error", "deny %s failed: %s", line + 5 + off, strerror(-rc));
		} else if (rule & RULE_CHANGES) {
			rc = set_fs_rule(line + 5 + off, rule);
			if (rc && rc != -ENOENT)
				say("warn", "delete/rename protection not set for %s: %s", line + 5 + off, strerror(-rc));
		}
	} else if (!strncmp(line, "allow ", 6)) {
		if (!deny_map || (rc = set_deny(line + 6, 0)))
			say("error", "allow %s failed", line + 6);
		else
			set_fs_rule(line + 6, 0); /* absent for exec rules */
	} else if (!strncmp(line, "enforce ", 8)) {
		if (!hard_attached) {
			say("error", "enforce: the hard kernel layer is not loaded");
		} else {
			__u32 key = CTL_ENFORCE, on = !strcmp(line + 8, "on");
			bpf_map__update_elem(ctl_map, &key, sizeof(key), &on, sizeof(on), BPF_ANY);
		}
	} else if (!strncmp(line, "rate ", 5)) {
		char *end;
		unsigned long v = strtoul(line + 5, &end, 10);
		if (end == line + 5 || *end || v > 100000000UL)
			say("error", "usage: rate <bulk events per second per agent, 0 = unlimited>");
		else
			set_rate((unsigned)v);
	} else if (!strncmp(line, "node ", 5)) {
		char *end;
		unsigned long v = strtoul(line + 5, &end, 10);
		if (end == line + 5 || *end || v > 10000000UL) {
			say("error", "usage: node <events per second for processes that are not guarded agents, 0 = off>");
		} else {
			__u32 key = CTL_NODE, val = (__u32)v;
			bpf_map__update_elem(ctl_map, &key, sizeof(key), &val, sizeof(val), BPF_ANY);
		}
	} else if (!strncmp(line, "uprobe ", 7)) {
		struct stat st;
		if (stat(line + 7, &st) || !S_ISREG(st.st_mode))
			say("error", "uprobe: %s is not a file", line + 7);
		else if (!attach_tls(line + 7))
			say("warn", "uprobe: no SSL_read/SSL_write found in %s", line + 7);
	} else if (!strncmp(line, "hook ", 5)) {
		hook_command(line + 5);
	} else if (!strncmp(line, "unpolicy ", 9)) {
		unpolicy_command(line + 9);
	} else if (!strncmp(line, "follow ", 7)) {
		follow_command(line + 7);
	} else if (!strcmp(line, "layout")) {
		layout_command();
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
	static char buf[1 << 22];
	vsnprintf(buf, sizeof(buf), fmt, ap);
	size_t n = strlen(buf);
	while (n && buf[n - 1] == '\n')
		buf[--n] = 0;
	if (level == LIBBPF_WARN && strstr(buf, "kexec_"))
		return 0; /* kernels built without kexec have no such tracepoint: not worth a warning */
	if (level == LIBBPF_WARN && strstr(buf, "BEGIN PROG LOAD LOG")) {
		/* the kernel's own reason is the first line of the log: keep it over the generic failures that follow */
		char *line = strchr(strstr(buf, "BEGIN PROG LOAD LOG"), '\n');
		if (line && line[1]) {
			line++;
			size_t len = strcspn(line, "\n");
			if (len > sizeof(last_libbpf) - 1)
				len = sizeof(last_libbpf) - 1;
			memcpy(last_libbpf, line, len);
			last_libbpf[len] = 0;
			last_libbpf_sticky = 1;
		}
	} else if (level == LIBBPF_WARN && !last_libbpf_sticky) {
		size_t keep = n > sizeof(last_libbpf) - 1 ? sizeof(last_libbpf) - 1 : n;
		memcpy(last_libbpf, buf + n - keep, keep);
		last_libbpf[keep] = 0;
	}
	say(level == LIBBPF_WARN ? "warn" : "info", "libbpf: %s", buf);
	return 0;
}

static void usage(void)
{
	fprintf(stderr, "usage: cassandra-ebpf [--obj FILE (development only)] [--pid N]... [--cgroup PATH=ROOT_PID]... [--check] [--no-hard] [--rate N] [--node N]\n");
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
	char hard_obj[4096];
	snprintf(hard_obj, sizeof(hard_obj), "%s", default_obj);
	{
		char *slash = strrchr(hard_obj, '/');
		strcpy(slash ? slash + 1 : hard_obj, "cassandra-hard.bpf.o");
	}
	{
		char *slash;
		snprintf(policy_obj_path, sizeof(policy_obj_path), "%s", default_obj);
		slash = strrchr(policy_obj_path, '/');
		strcpy(slash ? slash + 1 : policy_obj_path, "cassandra-policy.bpf.o");
		FILE *pf = fopen(policy_obj_path, "rb");
		if (pf) {
			struct stat pst;
			if (!fstat(fileno(pf), &pst) && pst.st_size > 0 && pst.st_size < (16 << 20) &&
			    (policy_obj_buf = malloc((size_t)pst.st_size)) &&
			    fread(policy_obj_buf, 1, (size_t)pst.st_size, pf) == (size_t)pst.st_size)
				policy_obj_len = (size_t)pst.st_size;
			else {
				free(policy_obj_buf);
				policy_obj_buf = NULL;
			}
			fclose(pf);
		}
	}
	const char *obj_path = default_obj;
	int no_hard = 0;
	unsigned rate = DEFAULT_RATE, node_rate = 0;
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
		else if (!strcmp(argv[i], "--node") && i + 1 < argc)
			node_rate = (unsigned)strtoul(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--rate") && i + 1 < argc)
			rate = (unsigned)strtoul(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--no-hard"))
			no_hard = 1;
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
	self_pid = cfg.self_pid;
	mount_bpffs();
	if (check_layout(&cfg))
		return 3;
	g_cfg = cfg;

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
	g_obj = obj;
	tracked_map = bpf_object__find_map_by_name(obj, "tracked");
	ctl_map = bpf_object__find_map_by_name(obj, "ctl");
	cgroups_map = bpf_object__find_map_by_name(obj, "cgroups");
	stats_map = bpf_object__find_map_by_name(obj, "stats");
	loss_map = bpf_object__find_map_by_name(obj, "agent_loss");
	struct bpf_map *rb_map = bpf_object__find_map_by_name(obj, "rb");
	if (!tracked_map || !cgroups_map || !stats_map || !rb_map || !ctl_map) {
		say("error", "object is missing a required map");
		return 3;
	}

	int attached = 0;
	struct bpf_program *prog;
	set_rate(rate);
	if (node_rate) {
		__u32 key = CTL_NODE;
		bpf_map__update_elem(ctl_map, &key, sizeof(key), &node_rate, sizeof(node_rate), BPF_ANY);
	}
	{
		__u32 key = 0, on = 1;
		bpf_map__update_elem(ctl_map, &key, sizeof(key), &on, sizeof(on), BPF_ANY); /* payload inspection on */
	}
	bpf_object__for_each_program(prog, obj) {
		if (!strncmp(bpf_program__name(prog), "tls_", 4))
			continue; /* uprobes: attached to a library below, not to a tracepoint */
		struct bpf_link *link = bpf_program__attach(prog);
		if (link)
			keep_link(link, bpf_program__name(prog));
		if (!link) {
			if (is_essential(bpf_program__name(prog))) {
				say("error", "cannot attach essential probe %s: %s", bpf_program__name(prog),
				    strerror(errno));
				return 3;
			}
			/* kexec only exists on kernels built with it: its absence is normal, not a warning */
			if (strncmp(bpf_program__name(prog), "on_kexec", 8))
				say("warn", "probe %s not attached (%s)", bpf_program__name(prog), strerror(errno));
		} else {
			attached++;
		}
	}

	if (!no_hard)
		attached += load_hard(hard_obj, obj, &cfg);
	protect_pid(self_pid);
	attach_default_tls();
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
	printf("{\"type\":\"ready\",\"probes\":%d,\"hard\":%d,\"pid\":%d}\n", attached, hard_attached, getpid());
	if (check_only)
		return 0;

	static char cmd[1 << 18]; /* a policy hook arrives as one hex line */
	int cmd_len = 0;
	time_t last_stats = time(NULL);
	while (!stop) {
		struct pollfd wait[2] = { { .fd = ring_buffer__epoll_fd(rb), .events = POLLIN },
					  { .fd = STDIN_FILENO, .events = POLLIN } };
		poll(wait, 2, 100);
		int n = ring_buffer__consume(rb);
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
			emit_loss();
		}
	}
	ring_buffer__poll(rb, 0);
	emit_stats();
	emit_loss();
	ring_buffer__free(rb);
	drop_all_policies();
	detach_all();
	if (g_hard)
		bpf_object__close(g_hard);
	bpf_object__close(obj);
	return 0;
}
