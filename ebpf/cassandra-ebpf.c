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

#include "cassandra_event.h"

static volatile sig_atomic_t stop;
static struct bpf_map *tracked_map, *cgroups_map, *stats_map, *ctl_map, *loss_map;

/* Bulk events per second one agent may emit before the rest are counted and dropped (0: unlimited). */
#define DEFAULT_RATE 20000u
static struct bpf_object *g_obj, *g_hard;
static struct bpf_map *deny_map; /* deny_paths of the hard object; NULL when it is not loaded */
static int hard_attached;
static struct bpf_map *fs_map, *net_map, *protected_map;
static unsigned self_pid;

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
	};
	return t < sizeof(names) / sizeof(names[0]) && names[t] ? names[t] : "unknown";
}

static void print_hdr(const struct cass_hdr *h)
{
	printf("{\"ev\":\"%s\",\"ts\":%llu,\"pid\":%u,\"tid\":%u,\"root\":%u,\"uid\":%u,\"cgroup\":%llu,\"comm\":",
	       ev_name(h->type), (unsigned long long)h->ts_ns, h->pid, h->tid, h->root, h->uid,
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
	}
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

	char cmd[512];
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
	detach_all();
	if (g_hard)
		bpf_object__close(g_hard);
	bpf_object__close(obj);
	return 0;
}
