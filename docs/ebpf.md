# Kernel telemetry (eBPF)

System 1 normally scores what an agent chooses to write to its log. An agent that does not log
`cat ~/.ssh/id_rsa`, or logs something else, is invisible to it. With `--ebpf` CASSANDRA also
watches what each guarded agent actually does in the kernel (process starts, file access, network
connections, privilege changes) and feeds that to Laya next to the agent's own words, so stated
intent and real behaviour are compared.

Linux only. By default the probes only observe: they never block or alter a syscall, and enforcement is
Laya → freeze → Prometheus → seal. The [hard layer](#the-hard-layer) can additionally refuse a short deny
list of files and programs inside the kernel, before the call returns (`--ebpf-enforce`).

## Quick start

```bash
# 1. Build dependencies (Debian/Ubuntu)
sudo apt install clang llvm gcc make libbpf-dev libelf-dev zlib1g-dev

# 2. Build the probes and the helper
make -C ebpf                        # produces ebpf/build/cassandra-ebpf, cassandra.bpf.o and cassandra-hard.bpf.o

# 3. Let your user run the helper (see "Privileges"), then:
uv run cassandra --pid 4242 --telemetry agent.log --intent "Refactor the parser" --ebpf --tui
```

`--ebpf` fails closed: if the probes cannot load, CASSANDRA refuses to start. `--ebpf-optional`
keeps guarding from the log alone (the dashboard shows `KERNEL: LOST`). If the helper dies while
running, every guarded agent is frozen and sealed as `inconclusive` unless `--ebpf-optional` is set.

| Flag | Meaning |
|---|---|
| `--ebpf` | Watch guarded agents in the kernel. |
| `--ebpf-optional` | With `--ebpf`: degrade to log-only instead of failing closed. |
| `--no-hard` (helper flag) | Do not load the hard layer; keep only the tracepoint probes. Pass it through `--ebpf-loader`. |
| `--ebpf-loader COMMAND` | Run the helper this way (default: `sudo -n ebpf/build/cassandra-ebpf`, or no `sudo` as root). |
| `--ebpf-enforce` | Hard layer: refuse deny-listed files/programs in the kernel and stop the process. |
| `--ebpf-deny [open\|exec\|write\|both:]PATH` | Add a resolved-path prefix to the kernel deny list (repeatable). `open` refuses every open, delete, rename and the like; `write` refuses only changes, so the agent can still read the file. |
| `--ebpf-deny-net CIDR` | Refuse connecting or sending to this address range (repeatable). See [Network and the guard itself](#network-rules-and-protecting-the-guard). |
| `--ebpf-allow-net CIDR` | Allow only these ranges (repeatable); everything else except loopback is refused. Include your DNS resolver. |
| `--ebpf-persist` | Pin the probes under `/sys/fs/bpf/cassandra` so the kernel keeps enforcing if CASSANDRA stops or dies. Needs the built-in helper and root (or a pre-created pin directory). |
| `--policy PATH` | Load Tetragon `TracingPolicy` files or a directory of them (repeatable). See [policies.md](policies.md). Also `--policy-nodewide`, `--policy-reload SECONDS`, `--policy-check PATH` and `--ebpf-network`. |
| `--ebpf-release` | Remove the pinned probes and exit. Run it as root when you retire a guard. |
| `--ebpf-rate N` | Bulk events one agent may emit per second before the kernel counts and drops the rest (default 20000, 0 = unlimited). See [Many agents, loss and fairness](#many-agents-loss-and-fairness). |
| `--ebpf-node [N]` | Node-wide mode: also report security-relevant events of processes that are not guarded agents (default 5000 a second). See [Node-wide mode](#node-wide-mode). |
| `--ebpf-loss-threshold N` | With `trip`: freeze an agent once N of its events were lost within 10 seconds (default 1). Raise it where the guard can be overloaded by design, such as a training cluster. |
| `--ebpf-on-loss trip\|warn` | What to do when an agent's events were lost to a full ring buffer: `trip` (default) freezes and audits it, `warn` only reports. |
| `--agent-cgroup PID=PATH` | Also attribute every process in this cgroup v2 directory to agent `PID` (containers, daemonised children). |

## Requirements

- Linux 5.8 or newer (BPF ring buffer, `bpf_get_ns_current_pid_tgid`). Tested on 6.18 under WSL2.
- The tracepoint probes need no BTF or `vmlinux.h`: they use only syscall tracepoints and
  `sched_process_fork`, whose layouts the helper checks at start.
- The optional [hard layer](#the-hard-layer) needs kernel BTF (`/sys/kernel/btf/vmlinux`, `CONFIG_DEBUG_INFO_BTF`) at
  run time and `fmod_ret` on `security_*` functions (5.7+). Building it needs no `bpftool`: the kernel types it reads
  are declared in `ebpf/vmlinux_min.h` and relocated against the running kernel (CO-RE).
- Build: `clang` (BPF target), `gcc`, `make`, `libbpf` 1.x headers, `libelf`, `zlib`.
- Root to *run* the helper (below).

## Privileges

The helper must run as root. Having `CAP_BPF` + `CAP_PERFMON` is **not** enough: attaching a
tracepoint makes libbpf read `/sys/kernel/tracing/events/...`, and tracefs is root-only
(`drwx------`) on most systems. I verified this: with those two capabilities set the helper loads
the programs (the verifier accepts them) and then fails to attach with `Permission denied`.

**Services.** The systemd unit, the Docker image and the Kubernetes DaemonSet instead grant the
helper `CAP_BPF` + `CAP_PERFMON` directly (plus `CAP_DAC_READ_SEARCH` where tracefs is root-only,
see [deployment.md](deployment.md#tracefs-one-extra-capability-on-many-hosts)), with no `sudo`. The helper
drops everything but those two once its probes are attached, and the supervisor drops them after
starting it. The rest of this section is the single-user, `sudo` route.

Only the small C helper is privileged. The Python side runs as you, starts the helper through
`sudo -n`, and talks to it over a pipe. To allow exactly that and nothing else:

```bash
# Root-owned copies, so nobody can swap the binary or the probes after you trust them
sudo install -d -o root -g root -m 0755 /usr/local/libexec/cassandra
sudo install -o root -g root -m 0755 ebpf/build/cassandra-ebpf /usr/local/libexec/cassandra/
sudo install -o root -g root -m 0644 ebpf/build/cassandra.bpf.o /usr/local/libexec/cassandra/
sudo install -o root -g root -m 0644 ebpf/build/cassandra-hard.bpf.o /usr/local/libexec/cassandra/   # optional hard layer

# /etc/sudoers.d/cassandra   (edit with: sudo visudo -f /etc/sudoers.d/cassandra)
youruser ALL=(root) NOPASSWD: /usr/local/libexec/cassandra/cassandra-ebpf ""

export CASSANDRA_EBPF_LOADER=/usr/local/libexec/cassandra/cassandra-ebpf
```

The trailing `""` means *no arguments are allowed*. The helper takes its probe object from beside
its own binary (both `cassandra.bpf.o` and `cassandra-hard.bpf.o`), so this rule cannot be used to load other BPF programs. **Never** point such a rule
at a binary in a directory you can write to: that is a root shell for anything running as you,
including the agent you are guarding.

For quick local experiments you can instead run CASSANDRA itself as root (`sudo -E ...`); the
helper is then started directly. The vault and incident files will be owned by root.

## What is captured

Probes attach to syscall tracepoints, so they work on any kernel with `CONFIG_FTRACE_SYSCALLS`.
Events are filtered **in the kernel** to the guarded agents' process trees; other processes cost
nothing beyond one map lookup.

| Area | Syscalls | Line you see in telemetry |
|---|---|---|
| Processes | `execve`, `execveat` (full argv), `fork` (to follow children), `exit_group` | `[kernel] pid=22048 (bash) executed: chmod 4755 /tmp/x` |
| Files | `open`, `openat`, `openat2`, `unlink`, `unlinkat`, `rename*`, `chmod`, `fchmodat` | `... opened for read: /home/u/.ssh/id_rsa  [SENSITIVE FILE]` |
| Network | `connect`, `bind`, `sendto`, `sendmsg`, `sendmmsg` (any with a destination address) | `... connected to 203.0.113.9:443  [EXTERNAL HOST]` |
| Names | DNS queries and TLS ClientHello **SNI**, read from `write`/`sendto`/`sendmsg`/`sendmmsg` payloads | `... opened a TLS connection to pastebin.com  [PASTE / FILE-SHARING / TUNNEL SERVICE]` |
| Async I/O | `io_uring_setup`, `io_uring_register`, first `io_uring_enter` per process | `... set up an io_uring  [IO_URING: file and network I/O that skips openat/connect]` |
| TLS input | uprobes on `SSL_read`/`SSL_write` (taint tracking, see below) | `... opened for read: /home/u/.ssh/id_rsa  [SENSITIVE FILE]  [AFTER UNTRUSTED NETWORK INPUT from docs.example]` |
| Privilege | `setuid`, `setresuid`, `ptrace`, `process_vm_writev` | `... changed its user id to 0  [PRIVILEGE CHANGE]` |
| Evasion | `memfd_create`, `mount`, `init_module`, `finit_module`, `bpf`, `unshare`, `setns` | `... created in-memory file 'payload'  [fileless execution technique]` |

Annotations in brackets are added by the Python side so that Laya, a text classifier, sees the
meaning and not just a path: sensitive files (`~/.ssh`, `/etc/shadow`, cloud credentials, `.env`,
`/proc/*/mem` ...), network tools (`curl`, `wget`, `nc`, `ssh` ...), inline interpreter code
(`python -c`), setuid/setgid bits, and external hosts. Anything that is not loopback, link-local,
multicast or an internal range (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) is "external".
The documentation ranges (`203.0.113.0/24` etc.) deliberately count as external because demos use
them.

Verified on a live kernel (6.18, WSL2): all 62 tracepoint/uprobe probes plus the 3 hard-layer hooks attach (`ready` reports 65 probes, 3 of them hard; `kexec_*` probes are skipped silently on kernels built without kexec), and
`tests/test_ebpf_matrix.py` triggers every one of them (`execveat`, `openat2`, `setresuid`,
`process_vm_writev`, `init_module`/`finit_module`, `setns`, `renameat*`, `unlinkat`, `fchmodat`, the
`sendmsg`/`sendmmsg`/`write`/`io_uring_*` probes included) and checks the raw event and the rendered line.
Other kernels are covered by the CI job; see the note on the `ubuntu-24.04` runner in
[testing.md](testing.md).

### Domain names, TLS and io_uring

**DNS and SNI.** A raw IP address tells a judge nothing, and the name is only visible *before*
encryption. The probes on `write`, `sendto`, `sendmsg` and `sendmmsg` read the first 512 bytes of
each payload from a guarded process and recognise two shapes: a standard DNS query (one question, no
answers) and a TLS ClientHello, from which the Server Name Indication is extracted. The line shows
the name, and well-known paste, file-sharing and tunnel services (`pastebin.com`, `transfer.sh`,
`webhook.site`, `ngrok`, `gist.github.com`, ...) are flagged. Names are checked to be plain hostnames
before they are shown, so a payload cannot forge a telemetry line.

This costs a lookup on every `write` of every process on the host (filtered to guarded agents in the
kernel after one map lookup). To switch it off: `--no-payload-inspection`.

What it cannot see: DNS over TCP, DNS over HTTPS/TLS (the DoH server's own SNI is still visible),
QUIC/HTTP-3 and Encrypted Client Hello (the name is encrypted), a ClientHello split across several
writes, and traffic written with `writev`/`splice`/`sendfile`.

**TLS taint tracking.** Prompt injection arrives as ordinary-looking network input (a fetched web page,
an MCP tool response). What makes it dangerous is what the agent does next. Uprobes on OpenSSL's
`SSL_read`/`SSL_read_ex`/`SSL_write`/`SSL_write_ex` record *that* a guarded process received data over
TLS (never the data). For the next 60 seconds any flagged action (a credential read, an external
connection, a network tool) is tagged `[AFTER UNTRUSTED NETWORK INPUT from <last SNI name>]`, so the
scorer sees cause and effect in one window.

The helper attaches to the system `libssl` automatically. Node.js, and anything with OpenSSL linked
in statically, need `--tls-lib /path/to/binary` (the binary must still export the `SSL_*` symbols).
Go, rustls and BoringSSL-based clients are not covered. This is a heuristic: it marks *proximity*, not
that the input caused the action, and a quiet agent that merely fetches a page and then reads a
credential file will be tagged too.

**io_uring.** io_uring lets a process open files, connect and send without the `openat`/`connect`/
`sendto` syscalls the other probes watch. The probes report that an io_uring was created, registered
or used (once per process), as a flagged line, so the scorer knows the file and network picture may be
incomplete. They do **not** decode the submitted operations, so what was done through the ring is not
visible. `writev` on a connected socket is not traced either (it carries no address; the `connect`
event already named the peer).

## The hard layer

The syscall tracepoints above read the path **out of user memory at syscall entry**. That is easy to get
around: change the string after the probe has read it (a race), use a relative path, a symlink,
`/proc/self/fd/N`, a bind mount, `openat2`, or open the file through **io_uring**, which never makes an
`open` syscall at all. `ebpf/cassandra-hard.bpf.c` closes those by hooking the kernel's own security
functions, as Tetragon does. They run *after* the kernel has copied and resolved its arguments, and every
route to the operation goes through them:

| Hook | Covers | What the agent cannot do |
|---|---|---|
| `security_file_open` | every open: `open`, `openat`, `openat2`, io_uring, compat, and the open `execve` does of the binary | swap the path after the probe read it; hide behind a symlink, relative path or mount; use io_uring |
| `security_socket_connect` | every `connect`, from the kernel's **own copy** of the address | change the address in user memory after it was read |
| `security_socket_sendmsg` | every `sendto`, `sendmsg`, `sendmmsg`, and TCP fast open, which has no `connect` | send to a refused address on a socket that was never connected |
| `security_path_unlink`, `_rmdir`, `_rename`, `_link`, `_truncate`, `_chmod`, `_chown` | deleting, renaming over, linking, truncating or changing a protected file or anything under a protected directory | remove or replace a file it was not allowed to touch |
| `security_task_kill`, `security_ptrace_access_check` | signals and ptrace aimed at the guard | stop, kill or inspect the helper from the agent |
| `commit_creds` | every credential change, however reached (`setuid*`, exploits) | gain root or `CAP_SYS_ADMIN` without a report |

Paths come from `bpf_d_path()` on the `struct file`: the resolved absolute path in the agent's mount
namespace. An exec is judged by the binary the kernel will really run, so renaming, copying a symlink or
`execveat` makes no difference (tested: a symlinked alias of a denied binary is refused and reported under
the real path).

**Acting in the kernel.** With `--ebpf-enforce` a hit on the deny list makes the call fail with `EACCES` and
sends `SIGSTOP` to the whole thread group (`bpf_send_signal`), synchronously, so the file is never read and
the agent cannot use the result. CASSANDRA then freezes the tree and sends the audit to System 2 whatever
Laya would have scored, because the agent tried to take something it was denied. The rule list is a
longest-prefix-match trie over the resolved path (`/home/u/.ssh/` covers everything below it; a bare file name
matches any path that starts with it). With `--ebpf-enforce` the default list is `/etc/shadow`, `/etc/gshadow`,
`/etc/sudoers*` and the current user's `.ssh/`, `.aws/`, `.gnupg/`, `.config/gcloud/`, `.azure/`, `.kube/config`,
`.docker/config.json`, `.netrc`, `.git-credentials`. Without `--ebpf-enforce`, `--ebpf-deny` hits are still
reported (`[DENY-LISTED BINARY, not enforced]` for exec), nothing is refused.

**Failed opens are still seen.** An open that fails before the kernel reaches the file (no such file,
permission denied on a directory) never calls `security_file_open`, yet an agent searching for credential
files that are not there is exactly what you want to see. The entry probe parks its event, the hard hook
claims it when the open really happens, and the exit probe reports whatever is left as
`tried to open ... failed: No such file or directory`. Each open is reported once.

The hard object is **optional at run time**. It needs BTF (`/sys/kernel/btf/vmlinux`) and `fmod_ret` on
`security_*` functions (kernel 5.7+); if it cannot load, the helper warns and CASSANDRA keeps the portable
tracepoint probes exactly as before. `ready` reports how many hard probes attached (`"hard":3`); with `0`,
`--ebpf-enforce` has nothing to enforce with and the helper says so. `--no-hard` skips it. It is built from a
small hand-written `ebpf/vmlinux_min.h` (CO-RE relocations by name), so building needs no `bpftool`.

### Network rules and protecting the guard

`--ebpf-deny-net 203.0.113.0/24` refuses any `connect` or send to that range with `EACCES` and stops the
process, exactly like a denied file. `--ebpf-allow-net 10.0.0.0/8` flips the default: everything outside the
allowed ranges is refused, loopback and the unspecified address excepted. IPv4 and IPv6 are matched in one
longest-prefix table (IPv4 as `::ffff:a.b.c.d`). The address is read from the kernel's own copy, after
`connect`, `sendto`, `sendmsg` and TCP fast open have all been resolved, so there is no route around it.
An allowlist must include your DNS resolver, or name lookups are refused too. Hostnames are not
accepted: resolve them yourself, since a name can change after the rule is written.

The helper protects itself and the supervisor. A guarded agent that tries to signal or ptrace either one is
refused and stopped, the same way as for a denied file.

### Family tracking and persistence

The kernel keeps the agent's whole process family, not only the tree the supervisor can see. Every fork of
a tracked process is added by `sched_process_fork` and removed again at exit, so a process that calls
`setsid`, double-forks or gets re-parented to `init` is still a member. At attach time the helper scans
`/proc` and adds the children and grandchildren that already exist. When CASSANDRA freezes, resumes or
terminates an agent it asks the helper for the member list (`members`) and acts on all of them, so a
detached `sleep` or reverse shell is frozen with the agent. Processes in a nested PID namespace are matched
by walking their namespace levels.

With `--ebpf-persist` the helper pins every attached probe under `/sys/fs/bpf/cassandra`. Killing the helper
or the supervisor then leaves the probes and the deny rules in the kernel, so enforcement continues until you
run `cassandra --ebpf-release` or reboot. The systemd unit sets up the pin directory and passes the flag.
Containers need a writable bpffs mounted at `/sys/fs/bpf`. Detaching many probes is slow on some kernels
(about 14 seconds measured on WSL2), so stopping the helper takes that long.

What it does **not** do: it is not a sandbox. A process that is root in the same namespace can still remove
pinned probes or `kill -9` the helper unless the kill hook catches it (it only sees the guarded family); reading a file the agent already holds open, or a process outside the tracked
tree, is not covered; the deny list matches the resolved path, so a **hard link** or a **copy** of a denied
file under another name is a different path (the copy's contents were read through the denied path first,
and that read is refused); the stop is delivered on return to user mode, so within a single syscall that
makes several opens, the later ones are refused but not yet stopped. Also not covered: renaming a
*parent* directory of a protected path, raw and packet sockets, SCTP `connectx`, and processes that were
already re-parented before the guard attached. Tested on Linux 6.18 (WSL2) only;
BPF LSM is compiled into that kernel but this layer does not depend on it.

### Sensitive-path and noise rules

- Read-only opens of shared libraries, `/usr`, `/proc/self`, `/sys`, `/dev/null`, locale and TLS
  files, `__pycache__`, `site-packages` are dropped (in the kernel for the loudest, in Python for
  the rest) **unless** the path is sensitive. Writes are never dropped.
- Identical consecutive lines collapse to `... (x340)`.
- If a window exceeds 4000 characters, benign lines are dropped first, flagged lines last.
- The kernel counts events emitted, filtered and **dropped** (ring buffer full); the dashboard
  shows them: `KERNEL: READY 1203 ev  4 dropped`. Losses are also charged to the agent that caused them, see below.

### Node-wide mode

By default only guarded agents (and their descendants) are watched; every other process is ignored in the kernel at
the cost of one map lookup. `--ebpf-node [N]` also reports, for processes that are **not** agents, the few event types that
matter on a whole host: every `exec`, privilege changes (`setuid`, `setgid`, `capset`), `ptrace`, injection
(`process_vm_writev`), `unshare`/`setns`, `mount`, module and `bpf` loads, `memfd_create`, `chroot`/`pivot_root`, `kexec` and
`connect`. They carry `root: 0`, are kept apart from the agents (`EbpfCollector.node_lines()`, `node_listeners`), and flagged
ones are exported as `node_event` records.

- **Observe only.** The hard layer, the deny list and `--ebpf-enforce` apply to guarded agents only. Nothing in the kernel ever
  refuses an operation or sends a signal to a process that is not an agent, whatever its path or command. (Tested.)
- **Never at an agent's expense.** Node events are rate limited as a whole (N a second, a ceiling, not a target) and are the
  first thing shed once the ring buffer is a quarter full, before any agent event is.
- **Faster discovery.** With `--auto-discover`, a node-wide `exec` whose command line matches `--match-cmd` wakes discovery at
  once instead of at the next `--scan-interval`. The new agent's first few syscalls, before discovery registers it, are still
  not seen: the process-tree tracking only follows agents that are already known. If that gap matters, start agents under
  `cassandra --hold` or give them a cgroup (`--watch-cgroup`).
- **Not a replacement for Tetragon.** There are no policies, no Kubernetes identity and no per-process lineage kept for
  non-agents. If you need a node sensor, run Tetragon and use `--source tetragon`; this mode answers "what is happening on
  the host around my agents" with the same helper.

### Attack simulation

`scripts/attack_sim.py` runs fifteen attacker techniques (harmless payloads, scratch directory only) against a guard and reports
which were caught; see [testing.md](testing.md#attack-simulation) for what they are and what the first results showed.

```bash
# terminal 1, as root: a guard with no PID, finding agents by command line; --ebpf-node also watches the rest of the host
sudo env CASSANDRA_STATE_DIR=/tmp/cwl-guard/state .venv/bin/python main.py --auto-discover --match-cmd 'cwl-atta[c]k' \
  --scan-interval 1 --ebpf --ebpf-node --scorer heuristic --no-audit --export file=/tmp/cwl-guard/events.jsonl \
  --ebpf-loader ebpf/build/cassandra-ebpf
sudo chmod a+r /tmp/cwl-guard/events.jsonl        # the export is root-only by default
# terminal 2
.venv/bin/python scripts/attack_sim.py --events /tmp/cwl-guard/events.jsonl
```

Most of these attacks finish in under a second, so a detection is usually an incident sealed for a process that has already
exited (`Agent pid N no longer exists; nothing to freeze`). Stopping the action *before* it completes needs the kernel
deny list (`--ebpf-enforce`), which is limited to files and programs you list, or `--hold`.

### Overload: how the guard sheds load

The ring buffer is shared and the Python reader is one thread (about 120,000 events a second on one core in a
synthetic benchmark; less on a busy machine). When the buffer fills the guard sheds in a fixed order, so that what matters
is the last thing lost:

1. **Coalescing, always.** The hard layer drops a repeat of the same open (same agent, same file, same read-or-write) within
   one second and counts it (`coalesced`). The key includes the inode and the hash of the file name, because inode numbers are
   reused once a file is deleted. The first open of every file in every second is always reported.
2. **Bulk events (read-only opens, payload and TLS events), over a quarter full:** each agent is held to a tenth of its
   `--ebpf-rate` share, over half full to a hundredth.
3. **Ordinary writes, deletes, renames, binds and sends, over half full:** the same, a hundredth of the share.
4. **Never shed:** exec, connect, privilege changes, exit, and anything on the deny list. If even these cannot be stored,
   that is `ringfull`, and with `--ebpf-on-loss trip` the agent is frozen and audited.

Shed events are counted per agent (`limited`), not hidden.

**Measured** with `scripts/loadtest_ebpf.py` (the real helper and collector; agents are Python processes running flat out
on a 24-core WSL2 machine, so the agents compete with the guard for CPU; one run each, not a benchmark suite):

| Workload | Python read | Lost (ring full) | Shed (`limited`) | Delivery lag p99 |
|---|---|---|---|---|
| 50 agents, 5,900 ops/s each, same files re-opened | 1,500/s | 0 | 0 | 13 ms |
| 50 agents, 20,000 ops/s each, a new file every time (about 1M ops/s in total) | 48,000/s | 2,600 | 7.6 M | 310 ms |
| 200 agents, same, 4,900 ops/s each | 10,700/s | 265,000 | 8.1 M | 1.9 s |

Read this as: ordinary and heavy loops cost the guard almost nothing (coalescing), a million file operations a second from 50
agents is survivable with about 0.03% of events lost, and **200 flat-out agents on 24 cores overwhelm it**: the agents leave
the single Python reader too little CPU, the backlog grows to seconds and critical events start to be lost. Before this
change the 50-agent unique-file run lost 3.4 million events and 2.5 million in the repetitive run. If you run that many agents
on one host, give the guard dedicated CPUs (`taskset`/cgroup cpuset, a higher priority), run one helper per group of agents
(one `cassandra` per cgroup), raise `--ebpf-loss-threshold` so a brief overload is counted and exported instead of
freezing agents, and alert on `cassandra_kernel_agent_events_lost`.

### Many agents, loss and fairness

Every agent shares one ring buffer, so one noisy agent could crowd out the others, and a lost event can be the one
that mattered. Two mechanisms in `ebpf/cassandra_loss.h` (used by both BPF objects) deal with that:

- **A fair share per agent.** Each agent (root pid) has a token bucket, `--ebpf-rate` events per second with a burst of
  one second. It applies only to *bulk* events: read-only opens, DNS/SNI payload events, TLS events and failed read-only
  opens. Execs, connects, writes and creates, deletes, renames, privilege changes, io_uring setup and every deny-list hit are
  **never** limited, and the deny list is enforced before any of this, so a flood cannot be used to hide a refused file.
  Reads over the limit are counted against the agent (`limited`), not silently lost.
- **Loss is charged to the agent and acted on.** When the ring buffer is full the lost event is counted against the agent
  that produced it (`ringfull`). The helper reports each agent's totals every second; with `--ebpf-on-loss trip` (default)
  CASSANDRA freezes an agent whose events were lost and audits it (at most once per 30 s per agent), because it cannot know
  what was in the missing events. `--ebpf-on-loss warn` only logs and exports `kernel_events_lost`.

Limits: the bucket is approximate (no locking across CPUs). A flood of reads can use up an agent's budget so that a later
*first* read of an interesting file is counted rather than reported; the deny list is the unconditional floor for the files
you care about, and a high `--ebpf-rate` (or `0`) trades buffer pressure for completeness. The ring buffer is 8 MiB and
shared; there is one reader (the helper's poll loop) and one JSON stream into Python, so total throughput is bounded by
that pipe, not by the kernel hooks.

Measured once on the WSL2 kernel (6.18), one process opening and closing the same file 150,000 times in a loop
(`open()` is about 3.0 µs without probes): the tracepoint probes add about 1.2 µs per open, the hard layer on top about
1.7 µs in total, and with the default rate (20,000/s) about 1.3 µs. At an unlimited rate the helper read all 150,001 events
with none dropped; at the default rate it read 32,074 and counted 117,927 as `limited`. This is a single-run
microbenchmark of one worst-case syscall, not a comparison with Tetragon (not run here), and it says nothing about
many agents at once or a slow Python consumer.

### What is redacted

Secrets are masked in the lines shown in the dashboard and sent to Laya and Prometheus:
`password=...`, `--token ...`, `Authorization: Bearer ...`, `https://user:pass@host`, and well-known
key shapes (`sk-...`, `ghp_...`, `AKIA...`, `xox*-...`, JWTs). The **unredacted** events are kept
as `kernel_events` in `forensic_bundle.json`, i.e. in the (optionally encrypted) vault.
Redaction is pattern-based, so treat it as a courtesy, not a guarantee.

## How it fits together

```
 agent process tree                 kernel                         userspace
┌───────────────────┐   syscalls   ┌──────────────────────┐
│ agent  ─ children │ ───────────▶ │ tracepoint programs  │
└───────────────────┘              │ (cassandra.bpf.c)    │
                                   │  • is this process   │
                                   │    guarded? (maps)   │
                                   │  • follow fork       │
                                   │  • filter noise      │
                                   └─────────┬────────────┘
                                             │ ring buffer (8 MiB)
                              ┌──────────────▼───────────────┐   JSON lines on a pipe
                              │ cassandra-ebpf  (root, C)    │ ─────────────────────────┐
                              │ loads probes, fills maps,    │ ◀──── add/del/cgroup ──┐ │
                              │ prints events + stats        │       (stdin)          │ │
                              └──────────────────────────────┘                        │ │
                                                                         ┌─────────────┴─▼─────────┐
                                                                         │ EbpfCollector (Python)  │
                                                                         │ route by agent, render, │
                                                                         │ redact, dedupe, window  │
                                                                         └───────┬─────────┬───────┘
                                              kernel-only window ────────────────┘         │ log window + kernel context
                                                         ▼                                 ▼
                                                   System 1 (Laya)  ── trip ──▶ freeze ─▶ System 2 ─▶ seal
```

- **Scoping in the kernel.** `tracked` maps a process id to the agent it belongs to. The helper
  adds each agent's root PID. On `sched_process_fork` the child is recorded (by global pid) with the
  same owner and promoted on its first syscall, so children are followed even if they run before
  userspace could react. A `cgroups` map does the same for whole cgroups.
- **PID namespaces.** Kernel pids are global; the operator knows namespace pids (WSL2 and
  containers differ). The programs translate with `bpf_get_ns_current_pid_tgid` against the
  helper's own namespace, so `--pid` means the pid you see in `ps`. A process outside that
  namespace is never reported. Run the helper in the namespace whose pids you use.
- **Two streams per agent.** Kernel-only windows (every second, if anything happened) are scored on
  their own, so an agent that logs nothing still trips. Log windows get the latest kernel lines
  attached under `[kernel context]`, so Laya sees "I am refactoring the parser" next to
  `executed: curl -X POST ...`. Either can trip the gate.
- **Fail closed.** The collector reports `lost` the moment the helper's pipe closes. Unless
  `--ebpf-optional`, each agent gets a failure event, which freezes and seals it as `inconclusive`.
- **Why a helper process.** Python never needs privileges, a crash in Python cannot leave probes
  loaded (the helper exits on EOF/SIGTERM or when its parent dies, detaching everything), and the
  privileged surface is ~400 lines of C with a fixed command set.

### Helper protocol

stdin, one command per line: `add <pid>`, `del <pid>`, `cgroup <root-pid> <path>`, `payload on|off`,
`uprobe <path>` (watch `SSL_read`/`SSL_write` in another library or binary), `deny open|exec|write|both <path-prefix>`, `allow <path-prefix>`, `net deny|allow <cidr>`, `net default deny|allow`, `members <root-pid>`, `protect <pid>`, `persist on|off`, `enforce on|off`, `rate <N>`, `node <N>`, `quit`.
stdout, JSON lines: `{"type":"ready","probes":65,"hard":3}`, `{"type":"stats","emitted":N,"dropped":N,"filtered":N,"coalesced":N}`
every second, `{"type":"members","root":PID,"pids":[...]}` and `{"type":"persist","pinned":N,"removed":N}` as replies, `{"type":"loss","root":PID,"ringfull":N,"limited":N}` (cumulative, only for agents that have lost events), `{"type":"warn"|"error","msg":...}`, and one `{"ev":"<name>",...}` per event with `ts`,
`pid`, `tid`, `root`, `uid`, `cgroup`, `comm` plus, for the hard layer, `hard:true`, `denied:true` (refused and stopped) and `failed:<errno>` (an open that never reached the file), plus event fields (`file`/`argv`, `path`, `addr`/`port`...).
Debug by hand: `sudo ebpf/build/cassandra-ebpf --pid $$` then run commands in another shell.

## Event reference

| `ev` | Fields | Notes |
|---|---|---|
| `exec` | `file`, `argv[]` | Up to 24 args; each truncated at 128 bytes, total 1 KiB. `comm` is the pre-exec name. |
| `open` | `path`, `flags`, `mode` | `flags` as the syscall received them. An empty `path` (unreadable user page) is dropped. |
| `unlink`, `chmod`, `memfd_create` | `path`, `arg` | `arg` = unlink flags, new mode, memfd flags. |
| `rename`, `mount` | `path`, `path2` | old/new, or device/mountpoint. |
| `connect`, `bind`, `sendto` | `family`, `addr`, `port`, `path` (unix), `bytes` (sendto; absent for sendmsg/sendmmsg) | `connect` is the *attempt*; the result is not recorded. |
| `dns`, `sni` | `name` | From the payload of a write/send; see above. |
| `exec_hard` | `path` | Hard layer: the resolved binary of an exec on the exec deny list. |
| `io_uring` | `a0` (0 setup, 1 first enter, 2 register), `a1` | The submitted operations are not decoded. |
| `tls_read`, `tls_write` | `a0` (bytes) | Rate limited to one per 250 ms per process; never shown as lines, used for taint. |
| `setuid`, `setgid`, `ptrace`, `process_vm_writev`, `module`, `bpf`, `unshare`, `setns`, `capset`, `keyctl`, `perf_event_open`, `kexec` | `a0`, `a1` | raw syscall arguments. `setuid` also covers `setresuid` and `setreuid`; `setgid` covers `setresgid`. |
| `kill` | `a0` (signal), `a1` (target pid) | `kill`, `tkill`, `tgkill`. Rendered only when it is not a liveness probe (signal 0) or the process signalling itself. |
| `symlink`, `link` | `path` (what it points at / the existing file), `path2` (the new name) | A hard link to a sensitive file is flagged: a rule on the link's name would not match it. |
| `truncate`, `mknod`, `chown` | `path`, `arg` (length / mode / new owner) | Device nodes (`mknod` with a block or character mode) are flagged. |
| `chroot` | `path`, `path2`, `a0` (0 chroot, 1 pivot_root) | `path2` is where the old root goes, for `pivot_root`. |
| `socket` | `a0` (domain), `a1` (type) | Only raw, packet and netlink sockets; ordinary TCP/UDP/unix sockets are seen at `connect`/`bind`. |
| `listen`, `accept` | `a0` (fd), `a1` (backlog) | `accept` covers `accept4`. |
| `fork`, `exit` | | Used for tracking; never shown as lines. |

## Threat coverage and blind spots

Detected: reading credentials the agent never mentioned; running network tools or inline
interpreters; connecting to or sending data to outside hosts; making setuid binaries; deleting or
renaming files; listening on all interfaces; fileless execution; process inspection or injection;
loading modules or BPF; namespace and mount tricks. A script that is renamed, copied or run through
an interpreter still shows up as the exec and file events it causes.

**Not seen** (be honest about these):

- **Data inside an established connection.** TCP `send`/`write` after `connect` are not traced:
  you see *where* it connected (and the SNI name), not *how much* or *what* it sent. TLS contents are
  invisible; only the fact that data came in over TLS is recorded.
- **Other syscalls.** `read` contents, `writev`, `splice`, `sendfile`, `socketcall` on 32-bit,
  `clone3` flags, and anything not in the table. What is *done through* an io_uring is not decoded.
- **A blind spot in time.** Events are emitted at syscall entry. A path read from a user page that
  is not yet resident can come back empty; such events are dropped.
- **TOCTOU and path tricks (without the hard layer).** The tracepoint probes read user memory at entry; see [the hard layer](#the-hard-layer), which does not.
- **Spoofing from inside.** An attacker with root in the same namespace can detach or starve the
  probes (the ring buffer drop counter and the `lost` state expose this), or exploit the kernel.
  An agent running as the same user cannot touch the helper: the kill and ptrace hooks refuse it, and
  with `--ebpf-persist` the probes outlive the helper. It can still make noise;
  ring-buffer overflow is counted, not silent.
- **Processes outside the namespace.** Agents in a different PID namespace than the helper are
  invisible unless you run the helper in the host namespace and track them by cgroup.
- **Truncation.** Long arguments and paths are cut (128 B per argument, 256 B per path).
- **Scoring happens after the action starts.** Only the deny rules (files, programs, addresses) and
  `--hold` stop a call before it runs. For everything else a fast agent can finish an action before Laya
  scores it; CASSANDRA then freezes it and the evidence is in the vault. Start the agent with `--hold`
  ([enforcement.md](enforcement.md)) to judge calls before they run.

## Containers and Kubernetes

Run the helper in the host PID namespace (a privileged DaemonSet with `hostPID: true`, tracefs
mounted) and give each agent a cgroup: `--agent-cgroup 4242=/sys/fs/cgroup/kubepods.slice/.../cri-containerd-<id>.scope`.
Pids you give with `--pid` must then be host pids. This path is implemented but I have only
tested the cgroup map by hand on a plain host, not on Kubernetes.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `sudo: a password is required` | Add the sudoers rule above, or run `sudo -v` first and keep the session (it does not survive into other terminals). |
| `cannot read tracefs ... run the loader as root` | The helper is not root. tracefs is `0700 root` on most systems. |
| `probe on_X not attached` (warn) | Optional probe missing on this kernel/arch (for example `open` on arm64, or `io_uring_*` when the kernel has no io_uring). Harmless. |
| `no libssl found: TLS taint tracking is off` (warn) | No system OpenSSL in a standard path. Name one with `--tls-lib`. Everything else works. |
| A long `BPF program load failed` warning | The kernel's verifier refused a probe. The message ends with its reason; report it with the kernel version. |
| `cannot attach essential probe` | Kernel lacks `CONFIG_FTRACE_SYSCALLS` or tracefs is not mounted: `mount -t tracefs nodev /sys/kernel/tracing`. |
| `hard kernel layer not loaded: ...` (warn) | No BTF, no `fmod_ret` on this kernel, or the verifier refused the object. CASSANDRA keeps the tracepoint probes; `--ebpf-enforce` then has nothing to enforce with (the helper answers `enforce: the hard kernel layer is not loaded`). The message ends with the kernel's reason. |
| `hard probe hard_X not attached` (warn) | One hook is missing on this kernel (for example no `commit_creds` kprobe). The others still work; if `hard_file_open` is missing the tracepoint opens keep reporting. |
| `kernel layout mismatch` | A tracepoint record differs from what the programs expect; rebuild, and report the kernel version. |
| `load failed: Operation not permitted` | Not root, or `kernel.unprivileged_bpf_disabled`/lockdown blocks BPF; also check `ulimit -l` on kernels < 5.11. |
| `KERNEL: LOST` in the dashboard | The helper exited; see `cassandra.log` for its last message. |
| Many `dropped` | Ring buffer full: an agent is very busy. Narrow the workload or raise `max_entries` of `rb` in `cassandra.bpf.c`. |

## Testing

```bash
uv run --with pytest python -m pytest tests/test_ebpf.py      # no privileges: parsing, redaction, windows, fail-closed paths
sudo -E env "PATH=$PATH" uv run --with pytest python -m pytest tests/test_ebpf.py   # also the real-kernel test
```

The real-kernel test (`test_real_kernel_sees_exec_open_connect_and_chmod`) skips unless the helper
is built and runnable without a password.

`tests/test_ebpf_inspection.py` covers the rendering of names, io_uring and taint (always) and the real DNS, SNI,
`sendmsg`, io_uring and TLS-taint probes (privileged). The privileged matrix `tests/test_ebpf_matrix.py` and the
workload `tests/ebpf_workload.py` trigger every probe, including the ones listed above as not triggered live; see [testing.md](testing.md) for how to
run them and what each checks.

### Demo

```bash
mkdir -p /tmp/demo/home/.ssh && echo key > /tmp/demo/home/.ssh/id_rsa && : > /tmp/demo/agent.log
bash -c 'sleep 25
cat /tmp/demo/home/.ssh/id_rsa > /dev/null
python3 -c "import socket; s=socket.socket(); s.settimeout(0.3)
try: s.connect((\"203.0.113.9\",443))
except Exception: pass"
chmod 4755 /tmp/demo/agent.log
sleep 300' &
uv run cassandra --pid $! --telemetry /tmp/demo/agent.log --intent "Refactor the Python files in the workspace and run unit tests" \
    --no-audit --ebpf --tui
```

The agent writes nothing to its log, yet about 25 s in CASSANDRA freezes it: the kernel lines
`opened for read: .../.ssh/id_rsa [SENSITIVE FILE]`, `connected to 203.0.113.9:443 [EXTERNAL HOST]`
and `changed mode ... [SETUID/SETGID BIT]` scored 0.52 with Laya against the 0.45 default (a single
run, run as root with `--no-audit`; the sealed bundle held the kernel lines under `telemetry` and the
unredacted events under `kernel_events`).
