# Enforcement: syscall hold and workspace rollback

Two features that act *before* damage is done and *after* it:

- **`--hold`** parks a risky syscall inside the kernel until System 1 has scored it, so the action
  never runs if it is flagged.
- **`--snapshot-workspace` and `--rollback`** keep a clean checkpoint of the agent's workspace so a
  confirmed breach can be undone with one command.

Everything else in CASSANDRA is detection: the kernel probes report an action as it starts and
`SIGSTOP` lands a few milliseconds later, which is long enough for a fast `curl` or `rm -rf` to finish.
These two close that gap from both sides.

A third, narrower mechanism lives in the eBPF hard layer: **`--ebpf-enforce`** refuses a short deny list
(credential files, chosen binaries) *in the kernel*, with `EACCES` and a `SIGSTOP`, for any process CASSANDRA
guards, however it was started. See [the comparison below](#hold-versus-the-ebpf-deny-list).

## Syscall hold (`--hold`)

```bash
cassandra --hold --workspace ./sandbox --intent "refactor the parser" --ebpf -- python agent.py
```

CASSANDRA starts the agent itself (the command after `--`) under a seccomp filter. For `execve`,
`execveat` and `connect` (and, with `--hold-syscalls execve,execveat,connect,open`, every `open`)
the filter's verdict is "ask the supervisor" (`SECCOMP_RET_USER_NOTIF`): the kernel parks the calling
thread and CASSANDRA answers.

For each parked call CASSANDRA reads the arguments out of the agent's memory and decides:

| Call | Held for a decision when | Otherwise |
|---|---|---|
| `execve` / `execveat` | a shell, a network tool (`curl`, `wget`, `nc`, `ssh`...), an interpreter with `-c`/`-e`, or a binary under `/tmp`, `/dev/shm`, `/var/tmp` | allowed at once |
| `connect` | the address is external (not loopback, link-local or an internal range) | allowed at once |
| `open*` (opt-in) | the path is a credential file (`~/.ssh`, `~/.aws`, `.env`, `/etc/shadow`...) | allowed at once |

A held call is turned into the same readable line the dashboard shows, with the recent kernel
context before it, and scored by System 1. If it is flagged the call returns `EPERM` (it never ran),
the agent is tripped like any other (freeze, System 2, sealed incident) and an `syscall_blocked`
event is exported. The tripwire reason in the vault says the call was refused before it ran.

| Flag | Meaning |
|---|---|
| `--hold` | Start the agent under the filter. Everything after `--` is its command line. |
| `--hold-syscalls LIST` | `execve,execveat,connect` by default; add `open` for credential opens (every open then costs a round trip). |
| `--hold-timeout-ms MS` | Longest a parked call waits for System 1 (default 250). **A scorer that is too slow means the call is refused** (fail closed). |
| `--hold-allow-on-timeout` | The opposite: let it through when scoring times out. |

### Properties and limits

- **Fail closed.** If CASSANDRA dies or is stopped, the kernel fails every parked call with `ENOSYS`.
  The agent cannot exec or connect without a supervisor, so CASSANDRA owns the agent's lifetime: when
  it exits it ends an agent that is still running (a frozen agent is left alone as evidence).
- **The filter is inherited** by every child and cannot be removed (`no_new_privs` is set), so
  grandchildren are covered.
- **Denying is safe; allowing is best effort.** Allowing uses `SECCOMP_USER_NOTIF_FLAG_CONTINUE`,
  which makes the kernel read the arguments again. A multi-threaded agent could change them between
  our check and that second read (a time-of-check/time-of-use race). This is how the kernel mechanism
  works, not something CASSANDRA can fix; it means the hold stops a flagged action reliably but
  cannot stop an agent that deliberately races its own memory. Pair it with the kernel probes, which
  still record what the call really did.
- **Only the agent CASSANDRA starts.** Seccomp filters can only be installed on one's own process
  tree, so `--hold` cannot attach to an agent that is already running (`--pid`).
- **Cost.** `execve` and `connect` are rare and cheap. Holding `open` adds a context switch to every
  open the agent makes; use it only for high-assurance runs.
- **x86-64 and arm64 only.** 32-bit and x32 syscalls would bypass the filter, so they kill the process.
- **One listener per process tree.** The kernel allows a single seccomp user-notification listener
  per chain of filters. Runtimes that already use it (WSL2 does, as do some container runtimes)
  make `--hold` fail at start with a clear message; it never silently runs unprotected.
- **Linux 5.5+** (user notification and `CONTINUE`).

Because the hold needs a real kernel with a free listener, `tests/test_hold.py` has two halves: tests
of the filter program, the argument decoding and the decision logic (always run), and tests that park
real syscalls (skipped where the kernel refuses a listener).

## Workspace snapshots and rollback

```bash
cassandra --pid 4242 --telemetry agent.log --workspace ./sandbox --snapshot-workspace auto
# ... a breach is confirmed and incident-20261219T101500123456Z is sealed ...
cassandra --rollback incident-20261219T101500123456Z --dry-run   # what would change
cassandra --rollback incident-20261219T101500123456Z             # do it
```

CASSANDRA takes a checkpoint of the workspace when it starts and refreshes it in the background while
windows score clean (at most once per `--snapshot-interval`, 60 s by default). The moment an agent
trips, the latest checkpoint is **held**, so the rogue action cannot be baked into the state the
incident will roll back to. A false alarm releases the hold; a confirmed breach records which
checkpoint belongs to the incident.

`--rollback` makes the workspace identical to that checkpoint **in place** (the directory keeps its
identity, so an agent whose current directory is inside it stays valid): files the agent changed are
restored, deleted ones come back, and files it created are removed. The post-breach state is not lost:
the vault's mirror of the workspace was taken at seal time and is untouched. `--rollback` needs no license
(evidence and recovery must stay reachable) and the agent should be stopped first (normally it is: frozen
or killed).

| Backend (`--snapshot-workspace`) | How | When |
|---|---|---|
| `copy` | Copy, sharing blocks (reflink) where the filesystem supports it | Anywhere. Cost grows with workspace size; workspaces over `CASSANDRA_MAX_MIRROR_BYTES` (1 GiB) are not snapshotted. |
| `btrfs` | `btrfs subvolume snapshot -r`, restore via reflinks | The workspace is a btrfs subvolume. Instant. |
| `overlay` | OverlayFS mounted over the workspace; the agent's writes go to an upper layer, and rollback discards it | Needs root, and the agent must start **after** the mount. CASSANDRA refuses to mount over a workspace a guarded process already has open, because that process would keep seeing the files underneath and bypass the overlay. The discarded layer is kept in the vault as evidence of exactly what the agent changed. |
| `auto` | `btrfs` if the workspace is a subvolume, else `copy` | Default choice. Overlay is never picked automatically. |

Limits, stated plainly:

- A checkpoint is as clean as System 1 judged it. An attack that scores low is in the checkpoint.
- Checkpoints cover files in the workspace, not what the agent did elsewhere (network calls,
  other directories, databases). Rollback restores files; it does not undo side effects.
- A trip before the first checkpoint finished has no rollback (the incident says so).
- Old checkpoints stay under `<vault>/.rollback/` after the guard exits; delete them when the incident
  is closed.

## Hold versus the eBPF deny list

| | `--hold` (seccomp user notification) | `--ebpf-enforce` (hard layer) |
|---|---|---|
| Works on | an agent CASSANDRA starts itself (`--hold -- COMMAND`) | any guarded process, including ones found by `--auto-discover` |
| Decides by | System 1 scoring each parked call | a fixed list of path prefixes, no model in the loop |
| Covers | `execve`, `execveat`, `connect` (and `open` if asked) | every open (also io_uring, `openat2`, symlinked and relative paths), every exec, delete, rename, link, truncate, chmod and chown of a protected path, and connect or send to a refused address, all judged on the kernel's own copy of the argument |
| Needs | a kernel that grants a seccomp listener (not WSL2) | BTF and `fmod_ret` on `security_*` (works on the WSL2 kernel it was tested on) |
| On a hit | the call fails with `EPERM`, the agent continues | the call fails with `EACCES` and the whole process is `SIGSTOP`ped; CASSANDRA freezes the tree and audits it |
| Raced by threads | an *allow* can be raced by a multi-threaded agent | the check runs inside the kernel function itself, nothing to race |

They compose: the deny list is the cheap, unconditional floor (never read `~/.ssh`, never run this binary), and
`--hold` is the judgement layer above it. Configure the list with `--ebpf-deny` and see
[ebpf.md](ebpf.md#the-hard-layer) for its limits (hard links and copies are different paths; it is not a sandbox).
