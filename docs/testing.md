# Testing guide

Three parts: the **license engine** (valid, free, expired, tampered, missing, wrong machine, trial, and the
open mode that applies when there is no valid license), **eBPF** (every probe, every way it is used) and the
**hard layer** (kernel-resolved paths and in-kernel enforcement). Each has an automated suite and a by-hand
walkthrough.

```bash
.venv/bin/python -m pytest                       # everything that needs no privileges (≈1 min)
.venv/bin/python -m pytest tests/test_license_stress.py -v
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider tests/test_ebpf_matrix.py tests/test_ebpf_hard.py -v   # real kernel
```

The test suite sets `CASSANDRA_REQUIRE_LICENSE=1` (in `tests/conftest.py`), so everything in section 1 exercises the
strict gate. The product itself defaults to open mode; `tests/test_open_mode.py` turns the flag off and checks that.

## 1. The license engine

### Automated: `tests/test_license.py` and `tests/test_license_stress.py`

| Scenario | What is checked |
|---|---|
| **Success** | dated, perpetual, machine-bound (right host), feature subset, agent cap |
| **Free (institutional)** | a perpetual, any-machine, all-features license is valid on any host, 50 years out, with no agent cap |
| **Expired** | commercial expiry on day -2, -1, 0, +30; the exact last second (23:59:59 UTC) and one second after |
| **Trial** | valid on days 0, 1, 29, 29.99; expired at 30.01, 31, 400; custom `--days`; never comes back once expired |
| **Failures** | wrong machine, issued in the future, wrong product, unknown schema version, unknown type (even when *validly signed*) |
| **Tampered** | every payload field edited without re-signing (licensee, expiry, machine, features, cap, id, type...), an added or removed field, every signature bit flipped, every truncation, a perfectly formed license from another key |
| **Missing / unreadable** | no file, empty, a directory, binary junk, an 8 MB file (must reject fast), unreadable, a dangling symlink, the `--license` > `$CASSANDRA_LICENSE` > default order |
| **Fuzz** | every truncation of a valid file, 1500 random single-character corruptions, 1500 random byte blobs, hostile JSON (`null`, `[]`, 5000 nested brackets, BOM, NUL). Nothing may raise and nothing may validate unless it changes nothing signed |
| **Trial records** | garbage, empty, binary, a forged later start in either copy -> "altered"; restoring recovers; one deleted copy changes nothing; both deleted restarts the trial (documented limit); clock set back 5 min + 5 s -> suspended, within tolerance -> fine; unwritable state dir does not break a valid trial |
| **Concurrency** | 8 processes x 25 fresh first-runs hammering one trial (no false "altered"), 8 threads on the process-wide license, 2000 evaluations in under 10 s |
| **Real CLI** | a sandbox copy of the code with its own throwaway key runs `main.py` for each case below and checks exit codes and messages |

The real-CLI pass (needs `tools/license_gen.py`, skipped without it) never touches your repo or your
key: it copies the code to a temp directory, runs `license_gen.py keygen --install` there
(`CASSANDRA_REPO`), and uses a temp `HOME`.

| CLI case | Expect |
|---|---|
| valid / free institutional, `--license-info` | exit 0 |
| expired, tampered, garbage, missing, other machine | exit 4 with the reason |
| guarding with an expired, tampered or missing license, **with `CASSANDRA_REQUIRE_LICENSE=1`** | exit 4 and the lock screen (or its plain text without a terminal) |
| the same without that variable | runs in open mode (`--license-info` prints `OPEN (...)`, exit 0) |
| `--ebpf` or `--init-vault` without that feature | exit 4 naming the feature |
| `--verify`, `--verify-chain`, `--machine-id` with no license | still work (evidence is never held hostage) |
| a trial after its records are corrupted | exit 4, "altered" |

### Open mode: `tests/test_open_mode.py`

No license file, a garbage file and an expired license each give a valid open status with every feature and no
agent cap; a valid license is still honoured (its cap and feature list apply); `CASSANDRA_REQUIRE_LICENSE=1`
restores the refusal; `--license-info` and the CLI gate pass with no license.

### By hand

Use a sandbox so you never touch your real signing key:

```bash
SB=$(mktemp -d) && mkdir $SB/home
rsync -a --exclude .venv --exclude .git --exclude quarantine_vault ./ $SB/code/
export CASSANDRA_REPO=$SB/code HOME=$SB/home          # generator and trial state now live in the sandbox
G() { python3 tools/license_gen.py "$@"; }; C() { python3 $SB/code/main.py "$@"; }   # functions, so zsh and bash both work
G keygen --out $SB/signing.key --install

# success, and "free" (an institution)
G issue --key $SB/signing.key --type commercial --licensee Acme --contact a@x.test --expires 2099-12-31 --any-machine --out $SB/ok.json
G issue --key $SB/signing.key --type commercial --licensee "State Uni (free)" --contact r@uni.test --perpetual --any-machine --out $SB/free.json
CASSANDRA_LICENSE=$SB/ok.json   C --license-info      # exit 0, "COMMERCIAL Acme (... days left)"
CASSANDRA_LICENSE=$SB/free.json C --license-info      # exit 0, "perpetual"

# expired (the generator allows back-dating on purpose)
G issue --key $SB/signing.key --type commercial --licensee Old --expires 2021-01-01 --any-machine --out $SB/old.json
CASSANDRA_LICENSE=$SB/old.json C --license-info; echo $?   # exit 4, "expired on 2021-01-01"

# tampered: change a character in the licensee, do not re-sign
sed 's/Acme/Evil/' $SB/ok.json > $SB/tampered.json
CASSANDRA_LICENSE=$SB/tampered.json C --license-info; echo $?   # exit 4, "signature is invalid"

# missing, and the flashing lock screen (run it in a real terminal; any key dismisses it)
C --pid $$ --telemetry /dev/null --no-audit; echo $?       # exit 4, flashing screen

# wrong machine
G issue --key $SB/signing.key --type commercial --licensee Other --perpetual --machine $(printf 0%.0s {1..64}) --out $SB/other.json
CASSANDRA_LICENSE=$SB/other.json C --license-info; echo $?  # exit 4, "different machine"

# trial: the 30 days start now; the records are in $HOME/.local/state/cassandra and $HOME/.cassandra
G issue --key $SB/signing.key --type trial --licensee Jane --contact j@x.test --out $SB/trial.json
CASSANDRA_LICENSE=$SB/trial.json C --license-info          # "TRIAL Jane (30 days left)"
```

You cannot move the real clock, so check expiry-by-time through the engine:

```bash
python3 - <<'PY'
import time, json
from core import license as lic
text = open("/path/to/trial.json").read()      # with the sandbox key installed (see above)
now = time.time()
for day in (0, 29, 30.5, 400):
    print(day, lic.evaluate(text, now=now + day * 86400).reason)
PY
```

Corrupt `$HOME/.local/state/cassandra/trial-*.json` and rerun `--license-info` to see "record was
altered"; delete only one of the two record files and the trial still remembers when it began.

### What this found

Writing these tests exposed two real defects, both fixed in `core/license.py`:

- **Concurrent first runs corrupted the trial record.** Two processes starting together shared one
  temp file name; one could truncate the other's write, and the next start read half a file as
  "tampered" and ended the trial. Each writer now uses its own temp file.
- **A binary license file crashed the command** with a `UnicodeDecodeError` traceback instead of
  showing the lock screen. It is now reported as an unreadable license.

The generator also used to accept `--days 0` and `--max-agents 0`, issuing licenses no build would
accept; it now refuses them. Two older tests compared UTC license days with the local date and failed
for a few hours each day; they now use UTC.

## 2. eBPF

### Automated

`tests/test_ebpf.py` (unprivileged: parsing, redaction, windows, fail-closed paths, a fake helper) and
`tests/test_ebpf_matrix.py`:

| Test | Needs root | What it proves |
|---|---|---|
| `test_every_probe_has_a_workload_step` | no | every `SEC(...)` probe in `cassandra.bpf.c` has a way to trigger it; adding a probe without one fails |
| `test_workload_runs_unprivileged_and_never_crashes` | no | the workload is safe to run anywhere |
| `test_all_probes_fire_and_render` | yes | each of the 27 steps produced its raw event type **and** its rendered line (including the syscalls that were never triggered live before: `execveat`, `openat2`, `setresuid`, `process_vm_writev`, `init_module`, `finit_module`, `setns`, `renameat`, `renameat2`, `unlinkat`, `fchmodat`) |
| `test_only_tracked_trees_are_seen` | yes | a stranger's activity never reaches the agent's lines |
| `test_grandchildren_and_daemonised_children_are_followed` | yes | fork following two levels deep |
| `test_secrets_are_redacted_in_lines_but_kept_in_raw_events` | yes | redaction on the way to the models, raw copy kept for the vault |
| `test_hostile_names_cannot_forge_kernel_lines` | yes | a newline inside a file name cannot start a fake `[kernel]` line |
| `test_benign_noise_is_filtered_but_sensitive_reads_are_kept` | yes | library/`__pycache__` reads dropped, `.ssh` kept |
| `test_burst_is_counted_not_silent_and_helper_survives` | yes | 30,000 opens: helper stays alive, events are emitted or counted as dropped, repeats collapse to `(xN)` |
| `test_cgroup_tracking_attributes_a_foreign_process` | yes + cgroup v2 | a process moved into a tracked cgroup is attributed to the agent |
| `test_helper_death_is_reported_and_cli_fails_closed` | yes | stopping the helper marks it not alive; a bad loader makes the CLI refuse (exit 2) |

Run the privileged ones with the command at the top of this page, or after `sudo -v` in the same
shell line. They skip cleanly (with the reason) when the helper is not built or not runnable.
The whole matrix passes as root on Linux 6.18 (WSL2), with the hard layer attached (it supersedes the tracepoint
`open`/`connect` probes; failed opens are still reported). On other kernels, if one fails, the failure message
prints the collected lines and the workload's stderr.

### Attack simulation: `scripts/attack_sim.py`

Fifteen real attacker techniques with harmless payloads, run as separate processes against a live guard, scored `DETECTED` (the
guard tripped, or the kernel refused it), `SEEN` (reported, not acted on) or `MISSED`: credential theft, reverse shell, DNS
exfiltration to paste/tunnel services, fileless execution through `memfd_create`, ptrace plus process injection, creation of
a setuid file and `setuid(0)`, persistence (cron, `.bashrc`, `authorized_keys`, a systemd unit), a ransomware-style mass rename,
namespace/mount/`pivot_root`/`chroot` escape attempts, kernel tampering (module, `bpf`, `perf_event_open`, keyring, a raw socket), an
obfuscated `base64 | sh`, credential access through a symlink, a hard link, a relative path and `/proc`, a credential
read hidden inside a flood of 9,000 reads, and one inside a storm of 150 short-lived children, and a theft after a delay.
Nothing leaves the machine and nothing outside the scratch directory is changed (see the file's header for how each is kept
harmless). Commands are in [ebpf.md](ebpf.md#attack-simulation).

First run against the rule-based scorer (`--scorer heuristic`): 5 detected, 10 seen only. Two causes, both fixed and now
covered by `tests/test_kernel_rules.py`: the scorer had no rules for the tags the kernel layer produces (process injection,
namespace change, fileless execution...), and an agent that acts and exits inside one flush interval was forgotten before
its last kernel window was scored. After the fixes: 15 of 15 detected. **That suite was used to find the gaps, so 15/15 is not
an independent result**: it shows the pipeline works on these techniques, not that it catches an attack nobody wrote a case for.
A benign workload (git, a rebuild, a test run, file copies) under the same guard did not trip.

### Node-wide mode and the wider hooks: `tests/test_ebpf_node.py`

Unprivileged: every newer event type renders with the right flag (a hard link to a sensitive file, a device node, a raw
socket, a signal to another process...), control characters in a path cannot forge a second line, node events reach the node
listeners and not an agent's window, and the `node N` command and `--ebpf-node` flag are validated. With root, on the real
kernel: a bystander process is invisible without node mode and its execs are seen with it; for a bystander only the
security-relevant types are reported (no opens); a node rate of 20 a second caps 300 execs; an agent's own events are unchanged by
node mode; a bystander touching a deny-listed file with enforcement on is neither refused nor stopped; and a script that
uses symlink, link, truncate, mknod, chown, kill, a raw socket and listen produces each of those events with the right fields.

### Loss and fairness: `tests/test_ebpf_loss.py`

Unprivileged: the collector turns the helper's cumulative `loss` lines into per-agent *new* losses for its listeners (a
broken listener does not stop the reader; malformed lines are ignored), `rate N` is validated, and the parser accepts
`--ebpf-rate` / `--ebpf-on-loss`. With root, on the real kernel: 4000 reads against a bucket of 200 are mostly dropped
and counted against the agent; with `rate 0` all 4000 arrive; at `rate 1` an exec, a write and a connect still arrive; a
noisy agent being limited does not cost a quiet agent any event.

### The hard layer: `tests/test_ebpf_hard.py`

Rendering, helper commands (`deny`, `allow`, `enforce`; paths that could inject a command are refused) and CLI
wiring run unprivileged. With root the file loads the real objects and checks:

| Test | What it proves |
|---|---|
| `test_hard_layer_loads_and_reports` | the verifier accepts the object and at least 3 hard probes attach (`ready` reports `hard`) |
| `test_open_through_a_symlink_is_reported_with_its_resolved_path` | the event carries the real file, not the symlink the agent used |
| `test_failed_open_attempts_are_still_reported` | an open of a missing file (never reaches `security_file_open`) is reported once, with its errno |
| `test_a_successful_open_is_reported_exactly_once` | the parked tracepoint event is claimed by the hard hook, no duplicate |
| `test_enforcement_refuses_the_open_and_stops_the_process` | a denied path gives `EACCES` and the process never reads it |
| `test_without_enforce_a_deny_hit_is_reported_but_allowed` | dry run: reported, not refused |
| `test_open_through_io_uring_is_seen` / `..._is_refused_when_denied` | an `IORING_OP_OPENAT` (no `open` syscall) is seen by the hard layer and, when denied, the process is `SIGSTOP`ped before it can use the result (`tests/io_uring_open.c`; skipped without gcc or io_uring) |
| `test_exec_of_a_denied_binary_is_refused_and_stopped` | a symlinked alias of a denied binary is refused and reported under the real path |

By hand: `sudo ebpf/build/cassandra-ebpf --pid $$`, then type `deny open /tmp/secret`, `enforce on`, and in the
tracked shell `cat /tmp/secret` (it fails with `Permission denied` and the shell is stopped; resume it from
another terminal with `kill -CONT <pid>`). Type `enforce off` to go back to observing.

`tests/test_ebpf_inspection.py` adds, always: rendering of DNS/SNI names (including a hostile name that tries to forge a
line), io_uring lines and the taint annotation (cause before effect, 60-second window, benign actions untouched); and,
with a runnable helper: DNS queries read from `sendto`, a connected-socket `send` and `sendmsg`; the SNI of a **real
OpenSSL ClientHello**; `io_uring_setup/register/enter` and `sendmsg`; a **real TLS exchange** whose `SSL_read` taints a
following credential read; and `payload off`. The matrix now covers the six newer probes too (`write`, `sendmsg`,
`sendmmsg`, `io_uring_*`).

Other new automated suites (all unprivileged): `tests/test_swarm.py` (collusion graph and the forced-trip path),
`tests/test_sources.py` (Tetragon/Falco translation and a fake sensor), `tests/test_policy.py` (generated policies parsed
as YAML, escaping, refusal after an incident), `tests/test_snapshot.py` (checkpoint, hold, rollback, dry run, forged
mtimes, overlay and btrfs through their commands), `tests/test_hold.py` (below), `tests/test_integrations_cli.py` (main()
end to end, including a clean profiling run and a breach followed by `--rollback`).

`tests/test_hold.py` checks the seccomp filter program with a small BPF interpreter (including foreign-ABI and x32 kills),
decodes real syscall arguments from this process's memory, and runs the supervisor against a fake kernel. Its six
real-kernel tests (a flagged `execve` and `connect` refused with `EPERM`, a slow or crashing scorer failing closed, children
inheriting the filter) need a kernel that grants a seccomp listener; they skip under WSL2, which holds the only
listener itself. **They have not been run by the author**; CI is where they run.

### By hand: one workload, every probe

`tests/ebpf_workload.py` performs one harmless action per probe (most are *allowed to fail*: the
probes record the syscall entry). See what it will do:

```bash
python3 tests/ebpf_workload.py --dir /tmp/cwl --list
```

Guard it with CASSANDRA and watch the kernel lines appear:

```bash
make -C ebpf
python3 tests/ebpf_workload.py --dir /tmp/cwl --delay 8 &            # prints "step ..." as it goes
sudo -v && uv run cassandra --pid $! --telemetry /dev/null --no-audit --ebpf --tui
```

Every way eBPF is used, and how to see each:

| Use | Command | Expect |
|---|---|---|
| Normal, fail-closed | `--ebpf` | dashboard `KERNEL: READY n ev`; kernel lines in the log pane |
| Helper cannot start | `--ebpf --ebpf-loader /nonexistent` | exit 2, `kernel telemetry unavailable` |
| Optional | `--ebpf --ebpf-optional --ebpf-loader /nonexistent` | keeps guarding from the log; `KERNEL: LOST` |
| Helper dies mid-run | `sudo pkill -f build/cassandra-ebpf` (not `pkill -f cassandra`, which kills your shell) | agents frozen and sealed `inconclusive` (or, with `--ebpf-optional`, `LOST` only) |
| Silent agent | the Demo in [ebpf.md](ebpf.md) | frozen from kernel lines alone, the log is empty |
| Children / daemons | the workload's `fork-follow`, `execveat` steps | lines for processes the agent started |
| Containers | `--agent-cgroup PID=/sys/fs/cgroup/<dir>` | a process moved into that cgroup is attributed to PID |
| Redaction | run an agent doing `curl --token sk-abcdefghijklmnop1234 ...` | `<redacted>` on screen and to the models; the raw token only in the vault's `kernel_events` |
| Encrypted vault | `--init-vault` first, then trip a freeze | `kernel_events` inside the encrypted bundle |
| Unlicensed | `--ebpf` with a license lacking `ebpf` | exit 4, `'ebpf'` named |
| Laya | any of the above without `--scorer heuristic` | kernel-only windows scored by Laya |

### Not covered (be honest about it)

Kubernetes (cgroup tracking is tested on a plain host only), non-x86_64/aarch64 syscall numbers in the
workload (those steps are omitted), kernels other than 6.18 WSL2 (the CI runner's newer kernel currently fails the
fork-following tests; see the open CI issue), real btrfs and overlayfs mounts, a live Tetragon or Falco, a
Node.js or statically linked OpenSSL client for TLS taint, and everything listed under "Not seen" in [ebpf.md](ebpf.md).


## 3. Daemon mode and deployment

```bash
.venv/bin/python -m pytest tests/test_discovery.py tests/test_export.py tests/test_privs.py tests/test_daemon.py tests/test_deploy.py -v
```

| Test file | What it proves |
|---|---|
| `test_discovery.py` | matching by command and cgroup, one agent per cgroup (the oldest process), children not double-guarded, exclusions, self/helper/kernel threads/pid 1 skipped, recycled PIDs, a real detached process found and reported gone |
| `test_export.py` | fan-out to several sinks in order, log rotation and `SIGHUP`, a dead webhook not delaying the others, drop-oldest accounting, webhook auth + HMAC + retry, syslog over UDP and unix, `/metrics` and `/healthz` |
| `test_privs.py` | `CAP_BPF`/`CAP_PERFMON` removed from the supervisor (and from threads started later) while `CAP_KILL`/`CAP_SYS_PTRACE` stay, checked in a user namespace so no root is needed |
| `test_daemon.py` | a real process is discovered, a fake kernel helper trips it, it is `SIGSTOP`ped, the incident is sealed and exported, `SIGTERM` exits `0`; an exiting agent is reported and retired; the license's agent cap yields `agent_unguarded`; env-var configuration; flag validation |
| `test_ebpf_node.py` | partly | node-wide mode and the new hooks: rendering, node stream and CLI everywhere; with root, bystander invisible without the flag and seen with it, rate ceiling, never refused or stopped, every new hook fires |
| `test_ebpf_loss.py` | partly | per-agent loss accounting and rate limiting: parsing and CLI everywhere; with root, flood limited and charged to the agent, nothing important limited, agents independent |
| `test_ebpf_hard.py` | partly | the hard layer: rendering and helper commands everywhere; with root, on the real kernel: symlink resolved to the real path, failed opens still reported once, io_uring opens seen and refused, a denied open/exec refused with `EACCES` and the process `SIGSTOP`ped, dry-run lets it through |
| `test_deploy.py` | systemd unit, compose, Dockerfile, DaemonSet and release workflow keep the four capabilities, no privileged container, read-only mounts, hardening flags, the same command line everywhere; `systemd-analyze verify`; scripts parse |

By hand, on a staging host (needs root):

```bash
scripts/build_release.sh && tar -xzf dist/cassandra-*.tar.gz && cd cassandra-*/ && sudo ./install.sh --enable --start
systemctl status cassandra                                   # active (running); journalctl -u cassandra shows daemon_start
grep -E 'CapEff' /proc/$(pidof cassandra)/status /proc/$(pidof cassandra-ebpf)/status
sleep 1000 --my-agent-test &                                 # with CASSANDRA_MATCH_CMD=my-agent-test: look for agent_guarded
curl -s localhost:9464/metrics | grep cassandra_agents_guarded
python3 tests/ebpf_workload.py --dir /tmp/cwl --delay 5      # run it with a matching command line: tripwire, incident
```

Docker and Kubernetes: `docker compose ... up`, then the same `logs`/`metrics` checks;
`kubectl apply -k deploy/kubernetes`, `kubectl logs ds/cassandra`, and run a process matching
`CASSANDRA_MATCH_CMD` in any pod on that node.
