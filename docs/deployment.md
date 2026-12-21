# Deployment

CASSANDRA can run as a node-level daemon, in the style of Falco and Tetragon: one instance per
host that **discovers** agents by themselves, guards them from the kernel and from their logs,
freezes the ones that trip, and **exports** what it sees as JSON events.

| Where | Use | Section |
|---|---|---|
| Bare-metal / VM Linux | systemd unit, installed from a release tarball | [systemd](#bare-metal-linux-systemd) |
| One Docker host | `docker compose`, image built from `deploy/docker/Dockerfile` | [Docker](#docker) |
| Kubernetes | `DaemonSet`, one pod per node | [Kubernetes](#kubernetes) |
| A developer machine | `uv run cassandra --pid ...` | the README quick start |

Everything runs with **four Linux capabilities and no root privileges** (inside a container the
user is uid 0, but with every other capability dropped). The container is never `privileged`.

## Contents

- [The privilege split](#the-privilege-split)
- [Daemon mode: finding agents](#daemon-mode-finding-agents)
- [Building a release](#building-a-release)
- [Bare-metal Linux (systemd)](#bare-metal-linux-systemd)
- [Docker](#docker)
- [Kubernetes](#kubernetes)
- [Exporting events](#exporting-events)
- [The auditor: a central Prometheus server](#the-auditor-a-central-prometheus-server)
- [Licensing a deployment](#licensing-a-deployment)
- [Operations](#operations)
- [What is verified and what is not](#what-is-verified-and-what-is-not)

## The privilege split

Two processes, two pairs of capabilities:

| Process | Capabilities | Why | What it gives up |
|---|---|---|---|
| `cassandra-ebpf` (C helper) | `CAP_BPF`, `CAP_PERFMON` | load the probes, update their maps, attach them to syscall tracepoints and (hard layer) to `security_*` functions via `fmod_ret`/`kprobe` | drops **every other capability** once its probes are attached |
| `cassandra` (supervisor) | `CAP_KILL`, `CAP_SYS_PTRACE` | `SIGSTOP`/`SIGCONT`/`SIGKILL` agents owned by other users; read their `/proc/<pid>` for the incident snapshot | drops `CAP_BPF`/`CAP_PERFMON` right after starting the helper |

systemd, Docker and Kubernetes can only grant capabilities to the *service*, so the unit grants all
four and each process then removes the two it does not need. You can check it on a running system:

```bash
grep -E 'Cap(Eff|Prm|Amb)' /proc/$(pidof cassandra)/status
grep -E 'Cap(Eff|Prm|Amb)' /proc/$(pidof cassandra-ebpf)/status
capsh --decode=$(awk '/CapEff/ {print $2}' /proc/$(pidof cassandra-ebpf)/status)
# helper:     cap_perfmon,cap_bpf
# supervisor: cap_kill,cap_sys_ptrace
```

The daemon also reports both sets in its `daemon_start` event and in its log.

How it works, and why:

- Capabilities are per **thread**. The supervisor therefore starts the helper first, drops
  `CAP_BPF`/`CAP_PERFMON` from the thread that did so, and only then starts its other threads
  (`core/privs.py`, `main.py`).
- The helper drops in C after attaching (`ebpf/cassandra-ebpf.c`, `drop_extra_caps`).
- `NoNewPrivileges=yes` is set, so file capabilities cannot *add* privilege. The helper gets its two
  capabilities from the service's ambient set. `setcap cap_bpf,cap_perfmon+ep` on the helper is still
  applied by `install.sh`, which makes the helper work when started by something other than the unit
  (a shell as the `cassandra` user), but it is not what the daemon relies on.
- The helper is `root:cassandra` mode `0750`, so an ordinary local user cannot run it to load BPF
  programs.
- Nuitka is used with `--standalone`, **not** `--onefile`: a one-file build unpacks itself to a temp
  directory on every start, where file capabilities cannot persist.

### tracefs: one extra capability on many hosts

Attaching a syscall tracepoint makes libbpf read `/sys/kernel/tracing/events/...`. On many systems
tracefs is `drwx------ root` (this is the case on the WSL2 machine this was developed on), and
`CAP_BPF` + `CAP_PERFMON` alone then fail with `Permission denied` at attach time. Options:

1. **`install.sh` handles it automatically**: if tracefs is not world-readable it adds a systemd
   drop-in granting the service `CAP_DAC_READ_SEARCH` as well. The helper drops it after attaching.
   The supervisor keeps it (it may read any file); remove the drop-in if you take option 2.
2. Make tracefs group-readable and skip the extra capability:
   `mount -o remount,gid=cassandra,mode=0750 /sys/kernel/tracing` (put it in a unit
   `ExecStartPre=+` or an fstab/tmpfiles rule), then delete
   `/etc/systemd/system/cassandra.service.d/10-tracefs.conf`.
3. In containers this does not arise: the container user is uid 0, which owns the root-only files.

### Kernel and host requirements

Linux 5.8 or newer (for `CAP_BPF`/`CAP_PERFMON`), `CONFIG_FTRACE_SYSCALLS`, tracefs mounted at
`/sys/kernel/tracing`, cgroup v2 for `--watch-cgroup`, and a container runtime whose default seccomp
profile admits `bpf()` and `perf_event_open()` for containers holding those capabilities (current
Docker and containerd do). If yours does not, the container fails to start the helper with
`Operation not permitted`; see the commented `seccomp:unconfined` line in the compose file.

## Daemon mode: finding agents

With a fixed `--pid` you must know the process in advance. A daemon cannot, so:

```bash
cassandra --auto-discover --ebpf \
    --match-cmd 'my-agent|langgraph run' \
    --watch-cgroup /system.slice/agent- \
    --exclude-cmd=--dry-run
```

| Flag | Environment | Meaning |
|---|---|---|
| `--auto-discover` (alias `--watch`) | | Daemon mode. Runs until `SIGTERM`. Needs `--ebpf` and/or `--agent-log-template`, and at least one matcher |
| `--match-cmd REGEX` | `CASSANDRA_MATCH_CMD` (one per line) | Guard processes whose **full command line** matches (Python `re.search`) |
| `--watch-cgroup PREFIX` | `CASSANDRA_WATCH_CGROUP` (space/comma separated) | Guard processes whose cgroup v2 path starts with this; **one agent per cgroup** |
| `--exclude-cmd REGEX` | `CASSANDRA_EXCLUDE_CMD` (one per line) | Never guard these, even when they match |
| `--scan-interval S` | | How often to look for new agents (default 2 s) |
| `--agent-log-template PATH` | | Also tail a log for each agent; `{pid}` is replaced, e.g. `/var/log/agents/{pid}.log`. Used only if the file exists when the agent is found |
| `--intent TEXT` | | Declared task for every discovered agent (default: `auto-discovered agent: <command line>`) |

Rules of the scanner (`core/discovery.py`):

- It never guards CASSANDRA itself, its parents, its own children (the helper), `init`, or kernel threads.
- A **command match** guards that process; its children are followed by the kernel probes and frozen
  with it, so a child of a guarded process is never guarded separately.
- A **cgroup match** guards the oldest process in the cgroup (a container's init) and gives the
  cgroup directory to the kernel helper, so every process in that container is attributed to the
  one agent, including ones that daemonised. If the root process dies and the cgroup lives on, the
  next oldest process is picked up.
- A guarded process that exits is reported (`agent_gone`) and forgotten, so a long-running daemon
  does not accumulate state and the license's agent count tracks live agents. A frozen or
  quarantined agent is kept until it is gone: it is evidence.
- A recycled PID is told apart from the original by creation time.
- If the license's agent cap is reached, the extra agents are **not guarded**; this is logged at
  error level and exported as `agent_unguarded` so it cannot go unnoticed.

Notes and limits:

- Matching sees what the kernel's `/proc` shows. Running the daemon in the host PID namespace
  (`hostPID`/`pid: host`, or a systemd service) means processes inside other containers match too.
- **Cgroup paths and namespaces.** `/proc/<pid>/cgroup` is relative to the *reader's* cgroup
  namespace. On a systemd host, or a Docker container started with `cgroup: host` (the compose
  file does this), paths are absolute. A Kubernetes pod normally has a private cgroup namespace, so
  sibling pods show up as `/../..` paths and cannot be matched by prefix; use `--match-cmd` there.
  `--watch-cgroup` entries that begin with `/..` are never turned into a directory for the kernel helper.
- Containers: freezing sends `SIGSTOP` to the guarded root process and its descendants. A process
  that joined the container later (`docker exec`) and is not a descendant is attributed by the kernel
  helper but is not frozen.
- Without `--ebpf` and without log templates there would be nothing to watch, so the daemon refuses
  to start. `--tui` and `--auto-discover` cannot be combined: the daemon is headless.
- Exit status of a daemon is `0` on `SIGTERM` even when incidents were sealed (so systemd does not
  restart-loop a healthy daemon); incidents are in the vault and the event stream.

## Building a release

```bash
scripts/build_release.sh                       # dist/cassandra-<version>-linux-<arch>.tar.gz  + .sha256
VERSION=1.2.3 scripts/build_release.sh
WITH_TUI=0 scripts/build_release.sh            # without the dashboard (smaller)
WITH_LAYA=1 scripts/build_release.sh           # bundle the Laya runtime (see below)
REQUIRE_LICENSE_KEY=1 scripts/build_release.sh # fail unless core/license_pubkey.py has your key (CI does this)
```

Build requirements: Linux, Python >= 3.12 with `venv`, `gcc`, `make`, `python3-dev`, and for the
probe `clang llvm libbpf-dev libelf-dev zlib1g-dev`. The first build downloads Nuitka's helpers;
expect several minutes and about 2 GB of disk. A 0.1.0 build with the dashboard measured **88 MB
unpacked, 32 MB as a tarball** (x86_64).

The tarball unpacks to one directory:

```
cassandra-<version>-linux-<arch>/
├── cassandra                 # the compiled supervisor (Nuitka --standalone) and its libraries
├── bin/cassandra-ebpf        # the kernel helper (mode 0750)
├── bin/cassandra.bpf.o       # the probes, found beside the helper
├── bin/cassandra-hard.bpf.o  # the hard layer: hooks on kernel security functions (optional at run time)
├── install.sh  uninstall.sh
├── share/{deploy,docs,LICENSE,README.md}
└── VERSION
```

**License key.** The public key that verifies licenses is compiled in from `core/license_pubkey.py`.
A license is optional: a build without a key, or without a license file, runs in open mode (see
[licensing.md](licensing.md)). If you issue licenses, run the generator's `keygen --install` and commit that
file before you build a release; a build that must refuse unlicensed use also sets `CASSANDRA_REQUIRE_LICENSE=1`
in its service environment. Compiled binaries are never committed:
`build/` and `dist/` are git-ignored, and the release workflow produces them on tag.

**Laya.** The default System 1 scorer is the Laya model, which needs PyTorch. A standalone build
that bundles PyTorch is very large and I have not built one, so the default build contains the
rule-based `heuristic` scorer only, and the unit and image default to `CASSANDRA_SCORER=heuristic`.
`WITH_LAYA=1` is provided as a starting point for a build that includes it; treat it as untested.

**GitHub releases.** `.github/workflows/release.yml` runs on a `v*` tag: pytest on x86_64 and
aarch64, then `build_release.sh` per architecture, `SHA256SUMS.txt`, and a GitHub Release with the
tarballs attached; it also pushes a container image to GHCR. `ci.yml` runs the tests and
`shellcheck` on every push and pull request.

Verify a download:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## Bare-metal Linux (systemd)

```bash
tar -xzf cassandra-1.2.3-linux-x86_64.tar.gz && cd cassandra-1.2.3-linux-x86_64
sudo ./install.sh                     # add --enable --start to turn it on immediately
```

`install.sh` (re-runnable; upgrades keep your configuration, license and vault):

1. creates the `cassandra` system user and group (no shell, no home);
2. installs to `/opt/cassandra` root-owned (the previous version is kept as `/opt/cassandra.prev`);
3. links `/usr/local/bin/cassandra`;
4. makes the helper `root:cassandra 0750` and applies `setcap cap_bpf,cap_perfmon+ep`;
5. creates `/etc/cassandra/` (config, license) and `/var/lib/cassandra/{vault,state}` (owned by the service user, mode 0700);
6. installs `cassandra.service`, with the tracefs drop-in if tracefs is root-only. Options:
   `--prefix DIR`, `--user NAME`, `--no-service`, `--tracefs auto|dac|none`.

Then:

```bash
# optional: without a license the service runs in open mode (all features)
# sudo cp your-license.json /etc/cassandra/license.json
# sudo chgrp cassandra /etc/cassandra/license.json && sudo chmod 0640 /etc/cassandra/license.json
sudoedit /etc/cassandra/cassandra.env           # CASSANDRA_MATCH_CMD, CASSANDRA_EXPORT, CASSANDRA_OLLAMA_URL ...
sudo -u cassandra env CASSANDRA_VAULT_DIR=/var/lib/cassandra/vault cassandra --init-vault   # optional: encrypt incidents
sudo systemctl enable --now cassandra
journalctl -u cassandra -f
cassandra --license-info                         # run as any user; reads CASSANDRA_LICENSE or ~/.config/cassandra
```

The unit (`deploy/systemd/cassandra.service`) in short: `Type=notify` with a 60 s watchdog (the
watchdog is only fed while kernel telemetry is healthy, so a dead helper gets the service
restarted), `User=cassandra`, the four ambient capabilities and a bounding set of exactly those
four, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`,
`PrivateDevices`, kernel/cgroup/clock/hostname protection, `RestrictAddressFamilies` to unix/IPv4/IPv6,
`ReadWritePaths` for the vault and state directories, and `KillMode=mixed`. It deliberately does
**not** set `PrivateUsers`, `PrivatePIDs` or `ProtectProc=invisible` (the daemon must see every
process) nor `MemoryDenyWriteExecute` (the Python/ctypes runtime needs executable memory).
`systemd-analyze security cassandra` scores it.

Configuration is `/etc/cassandra/cassandra.env`; reload event sinks with `systemctl reload cassandra`
(`SIGHUP` reopens log files and reconnects syslog), restart for anything else.

**Frozen agents stay frozen** when the daemon stops or restarts. CASSANDRA never resumes an agent on
shutdown; resume deliberately with `kill -CONT <pid>` after reviewing the incident. A restarted
daemon will see the stopped process again and guard it as a new agent.

Workspace mirroring and process snapshots read the agents' files. `ProtectHome=read-only` keeps
`/home` visible but DAC still applies: give the `cassandra` group read access to workspaces you
want mirrored (an ACL is cleanest). Do not grant `CAP_DAC_OVERRIDE`.

Uninstall: `sudo /opt/cassandra/share/uninstall.sh` (keeps `/etc/cassandra` and the vault; `--purge`
deletes them).

## Docker

```bash
docker build -f deploy/docker/Dockerfile -t cassandra:latest .            # or pull ghcr.io/<owner>/cassandra:<version>
# optional license: cp your-license.json deploy/docker/license.json, then uncomment its volume in the compose file
CASSANDRA_MATCH_CMD='my-agent|langgraph run' \
CASSANDRA_OLLAMA_URL=http://ollama.internal:11434 \
    docker compose -f deploy/docker/docker-compose.yml up -d
docker compose -f deploy/docker/docker-compose.yml logs -f
curl -s localhost:9464/metrics | grep cassandra_
```

The image is multi-stage: the C probe and helper are built with clang in one stage, the Nuitka
standalone binary in another, and only `debian:12-slim` plus `libbpf1 libelf1 zlib1g` and the two
build products ship. The compose service runs with:

- `pid: host` (see the processes of every container on the host) and `cgroup: host`;
- `cap_drop: [ALL]`, `cap_add: [BPF, PERFMON, KILL, SYS_PTRACE]`, `no-new-privileges`, a read-only
  root filesystem and a small tmpfs for `/tmp`;
- **read-only** mounts of `/sys/kernel/btf`, `/sys/fs/cgroup` and `/sys/kernel/tracing`. (`btf`
  is mounted because it is part of the standard tracing deployment; today's probes are CO-RE-free
  syscall tracepoints and do not read it. tracefs is the one the helper actually needs.)
- a named volume for `/var/lib/cassandra`: the quarantine vault and the trial/license state. Keep
  it, or a trial restarts and incidents are lost with the container.

Run as root inside, with four capabilities and not `--privileged`. A non-root `USER` would give the
process no effective capabilities, because container runtimes do not grant ambient capabilities.

## Kubernetes

```bash
docker build -f deploy/docker/Dockerfile -t registry.example.com/cassandra:1.2.3 . && docker push registry.example.com/cassandra:1.2.3
# edit deploy/kubernetes/kustomization.yaml (image) and configmap.yaml (CASSANDRA_MATCH_CMD, CASSANDRA_OLLAMA_URL)
kubectl create namespace cassandra-system
kubectl -n cassandra-system create secret generic cassandra-secrets --from-file=license.json=./license.json   # optional: the Secret is marked optional, skip it to run in open mode
kubectl apply -k deploy/kubernetes
kubectl -n cassandra-system rollout status ds/cassandra
kubectl -n cassandra-system logs ds/cassandra -f
```

`deploy/kubernetes/daemonset.yaml`: `hostPID: true`, `hostNetwork: false`, `privileged: false`,
`allowPrivilegeEscalation: false`, read-only root filesystem, `capabilities.drop: [ALL]` with
`add: [BPF, PERFMON, KILL, SYS_PTRACE]`, `seccompProfile: RuntimeDefault`. Read-only host mounts of
`/sys/kernel/btf`, `/sys/fs/cgroup`, `/sys/kernel/tracing`; a **hostPath** `/var/lib/cassandra`
for the quarantine vault, so incidents survive pod restarts and are on the node that produced them.
Tolerations cover control-plane nodes, GPU nodes (`nvidia.com/gpu`, `amd.com/gpu`) and any other
taint, because an agent may run anywhere. Liveness and readiness probes run
`cassandra --healthcheck`, which GETs `/healthz` on the metrics port; a headless Service
and `prometheus.io/*` annotations expose `/metrics`.

Things to know:

- The namespace is labelled `pod-security.kubernetes.io/enforce: privileged`. That is the level at
  which `hostPID` and `hostPath` are admitted; it does not make the container privileged.
- Events carry the **node** name (`CASSANDRA_NODE_NAME` from the downward API), not the pod's.
- If you use licenses, issue them with `--any-machine` (a pod has no stable `/etc/machine-id`) and an
  expiry; the license lives in the `cassandra-secrets` Secret. Trial state is on the node's hostPath.
- Encrypting incidents: run `cassandra --init-vault` on a trusted machine, put the resulting
  `.vault.json` in the Secret as `vault.json`, and an init container installs it on first start.
  The pods only ever hold the public key.
- Only `--match-cmd` is reliable for matching pods (see the cgroup namespace note above).
- Freezing a container's process tree stops the application, not the container: Kubernetes keeps
  the pod `Running` and its liveness probe may restart it. Exclude your probes' effect by choosing
  agents that are not kubelet-restarted, or set `--kill-on-breach` only when you want termination.
- If the runtime's default seccomp profile denies `bpf()`/`perf_event_open()` even with the
  capabilities, set the container's `seccompProfile.type: Unconfined`. Do not make it `privileged`.

## Exporting events

Like Falco's outputs and Tetragon's exporters, events go to **several sinks at once**:

```bash
cassandra --auto-discover --ebpf --match-cmd my-agent \
    --export stdout \
    --export file=/var/log/cassandra/events.jsonl \
    --export syslog=udp://syslog.internal:514 \
    --export webhook=https://siem.example.com/hooks/cassandra \
    --export metrics=0.0.0.0:9464
# or:  CASSANDRA_EXPORT="stdout,file=/var/log/cassandra/events.jsonl,metrics=0.0.0.0:9464"
```

| Sink | Behaviour |
|---|---|
| `stdout` | One JSON object per line. The right choice for containers and `journalctl` |
| `file=PATH` | Appended, mode 0640. Follows `logrotate` (it notices a moved file) and reopens on `SIGHUP` |
| `syslog[=TARGET]` | RFC 5424 with the JSON as the message. `/dev/log` (default), another unix socket, `udp://host:port` or `tcp://host:port`. Severity follows the event (`incident` is *critical*) |
| `webhook=URL` | `POST` JSON, three attempts with backoff. `CASSANDRA_EXPORT_WEBHOOK_TOKEN` adds `Authorization: Bearer`; `CASSANDRA_EXPORT_WEBHOOK_SECRET` adds `X-Cassandra-Signature: sha256=<hmac of the body>` |
| `metrics=HOST:PORT` | Prometheus text format on `/metrics`, and `/healthz` (200 healthy, 503 when kernel telemetry is lost and not optional) |

Every sink has its own queue and thread: a slow or dead webhook cannot delay the file or stdout
sink and never blocks a freeze. A full queue drops the **oldest** events and counts them
(`cassandra_export_dropped_total`); failed deliveries are counted per sink
(`cassandra_export_errors_total`). The `metrics` endpoint is a *scrape target*; it has nothing to do
with the Prometheus *auditor model* below.

Events contain structured facts only (pids, scores, verdicts, incident paths), never the agent's
raw telemetry or kernel arguments, so secrets in agent logs are not forwarded. The sealed incident
in the vault is where the evidence is.

### Event reference

Every event: `schema` (1), `time` (epoch seconds), `host` (node name), `event`, plus:

| `event` | Fields |
|---|---|
| `daemon_start` | `mode` (`daemon`/`static`), `pid`, `agents`, `match_cmd`, `watch_cgroup`, `kernel`, `capabilities{supervisor,helper}` |
| `daemon_stop` | `incidents` |
| `agent_guarded` | `pid`, `unit`, `by` (`cmd`/`cgroup`), `cmd`, `cgroup`, `log` |
| `agent_gone` | `pid`, `unit`, `retired` |
| `agent_unguarded` | `pid`, `unit`, `cmd`, `reason` (for example the license's agent cap) |
| `tripwire` | `pid`, `risk`, `intent`, `failure`, `suspicion` (a detector other than System 1 tripped it), `frozen` |
| `incident` | `pid`, `verdict` (`breach_confirmed`/`inconclusive`), `audit_score`, `risk`, `intent`, `vault_path`, `sealed`, `terminated`, `failure`, `rollback` (the incident id for `--rollback`, when a checkpoint is held) |
| `false_alarm` | `pid`, `audit_score`, `strikes`, `risk` (the agent was resumed) |
| `frozen`, `released`, `terminated` | `pid`, `by` (`operator`: from the dashboard) |
| `collusion` | `collusion` (kind), `detail`, `agents` |
| `kernel_denied` | `pid` (the guarded agent), `call` (`open`/`exec_hard`), `path` (the hard layer refused it with `EACCES` and stopped the process; a forced trip follows) |
| `syscall_blocked` | `pid`, `syscall`, `line`, `reason`, `risk` (a held call was refused with `EPERM`) |
| `kernel_lost` | `reason` (the helper died; guarded agents are tripped unless `--ebpf-optional`) |
| `license_invalid` | `reason` (strict mode only, `CASSANDRA_REQUIRE_LICENSE=1`: guarding continues for this run; new agents are refused. Never emitted in open mode) |

Metrics: `cassandra_events_total{event=...}`, `cassandra_agents_guarded`, `cassandra_agents_frozen`,
`cassandra_agents_quarantined`, `cassandra_incidents_total`, `cassandra_kernel_up`,
`cassandra_kernel_emitted|dropped|filtered`, `cassandra_kernel_coalesced`, `cassandra_kernel_agent_events_lost`, `cassandra_kernel_agent_events_rate_limited`, `cassandra_export_dropped_total`,
`cassandra_export_errors_total{sink=...}`, `cassandra_uptime_seconds`.

Useful alerts: `increase(cassandra_events_total{event="incident"}[5m]) > 0`,
`cassandra_kernel_up == 0`, `cassandra_agents_frozen > 0`,
`increase(cassandra_events_total{event="agent_unguarded"}[10m]) > 0`.

## The auditor: a central Prometheus server

System 2 is the **Prometheus** auditor model (prometheus-7b-v2.0) served by **Ollama**. Every node
only needs to reach one Ollama server; the GPU lives there, not on every node.

```bash
# on the audit server (needs a GPU or plenty of RAM)
ollama pull hf.co/prometheus-eval/prometheus-7b-v2.0-GGUF:Q4_K_M
ollama create prometheus-7b-v2.0 -f deploy/ollama/Modelfile
OLLAMA_HOST=0.0.0.0:11434 ollama serve

# on each node: /etc/cassandra/cassandra.env, the compose environment, or the ConfigMap
CASSANDRA_OLLAMA_URL=http://audit.internal:11434
```

The variable is **`CASSANDRA_OLLAMA_URL`**. There is no `CASSANDRA_VLLM_URL`: the auditor speaks
Ollama's `/api/chat`, and vLLM's OpenAI-style API is a different protocol that CASSANDRA does not
implement. Related settings: `CASSANDRA_AUDIT_MODEL`, `CASSANDRA_AUDIT_TIMEOUT` (a timeout seals the
incident as `inconclusive`, still frozen), `CASSANDRA_AUDIT_KEEP_ALIVE`, `CASSANDRA_AUDIT_NUM_CTX`,
`CASSANDRA_MAX_PENDING_AUDITS`.

Treat that link as sensitive. What is sent to the auditor is the agent's telemetry window, which can
contain secrets from the agent's environment (kernel lines are redacted by pattern, agent logs are
not). Ollama has **no authentication**: put it on a private network, or behind a reverse proxy with
TLS and mutual TLS or a network policy, and do not expose it to the internet. If the server is
unreachable the agent stays frozen and the incident is sealed `inconclusive`: failing to reach the
auditor never resumes anything. `CASSANDRA_NO_AUDIT=1` skips System 2 altogether.

## Licensing a deployment

A license file is optional: a node without one runs in open mode (all features, no agent cap). Set `CASSANDRA_REQUIRE_LICENSE=1` if every node must hold a valid one. Machine-bound licenses use `cassandra --machine-id`
(`/etc/machine-id`); use `--any-machine` licenses with an expiry for containers and cloned VM images.
Locations: `/etc/cassandra/license.json` (systemd and containers; `CASSANDRA_LICENSE`), or
`~/.config/cassandra/license.json` for a user. The agent cap (`--max-agents`) counts live guarded
agents per daemon. Details and the vendor tooling: [licensing.md](licensing.md).

## Operations

| Task | How |
|---|---|
| Stop | `systemctl stop cassandra` / `docker stop` / delete the pod (`SIGTERM`). Agents stay frozen |
| Reopen files / syslog after log rotation | `systemctl reload cassandra` (`SIGHUP`) |
| Resume a frozen agent | `kill -CONT <pid>` after review (its incident is in the vault) |
| List incidents | `ls /var/lib/cassandra/vault`; verify `cassandra --verify-chain /var/lib/cassandra/vault` |
| Read an encrypted incident | `cassandra --decrypt <incident> --out <dir>` (asks for the passphrase) |
| Health | `cassandra --healthcheck [HOST:PORT]` (exit 0 healthy), `/healthz`, `systemctl status` |
| Upgrade | systemd: unpack the new tarball, `sudo ./install.sh`; Docker: pull and `up -d`; Kubernetes: new image, `rollout` |

Environment variables the daemon reads (flags win): `CASSANDRA_MATCH_CMD`, `CASSANDRA_WATCH_CGROUP`,
`CASSANDRA_EXCLUDE_CMD`, `CASSANDRA_EXPORT`, `CASSANDRA_EXPORT_WEBHOOK_TOKEN`,
`CASSANDRA_EXPORT_WEBHOOK_SECRET`, `CASSANDRA_NODE_NAME`, `CASSANDRA_SCORER`, `CASSANDRA_NO_AUDIT`,
`CASSANDRA_EBPF` / `CASSANDRA_EBPF_OPTIONAL` / `CASSANDRA_EBPF_ENFORCE`, `CASSANDRA_EBPF_LOADER`, `CASSANDRA_EBPF_NO_SUDO`,
`CASSANDRA_REQUIRE_ENCRYPTION`, `CASSANDRA_REQUIRE_LICENSE`, plus the settings in [configuration.md](configuration.md).

## What is verified and what is not

Verified on the development machine (WSL2, kernel 6.18, no root):

- unit tests for discovery, export sinks, capability dropping and the manifests, and the
  end-to-end daemon test (a real process is discovered, a fake kernel helper trips it, it is frozen,
  the incident is sealed and exported, `SIGTERM` stops the daemon);
- the supervisor's capability drop and the helper's, **inside a user namespace** (where a process
  holds all capabilities): `CAP_BPF`/`CAP_PERFMON` are removed from the supervisor and everything
  but those two from the helper's C code;
- `systemd-analyze verify` on the unit;
- the Nuitka standalone build (88 MB, starts, `--help`, license check, finds `bin/cassandra-ebpf`);
- the hard eBPF layer loading and enforcing as **root** on the development machine (see [ebpf.md](ebpf.md#the-hard-layer)).

**Not verified**, because it needs a cluster, GitHub or a real service host: the hard layer attaching with only `CAP_BPF` + `CAP_PERFMON` (no root; the tracepoint probes are known to need tracefs access, `fmod_ret` attachment has not been tried under capabilities alone), running the service under systemd with
the file capability and ambient set on a real host; the Docker build and a running container;
the manifests against a live Kubernetes cluster; the GitHub Actions workflows; a standalone build with
Laya bundled; the tracefs behaviour on hosts other than the WSL2 one described above; and
`--watch-cgroup` matching under Kubernetes. Run the checks in [testing.md](testing.md) on a staging
node before relying on it.
