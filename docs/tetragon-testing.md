# Running with Tetragon: what was tested

CASSANDRA's policy engine and companion mode were checked against a real Tetragon, built from its source
(`v1.9.0-pre.0-340-g6ea5d07d4`, agent without Kubernetes support) and run as root next to CASSANDRA's helper on
one kernel: Linux 6.18.58 (WSL2), x86_64, with BTF. These are the results, including the ones that are not flattering.
Nothing here was measured on a cluster, on another kernel or on aarch64.

## Policy compatibility

Every `TracingPolicy` under Tetragon's own `examples/` directory (84 documents) was compiled by CASSANDRA:

- **34 are accepted** and load: file and network monitoring, `lsmhooks`, syscall hooks, overrides on `security_*`
  functions, namespace and capability filters, `GetUrl` and `DNSLookup`.
- **50 are refused**, each with the field and the reason. The largest groups are `tracepoints` (4) and `uprobes` (4),
  argument types CASSANDRA does not read (`skb`, `cred`, `dentry`, `bpf_attr`, `net_device`, `module` and others),
  `podSelector` and `containerSelector`, generated lists (`all-syscalls`), `InMap`, `isNamespacePID` and
  `matchCapabilityChanges`. Several of those policies use `${PLACEHOLDER}` values meant to be filled in first.

So "reads Tetragon policies" means this subset, not all of the language. `cassandra --policy-check FILE` tells you
before anything is loaded.

## Same policies, same agent, three setups

One agent read a watched file three times, opened a file under an `Override` (EACCES) policy, connected to a
watched address and port, and read a file under a `Sigkill` policy. The policies were loaded into Tetragon,
into CASSANDRA, or both.

| Setup | Watched reads | Override | Connect | Sigkill |
|---|---|---|---|---|
| Tetragon only | 6 events | EACCES | 1 event | killed |
| CASSANDRA only | 6 events | EACCES | 1 event | killed |
| Both loaded on the same hooks | both engines reported it | EACCES | both engines reported it | killed |

(The six read events are two per read: the open and the read check. For the last row the event counts of the two engines were
not compared one for one; each reported the agent's calls.) The agent saw one error and one kill however many engines acted. No load errors, no warnings, no change in behaviour with both present.

## Companion mode

- With Tetragon's policies loaded and CASSANDRA's helper guarding, all 9 events Tetragon reported for the agent reached
  the same agent's stream, matched by the host process id the helper reports as `hpid`. The two events where Tetragon
  killed or overrode a call were marked as kernel refusals.
- Through the real command line (`--mode` left at `auto`, Tetragon running, a `tetra` client on the PATH), CASSANDRA
  chose companion mode by itself, the agent's open of a deny-listed file was refused by CASSANDRA's helper and the
  agent was stopped before the call returned, then frozen and audited. Tetragon's own event stream recorded the
  same attempt.
- Killing Tetragon mid-run ends only its stream. The helper stays up, a warning is raised, and the next
  deny-listed open was refused and stopped exactly as before.

## Cost

20,000 opens of one file, with a policy matching them or not, measured in the agent's own loop:

| | unmatched file | matched file (event per open) |
|---|---|---|
| nothing loaded | 0.14 s | 0.12 s |
| Tetragon | 0.14 s | 0.16 s |
| CASSANDRA | 0.20 s | 0.15 s |
| both | 0.20 s | 0.20 s |

That is a few microseconds per open in each case. The numbers are from a single short run on one machine; read
them as an order of magnitude, not a benchmark.

## Bursts and loss

- **Paced**: 5,000 matching opens at about 900 a second (10,000 events). CASSANDRA delivered all 10,000, alone and
  next to Tetragon, and received all 10,000 of Tetragon's events too.
- **Burst**: 20,000 matching opens in 0.16 s, about 250,000 policy events a second. The 8 MB ring buffer
  overflows and events are lost, as they would be in any ring-buffer sensor. CASSANDRA delivered 12,224 of 40,000
  events and counted the other 27,776 against the agent exactly (delivered plus lost equals what was raised). With
  `--ebpf-on-loss trip`, the default, an agent whose events were lost is frozen and audited, so a burst cannot hide
  an action. Tetragon was not measured under the same burst.

## Things that turned out to be true of Tetragon

- A policy file given to `--tracing-policy` loads only its first YAML document. CASSANDRA loads all of them.
- Tetragon also cannot override syscalls on this kernel (`__x64_sys_getcpu() is not modifiable`): there is no
  `CONFIG_FUNCTION_ERROR_INJECTION`. `Override` works on `security_*` hooks only, in both.
- Tetragon's JSON export file lagged and was recreated during runs, so counts were taken from its gRPC stream, which
  is also what companion mode reads.

## Not tested

Kubernetes, several nodes, aarch64, other kernels, Tetragon's enforcer policies, running both for a long time, and
CASSANDRA's `--ebpf-persist` together with Tetragon.
