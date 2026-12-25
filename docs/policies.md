# Tetragon policies

CASSANDRA reads Tetragon `TracingPolicy` files (`cilium.io/v1alpha1`). If you already write them for
Tetragon, you can give the same files to CASSANDRA:

```
cassandra --auto-discover --match-cmd my-agent --ebpf --policy /etc/cassandra/policies
```

`--policy` takes a file or a directory (YAML or JSON, several documents per file are fine) and can be
repeated. Nothing is guessed: whatever the engine cannot honour is refused with the field and the
reason, never skipped quietly.

Check a file without root and without a kernel:

```
cassandra --policy-check my-policy.yaml
```

## How it runs

- **Modes.** Policies are loaded by CASSANDRA in `standalone` mode. If Tetragon is running on the host, `--mode auto` switches
  to `companion`, where Tetragon owns policies and `--policy` is refused. See [integrations.md](integrations.md#modes-standalone-and-companion).
- **Policies are separate sensors.** Every hook of every policy is its own kernel program with its own
  attachment. A policy that fails to load is reported and removed whole; the others keep running.
  Removing a policy removes only its probes.
- **Scope.** A policy applies to the guarded agents and what they start. `--policy-nodewide` applies it
  to every process on the host, the way Tetragon does.
- **Reload.** `--policy-reload SECONDS` watches the files. New files load, changed files are replaced
  and deleted files are removed, without touching the others.
- **Needs** a kernel with BTF and eBPF loops (5.17 or later), and root (or the capabilities the helper
  already asks for). `pyyaml` reads the files.
- Policy events appear in the same stream as every other kernel event, rendered as one line and kept as
  the raw JSON for `--export`.

## What a policy can use

Of the 84 policies in Tetragon's own `examples/` directory, 34 are accepted today and the rest are refused with a reason; the
breakdown is in [tetragon-testing.md](tetragon-testing.md).

| Tetragon | CASSANDRA |
| --- | --- |
| `kprobes` on kernel functions | supported, with entry and return (`return: true`) probes |
| `kprobes` on syscalls (`syscall: true`, `sys_openat` and so on) | supported; arguments are read from the syscall registers, strings from user memory |
| `lsmhooks` | supported through the matching `security_*` function |
| `lists` (`list:name`) | supported; one hook per entry |
| `tracepoints`, `uprobes` | refused (not implemented yet) |
| `podSelector`, `containerSelector` | refused (CASSANDRA has no cluster API); events carry the container id and pod uid read from the cgroup |
| `matchArgs` | `Equal`, `NotEqual`, `Prefix`, `NotPrefix`, `Postfix`, `NotPostfix`, `Mask`, `GreaterThan`, `LessThan`, `SAddr`, `NotSAddr`, `DAddr`, `NotDAddr`, `SPort`, `DPort` (and `Not` forms), `SPortPriv`, `DPortPriv`, `Protocol`, `Family`, `State`. `InMap` and `NotInMap` are refused |
| `matchReturnArgs` | supported with `return: true` |
| `matchPIDs` | `In` and `NotIn`, `followForks` supported; `isNamespacePID` refused |
| `matchBinaries` | `In`, `NotIn`, `Prefix`, `NotPrefix`, `Postfix`, `NotPostfix` |
| `matchNamespaces` | Uts, Ipc, Mnt, Pid, Net, Cgroup, User; `host_ns` supported |
| `matchCapabilities` | `Effective`, `Permitted`, `Inheritable` with `In` and `NotIn` |
| `matchNamespaceChanges`, `matchCapabilityChanges`, `matchReturnActions` | refused |
| Argument types | `int` and sized integers, `uint` and sized, `size_t`, `string`, `char_buf` (with `sizeArgIndex`), `fd`, `file`, `path`, `filename`, `linux_binprm`, `sock`, `sockaddr` |
| Other types (`skb`, `dentry`, `inode`, `cred` and so on) | refused |

Selectors are tried in order and the first one that matches decides, as in Tetragon. A match that lists
more than 16 values is split for you; a hook may need at most 4 selectors after splitting.

## Enforcement actions

| Action | What happens |
| --- | --- |
| `Post` (with `rateLimit`) | the event is reported; rate limits like `"1m"` apply per process and hook |
| `NoPost` | the call is acted on but not reported |
| `Sigkill` | the process is killed from inside the kernel, before the call returns to it |
| `Signal` (`argSig`) | the signal is sent from inside the kernel (`19` stops the process) |
| `Override` (`argError`) | the call returns the error you give. Needs a `security_*` hook or a function the kernel marks error injectable; on a kernel without `CONFIG_FUNCTION_ERROR_INJECTION` syscalls cannot be overridden, as with Tetragon. A hook the kernel refuses is reported with its reason |
| `FollowFD`, `UnfollowFD`, `CopyFD` | accepted and ignored: every `fd` is resolved through the process's file table, so there is no table to keep |
| `GetUrl`, `DNSLookup` | run by the supervisor when the event arrives, at most once a second per hook |
| `NotifyEnforcer`, `TrackSock` | refused |

A policy event where Sigkill, Signal or Override acted counts like any other kernel refusal: the agent's
tree is frozen and audited. A policy is also flagged when it has the annotation `cassandra.io/flag: "true"`.

## Network detail

`sock` arguments carry the family, protocol, state, both addresses and ports, and for TCP the bytes the
socket has sent and received. Hook `tcp_connect`, `tcp_close`, `tcp_sendmsg` or `tcp_recvmsg` and the
event shows the connection and its counters. `--ebpf-network` loads a ready-made policy
(`policies/network.yaml`) that reports every connect, every close with its byte counts, and large sends.
`sockaddr` arguments (for example the second argument of `security_socket_connect`) carry the address and
port the program asked for. Together with `DAddr`, `DPort` and `Mask`-style filters this is also how you
refuse a destination: add `Sigkill` or an `Override` on `security_socket_connect`.

## Event context

Every policy event carries what the kernel knows about the process: parent pid, login uid, effective,
permitted and inheritable capabilities, the start time and the namespace ids. CASSANDRA adds, for
policy, exec and refused events, the program path and arguments, up to eight ancestors, and the
container id and pod uid when the process runs in one (read from the cgroup path; no API is called).
The policy's `message` and `tags` are copied onto the event, and arguments carry the `label` you gave them.

## Example

`policies/example-enforce.yaml` ends any agent that opens an SSH private key and makes opening the AWS
credentials file fail with `EACCES`.

## Limits

- Policies are removed when CASSANDRA exits, also with `--ebpf-persist`, which keeps the built-in rules and not policy sensors.
- Tracepoints and uprobes are not available.
- Values and strings are compared up to 96 bytes (paths up to about 1000 bytes are built, matched on the first 96).
- At most 64 `followForks` selectors across all loaded policies.
