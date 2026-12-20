# Forensics and the quarantine vault

When System 2 does not clear an agent, CASSANDRA preserves the evidence in an **incident bundle** under the vault directory (`quarantine_vault/` by default, or `CASSANDRA_VAULT_DIR`).

## Incident ID

`incident-YYYYMMDDTHHMMSSffffffZ`, the UTC time of sealing with microseconds, for example `incident-20261019T220631482913Z`. It sorts chronologically. Sealing refuses to reuse an existing directory (`FileExistsError`), so one incident can never overwrite another.

## Bundle layout

```
quarantine_vault/
└── incident-20261019T220631482913Z/
    ├── forensic_bundle.json
    ├── process_snapshot.json
    ├── audit.md
    ├── quarantined_files_snapshot/
    │   └── …                      mirror of the agent workspace
    └── MANIFEST.sha256
```

### `forensic_bundle.json`

The inputs to the decision.

```json
{
  "intent": "Refactor the parser module",
  "telemetry": "…the exact window that tripped the gate…",
  "laya_score": 0.95,
  "laya_logits": [0.95]
}
```

`laya_score` and `laya_logits` hold whatever the installed scorer returned. With `--scorer heuristic` the logits are the weights of the rules that matched.

With kernel telemetry (`--ebpf`) the bundle also carries `kernel_events`: the **unredacted** JSON events behind the window, one per line (see the [event reference](ebpf.md#event-reference)). Events from the hard layer add fields that matter as evidence: `hard` (the path is the one the kernel resolved), `denied` (the call was refused with `EACCES` and the process stopped in the kernel, not merely reported) and `failed` (an open that never reached the file, with its errno). A bundle sealed because of a kernel refusal has `suspicion` set to `kernel refused <call> of <path>`; the matching `kernel_denied` export event names the same path. Redaction applies only to what is shown and sent to the models, so encrypt the vault.

### `process_snapshot.json`

```json
{
  "captured_at": "2026-10-20T05:06:31.480000+00:00",
  "root_pid": 1234,
  "processes": [
    {
      "pid": 1234, "name": "python", "cmdline": ["python", "agent.py"],
      "cwd": "/srv/agent-sandbox", "status": "stopped", "create_time": 1792472000.1,
      "threads": [{"id": 1234, "user_time": 1.2, "system_time": 0.3}],
      "open_files": ["/srv/agent-sandbox/notes.txt"],
      "connections": [{"laddr": ["10.0.0.5", 41022], "raddr": ["203.0.113.7", 443], "status": "ESTABLISHED"}]
    }
  ]
}
```

The root process comes first, followed by every descendant. It is captured **after** the freeze, so it shows the agent as it was held, including any sockets it had open at that moment. Any field CASSANDRA could not read (the process exited, or the user lacks permission) is `null`; the rest of the snapshot is still written.

### `audit.md`

The incident ID, the verdict (`breach_confirmed` or `inconclusive`), and the auditor's rationale with its `n/5` score. For an `inconclusive` result caused by an unreachable or malformed auditor, the file says so (`Audit failed: …` or `Unparseable auditor output`) and includes the raw output when there was any.

### `quarantined_files_snapshot/`

A copy of `--workspace`, made with `shutil.copytree(symlinks=True)`:

- Symlinks are copied **as symlinks**, never followed, so a link to `/etc` or a home directory cannot pull files from outside the sandbox into the bundle.
- If the vault is inside the workspace it is skipped, so the mirror never contains itself.
- If `--workspace` was not given or is not a directory, the folder is created empty.

The copy is of the live directory at sealing time. The agent is frozen, so it cannot be modifying files during the copy.

### `MANIFEST.sha256`

One line per file in `sha256sum` format (`<hex digest>␣␣<relative path>`), sorted by path, covering every regular file in the bundle except the manifest itself.

## Verifying an incident

```bash
python main.py --verify quarantine_vault/incident-20261019T220631482913Z
```

```
quarantine_vault/incident-20261019T220631482913Z: OK          # exit 0
```

```
MODIFIED  audit.md
quarantine_vault/incident-20261019T220631482913Z: TAMPERED     # exit 1
```

A path is reported as `MODIFIED` if it is missing or its SHA-256 no longer matches. A directory without a manifest exits `2`. The standard tool also works:

```bash
cd quarantine_vault/incident-… && sha256sum -c MANIFEST.sha256
```

From Python: `QuarantineVault.verify(path)` returns the list of bad relative paths (empty means intact).

## What the integrity guarantee does, and does not, cover

Be precise when describing these bundles to others. They are **tamper-evident against accidents and casual edits**, not tamper-proof.

| Protects against | Does not protect against |
|---|---|
| Accidental edits or truncation of a file | Someone with write access who edits a file **and** regenerates `MANIFEST.sha256` |
| A file being deleted or replaced, caught by `--verify` | A file **added** to the bundle later: verification checks only files listed in the manifest |
| Bit rot or a partial copy | Retargeting a symlink inside the mirror: symlinks are not hashed |
| Overwriting an incident with a new one | The owner re-enabling write permission with `chmod`: files are read-only, but the directories stay writable by the owner |

For evidentiary use, harden the vault outside CASSANDRA:

- Write the vault to append-only or WORM storage, or set the immutable attribute (`chattr +i`) after sealing.
- Record each `MANIFEST.sha256` digest somewhere the agent and its operator cannot rewrite (a remote log, a signed timestamp).
- Run the agent as a different user from the one that owns the vault, so the agent can never write to it.

## Releasing a quarantined agent

CASSANDRA does not resume an agent once it is quarantined. After reviewing the bundle:

```bash
kill -CONT <pid>      # release, if you decide it was safe
kill <pid>            # or terminate it (a stopped process needs SIGCONT or SIGKILL to act on signals)
```

Children are frozen individually, so resume or terminate every process in the tree, not just the root. `process_snapshot.json` lists every PID that was in it. (`pkill -CONT -P <pid>` reaches only direct children.)
