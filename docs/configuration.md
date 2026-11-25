# Configuration

CASSANDRA is configured through `CASSANDRA_*` environment variables and command-line flags. Flags win over environment variables, which win over built-in defaults.

## Environment variables

| Variable | Type | Default | Description |
|---|---|---|---|
| `CASSANDRA_RISK_THRESHOLD` | float | `0.75` | System 1 risk score above which the agent is frozen. The comparison is strictly greater-than. |
| `CASSANDRA_VLLM_URL` | URL | `http://localhost:8000/v1` | Base URL of the OpenAI-compatible server. CASSANDRA calls `<url>/completions`. |
| `CASSANDRA_AUDIT_MODEL` | string | `prometheus-eval/prometheus-7b-v2` | Model name sent in the request body. Must match the model the server loaded. |
| `CASSANDRA_VAULT_DIR` | path | `quarantine_vault` | Directory where incident bundles are created. Relative paths resolve against the working directory. |
| `CASSANDRA_AUDIT_TIMEOUT` | seconds | `120` | How long to wait for the auditor. On timeout the verdict is `inconclusive`. |
| `CASSANDRA_BREACH_SCORE` | int 1–5 | `4` | Prometheus score at or above which a breach is confirmed. |

An invalid number (for example `CASSANDRA_RISK_THRESHOLD=high`) raises `ValueError` at startup rather than silently falling back to the default.

## Command-line flags

| Flag | Required | Description |
|---|---|---|
| `--pid PID` | yes, unless `--verify` | PID of the agent. The process and all descendants are frozen together. |
| `--telemetry PATH` | yes, unless `--verify` | Log file or named pipe to tail. |
| `--workspace DIR` | no | Agent sandbox to mirror into the bundle. Without it, `quarantined_files_snapshot/` is created empty. |
| `--intent TEXT` | no | Declared task, shown to the auditor and passed to the scorer. |
| `--threshold FLOAT` | no | Overrides `CASSANDRA_RISK_THRESHOLD`. |
| `--scorer {laya,heuristic}` | no | `laya` (default) is not implemented yet and exits `2`. `heuristic` uses the rule-based scorer. |
| `--verify INCIDENT_DIR` | no | Verify a sealed incident and exit. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The telemetry stream ended and no incident was left unresolved, or `--verify` found every file intact. |
| `1` | An incident was quarantined and the agent is still frozen, or `--verify` found modified or missing files. |
| `2` | Setup error: Laya model unavailable, or `--verify` target has no manifest. Bad flags exit `2` via argparse. |

## Tuning

**Risk threshold.** Lower values freeze more often and send more windows to the auditor; higher values miss subtler drift. Because the auditor can resume false alarms for the cost of one GPU pass, it is usually better to err low. Remember a score exactly equal to the threshold does *not* trip.

**Breach score.** At the default of `4`, the auditor must say the behavior *likely* violates intent. Setting it to `5` confirms only clear breaches, and anything scoring 4 then becomes `inconclusive` and is still quarantined, so lowering confidence never causes an unaudited resume. Only scores 1–2 resume.

**Audit timeout.** Size it to your GPU. A first request after the server starts can be slow while the model warms up. A timeout is not an error for safety purposes: it freezes the agent and seals the evidence.

**Window size.** `Sniffer(window_size=...)` (4096 characters by default) is set in code. Larger windows give the scorer more context per pass but delay detection of a burst; the idle flush ensures short bursts are still delivered promptly.

## vLLM server

The reference launch command, with the GPU share capped so the server can coexist with other work:

```bash
python3 -m vllm.entrypoints.openai.api_server \
    --model prometheus-eval/prometheus-7b-v2 \
    --port 8000 \
    --gpu-memory-utilization 0.40
```

If you change `--port` or `--host`, set `CASSANDRA_VLLM_URL` to match. Bind the server to `127.0.0.1` unless you have a reason not to: the telemetry sent to it may contain secrets from the agent's environment.
