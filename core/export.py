"""Event export: where CASSANDRA tells the outside world what it saw and did.

Like Falco and Tetragon, the daemon emits one JSON object per event to any number of sinks at once:

    stdout                       JSON lines on stdout (containers, ``journalctl -u cassandra``)
    file=/var/log/cassandra/events.jsonl      appended; reopened on SIGHUP and when the file is rotated
    syslog[=/dev/log | udp://host:514 | tcp://host:514]   RFC 5424 messages carrying the JSON
    webhook=https://siem.example/hook         POST, retried; ``CASSANDRA_EXPORT_WEBHOOK_TOKEN`` adds
                                             ``Authorization: Bearer`` and ``..._SECRET`` an HMAC header
    metrics=127.0.0.1:9464       Prometheus text format on /metrics, plus /healthz (a scrape target,
                                 not related to the Prometheus *auditor model*)

Export never blocks guarding: events go through a bounded queue to a worker thread, and when a
sink is slow or down the oldest events are dropped and counted (``cassandra_export_dropped_total``)
rather than stalling a freeze. Event contents are the structured facts (pids, scores, verdicts,
incident paths), never raw agent telemetry or kernel arguments, so secrets in agent logs are not
forwarded.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import queue
import socket
import sys
import threading
import time
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

log = logging.getLogger("cassandra.export")

SCHEMA = 1
QUEUE_MAX = 10_000
HOSTNAME = os.environ.get("CASSANDRA_NODE_NAME") or socket.gethostname()  # in Kubernetes: the node, not the pod

# event kinds (the "event" field); documented in docs/deployment.md
KINDS = (
    "daemon_start", "daemon_stop", "agent_guarded", "agent_gone", "agent_unguarded", "tripwire",
    "incident", "false_alarm", "released", "terminated", "frozen", "kernel_lost", "license_invalid",
)
SEVERITY = {  # syslog severity numbers
    "incident": 2, "kernel_lost": 3, "license_invalid": 3, "agent_unguarded": 4, "tripwire": 4,
    "terminated": 4, "frozen": 4, "false_alarm": 5,
}


class ExportError(ValueError):
    """A ``--export`` specification that cannot be used."""


def healthcheck(target: str | None = None, timeout: float = 3.0) -> bool:
    """GET /healthz on the metrics endpoint (for Docker HEALTHCHECK and Kubernetes exec probes)."""
    if not target:
        for spec in split_specs(os.environ.get("CASSANDRA_EXPORT", "")):
            if spec.startswith("metrics="):
                target = spec.partition("=")[2]
        target = target or "127.0.0.1:9464"
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    if host in ("", "0.0.0.0", "::"):
        host = "127.0.0.1"
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=timeout) as resp:  # noqa: S310
            return resp.status == 200
    except OSError:
        return False


def make_event(kind: str, **fields) -> dict:
    return {"schema": SCHEMA, "time": time.time(), "host": HOSTNAME, "event": kind, **fields}


class Sink:
    name = "sink"

    def write(self, event: dict) -> None:  # called on the export worker thread
        raise NotImplementedError

    def reopen(self) -> None:  # SIGHUP
        pass

    def close(self) -> None:
        pass


class StdoutSink(Sink):
    name = "stdout"

    def __init__(self, stream=None) -> None:
        self.stream = stream

    def write(self, event: dict) -> None:
        out = self.stream or sys.stdout
        out.write(json.dumps(event, separators=(",", ":"), default=str) + "\n")
        out.flush()


class FileSink(Sink):
    name = "file"

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self._fh = None
        self._ident: tuple[int, int] | None = None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._open()

    def _open(self) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        self._fh = os.fdopen(fd, "a", buffering=1)
        st = os.fstat(fd)
        self._ident = (st.st_dev, st.st_ino)

    def _rotated(self) -> bool:
        try:
            st = os.stat(self.path)
        except OSError:
            return True
        return (st.st_dev, st.st_ino) != self._ident

    def write(self, event: dict) -> None:
        if self._fh is None or self._rotated():  # logrotate moved the file: follow the new one
            self.reopen()
        self._fh.write(json.dumps(event, separators=(",", ":"), default=str) + "\n")

    def reopen(self) -> None:
        self.close()
        self._open()

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


class SyslogSink(Sink):
    name = "syslog"
    FACILITY = 16  # local0

    def __init__(self, target: str = "/dev/log") -> None:
        self.target = target or "/dev/log"
        self._sock: socket.socket | None = None
        self._connect()

    def _connect(self) -> None:
        t = self.target
        if t.startswith(("udp://", "tcp://")):
            scheme, _, rest = t.partition("://")
            host, _, port = rest.rpartition(":")
            if not host or not port.isdigit():
                raise ExportError(f"syslog target {t!r} needs host:port")
            kind = socket.SOCK_DGRAM if scheme == "udp" else socket.SOCK_STREAM
            sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, kind)
            sock.settimeout(5)
            sock.connect((host.strip("[]"), int(port)))
        else:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                sock.connect(t)
            except OSError:
                sock.close()
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(t)
        self._sock = sock

    def write(self, event: dict) -> None:
        sev = SEVERITY.get(event.get("event", ""), 6)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(event.get("time", time.time())))
        body = json.dumps(event, separators=(",", ":"), default=str)
        msg = f"<{self.FACILITY * 8 + sev}>1 {ts} {event.get('host', HOSTNAME)} cassandra {os.getpid()} {event.get('event')} - {body}"
        data = msg.encode()
        if self._sock is None:
            self._connect()
        try:
            self._sock.send(data + (b"\n" if self._sock.type == socket.SOCK_STREAM else b""))
        except OSError:
            self._sock = None
            raise

    def reopen(self) -> None:
        self.close()
        self._connect()

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None


class WebhookSink(Sink):
    name = "webhook"
    ATTEMPTS = 3

    def __init__(self, url: str, token: str | None = None, secret: str | None = None, timeout: float = 5.0) -> None:
        if not url.startswith(("http://", "https://")):
            raise ExportError(f"webhook target must be an http(s) URL, got {url!r}")
        self.url, self.token, self.secret, self.timeout = url, token, secret, timeout

    def write(self, event: dict) -> None:
        body = json.dumps(event, separators=(",", ":"), default=str).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "cassandra-export/1"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if self.secret:
            headers["X-Cassandra-Signature"] = "sha256=" + hmac.new(self.secret.encode(), body, hashlib.sha256).hexdigest()
        last: Exception | None = None
        for attempt in range(self.ATTEMPTS):
            try:
                req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - scheme checked above
                    if resp.status < 300:
                        return
                    last = OSError(f"HTTP {resp.status}")
            except OSError as exc:
                last = exc
            time.sleep(min(0.2 * 2**attempt, 2))
        raise OSError(f"webhook {self.url}: {last}")


class Metrics:
    """Counters and gauges, rendered in the Prometheus text format."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events: Counter = Counter()
        self.sink_errors: Counter = Counter()
        self.dropped = 0
        self.gauges: dict[str, float] = {}
        self.started = time.time()

    def count(self, kind: str) -> None:
        with self._lock:
            self.events[kind] += 1

    def render(self) -> str:
        with self._lock:
            lines = [
                "# HELP cassandra_events_total Events emitted, by kind.",
                "# TYPE cassandra_events_total counter",
                *(f'cassandra_events_total{{event="{k}"}} {v}' for k, v in sorted(self.events.items())),
                "# HELP cassandra_export_dropped_total Events dropped because an export queue was full.",
                "# TYPE cassandra_export_dropped_total counter",
                f"cassandra_export_dropped_total {self.dropped}",
                "# HELP cassandra_export_errors_total Failed deliveries, by sink.",
                "# TYPE cassandra_export_errors_total counter",
                *(f'cassandra_export_errors_total{{sink="{k}"}} {v}' for k, v in sorted(self.sink_errors.items())),
                "# HELP cassandra_uptime_seconds Seconds since the daemon started.",
                "# TYPE cassandra_uptime_seconds gauge",
                f"cassandra_uptime_seconds {time.time() - self.started:.0f}",
            ]
            for name, value in sorted(self.gauges.items()):
                lines += [f"# TYPE {name} gauge", f"{name} {value}"]
        return "\n".join(lines) + "\n"


class MetricsServer:
    name = "metrics"

    def __init__(self, bind: str, metrics: Metrics, healthy=lambda: True) -> None:
        host, _, port = bind.rpartition(":")
        if not port.isdigit():
            raise ExportError(f"metrics target needs host:port, got {bind!r}")
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path.split("?")[0] == "/metrics":
                    body, code, ctype = metrics.render().encode(), 200, "text/plain; version=0.0.4"
                elif self.path.split("?")[0] in ("/healthz", "/readyz"):
                    ok = outer.healthy()
                    body, code, ctype = (b"ok\n" if ok else b"unhealthy\n"), (200 if ok else 503), "text/plain"
                else:
                    body, code, ctype = b"not found\n", 404, "text/plain"
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # noqa: D401 - silence per-request logging
                pass

        self.healthy = healthy
        self.httpd = ThreadingHTTPServer((host.strip("[]") or "127.0.0.1", int(port)), Handler)
        self.address = self.httpd.server_address
        self._thread = threading.Thread(target=self.httpd.serve_forever, name="metrics-http", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def parse_spec(spec: str, env: dict | None = None) -> Sink | str:
    """Build a sink from ``kind[=target]``; the string ``"metrics"`` marks the metrics endpoint."""
    env = os.environ if env is None else env
    kind, _, target = spec.strip().partition("=")
    kind = kind.lower()
    if kind == "stdout":
        return StdoutSink()
    if kind == "file":
        if not target:
            raise ExportError("file export needs a path: file=/var/log/cassandra/events.jsonl")
        return FileSink(target)
    if kind == "syslog":
        return SyslogSink(target or "/dev/log")
    if kind == "webhook":
        return WebhookSink(target, env.get("CASSANDRA_EXPORT_WEBHOOK_TOKEN"), env.get("CASSANDRA_EXPORT_WEBHOOK_SECRET"))
    if kind == "metrics":
        return "metrics=" + (target or "127.0.0.1:9464")
    raise ExportError(f"unknown export {spec!r} (stdout, file=PATH, syslog[=TARGET], webhook=URL, metrics=HOST:PORT)")


def split_specs(raw: str) -> list[str]:
    return [p for p in raw.replace(",", " ").split() if p]


class _Worker:
    """One sink, its own bounded queue and thread: a slow or dead sink never delays the others."""

    def __init__(self, sink: Sink, metrics: Metrics, maxsize: int) -> None:
        self.sink, self.metrics = sink, metrics
        self.queue: queue.Queue[dict | None] = queue.Queue(maxsize=maxsize)
        self.thread = threading.Thread(target=self._run, name=f"export-{sink.name}", daemon=True)
        self.thread.start()

    def put(self, event: dict) -> None:
        try:
            self.queue.put_nowait(event)
        except queue.Full:
            try:  # drop the oldest, keep the newest: the latest state matters most
                self.queue.get_nowait()
                self.queue.put_nowait(event)
            except (queue.Empty, queue.Full):
                pass
            self.metrics.dropped += 1

    def _run(self) -> None:
        while True:
            event = self.queue.get()
            if event is None:
                return
            try:
                self.sink.write(event)
            except Exception as exc:  # noqa: BLE001 - one broken sink must not stop the daemon
                self.metrics.sink_errors[self.sink.name] += 1
                log.error("export to %s failed: %s", self.sink.name, exc)

    def stop(self, timeout: float) -> None:
        try:
            self.queue.put(None, timeout=1)
        except queue.Full:
            pass
        self.thread.join(timeout)
        self.sink.close()


class Exporter:
    """Fan one event stream out to every sink without ever blocking the caller."""

    def __init__(self, specs: list[str] | None = None, env: dict | None = None, healthy=lambda: True) -> None:
        self.metrics = Metrics()
        self._workers: list[_Worker] = []
        self._server: MetricsServer | None = None
        for spec in specs or []:
            made = parse_spec(spec, env)
            if isinstance(made, str):
                self._server = MetricsServer(made.partition("=")[2], self.metrics, healthy)
            else:
                self._workers.append(_Worker(made, self.metrics, QUEUE_MAX))

    @property
    def active(self) -> bool:
        return bool(self._workers) or self._server is not None

    @property
    def metrics_address(self):
        return self._server.address if self._server else None

    def emit(self, kind: str, **fields) -> None:
        """Queue an event. Safe from any thread; never raises, never blocks."""
        event = make_event(kind, **fields)
        self.metrics.count(kind)
        for worker in self._workers:
            worker.put(event)

    def reopen(self) -> None:
        for worker in self._workers:
            try:
                worker.sink.reopen()
            except Exception as exc:  # noqa: BLE001
                log.error("reopening %s failed: %s", worker.sink.name, exc)

    def close(self, timeout: float = 10.0) -> None:
        for worker in self._workers:
            worker.stop(timeout)
        if self._server is not None:
            self._server.close()
