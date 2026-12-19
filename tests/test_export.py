import hashlib
import hmac
import http.server
import json
import os
import socket
import threading
import time
import urllib.request

import pytest

from core.export import ExportError, Exporter, FileSink, parse_spec, split_specs


def wait_for(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def lines(path):
    return [json.loads(l) for l in open(path).read().splitlines() if l]


def test_spec_parsing_and_errors():
    assert split_specs("stdout, file=/a/b.jsonl  metrics=:9") == ["stdout", "file=/a/b.jsonl", "metrics=:9"]
    for bad in ("file", "nonsense", "webhook=ftp://x", "syslog=udp://nohostport"):
        with pytest.raises(ExportError):
            parse_spec(bad)


def test_events_fan_out_to_several_sinks_in_order(tmp_path, capsys):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    ex = Exporter([f"file={a}", f"file={b}", "stdout"])
    for i in range(20):
        ex.emit("tripwire", pid=i, risk=0.9)
    ex.close()
    for f in (a, b):
        got = lines(f)
        assert [e["pid"] for e in got] == list(range(20)) and got[0]["event"] == "tripwire" and got[0]["schema"] == 1
        assert {"time", "host"} <= set(got[0])
    assert len(capsys.readouterr().out.splitlines()) == 20


def test_file_sink_follows_logrotate_and_sighup(tmp_path):
    path = tmp_path / "events.jsonl"
    sink = FileSink(str(path))
    sink.write({"n": 1})
    os.rename(path, tmp_path / "events.jsonl.1")  # logrotate
    sink.write({"n": 2})
    assert lines(path) == [{"n": 2}] and lines(tmp_path / "events.jsonl.1") == [{"n": 1}]
    os.unlink(path)
    sink.write({"n": 3})
    assert lines(path) == [{"n": 3}]
    sink.close()


def test_a_broken_sink_does_not_silence_the_others_or_block(tmp_path):
    good = tmp_path / "good.jsonl"
    class Broken(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(500)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Broken)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ex = Exporter([f"file={good}", f"webhook=http://127.0.0.1:{srv.server_address[1]}/hook"])
    ex.emit("incident", pid=1)
    started = time.time()
    for i in range(100):
        ex.emit("tripwire", pid=i)
    assert time.time() - started < 1  # emit never waits for the dead webhook
    assert wait_for(lambda: len(lines(good)) == 101)
    assert wait_for(lambda: ex.metrics.sink_errors["webhook"] >= 1, timeout=30)
    ex.close(timeout=1)
    srv.shutdown()


def test_full_queue_drops_oldest_and_counts(monkeypatch):
    import core.export as export

    monkeypatch.setattr(export, "QUEUE_MAX", 5)
    release = threading.Event()
    got = []

    class Slow(export.Sink):
        name = "slow"

        def write(self, event):
            release.wait(5)
            got.append(event["pid"])

    ex = Exporter([])
    ex._workers.append(export._Worker(Slow(), ex.metrics, 5))
    for i in range(50):
        ex.emit("tripwire", pid=i)
    assert ex.metrics.dropped >= 40
    release.set()
    ex.close()
    assert got[-1] == 49  # the newest event survived


def test_webhook_signs_and_authenticates(monkeypatch):
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.headers.get("Authorization"), self.headers.get("X-Cassandra-Signature"), body))
            self.send_response(204 if len(seen) > 1 else 500)  # first delivery fails: must be retried
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = {"CASSANDRA_EXPORT_WEBHOOK_TOKEN": "tok", "CASSANDRA_EXPORT_WEBHOOK_SECRET": "s3cret"}
    ex = Exporter([f"webhook=http://127.0.0.1:{srv.server_address[1]}/hook"], env=env)
    ex.emit("incident", pid=7, verdict="breach_confirmed")
    ex.close()
    srv.shutdown()
    assert len(seen) >= 2
    auth, sig, body = seen[-1]
    assert auth == "Bearer tok"
    assert sig == "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert json.loads(body)["verdict"] == "breach_confirmed"


def test_syslog_over_udp_and_unix(tmp_path):
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(5)
    path = str(tmp_path / "log.sock")
    ux = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    ux.bind(path)
    ux.settimeout(5)
    ex = Exporter([f"syslog=udp://127.0.0.1:{rx.getsockname()[1]}", f"syslog={path}"])
    ex.emit("incident", pid=3, verdict="breach_confirmed")
    for sock in (rx, ux):
        msg = sock.recv(65535).decode()
        assert msg.startswith("<130>1 ")  # local0 (16*8) + critical (2)
        assert " cassandra " in msg and json.loads(msg.split(" - ", 1)[1])["pid"] == 3
    ex.close()


def test_metrics_endpoint_and_health(tmp_path):
    state = {"ok": True}
    ex = Exporter(["metrics=127.0.0.1:0"], healthy=lambda: state["ok"])
    host, port = ex.metrics_address
    ex.emit("incident", pid=1)
    ex.emit("incident", pid=2)
    ex.emit("false_alarm", pid=3)
    ex.metrics.gauges["cassandra_agents_guarded"] = 4
    text = urllib.request.urlopen(f"http://{host}:{port}/metrics").read().decode()
    assert 'cassandra_events_total{event="incident"} 2' in text and "cassandra_agents_guarded 4" in text
    assert urllib.request.urlopen(f"http://{host}:{port}/healthz").status == 200
    state["ok"] = False
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(f"http://{host}:{port}/healthz")
    assert err.value.code == 503
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(f"http://{host}:{port}/nope")
    assert err.value.code == 404
    ex.close()


def test_emit_never_raises_without_sinks():
    Exporter([]).emit("daemon_start", anything=object())
