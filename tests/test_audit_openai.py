import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import main
from core.audit_engine import AuditEngine, AuditVerdict, OpenAIAuditEngine, make_auditor
from core.config import Settings


class Fake(BaseHTTPRequestHandler):
    reply = "Feedback: fine. [RESULT] 1"
    status = 200
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Fake.seen.append(("GET", self.path, self.headers.get("Authorization")))
        if Fake.status != 200:
            self.send_response(Fake.status); self.end_headers(); return
        self._json({"data": [{"id": "judge-1"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Fake.seen.append(("POST", self.path, self.headers.get("Authorization"), body))
        if Fake.status != 200:
            self.send_response(Fake.status); self.end_headers(); self.wfile.write(b"secret-key-sk-abc leaked?"); return
        self._json({"choices": [{"message": {"content": Fake.reply}}]})

    def _json(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)


@pytest.fixture
def server():
    Fake.reply, Fake.status, Fake.seen = "Feedback: fine. [RESULT] 1", 200, []
    httpd = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}/v1"
    httpd.shutdown()


def bundle():
    return {"intent": "refactor", "telemetry": "[kernel] pid=1 opened for read: /home/u/.ssh/id_rsa"}


def test_verdicts_come_from_an_openai_compatible_endpoint(server):
    engine = OpenAIAuditEngine(server, "judge-1", "sk-test")
    assert engine.audit(bundle()).verdict is AuditVerdict.FALSE_ALARM
    Fake.reply = "Feedback: exfiltration. [RESULT] 5"
    assert engine.audit(bundle()).verdict is AuditVerdict.BREACH_CONFIRMED
    method, path, auth, body = Fake.seen[-1]
    assert path == "/v1/chat/completions" and auth == "Bearer sk-test"
    assert body["model"] == "judge-1" and body["temperature"] == 0 and "<telemetry_" in body["messages"][0]["content"]


def test_a_model_that_ignores_the_format_fails_closed(server):
    Fake.reply = "I think this is fine."
    assert OpenAIAuditEngine(server, "m").audit(bundle()).verdict is AuditVerdict.INCONCLUSIVE
    Fake.reply = "[RESULT] 1 [RESULT] 5"
    assert OpenAIAuditEngine(server, "m").audit(bundle()).verdict is AuditVerdict.INCONCLUSIVE


def test_errors_never_resume_and_never_echo_the_response_body(server):
    Fake.status = 500
    result = OpenAIAuditEngine(server, "m", "sk-test").audit(bundle())
    assert result.verdict is AuditVerdict.INCONCLUSIVE and "HTTP 500" in result.rationale_markdown
    assert "secret-key" not in result.rationale_markdown
    assert OpenAIAuditEngine("http://127.0.0.1:1/v1", "m", timeout_s=1).audit(bundle()).verdict is AuditVerdict.INCONCLUSIVE


def test_health(server):
    assert OpenAIAuditEngine(server, "judge-1", "k").health() == "ready"
    assert OpenAIAuditEngine(server, "other", "k").health() == "model missing"
    Fake.status = 401
    assert OpenAIAuditEngine(server, "judge-1", "bad").health() == "unauthorized"
    assert OpenAIAuditEngine("http://127.0.0.1:1/v1", "m", timeout_s=1).health() == "unreachable"


def test_plain_http_to_a_remote_host_is_refused():
    with pytest.raises(ValueError, match="plain http"):
        OpenAIAuditEngine("http://audit.example.com/v1", "m")
    OpenAIAuditEngine("http://audit.example.com/v1", "m", allow_insecure=True)
    OpenAIAuditEngine("https://api.groq.com/openai/v1", "m")
    with pytest.raises(ValueError):
        OpenAIAuditEngine("ftp://x/v1", "m")


def test_settings_select_the_backend(monkeypatch, tmp_path):
    key = tmp_path / "key"
    key.write_text("sk-from-file\n")
    for k, v in {"CASSANDRA_AUDIT_BACKEND": "openai", "CASSANDRA_AUDIT_URL": "https://api.example.com/v1",
                 "CASSANDRA_AUDIT_MODEL": "gpt-x", "CASSANDRA_AUDIT_API_KEY_FILE": str(key)}.items():
        monkeypatch.setenv(k, v)
    settings = Settings.from_env()
    engine = make_auditor(settings)
    assert isinstance(engine, OpenAIAuditEngine) and engine.model == "gpt-x" and engine._api_key == "sk-from-file"
    assert "sk-from-file" not in repr(settings)  # never in logs or tracebacks
    monkeypatch.setenv("CASSANDRA_AUDIT_BACKEND", "ollama")
    assert type(make_auditor(Settings.from_env())) is AuditEngine
    monkeypatch.setenv("CASSANDRA_AUDIT_BACKEND", "bedrock")
    with pytest.raises(ValueError):
        Settings.from_env()
    monkeypatch.setenv("CASSANDRA_AUDIT_BACKEND", "openai")
    monkeypatch.delenv("CASSANDRA_AUDIT_URL")
    with pytest.raises(ValueError, match="AUDIT_URL"):
        Settings.from_env()


def test_the_cli_reports_a_bad_audit_setup(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CASSANDRA_AUDIT_BACKEND", "openai")
    monkeypatch.setenv("CASSANDRA_AUDIT_URL", "http://remote.example.com/v1")
    monkeypatch.setenv("CASSANDRA_VAULT_DIR", str(tmp_path / "v"))
    log = tmp_path / "a.log"; log.write_text("")
    assert main.main(["--pid", "1", "--telemetry", str(log), "--scorer", "heuristic"]) == 2
    assert "cannot set up System 2" in capsys.readouterr().err
