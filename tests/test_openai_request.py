import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from triage import providers
from tests.test_safety import rules_only  # noqa: F401  (autouse fixture clears credentials)


@pytest.fixture
def fake_openai(monkeypatch):
    """Local server standing in for the OpenAI API; records each request body."""
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            body = json.dumps({"id": "x", "object": "chat.completion", "created": 0, "model": "m", "choices": [
                {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "{}"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("OPENAI_API_KEY", "test")
    monkeypatch.setenv("OPENAI_BASE_URL", f"http://127.0.0.1:{server.server_port}/v1")
    yield requests
    server.shutdown()


def test_reasoning_model_gets_reasoning_effort_and_no_temperature(fake_openai, monkeypatch):
    monkeypatch.setenv("LLM_MODEL", "some-reasoning-model")
    monkeypatch.setenv("LLM_REASONING_EFFORT", "high")
    providers.complete("openai", "sys", [{"role": "user", "content": "hi"}])
    sent = fake_openai[0]
    assert sent["model"] == "some-reasoning-model"
    assert sent["reasoning_effort"] == "high"
    assert "temperature" not in sent


def test_non_reasoning_model_keeps_temperature(fake_openai, monkeypatch):
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")
    providers.complete("openai", "sys", [{"role": "user", "content": "hi"}])
    sent = fake_openai[0]
    assert sent["temperature"] == 0
    assert "reasoning_effort" not in sent
