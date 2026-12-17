"""Local companion (serve.py) over real HTTP on 127.0.0.1. The collector is stubbed: no network."""
import http.client
import json
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import serve  # noqa: E402


@pytest.fixture
def companion(tmp_path, monkeypatch):
    monkeypatch.setattr(serve, "SITE", tmp_path / "local-site")
    serve.ensure_site()
    (tmp_path / "local-site" / "data" / "latest.json").write_text('{"ok": true}')
    calls = []

    def fake_sync():
        calls.append(1)
        return {"generated_at": "2026-12-17T00:00:00+00:00", "sources_ok": 3, "sources_failed": 0}

    server = serve.make_server(0, sync=fake_sync)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield port, calls
    server.shutdown()
    server.server_close()


def req(port, method, path, headers=None, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, headers={"Host": host or f"127.0.0.1:{port}", **(headers or {})})
    r = conn.getresponse()
    body = r.read()
    conn.close()
    return r.status, dict(r.getheaders()), body


def test_serves_console_and_allowlisted_files_only(companion):
    port, _ = companion
    status, headers, body = req(port, "GET", "/")
    assert status == 200 and b"ThreatIntFlux" in body and headers["X-Content-Type-Options"] == "nosniff"
    assert req(port, "GET", "/data/latest.json")[0] == 200
    for path in ("/serve.py", "/../serve.py", "/.git/config", "/data/../../serve.py", "/config/sources.json"):
        assert req(port, "GET", path)[0] == 404, path


def test_host_header_defends_against_dns_rebinding(companion):
    port, _ = companion
    assert req(port, "GET", "/", host="evil.example:8787")[0] == 421
    assert req(port, "POST", "/api/sync", {"X-TIF": "1"}, host="attacker.test")[0] == 421


def test_status_reports_key_presence_never_values(companion, monkeypatch):
    port, _ = companion
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "super-secret-value-123")
    status, _, body = req(port, "GET", "/api/status")
    data = json.loads(body)
    assert status == 200 and data["keys"]["ABUSECH_AUTH_KEY"] is True and b"super-secret-value-123" not in body


def test_sync_requires_custom_header_and_rejects_preflight(companion):
    port, calls = companion
    assert req(port, "POST", "/api/sync")[0] == 403
    assert req(port, "OPTIONS", "/api/sync", {"Origin": "https://evil.example"})[0] == 405
    status, _, body = req(port, "POST", "/api/sync", {"X-TIF": "1"})
    assert status == 200 and json.loads(body)["sources_ok"] == 3 and calls == [1]


def test_sync_failure_redacts_secrets(tmp_path, monkeypatch):
    monkeypatch.setattr(serve, "SITE", tmp_path / "ls")
    monkeypatch.setenv("OTX_API_KEY", "otx-secret-abcdef-999")

    def boom():
        raise RuntimeError("failed with otx-secret-abcdef-999 in message")

    server = serve.make_server(0, sync=boom)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        status, _, body = req(port, "POST", "/api/sync", {"X-TIF": "1"})
        assert status == 500 and b"otx-secret" not in body and b"***" in body
    finally:
        server.shutdown()
        server.server_close()
