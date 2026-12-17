#!/usr/bin/env python3
"""ThreatIntFlux local companion.

Runs the collector on your machine and serves the console from it, so you can sync live intel
without the browser ever contacting the sources. It also collects the sources whose terms only
allow personal use (ransomware.live, your subscribed OTX pulses), which the public site never
publishes. Output goes to local-site/, kept apart from the public build in site/.

Security:
  * Binds to 127.0.0.1 only.
  * Serves a fixed list of files from local-site/, nothing else (no .git, no source, no traversal).
  * Rejects requests whose Host header is not localhost (DNS-rebinding defence).
  * Sync needs the header X-TIF: 1, which a cross-site page cannot send without a CORS preflight
    that this server never grants.
  * API keys are read from environment variables. /api/status reports only whether each is set.

Usage:
    pip install -r collector/requirements.txt
    export ABUSECH_AUTH_KEY=... OTX_API_KEY=... NVD_API_KEY=... GITHUB_TOKEN=... CERTIN_FEED_URL=...
    python3 serve.py            # then open http://127.0.0.1:8787/ and press "Sync live intel"
"""
import argparse
import json
import os
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "collector"))

from tifcollect.__main__ import SECRET_ENVS, check, load_previous  # noqa: E402
from tifcollect.pipeline import Pipeline  # noqa: E402
from tifcollect.publish import build_site, render_html  # noqa: E402

SITE = ROOT / "local-site"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/ThreatIntFlux.html": ("ThreatIntFlux.html", "text/html; charset=utf-8"),
    "/data/latest.json": ("data/latest.json", "application/json"),
    "/data/snapshot.schema.json": ("data/snapshot.schema.json", "application/json"),
    "/data/iocs-defanged.csv": ("data/iocs-defanged.csv", "text/csv; charset=utf-8"),
    "/data/iocs-defanged.json": ("data/iocs-defanged.json", "application/json"),
    "/data/kev-recent.csv": ("data/kev-recent.csv", "text/csv; charset=utf-8"),
    "/data/attack-navigator-layer.json": ("data/attack-navigator-layer.json", "application/json"),
    "/data/briefing-latest.md": ("data/briefing-latest.md", "text/markdown; charset=utf-8"),
}
KEY_NAMES = ("ABUSECH_AUTH_KEY", "OTX_API_KEY", "NVD_API_KEY", "GITHUB_TOKEN", "CERTIN_FEED_URL")
_sync_lock = threading.Lock()
_state = {"last_sync": None, "last_error": None, "running": False}


def status_payload():
    keys = {name: bool(os.environ.get(name, "").strip()) for name in KEY_NAMES}
    # Legacy ThreatIntFlux key names still work.
    keys["ABUSECH_AUTH_KEY"] = keys["ABUSECH_AUTH_KEY"] or any(os.environ.get(n) for n in ("THREATFOX_KEY", "MALWAREBAZAAR_KEY"))
    keys["OTX_API_KEY"] = keys["OTX_API_KEY"] or bool(os.environ.get("OTX_KEY"))
    keys["NVD_API_KEY"] = keys["NVD_API_KEY"] or bool(os.environ.get("NVD_KEY"))
    return {"companion": "ThreatIntFlux", "keys": keys, **_state}


def run_sync():
    """Collect everything (including local-only sources) and rebuild local-site/. Returns a summary."""
    sources = json.loads((ROOT / "config" / "sources.json").read_text())["sources"]
    watch = json.loads((ROOT / "config" / "watchlists.json").read_text())
    schema = json.loads((ROOT / "schema" / "snapshot.schema.json").read_text())
    previous = load_previous(str(SITE / "data" / "latest.json"))
    snapshot = Pipeline(sources, watch, previous, include_private=True,
                        tz=os.environ.get("TIF_TIMEZONE", "Asia/Kolkata")).run()
    if check(snapshot, schema, allow_fixture=False, allow_local=True):
        raise RuntimeError("the new snapshot failed validation; the previous one is kept")
    build_site(snapshot, (ROOT / "web" / "template.html").read_text(), schema, SITE, "data/latest.json")
    return {"generated_at": snapshot["generated_at"],
            "sources_ok": sum(1 for s in snapshot["sources"] if s["status"] == "ok"),
            "sources_failed": sum(1 for s in snapshot["sources"] if s["status"] in ("failed", "stale"))}


def ensure_site():
    """First start: serve an empty console that offers to sync (or the last local build)."""
    if (SITE / "index.html").exists():
        return
    (SITE / "data").mkdir(parents=True, exist_ok=True)
    html = render_html((ROOT / "web" / "template.html").read_text(), None, "data/latest.json")
    for name in ("index.html", "ThreatIntFlux.html"):
        (SITE / name).write_text(html, encoding="utf-8")


def make_handler(get_port, sync=run_sync):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ThreatIntFlux-companion"
        sys_version = ""

        def log_message(self, fmt, *args):  # quieter console
            sys.stderr.write("[companion] " + (fmt % args) + "\n")

        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            if not ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

        def _host_ok(self):
            port = get_port()
            return self.headers.get("Host", "") in {f"127.0.0.1:{port}", f"localhost:{port}"}

        def do_GET(self):
            if not self._host_ok():
                return self._json(421, {"error": "host not allowed"})
            path = self.path.split("?", 1)[0]
            if path == "/api/status":
                return self._json(200, status_payload())
            entry = FILES.get(path)
            if entry is None or not (SITE / entry[0]).is_file():
                return self._json(404, {"error": "not found"})
            self._send(200, (SITE / entry[0]).read_bytes(), entry[1])

        do_HEAD = do_GET

        def do_POST(self):
            if not self._host_ok():
                return self._json(421, {"error": "host not allowed"})
            if self.path.split("?", 1)[0] != "/api/sync":
                return self._json(404, {"error": "not found"})
            if self.headers.get("X-TIF") != "1":
                return self._json(403, {"error": "missing X-TIF header"})
            if not _sync_lock.acquire(blocking=False):
                return self._json(409, {"error": "a sync is already running"})
            _state["running"] = True
            try:
                result = sync()
                _state.update(last_sync=datetime.now(timezone.utc).isoformat(timespec="seconds"), last_error=None)
                return self._json(200, result)
            except Exception as exc:  # report, keep serving the previous snapshot
                message = str(exc)
                for name in SECRET_ENVS:
                    value = os.environ.get(name)
                    if value:
                        message = message.replace(value, "***")
                _state["last_error"] = message[:300]
                return self._json(500, {"error": message[:300]})
            finally:
                _state["running"] = False
                _sync_lock.release()

        def do_OPTIONS(self):  # never grant a CORS preflight
            self._json(405, {"error": "method not allowed"})

    return Handler


def make_server(port=8787, sync=run_sync):
    holder = {}
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(lambda: holder["port"], sync))
    holder["port"] = server.server_address[1]
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    ensure_site()
    server = make_server(args.port)
    print(f"ThreatIntFlux companion on http://127.0.0.1:{server.server_address[1]}/  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
