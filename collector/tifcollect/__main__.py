"""Command line: python -m tifcollect run|build|validate

  run       collect all enabled sources, write a validated snapshot and build the site
  build     rebuild the site from an existing snapshot (no network)
  validate  check a snapshot against the schema and safety rules
"""
import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from tifcollect.pipeline import Pipeline
from tifcollect.publish import build_site
from tifcollect.validate import safety_errors, schema_errors, secret_values

ROOT = Path(__file__).resolve().parents[2]  # public/
SECRET_ENVS = ("ABUSECH_AUTH_KEY", "THREATFOX_KEY", "MALWAREBAZAAR_KEY", "NVD_API_KEY", "NVD_KEY", "GITHUB_TOKEN", "OTX_API_KEY", "OTX_KEY")


def load_previous(location: Optional[str]) -> Optional[Dict[str, Any]]:
    """Last-known-good snapshot: a local path or an https URL (the currently published site)."""
    if not location:
        return None
    try:
        if location.startswith("https://"):
            req = urllib.request.Request(location, headers={"User-Agent": "ThreatIntFlux-Public-Collector"})
            with urllib.request.urlopen(req, timeout=30) as response:
                body = response.read(30_000_000)
        elif location.startswith("http://"):
            print("previous snapshot must be https or a local file; ignoring", file=sys.stderr)
            return None
        else:
            path = Path(location)
            if not path.exists():
                return None
            body = path.read_bytes()
        data = json.loads(body)
        if isinstance(data, dict) and data.get("schema_version") == "1.0":
            print(f"previous snapshot: {data.get('generated_at')}")
            return data
    except Exception as exc:  # no previous snapshot is a normal first-run condition
        print(f"previous snapshot unavailable ({type(exc).__name__}); continuing without it")
    return None


def check(snapshot: Dict[str, Any], schema: Dict[str, Any], allow_fixture: bool, allow_local: bool = False) -> int:
    errors = schema_errors(snapshot, schema) + safety_errors(snapshot, secret_values(SECRET_ENVS), allow_fixture, allow_local)
    for error in errors:
        print(f"  INVALID: {error}", file=sys.stderr)
    return 1 if errors else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="tifcollect", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["run", "build", "validate"])
    parser.add_argument("--config", default=str(ROOT / "config"))
    parser.add_argument("--template", default=str(ROOT / "web" / "template.html"))
    parser.add_argument("--schema", default=str(ROOT / "schema" / "snapshot.schema.json"))
    parser.add_argument("--previous", default=os.environ.get("TIF_PREVIOUS_SNAPSHOT"),
                        help="path or https URL of the last published snapshot (last-known-good)")
    parser.add_argument("--snapshot", help="snapshot file for build/validate")
    parser.add_argument("--out", default=str(ROOT / "site"), help="site output directory")
    parser.add_argument("--snapshot-out", help="also write the snapshot here")
    parser.add_argument("--endpoint", default=os.environ.get("TIF_PUBLIC_ENDPOINT", "data/latest.json"),
                        help="URL the portal polls for newer snapshots (https URL or relative path)")
    parser.add_argument("--timezone", default=os.environ.get("TIF_TIMEZONE", "Asia/Kolkata"))
    parser.add_argument("--only", help="comma-separated source ids to collect (others disabled)")
    parser.add_argument("--allow-fixture", action="store_true", help="permit test-fixture snapshots (tests only)")
    parser.add_argument("--local", action="store_true",
                        help="local edition: also collect sources marked public=false (never publish the output)")
    args = parser.parse_args(argv)

    schema = json.loads(Path(args.schema).read_text())
    if args.command == "validate":
        snapshot = json.loads(Path(args.snapshot).read_text())
        code = check(snapshot, schema, args.allow_fixture, args.local)
        print("valid" if code == 0 else "invalid")
        return code
    if args.command == "build":
        snapshot = json.loads(Path(args.snapshot).read_text())
        if check(snapshot, schema, args.allow_fixture, args.local):
            return 1
        build_site(snapshot, Path(args.template).read_text(), schema, Path(args.out), args.endpoint)
        print(f"site built at {args.out}")
        return 0

    sources = json.loads((Path(args.config) / "sources.json").read_text())["sources"]
    if args.only:
        wanted = set(args.only.split(","))
        sources = [{**s, "enabled": s.get("enabled", True) and s["id"] in wanted} for s in sources]
    watchlists = json.loads((Path(args.config) / "watchlists.json").read_text())
    lock = Path(args.out).parent / ".tifcollect.lock"
    try:
        import fcntl
        handle = open(lock, "w")
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("another collector run holds the lock; exiting", file=sys.stderr)
        return 75
    except ImportError:  # pragma: no cover - non-POSIX
        handle = None
    snapshot = Pipeline(sources, watchlists, load_previous(args.previous), tz=args.timezone, include_private=args.local).run()
    if check(snapshot, schema, args.allow_fixture, args.local):
        print("snapshot failed validation; nothing published (the previous site is untouched)", file=sys.stderr)
        return 1
    if args.snapshot_out:
        Path(args.snapshot_out).write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
    build_site(snapshot, Path(args.template).read_text(), schema, Path(args.out), args.endpoint)
    ok = sum(1 for s in snapshot["sources"] if s["status"] == "ok")
    print(f"[07:15] published snapshot {snapshot['generated_at']} to {args.out} ({ok} sources ok)")
    if handle:
        handle.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
