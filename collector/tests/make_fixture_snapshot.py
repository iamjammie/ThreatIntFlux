"""Write a TEST FIXTURE snapshot (with hostile strings) for the browser end-to-end tests.

Usage: python make_fixture_snapshot.py OUT.json
"""
import json
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parents[1])]
from datetime import datetime, timezone  # noqa: E402

import copy  # noqa: E402

from conftest import FIXTURE_SOURCES  # noqa: E402
from test_threatintflux_merge import EXTRA_SOURCES, merged_connectors  # noqa: E402
from tifcollect.pipeline import Pipeline  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
watch = json.loads((ROOT / "config" / "watchlists.json").read_text())
sources = copy.deepcopy(FIXTURE_SOURCES) + copy.deepcopy(EXTRA_SOURCES)
for src in sources:
    src.setdefault("trust_tier", "verified" if src["category"] in ("vulnerability", "government", "actor_ttp") else "trusted")
# Local edition so every module (including leak-site claims) has data to render.
snap = Pipeline(sources, watch, None, now=datetime.now(timezone.utc), mode="test-fixture",
                connectors=merged_connectors(), log=lambda *_: None, include_private=True).run()
# Hostile strings that must render as inert text in the browser.
snap["reports"]["items"][0]["title"] = '<img src=x onerror="window.__pwned=1">Fixture hostile title'
snap["briefing"]["executive_summary"].append('</script><script>window.__pwned=2</script>')
snap["vulnerabilities"]["kev"]["recent"][0]["references"].append("javascript:window.__pwned=3")
Path(sys.argv[1]).write_text(json.dumps(snap))
print(sys.argv[1])
