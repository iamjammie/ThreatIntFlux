import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]  # public/
sys.path.insert(0, str(ROOT / "collector"))
sys.path.insert(0, str(Path(__file__).parent))

from fixtures import factory  # noqa: E402
from tifcollect import connectors  # noqa: E402
from tifcollect.connectors import ConnectorError, NotConfigured, Result  # noqa: E402

NOW = datetime(2026, 12, 17, 2, 0, tzinfo=timezone.utc)

FIXTURE_SOURCES = [
    {"id": "cisa-kev", "name": "Fixture KEV", "category": "vulnerability", "connector": "kev", "url": "https://kev.test/kev.json",
     "claim_type": "confirmed_exploitation", "redistribution": "open", "min_records": 5, "enabled": True},
    {"id": "mitre-attack", "name": "Fixture ATT&CK", "category": "actor_ttp", "connector": "attack", "url": "https://attack.test/a.json",
     "claim_type": "reference_knowledge", "redistribution": "open_with_attribution", "min_records": 2, "enabled": True},
    {"id": "first-epss", "name": "Fixture EPSS", "category": "vulnerability", "connector": "epss", "url": "https://epss.test/epss",
     "claim_type": "model_estimate", "enabled": True},
    {"id": "vendor-blog", "name": "Fixture Vendor Research", "category": "vendor", "connector": "rss", "url": "https://research.example/feed",
     "claim_type": "vendor_report", "redistribution": "link_only", "enabled": True},
    {"id": "gov-cert", "name": "Fixture Government CERT", "category": "government", "connector": "rss", "url": "https://cert.test/feed",
     "claim_type": "official_advisory", "redistribution": "open", "enabled": True},
    {"id": "abusech-threatfox", "name": "Fixture ThreatFox", "category": "ioc", "connector": "threatfox", "url": "https://tf.test/api/",
     "auth": {"env": "ABUSECH_AUTH_KEY", "required": True, "header": "Auth-Key"}, "claim_type": "community_report", "enabled": True},
    {"id": "cert-in", "name": "Fixture CERT-In", "category": "government", "connector": "manual", "url": None,
     "official_url": "https://www.cert-in.org.in/", "enabled": False},
]


def fixture_connectors(fail=(), not_configured=(), overrides=None):
    """Connector table backed by TEST FIXTURE payloads, no network."""
    overrides = overrides or {}

    def wrap(name, fn):
        def run(source, ctx):
            if source["id"] in fail:
                raise ConnectorError("fixture: simulated outage")
            if source["id"] in not_configured:
                raise NotConfigured("fixture: not configured")
            if source["id"] in overrides:
                return overrides[source["id"]](source, ctx)
            return fn(source, ctx)
        return run

    def rss(source, ctx):
        body = factory.read("hostile_rss.xml" if source["id"] == "vendor-blog" else "gov_atom.xml")
        return Result(connectors.parse_feed(body))

    def epss(source, ctx):
        data = {"data": [{"cve": c, "epss": "0.91", "percentile": "0.99", "date": "2026-12-16"} for c in (ctx.get("epss_cves") or [])[:3]]}
        return Result(connectors.parse_epss(data))

    return {
        "kev": wrap("kev", lambda s, c: connectors.parse_kev(factory.kev_payload())),
        "attack": wrap("attack", lambda s, c: connectors.parse_attack(factory.attack_bundle())),
        "epss": wrap("epss", epss),
        "rss": wrap("rss", rss),
        "threatfox": wrap("threatfox", lambda s, c: Result(connectors.parse_threatfox(factory.threatfox_payload(), s, 100))),
    }


@pytest.fixture
def watchlists():
    return json.loads((ROOT / "config" / "watchlists.json").read_text())


@pytest.fixture
def schema():
    return json.loads((ROOT / "schema" / "snapshot.schema.json").read_text())


@pytest.fixture
def template():
    return (ROOT / "web" / "template.html").read_text()


@pytest.fixture
def run_pipeline(watchlists):
    from tifcollect.pipeline import Pipeline

    def _run(previous=None, now=NOW, sources=None, **kwargs):
        return Pipeline(copy.deepcopy(sources or FIXTURE_SOURCES), watchlists, previous, now=now, mode="test-fixture",
                        connectors=fixture_connectors(**kwargs), log=lambda *_: None).run()

    return _run
