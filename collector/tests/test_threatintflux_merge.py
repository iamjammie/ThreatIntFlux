"""Tests for the ThreatIntFlux features merged into the engine (TEST FIXTURE data only)."""
import copy
import json
import os

import pytest

from conftest import FIXTURE_SOURCES, NOW, fixture_connectors
from tifcollect import connectors
from tifcollect.connectors import Result
from tifcollect.pipeline import Pipeline
from tifcollect.validate import safety_errors, schema_errors

MB = {"query_status": "ok", "data": [
    {"sha256_hash": "A" * 64, "md5_hash": "b" * 32, "first_seen": "2026-12-16 10:00:00", "file_type": "exe", "signature": "FixtureStealer", "tags": ["fixture"]},
    {"sha256_hash": "not-a-hash", "signature": "x"}]}
OTX = {"results": [
    {"id": "65a0b1c2d3e4f5a6b7c8d9e0", "name": "Fixture pulse: APT29 phishing <script>x</script>", "created": "2026-12-16T09:00:00.000",
     "adversary": "APT29", "malware_families": [{"display_name": "FixtureRAT"}], "attack_ids": [{"id": "T1566.001"}],
     "targeted_countries": ["India"], "industries": ["Banking"], "tags": ["phishing"], "indicators": [{"indicator": "evil.example"}] * 3},
    {"id": "<bad>", "name": "dropped"}]}
RW = [
    {"group_name": "fixturelocker", "post_title": "Example Pvt Ltd", "discovered": "2026-12-16 20:00:00.000", "country": "IN", "activity": "Manufacturing",
     "url": "https://www.ransomware.live/id/fixture"},
    {"group_name": "fixturelocker", "post_title": "Another Co", "discovered": "2026-12-10 20:00:00", "country": "US", "activity": "Healthcare"},
    {"group_name": "othergang", "post_title": "<img src=x onerror=1>", "discovered": "2026-12-16 21:00:00", "country": "zz1"},
]
EXTRA_SOURCES = [
    {"id": "abusech-malwarebazaar", "name": "Fixture MalwareBazaar", "category": "ioc", "connector": "malwarebazaar", "url": "https://mb.test/",
     "claim_type": "community_report", "trust_tier": "trusted", "public": True, "enabled": True},
    {"id": "otx-pulses", "name": "Fixture OTX", "category": "community", "connector": "otx", "url": "https://otx.test/", "claim_type": "community_report",
     "trust_tier": "trusted", "public": False, "enabled": True},
    {"id": "ransomware-live", "name": "Fixture ransomware.live", "category": "ransomware", "connector": "ransomware_live", "url": "https://rw.test/",
     "claim_type": "leak_site_claim", "trust_tier": "unverified", "public": False, "license": "Personal use only", "enabled": True},
    {"id": "news", "name": "Fixture News", "category": "news", "connector": "rss", "url": "https://news.test/feed", "claim_type": "media_report",
     "trust_tier": "trusted", "public": True, "enabled": True},
]


def merged_connectors():
    table = fixture_connectors()
    table["malwarebazaar"] = lambda s, c: Result(connectors.parse_malwarebazaar(MB, s, 100))
    table["otx"] = lambda s, c: Result(connectors.parse_otx_pulses(OTX))
    table["ransomware_live"] = lambda s, c: Result(connectors.parse_ransomware_live(RW))
    return table


def run(watchlists, include_private=False, previous=None):
    sources = copy.deepcopy(FIXTURE_SOURCES) + copy.deepcopy(EXTRA_SOURCES)
    for s in sources:
        s.setdefault("trust_tier", "verified" if s["category"] in ("vulnerability", "government", "actor_ttp") else "trusted")
    return Pipeline(sources, watchlists, previous, now=NOW, mode="test-fixture", connectors=merged_connectors(),
                    log=lambda *_: None, include_private=include_private).run()


def test_parsers():
    mb = connectors.parse_malwarebazaar(MB, {"id": "mb"}, 10)
    assert [i["value"] for i in mb] == ["a" * 64] and mb[0]["malware"] == "FixtureStealer"
    assert mb[0]["reference"] == f"https://bazaar.abuse.ch/sample/{'a' * 64}/"
    pulses = connectors.parse_otx_pulses(OTX)
    assert len(pulses) == 1 and pulses[0]["url"] == "https://otx.alienvault.com/pulse/65a0b1c2d3e4f5a6b7c8d9e0"
    assert "<" not in pulses[0]["title"] and pulses[0]["named_actor"] == "APT29" and pulses[0]["indicator_count"] == 3
    claims = connectors.parse_ransomware_live(RW)
    assert claims[0]["country"] == "IN" and claims[2]["country"] is None and "<" not in (claims[2]["victim"] or "")
    with pytest.raises(connectors.ConnectorError):
        connectors.parse_ransomware_live({"error": "rate limited"})


def test_public_build_excludes_local_only_sources(watchlists, schema):
    snap = run(watchlists)
    status = {s["id"]: s["status"] for s in snap["sources"]}
    assert status["otx-pulses"] == "local_only" and status["ransomware-live"] == "local_only"
    assert snap["edition"] == "public" and snap["ransomware"]["available"] is False
    assert not any(r["source_id"] == "otx-pulses" for r in snap["reports"]["items"])
    assert "Example Pvt Ltd" not in json.dumps(snap)
    assert schema_errors(snap, schema) == [] and safety_errors(snap, [], allow_fixture=True) == []


def test_local_edition_includes_them_and_is_never_publishable(watchlists, schema):
    snap = run(watchlists, include_private=True)
    rw = snap["ransomware"]
    assert snap["edition"] == "local" and rw["available"] and rw["total"] == 3 and rw["india_count"] == 1
    assert rw["groups"][0] == {"group": "fixturelocker", "count": 2} and rw["last_24h"] == 2
    assert rw["claims"][0]["victim"] is None and rw["claims"][1]["victim"] == "Example Pvt Ltd"  # markup-only name stripped
    otx = next(r for r in snap["reports"]["items"] if r["source_id"] == "otx-pulses")
    assert otx["named_actors"] == ["APT29"] and "T1566.001" in otx["attack_ids"] and "IN" in otx["countries"] and otx["summary"] is None
    assert snap["watch"]["india"]["ransomware_claims"] == 1
    assert any(i["claim_type"] == "leak_site_claim" for sec in snap["briefing"]["sections"] for i in sec["items"])
    assert schema_errors(snap, schema) == []
    errors = safety_errors(snap, [], allow_fixture=True)
    assert any("local-edition" in e for e in errors) and any("victim names" in e for e in errors)
    assert safety_errors(snap, [], allow_fixture=True, allow_local=True) == []


def test_trust_tiers_flow_to_records(watchlists):
    snap = run(watchlists)
    assert {s["trust_tier"] for s in snap["sources"]} >= {"verified", "trusted"}
    assert all(r["trust_tier"] in ("verified", "trusted") for r in snap["reports"]["items"])
    assert all(i["trust_tier"] == "trusted" for i in snap["iocs"]["items"])
    assert all(k["trust_tier"] == "verified" for k in snap["vulnerabilities"]["kev"]["recent"])
    assert any(i["source_id"] == "abusech-malwarebazaar" for i in snap["iocs"]["items"])


def test_untrusted_items_are_excluded(watchlists):
    sources = copy.deepcopy(FIXTURE_SOURCES)
    for s in sources:
        if s["id"] == "vendor-blog":
            s["trust_tier"] = "untrusted"
    snap = Pipeline(sources, watchlists, None, now=NOW, mode="test-fixture", connectors=fixture_connectors(), log=lambda *_: None).run()
    assert not any(r["source_id"] == "vendor-blog" for r in snap["reports"]["items"])


def test_legacy_key_names_and_url_env(monkeypatch, watchlists):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.setenv("THREATFOX_KEY", "legacy-threatfox-key-123")
    headers, secrets = connectors._auth({"auth": {"env": ["ABUSECH_AUTH_KEY", "THREATFOX_KEY"], "required": True, "header": "Auth-Key"}})
    assert headers == {"Auth-Key": "legacy-threatfox-key-123"} and secrets == ["legacy-threatfox-key-123"]
    src = [{"id": "cert-in", "name": "CERT-In", "category": "government", "connector": "rss", "url": None, "url_env": "CERTIN_FEED_URL",
            "trust_tier": "verified", "enabled": True}]
    monkeypatch.delenv("CERTIN_FEED_URL", raising=False)
    snap = Pipeline(copy.deepcopy(src), watchlists, None, now=NOW, connectors={}, log=lambda *_: None).run()
    assert snap["sources"][0]["status"] == "not_configured" and "CERTIN_FEED_URL" in snap["sources"][0]["error"]
    monkeypatch.setenv("CERTIN_FEED_URL", "https://certin.test/feed.xml")
    seen = {}
    snap = Pipeline(copy.deepcopy(src), watchlists, None, now=NOW, log=lambda *_: None,
                    connectors={"rss": lambda s, c: seen.setdefault("url", s["url"]) and Result([])}).run()
    assert seen["url"] == "https://certin.test/feed.xml" and snap["sources"][0]["status"] == "ok"


def test_registry_is_consistent():
    root = os.path.join(os.path.dirname(__file__), "..", "..", "config", "sources.json")
    reg = json.load(open(root))["sources"]
    from tifcollect.connectors import CONNECTORS
    for s in reg:
        assert s["trust_tier"] in ("verified", "trusted", "unverified", "untrusted"), s["id"]
        assert s["connector"] in CONNECTORS or s["connector"] == "manual", s["id"]
        assert s["url"] is None or s["url"].startswith("https://"), s["id"]
        if s.get("redistribution") == "local_only":
            assert s["public"] is False, s["id"]
