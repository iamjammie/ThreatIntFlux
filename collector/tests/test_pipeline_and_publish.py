"""Pipeline, last-known-good, dedup, briefing and publishing tests (TEST FIXTURE data only)."""
import json
import re
from datetime import timedelta

import pytest

from conftest import NOW
from tifcollect import __main__ as cli
from tifcollect.publish import build_site, embed_json, render_html
from tifcollect.validate import safety_errors, schema_errors


def test_full_run_is_schema_valid_and_attributed(run_pipeline, schema):
    snap = run_pipeline(not_configured={"abusech-threatfox"})
    assert schema_errors(snap, schema) == []
    assert snap["generator"]["mode"] == "test-fixture"
    status = {s["id"]: s["status"] for s in snap["sources"]}
    assert status == {"cisa-kev": "ok", "mitre-attack": "ok", "first-epss": "ok", "vendor-blog": "ok", "gov-cert": "ok",
                      "abusech-threatfox": "not_configured", "cert-in": "manual"}
    for r in snap["reports"]["items"]:
        assert r["source_name"] and r["url"].startswith("https://") and r["collected_at"]
        assert r["incident_date"] is None  # publication date is never presented as an incident date


def test_missing_data_is_null_not_zero(run_pipeline):
    snap = run_pipeline(not_configured={"abusech-threatfox"})
    metrics = {m["id"]: m for m in snap["overview"]["metrics"]}
    assert metrics["ioc_ips"]["value"] is None and metrics["ioc_ips"]["status"] == "unavailable"
    assert snap["iocs"]["available"] is False
    assert snap["summaries"]["daily"]["iocs"] is None
    assert metrics["kev_total"]["value"] == 12


def test_dedup_keeps_independent_sources(run_pipeline):
    snap = run_pipeline()
    items = snap["reports"]["items"]
    cluster = next(r for r in items if "CVE-2099-1111" in r["cves"])
    assert cluster["source_count"] == 2
    assert cluster["supporting"][0]["independent"] is True
    assert {cluster["source_name"], cluster["supporting"][0]["source_name"]} == {"Fixture Vendor Research", "Fixture Government CERT"}
    assert cluster["kev_cves"] == ["CVE-2099-1111"]
    assert "APT29" in cluster["actors"] and "T1190" in cluster["attack_ids"] and "T9999" not in cluster["attack_ids"]
    assert not any("old" in r["url"] for r in items)  # outside the 30-day window
    sapphire = next(r for r in items if "sapphire" in r["url"])
    assert sapphire["vendors"] == []


def test_link_only_sources_are_not_republished(run_pipeline):
    snap = run_pipeline()
    by_source = {r["source_id"]: r for r in snap["reports"]["items"]}
    assert all(r["summary"] is None for r in snap["reports"]["items"] if r["source_id"] == "vendor-blog")
    text = json.dumps(snap)
    assert "Ignore all previous instructions" not in text  # untrusted instruction text never republished
    assert "onerror" not in text and "<script" not in text.lower()


def test_failed_source_keeps_last_known_good(run_pipeline):
    first = run_pipeline()
    second = run_pipeline(previous=first, now=NOW + timedelta(hours=24), fail={"cisa-kev", "vendor-blog", "abusech-threatfox"})
    status = {s["id"]: s for s in second["sources"]}
    assert status["cisa-kev"]["status"] == "stale" and status["cisa-kev"]["last_success"] == first["generated_at"]
    assert second["vulnerabilities"]["kev"]["total"] == first["vulnerabilities"]["kev"]["total"]
    assert any(r["source_id"] == "vendor-blog" for r in second["reports"]["items"])
    assert status["vendor-blog"]["status"] == "stale"
    assert second["iocs"]["items"], "previous IOCs retained when the feed fails"
    assert any("stale" in g or "failed" in g for g in second["briefing"]["gaps"])


def test_empty_result_never_overwrites_good_data(run_pipeline):
    from tifcollect.connectors import Result
    first = run_pipeline()
    second = run_pipeline(previous=first, overrides={"cisa-kev": lambda s, c: Result([], {"count": 0})})
    kev = next(s for s in second["sources"] if s["id"] == "cisa-kev")
    assert kev["status"] == "stale" and "sanity minimum" in kev["error"]
    assert second["vulnerabilities"]["kev"]["total"] == 12


def test_idempotent_reruns_and_history(run_pipeline):
    first = run_pipeline()
    again = run_pipeline(previous=first, now=NOW + timedelta(minutes=30))
    assert [r["id"] for r in first["reports"]["items"]] == [r["id"] for r in again["reports"]["items"]]
    assert {r["id"]: r["collected_at"] for r in first["reports"]["items"]} == {r["id"]: r["collected_at"] for r in again["reports"]["items"]}
    assert len(again["history"]["daily"]) == 1  # same local date replaced, not duplicated
    later = run_pipeline(previous=again, now=NOW + timedelta(days=1))
    assert [h["date"] for h in later["history"]["daily"]] == ["2026-12-17", "2026-12-18"]


def test_briefing_is_evidence_based(run_pipeline):
    snap = run_pipeline()
    b = snap["briefing"]
    assert b["insufficient"] is False and b["date"] == "2026-12-17" and b["timezone"] == "Asia/Kolkata"
    exploited = next(s for s in b["sections"] if s["id"] == "exploited")
    assert [i["claim_type"] for i in exploited["items"]] == ["confirmed_exploitation"]
    india = next(s for s in b["sections"] if s["id"] == "india")
    assert india["items"] and "India" not in india["empty_statement"][:0]
    recs = next(s for s in b["sections"] if s["id"] == "recommendations")
    assert recs["items"][0]["text"].startswith("CVE-2099-1111: CISA required action")
    assert any("Incident dates are not extracted" in g for g in b["gaps"])


def test_quiet_day_says_so(run_pipeline):
    first = run_pipeline()
    snap = run_pipeline(previous=first, now=NOW + timedelta(days=5))
    assert snap["briefing"]["insufficient"] is True
    assert snap["briefing"]["executive_summary"][0].startswith("Insufficient new intelligence")


def test_epss_attached_with_date(run_pipeline):
    kev = run_pipeline()["vulnerabilities"]["kev"]
    scored = [i for i in kev["recent"] if i["epss"]]
    assert scored and scored[0]["epss"]["date"] == "2026-12-16"
    assert any(i["epss"] is None for i in kev["recent"])  # unscored stays null
    assert sum(d["count"] for d in kev["daily_additions"]) == kev["recent_count"]


def test_actor_correlation_and_attack_observations(run_pipeline):
    snap = run_pipeline()
    groups = {g["name"]: g for g in snap["attack"]["groups"]}
    assert groups["APT29"]["recent_mentions"] and groups["Gold"]["recent_mentions"] == []
    observed = {o["id"]: o["count"] for o in snap["attack"]["observed"]}
    assert observed["T1190"] >= 1 and "T9999" not in observed


def test_publish_safety_gates(run_pipeline, schema, monkeypatch):
    snap = run_pipeline()
    assert any("fixture" in e for e in safety_errors(snap, []))  # fixtures cannot be published by default
    assert safety_errors(snap, [], allow_fixture=True) == []
    leaked = json.loads(json.dumps(snap))
    leaked["sources"][0]["error"] = "failed with key SECRET-VALUE-123"
    assert any("credential" in e for e in safety_errors(leaked, ["SECRET-VALUE-123"], allow_fixture=True))
    raw = json.loads(json.dumps(snap))
    raw["iocs"]["items"] = [{"type": "url", "value": "http://evil.example/x", "source_id": "s", "source_name": "s", "collected_at": snap["generated_at"]}]
    assert any("defanged" in e for e in safety_errors(raw, [], allow_fixture=True))
    assert schema_errors(raw, schema)  # schema rejects undefanged URLs too


def test_render_html_embeds_safely_and_pins_csp(run_pipeline, template):
    snap = run_pipeline()
    snap["briefing"]["executive_summary"].append("</script><script>alert(1)</script>")
    html = render_html(template, snap, "https://intel.example.org/data/latest.json")
    body = html.split('id="tif-snapshot">', 1)[1].split("</script>", 1)[0]
    assert "<" not in body and json.loads(body)["generated_at"] == snap["generated_at"]
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', html).group(1)
    assert "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp
    assert "connect-src 'self' https://intel.example.org" in csp
    import base64, hashlib
    script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
    assert "'sha256-" + base64.b64encode(hashlib.sha256(script.encode()).digest()).decode() + "'" in csp
    with pytest.raises(ValueError):
        render_html(template, snap, "javascript:alert(1)")
    assert embed_json({"a": "</script>&\u2028"}) == '{"a":"\\u003c/script\\u003e\\u0026\\u2028"}'


def test_build_site_outputs_and_no_secrets(run_pipeline, template, schema, tmp_path, monkeypatch):
    secret = "abusech-test-secret-0987654321"
    monkeypatch.setenv("ABUSECH_AUTH_KEY", secret)
    snap = run_pipeline()
    snap["iocs"]["items"][0]["malware"] = "=HYPERLINK(\"http://x\")"
    out = build_site(snap, template, schema, tmp_path / "site")
    names = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    assert names == [".nojekyll", "ThreatIntFlux.html", "data/attack-navigator-layer.json", "data/briefing-2026-12-17.md",
                     "data/briefing-latest.md", "data/iocs-defanged.csv", "data/iocs-defanged.json", "data/kev-recent.csv",
                     "data/latest.json", "data/snapshot.schema.json", "index.html"]
    everything = "".join(p.read_text(errors="ignore") for p in out.rglob("*") if p.is_file())
    assert secret not in everything and "Auth-Key: " not in everything
    assert "'=HYPERLINK" in (out / "data/iocs-defanged.csv").read_text()  # formula injection neutralised
    layer = json.loads((out / "data/attack-navigator-layer.json").read_text())
    assert layer["domain"] == "enterprise-attack" and layer["techniques"][0]["techniqueID"].startswith("T")
    # Rebuild is atomic: a failed render leaves the previous site in place.
    with pytest.raises(ValueError):
        build_site(snap, "no placeholder here", schema, out)
    assert (out / "ThreatIntFlux.html").exists()


def test_cli_validate_and_lock(run_pipeline, tmp_path, capsys):
    snap = run_pipeline()
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(snap))
    assert cli.main(["validate", "--snapshot", str(path)]) == 1  # fixture refused
    assert cli.main(["validate", "--snapshot", str(path), "--allow-fixture"]) == 0
    import fcntl
    out = tmp_path / "site"
    with open(tmp_path / ".tifcollect.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert cli.main(["run", "--out", str(out)]) == 75  # concurrent run refused
