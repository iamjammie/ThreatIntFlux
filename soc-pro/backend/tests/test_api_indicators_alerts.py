from datetime import datetime, timezone

from app.scoring import SourceResult

API = "/api/v1"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def analyze(client, headers, value, **extra):
    return client.post(f"{API}/indicators/analyze", headers=headers, json={"value": value, **extra})


def test_analyze_without_any_provider_stays_unknown_but_attributed(client, analyst):
    response = analyze(client, analyst, "hxxp://Evil[.]example[.]com/a")
    assert response.status_code == 200
    data = response.json()
    assert data["created"] is True and data["type"] == "url" and data["value"] == "http://evil.example.com/a"
    assert data["defanged"] == "hxxp://evil[.]example[.]com/a"
    # nothing configured -> no verdict is made up
    assert data["verdict"] == "unknown" and data["severity"] is None and data["score"] is None
    assert {p["status"] for p in data["provider_status"]} == {"not_configured", "unsupported"}
    assert [s["source_name"] for s in data["sources"]] == ["analyst-submission"]
    assert client.get(f"{API}/alerts", headers=analyst).json()["total"] == 0


def test_invalid_indicators_are_rejected(client, analyst):
    for bad in ("10.0.0.1", "not an indicator", "javascript://x", "abc"):
        assert analyze(client, analyst, bad).status_code == 422
    assert analyze(client, analyst, "8.8.8.8", type="sha256").status_code == 422
    assert client.post(f"{API}/indicators/analyze", headers=analyst, json={"value": "8.8.8.8", "x": 1}).status_code == 422


def test_malicious_ip_enrichment_alert_and_notification(client, analyst, providers):
    seen = datetime(2024, 5, 1, tzinfo=timezone.utc)
    providers[("abuseipdb", "45.66.230.5")] = SourceResult(
        source="abuseipdb", verdict="malicious", score=97, detections={"total_reports": 41},
        last_seen=seen, geo={"country_code": "NL"})
    providers[("virustotal", "45.66.230.5")] = SourceResult(
        source="virustotal", verdict="malicious", score=30, detections={"malicious": 21, "engines_total": 70},
        categories=["c2"], malware=["QakBot"])
    from app.providers.clients import ProviderError
    providers[("otx", "45.66.230.5")] = ProviderError("AlienVault OTX request timed out")

    data = analyze(client, analyst, "45.66.230.5").json()
    assert (data["verdict"], data["severity"], data["score"], data["source_count"]) == ("malicious", "critical", 97, 2)
    assert data["malware_families"] == ["QakBot"] and data["categories"] == ["c2"]
    assert data["country_code"] == "NL" and data["geo_source"] == "abuseipdb"
    assert data["last_seen"].startswith("2024-05-01") and data["first_seen"] is None
    status = {p["provider"]: p for p in data["provider_status"]}
    assert status["otx"]["status"] == "error" and "timed out" in status["otx"]["message"]
    assert status["urlhaus"]["status"] == "not_found"
    by_source = {s["source_name"]: s for s in data["sources"]}
    assert by_source["urlhaus"]["status"] == "not_found" and by_source["abuseipdb"]["detections"]["total_reports"] == 41
    assert {e["event_type"] for e in data["history"]} >= {"created", "enriched", "verdict_changed"}

    alerts = client.get(f"{API}/alerts", headers=analyst).json()
    assert alerts["total"] == 1
    alert = alerts["items"][0]
    assert (alert["alert_type"], alert["severity"], alert["status"]) == ("malicious_ip", "critical", "open")
    assert alert["source_names"] == ["abuseipdb", "virustotal"] and "45[.]66[.]230[.]5" in alert["title"]

    notes = client.get(f"{API}/notifications", headers=analyst).json()
    assert notes["unread"] == 1 and notes["items"][0]["alert_id"] == alert["id"]
    assert client.post(f"{API}/notifications/read-all", headers=analyst).status_code == 204
    assert client.get(f"{API}/notifications", headers=analyst).json()["unread"] == 0

    # Re-analysis with the same answer raises nothing new.
    again = client.post(f"{API}/indicators/{data['id']}/reanalyze", headers=analyst)
    assert again.status_code == 200
    assert client.get(f"{API}/alerts", headers=analyst).json()["total"] == 1


def test_alert_types_and_intel_change(client, analyst, providers):
    providers[("virustotal", "evil.example.com")] = SourceResult(source="virustotal", verdict="malicious", score=40)
    providers[("otx", "http://phish.example.org/login")] = SourceResult(source="otx", verdict="suspicious")
    providers[("virustotal", SHA256)] = SourceResult(source="virustotal", verdict="clean", score=0)
    analyze(client, analyst, "evil.example.com")
    analyze(client, analyst, "http://phish.example.org/login")
    hash_id = analyze(client, analyst, SHA256).json()["id"]

    def alerts():
        items = client.get(f"{API}/alerts", headers=analyst).json()["items"]
        return {(a["alert_type"], a["severity"]) for a in items}

    assert alerts() == {("high_risk_domain", "high"), ("suspicious_url", "medium")}  # clean hash: no alert

    providers[("virustotal", SHA256)] = SourceResult(source="virustotal", verdict="malicious", score=70)
    client.post(f"{API}/indicators/{hash_id}/reanalyze", headers=analyst)
    assert ("intel_change", "high") in alerts()

    providers[("virustotal", SHA256)] = SourceResult(source="virustotal", verdict="clean", score=0)
    client.post(f"{API}/indicators/{hash_id}/reanalyze", headers=analyst)
    assert ("intel_change", "low") in alerts()

    high = client.get(f"{API}/alerts", headers=analyst, params={"severity": "high", "sort": "severity"}).json()
    assert high["total"] == 2 and all(a["severity"] == "high" for a in high["items"])
    typed = client.get(f"{API}/alerts", headers=analyst, params={"alert_type": "suspicious_url"}).json()
    assert typed["total"] == 1
    assert client.get(f"{API}/alerts", headers=analyst, params={"alert_type": "bogus"}).status_code == 422


def test_severity_preference_filters_notifications(client, analyst, viewer, providers):
    client.patch(f"{API}/auth/me/preferences", headers=viewer, json={"min_severity": "critical"})
    providers[("virustotal", "evil.example.com")] = SourceResult(source="virustotal", verdict="malicious")
    analyze(client, analyst, "evil.example.com")  # single source -> high
    assert client.get(f"{API}/notifications", headers=analyst).json()["unread"] == 1
    assert client.get(f"{API}/notifications", headers=viewer).json()["unread"] == 0


def test_alert_workflow(client, analyst, viewer, providers):
    providers[("virustotal", "evil.example.com")] = SourceResult(source="virustotal", verdict="malicious")
    indicator_id = analyze(client, analyst, "evil.example.com").json()["id"]
    alert_id = client.get(f"{API}/alerts", headers=analyst).json()["items"][0]["id"]

    assert client.post(f"{API}/alerts/{alert_id}/acknowledge", headers=viewer).status_code == 403
    acked = client.post(f"{API}/alerts/{alert_id}/acknowledge", headers=analyst).json()
    assert acked["status"] == "acknowledged" and acked["acknowledged_by"] == "Analyst"
    assert client.post(f"{API}/alerts/{alert_id}/acknowledge", headers=analyst).status_code == 409

    investigating = client.post(f"{API}/alerts/{alert_id}/investigate", headers=analyst,
                                json={"create_case": True, "note": "Looking into it"}).json()
    assert investigating["status"] == "investigating" and investigating["investigation_id"]
    case = client.get(f"{API}/investigations/{investigating['investigation_id']}", headers=analyst).json()
    assert [i["id"] for i in case["indicators"]] == [indicator_id] and case["alert_count"] == 1

    resolved = client.post(f"{API}/alerts/{alert_id}/resolve", headers=analyst, json={"note": "Blocked at proxy"}).json()
    assert resolved["status"] == "resolved" and resolved["resolution_note"] == "Blocked at proxy"
    assert client.post(f"{API}/alerts/{alert_id}/resolve", headers=analyst, json={}).status_code == 409
    assert client.get(f"{API}/alerts", headers=analyst, params={"status": "active"}).json()["total"] == 0
    assert client.get(f"{API}/alerts/999999", headers=analyst).status_code == 404


def test_search_filter_notes_and_relationships(client, analyst, viewer, providers):
    providers[("virustotal", "evil.example.com")] = SourceResult(source="virustotal", verdict="malicious", score=50)
    domain = analyze(client, analyst, "evil.example.com").json()
    analyze(client, analyst, "8.8.8.8")
    analyze(client, analyst, SHA256)

    def search(**params):
        return client.get(f"{API}/indicators", headers=viewer, params=params).json()

    assert search()["total"] == 3
    assert [i["value"] for i in search(q="evil[.]example")["items"]] == ["evil.example.com"]
    assert search(q="100%_match")["total"] == 0  # LIKE wildcards are escaped
    assert search(type="ipv4")["total"] == 1 and search(verdict="malicious")["total"] == 1
    assert search(source="virustotal", verdict="malicious")["items"][0]["source_names"] == ["analyst-submission", "virustotal"]
    assert search(severity="high")["total"] == 1 and search(page_size=2)["items"].__len__() == 2
    assert search(sort="score")["items"][0]["value"] == "evil.example.com"
    assert client.get(f"{API}/indicators", headers=viewer, params={"verdict": "evil"}).status_code == 422
    assert "virustotal" in client.get(f"{API}/indicators/sources", headers=viewer).json()

    note = client.post(f"{API}/indicators/{domain['id']}/notes", headers=analyst, json={"body": "Seen in phishing mail"})
    assert note.status_code == 201 and note.json()["author"] == "Analyst"
    assert client.post(f"{API}/indicators/{domain['id']}/notes", headers=analyst, json={"body": ""}).status_code == 422

    link = client.post(f"{API}/indicators/{domain['id']}/relationships", headers=analyst,
                       json={"target_value": "hxxp://evil[.]example[.]com/payload.bin", "relation_type": "hosts"})
    assert link.status_code == 201 and link.json()["target"]["type"] == "url"
    again = client.post(f"{API}/indicators/{domain['id']}/relationships", headers=analyst,
                        json={"target_value": "http://evil.example.com/payload.bin", "relation_type": "hosts"})
    assert again.status_code == 409
    assert client.post(f"{API}/indicators/{domain['id']}/relationships", headers=analyst,
                       json={"target_value": "evil.example.com"}).status_code == 400

    detail = client.get(f"{API}/indicators/{domain['id']}", headers=viewer).json()
    assert len(detail["notes"]) == 1 and len(detail["relationships"]) == 1
    assert {"note_added", "linked"} <= {e["event_type"] for e in detail["history"]}
    assert client.delete(f"{API}/indicators/relationships/{link.json()['id']}", headers=analyst).status_code == 204
    assert client.get(f"{API}/indicators/{domain['id']}", headers=viewer).json()["relationships"] == []
    assert client.get(f"{API}/indicators/424242", headers=viewer).status_code == 404
