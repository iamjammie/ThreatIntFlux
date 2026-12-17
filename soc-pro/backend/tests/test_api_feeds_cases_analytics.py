import json

import httpx
import pytest

from app.scoring import SourceResult

API = "/api/v1"

URLHAUS_CSV = """# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"1","2024-05-01 10:00:00","http://evil.example.com/bin.sh","online","2024-05-02 08:00:00","malware_download","mirai","https://urlhaus.abuse.ch/url/1/","r"
"2","2024-05-01 11:00:00","http://evil.example.com/bin.sh","online","","malware_download","mirai","https://urlhaus.abuse.ch/url/2/","r"
"3","2024-05-01 12:00:00","http://other.example.net/x","offline","","malware_download","None","https://urlhaus.abuse.ch/url/3/","r"
"4","2024-05-01 12:00:00","not a url","offline","","malware_download","None","https://urlhaus.abuse.ch/url/4/","r"
"""


@pytest.fixture()
def feed(client, admin):
    response = client.post(f"{API}/feeds", headers=admin, json={
        "name": "Test URL feed", "url": "https://feeds.example.org/recent.csv", "format": "urlhaus_csv",
        "interval_minutes": 30})
    assert response.status_code == 201, response.text
    return response.json()


def test_feed_validation(client, admin):
    base = {"name": "Feed A", "format": "plaintext"}
    assert client.post(f"{API}/feeds", headers=admin, json={**base, "url": "http://feeds.example.org/a"}).status_code == 422
    assert client.post(f"{API}/feeds", headers=admin, json={**base, "url": "https://f.example.org/a", "format": "xml"}).status_code == 422
    assert client.post(f"{API}/feeds", headers=admin, json={**base, "url": "https://f.example.org/a", "interval_minutes": 1}).status_code == 422


def test_feed_ingestion_dedup_attribution_and_status(client, admin, analyst, feed, monkeypatch):
    from app.services import feeds as feed_service

    calls = []
    monkeypatch.setattr(feed_service, "fetch_feed", lambda url, headers: calls.append(url) or URLHAUS_CSV)

    first = client.post(f"{API}/feeds/{feed['id']}/run", headers=analyst).json()["log"]
    assert first["status"] == "success"
    assert (first["fetched_count"], first["new_count"], first["duplicate_count"], first["invalid_count"]) == (4, 2, 1, 1)
    assert calls == ["https://feeds.example.org/recent.csv"]  # only the feed itself is ever requested

    listing = client.get(f"{API}/indicators", headers=analyst, params={"source": "Test URL feed"}).json()
    assert listing["total"] == 2
    item = next(i for i in listing["items"] if i["value"] == "http://evil.example.com/bin.sh")
    assert (item["verdict"], item["severity"], item["source_names"]) == ("malicious", "high", ["Test URL feed"])
    assert item["first_seen"].startswith("2024-05-01T10") and item["last_seen"].startswith("2024-05-02T08")
    assert item["categories"] == ["malware_download"] and item["tags"] == ["mirai"]

    # one summary alert, not one alert per indicator
    alerts = client.get(f"{API}/alerts", headers=analyst).json()
    assert alerts["total"] == 1 and "2 new malicious indicators" in alerts["items"][0]["title"]

    second = client.post(f"{API}/feeds/{feed['id']}/run", headers=analyst).json()["log"]
    assert (second["new_count"], second["duplicate_count"]) == (0, 3)
    assert client.get(f"{API}/indicators", headers=analyst).json()["total"] == 2
    assert client.get(f"{API}/alerts", headers=analyst).json()["total"] == 1

    state = client.get(f"{API}/feeds", headers=analyst).json()[0]
    assert state["last_status"] == "success" and state["last_error"] is None and state["last_run_at"]
    assert len(client.get(f"{API}/feeds/logs", headers=analyst, params={"feed_id": feed["id"]}).json()) == 2


def test_feed_failure_is_recorded_and_secret_redacted(client, admin, analyst, monkeypatch):
    from app.services import enrichment, feeds as feed_service

    created = client.post(f"{API}/feeds", headers=admin, json={
        "name": "abuse feed", "format": "urlhaus_csv",
        "url": "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"}).json()

    missing = client.post(f"{API}/feeds/{created['id']}/run", headers=analyst).json()["log"]
    assert missing["status"] == "failed" and "Auth-Key is not configured" in missing["error"]

    secret = "abusech-secret-key-000111"
    monkeypatch.setattr(enrichment, "get_api_key", lambda db, credential: secret)
    seen = {}

    def failing(url, headers):
        seen["url"] = url
        raise feed_service.FeedError(f"feed returned HTTP 500 for {url}")

    monkeypatch.setattr(feed_service, "fetch_feed", failing)
    failed = client.post(f"{API}/feeds/{created['id']}/run", headers=analyst).json()["log"]
    assert secret in seen["url"]  # substituted only at request time
    assert failed["status"] == "failed" and secret not in failed["error"] and "***" in failed["error"]
    state = next(f for f in client.get(f"{API}/feeds", headers=analyst).json() if f["id"] == created["id"])
    assert state["last_status"] == "failed" and secret not in json.dumps(state) and "{auth_key}" in state["url"]

    monkeypatch.setattr(feed_service, "fetch_feed", lambda url, headers: "<html>maintenance</html>")
    client.patch(f"{API}/feeds/{created['id']}", headers=admin, json={"format": "feodo_json"})
    bad = client.post(f"{API}/feeds/{created['id']}/run", headers=analyst).json()["log"]
    assert bad["status"] == "failed" and "invalid JSON" in bad["error"]


def test_feed_sighting_escalates_known_indicator(client, analyst, feed, providers, monkeypatch):
    from app.services import feeds as feed_service

    providers[("virustotal", "http://other.example.net/x")] = SourceResult(source="virustotal", verdict="clean", score=0)
    known = client.post(f"{API}/indicators/analyze", headers=analyst, json={"value": "http://other.example.net/x"}).json()
    assert known["verdict"] == "clean"

    monkeypatch.setattr(feed_service, "fetch_feed", lambda url, headers: URLHAUS_CSV)
    log = client.post(f"{API}/feeds/{feed['id']}/run", headers=analyst).json()["log"]
    assert (log["new_count"], log["updated_count"]) == (1, 1)
    detail = client.get(f"{API}/indicators/{known['id']}", headers=analyst).json()
    assert detail["verdict"] == "malicious" and detail["source_count"] == 2
    assert {"feed_sighting", "verdict_changed"} <= {e["event_type"] for e in detail["history"]}
    assert any(a["alert_type"] == "intel_change" for a in detail["alerts"])


def test_ssrf_guard_and_due_feeds(db, monkeypatch):
    from app.models import ThreatFeed
    from app.services import feeds as feed_service
    from app.timeutil import utcnow

    for url in ("http://feeds.example.org/a", "https://127.0.0.1/a", "https://10.1.2.3/a", "https://[::1]/a", "ftp://x/a"):
        with pytest.raises(feed_service.FeedError):
            feed_service.assert_public_https(url)

    db.add_all([
        ThreatFeed(name="never", url="https://a.example/x", format="plaintext", interval_minutes=60),
        ThreatFeed(name="fresh", url="https://a.example/x", format="plaintext", interval_minutes=60, last_run_at=utcnow()),
        ThreatFeed(name="off", url="https://a.example/x", format="plaintext", enabled=False)])
    db.commit()
    assert [f.name for f in feed_service.due_feeds(db)] == ["never"]
    assert feed_service.seed_default_feeds(db) == 0  # only seeds an empty table


def test_investigation_lifecycle_and_reports(client, analyst, viewer, admin, providers):
    providers[("virustotal", "evil.example.com")] = SourceResult(
        source="virustotal", verdict="malicious", score=55, malware=["Emotet"], geo={"country_code": "DE"})
    indicator = client.post(f"{API}/indicators/analyze", headers=analyst, json={"value": "evil.example.com"}).json()
    alert_id = client.get(f"{API}/alerts", headers=analyst).json()["items"][0]["id"]
    admin_id = client.get(f"{API}/auth/me", headers=admin).json()["id"]
    viewer_id = client.get(f"{API}/auth/me", headers=viewer).json()["id"]

    assert client.post(f"{API}/investigations", headers=analyst, json={
        "title": "Case", "assignee_id": viewer_id}).status_code == 422  # viewers cannot own cases
    assert client.post(f"{API}/investigations", headers=analyst, json={
        "title": "Case", "indicator_ids": [999]}).status_code == 422

    created = client.post(f"{API}/investigations", headers=analyst, json={
        "title": "Emotet delivery domain", "description": "Reported by mail gateway", "priority": "high",
        "assignee_id": admin_id, "indicator_ids": [indicator["id"]], "alert_id": alert_id})
    assert created.status_code == 201
    case = created.json()
    assert case["assignee"]["id"] == admin_id and case["indicator_count"] == 1 and case["alert_count"] == 1
    assigned = client.get(f"{API}/notifications", headers=admin).json()["items"]
    assert any(n["investigation_id"] == case["id"] for n in assigned)

    assert client.post(f"{API}/investigations/{case['id']}/notes", headers=analyst,
                       json={"body": "Sinkholed. <script>alert(1)</script>"}).status_code == 201
    assert client.post(f"{API}/investigations/{case['id']}/notes", headers=viewer, json={"body": "x"}).status_code == 403
    extra = client.post(f"{API}/indicators/analyze", headers=analyst, json={"value": "8.8.4.4"}).json()
    added = client.post(f"{API}/investigations/{case['id']}/indicators", headers=analyst, json={"indicator_id": extra["id"]})
    assert added.json()["indicator_count"] == 2
    removed = client.delete(f"{API}/investigations/{case['id']}/indicators/{extra['id']}", headers=analyst)
    assert removed.json()["indicator_count"] == 1

    closed = client.patch(f"{API}/investigations/{case['id']}", headers=analyst, json={"status": "closed", "assignee_id": None})
    assert closed.json()["status"] == "closed" and closed.json()["closed_at"] and closed.json()["assignee"] is None
    listed = client.get(f"{API}/investigations", headers=viewer, params={"status": "closed", "q": "emotet"}).json()
    assert listed["total"] == 1

    markdown = client.get(f"{API}/investigations/{case['id']}/report", headers=viewer, params={"format": "md"})
    assert markdown.status_code == 200 and "attachment" in markdown.headers["content-disposition"]
    assert "evil[.]example[.]com" in markdown.text and "evil.example.com" not in markdown.text
    assert "virustotal" in markdown.text and "Emotet" in markdown.text and "Sinkholed" in markdown.text
    assert "Geolocation is approximate" in markdown.text

    report = client.get(f"{API}/investigations/{case['id']}/report", headers=viewer, params={"format": "json"}).json()
    assert report["case"]["status"] == "closed" and "value" not in report["indicators"][0]
    assert report["indicators"][0]["sources"][0]["source_name"] in ("analyst-submission", "virustotal")
    pdf = client.get(f"{API}/investigations/{case['id']}/report", headers=viewer, params={"format": "pdf"})
    assert pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF-")
    assert client.get(f"{API}/investigations/{case['id']}/report", headers=viewer, params={"format": "exe"}).status_code == 422


def test_dashboard_and_analytics_reflect_database_rows(client, analyst, viewer, feed, providers, monkeypatch):
    from app.services import feeds as feed_service

    empty = client.get(f"{API}/dashboard/summary", headers=viewer).json()
    assert set(empty["totals"].values()) == {0} and all(d["new_indicators"] == 0 for d in empty["activity"])
    assert client.get(f"{API}/analytics/overview", headers=viewer).json()["sources"] == []

    providers[("abuseipdb", "45.66.230.5")] = SourceResult(source="abuseipdb", verdict="malicious", score=90,
                                                          geo={"country_code": "NL"})
    providers[("otx", "45.66.230.5")] = SourceResult(source="otx", verdict="suspicious",
                                                    geo={"country_code": "NL", "latitude": 52.37, "longitude": 4.89})
    providers[("virustotal", "shady.example.org")] = SourceResult(source="virustotal", verdict="suspicious", score=3)
    for value in ("45.66.230.5", "shady.example.org", "d41d8cd98f00b204e9800998ecf8427e"):
        assert client.post(f"{API}/indicators/analyze", headers=analyst, json={"value": value}).status_code == 200
    monkeypatch.setattr(feed_service, "fetch_feed", lambda url, headers: URLHAUS_CSV)
    client.post(f"{API}/feeds/{feed['id']}/run", headers=analyst)

    summary = client.get(f"{API}/dashboard/summary", headers=viewer, params={"days": 7}).json()
    assert summary["totals"] == {"indicators": 5, "malicious_ips": 1, "suspicious_domains": 1, "malicious_urls": 2,
                                 "file_hashes": 1, "active_alerts": 2}
    assert len(summary["activity"]) == 7 and summary["activity"][-1]["new_indicators"] == 5
    assert summary["activity"][-1]["flagged_indicators"] == 4 and summary["activity"][-1]["alerts"] == 2
    assert {s["severity"]: s["count"] for s in summary["severity_distribution"]} == {
        "critical": 0, "high": 1, "medium": 1, "low": 0}

    overview = client.get(f"{API}/analytics/overview", headers=viewer, params={"days": 7}).json()
    assert overview["trend"][-1]["malicious"] == 3 and overview["trend"][-1]["suspicious"] == 1
    assert {t["type"]: t["count"] for t in overview["indicator_types"]} == {"url": 2, "ipv4": 1, "domain": 1, "md5": 1}
    assert {"category": "malware_download", "count": 2} in overview["categories"]
    assert overview["ingestion"]["feeds"] == ["Test URL feed"]
    assert overview["ingestion"]["series"][-1]["Test URL feed"] == 2
    sources = {s["source"]: s for s in overview["sources"]}
    assert "analyst-submission" not in sources
    assert sources["Test URL feed"]["indicators"] == 2 and sources["Test URL feed"]["run_success_rate"] == 100.0
    assert sources["abuseipdb"]["corroborated"] == 1 and sources["abuseipdb"]["corroboration_rate"] == 100.0
    assert sources["Test URL feed"]["corroboration_rate"] == 0.0

    geo = client.get(f"{API}/analytics/geo", headers=viewer).json()
    assert geo["approximate"] is True and "not the confirmed physical location" in geo["notice"]
    assert geo["countries"] == [{"country_code": "NL", "count": 1}]
    assert geo["points"][0]["latitude"] == 52.37 and geo["points"][0]["geo_source"] == "otx"


def test_provider_clients_use_lookup_endpoints_only():
    from app.providers import clients

    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        host = request.url.host
        if host == "www.virustotal.com":
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        if host == "api.abuseipdb.com":
            return httpx.Response(429, json={"errors": []})
        if host == "urlhaus-api.abuse.ch":
            return httpx.Response(200, json={"query_status": "no_results"})
        return httpx.Response(200, json={"pulse_info": {"count": 1, "pulses": [{"name": "P", "tags": []}]}})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    url = "http://evil.example.com/a?b=1"
    assert clients.lookup("virustotal", "url", url, "KEY-VT", client=http).status == "not_found"
    assert clients.lookup("urlhaus", "url", url, "KEY-AB", client=http).status == "not_found"
    assert clients.lookup("otx", "url", url, "KEY-OTX", client=http).verdict == "suspicious"
    with pytest.raises(clients.ProviderError) as error:
        clients.lookup("abuseipdb", "ipv4", "8.8.8.8", "KEY-AIPDB", client=http)
    assert "429" in str(error.value) and "KEY-AIPDB" not in str(error.value)
    with pytest.raises(clients.ProviderError):
        clients.lookup("abuseipdb", "domain", "example.com", "KEY", client=http)

    hosts = {r.url.host for r in requests}
    assert hosts == {"www.virustotal.com", "urlhaus-api.abuse.ch", "otx.alienvault.com", "api.abuseipdb.com"}
    vt, urlhaus, otx = requests[0], requests[1], requests[2]
    assert vt.method == "GET" and vt.url.path.startswith("/api/v3/urls/") and vt.headers["x-apikey"] == "KEY-VT"
    assert urlhaus.method == "POST" and urlhaus.url.path == "/v1/url/" and urlhaus.headers["auth-key"] == "KEY-AB"
    assert otx.headers["x-otx-api-key"] == "KEY-OTX" and "evil.example.com" not in otx.url.host
