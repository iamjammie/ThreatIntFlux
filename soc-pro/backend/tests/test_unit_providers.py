"""Provider response parsing against payloads shaped like the real API documents."""
import pytest

from app.providers.parsing import (ProviderResponseError, parse_abuseipdb, parse_otx, parse_urlhaus,
                                   parse_virustotal)
from app.scoring import SourceResult, aggregate

SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def vt_file(malicious=40, suspicious=1, harmless=0, undetected=30):
    return {"data": {"id": SHA256, "type": "file", "attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious, "harmless": harmless,
                                "undetected": undetected, "timeout": 0},
        "reputation": -55, "first_submission_date": 1600000000, "last_submission_date": 1700000000,
        "last_analysis_date": 1700000500, "tags": ["peexe"],
        "popular_threat_classification": {
            "suggested_threat_label": "trojan.emotet/heodo",
            "popular_threat_category": [{"value": "trojan", "count": 20}, {"value": "banker", "count": 4}],
            "popular_threat_name": [{"value": "emotet", "count": 18}]},
    }}}


def test_virustotal_malicious_file():
    r = parse_virustotal("sha256", vt_file())
    assert (r.verdict, r.status, r.source) == ("malicious", "ok", "virustotal")
    assert r.score == round(100 * 40 / 71)
    assert r.detections["malicious"] == 40 and r.detections["engines_total"] == 71
    assert r.detections["community_reputation"] == -55
    assert r.categories == ["trojan", "banker"]
    assert r.malware == ["trojan.emotet/heodo", "emotet"]
    assert r.first_seen.year == 2020 and r.last_seen.year == 2023
    assert r.reference_url == f"https://www.virustotal.com/gui/file/{SHA256}"


def test_virustotal_thresholds_and_clean():
    assert parse_virustotal("sha256", vt_file(malicious=2, suspicious=0)).verdict == "suspicious"
    assert parse_virustotal("sha256", vt_file(malicious=0, suspicious=1)).verdict == "suspicious"
    clean = parse_virustotal("sha256", vt_file(malicious=0, suspicious=0, harmless=60))
    assert clean.verdict == "clean" and clean.score == 0
    assert parse_virustotal("sha256", vt_file(malicious=2), malicious_threshold=2).verdict == "malicious"


def test_virustotal_missing_fields_are_not_invented():
    r = parse_virustotal("domain", {"data": {"id": "example.com", "attributes": {
        "last_analysis_stats": {}, "categories": {"Forcepoint ThreatSeeker": "phishing"}}}})
    assert r.verdict == "unknown" and r.score is None
    assert r.first_seen is None and r.last_seen is None and r.malware == []
    assert r.categories == ["phishing"]
    with pytest.raises(ProviderResponseError):
        parse_virustotal("domain", {"error": {"code": "QuotaExceededError"}})


def test_virustotal_ip_geo_is_country_only():
    r = parse_virustotal("ipv4", {"data": {"id": "8.8.8.8", "attributes": {
        "last_analysis_stats": {"harmless": 70, "malicious": 0, "suspicious": 0, "undetected": 10},
        "country": "US", "as_owner": "GOOGLE", "asn": 15169}}})
    assert r.geo == {"country_code": "US"} and r.detections["as_owner"] == "GOOGLE"
    assert r.reference_url.endswith("/ip-address/8.8.8.8")


@pytest.mark.parametrize("score,verdict", [(100, "malicious"), (75, "malicious"), (74, "suspicious"),
                                           (25, "suspicious"), (24, "clean"), (0, "clean")])
def test_abuseipdb_thresholds(score, verdict):
    r = parse_abuseipdb({"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": score, "countryCode": "US",
                                  "totalReports": 12, "numDistinctUsers": 5, "isTor": False,
                                  "lastReportedAt": "2024-05-01T10:00:00+00:00", "isp": "Example ISP"}})
    assert r.verdict == verdict and r.score == score
    assert r.detections["total_reports"] == 12 and r.geo == {"country_code": "US"}
    assert r.last_seen.isoformat() == "2024-05-01T10:00:00+00:00" and r.first_seen is None


def test_abuseipdb_bad_payload():
    with pytest.raises(ProviderResponseError):
        parse_abuseipdb({"errors": [{"detail": "Authentication failed"}]})


def test_urlhaus_url_listing():
    r = parse_urlhaus("url", {
        "query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/", "url_status": "online",
        "date_added": "2024-01-02 03:04:05 UTC", "threat": "malware_download", "tags": ["elf", "mirai"],
        "blacklists": {"spamhaus_dbl": "not listed"},
        "payloads": [{"signature": "Mirai"}, {"signature": None}, {"signature": "Mirai"}]})
    assert r.verdict == "malicious" and r.categories == ["malware_download"]
    assert r.malware == ["Mirai"] and r.tags == ["elf", "mirai"]
    assert r.first_seen.isoformat() == "2024-01-02T03:04:05+00:00"
    assert r.detections["url_status"] == "online"


def test_urlhaus_host_is_only_suspicious():
    r = parse_urlhaus("host", {"query_status": "ok", "firstseen": "2023-01-01 00:00:00 UTC", "url_count": "3",
                              "urls": [{"url_status": "online", "threat": "malware_download", "tags": ["a"],
                                        "date_added": "2024-02-02 00:00:00 UTC"},
                                       {"url_status": "offline", "threat": "malware_download", "tags": None,
                                        "date_added": "2024-01-01 00:00:00 UTC"}]})
    assert r.verdict == "suspicious"
    assert r.detections["listed_urls_online"] == 1 and r.last_seen.month == 2


def test_urlhaus_payload_not_found_and_errors():
    r = parse_urlhaus("payload", {"query_status": "ok", "signature": "Heodo", "file_type": "exe",
                                 "firstseen": "2024-01-01 00:00:00", "lastseen": "2024-01-05 00:00:00"})
    assert r.verdict == "malicious" and r.malware == ["Heodo"] and r.detections == {"file_type": "exe"}
    missing = parse_urlhaus("url", {"query_status": "no_results"})
    assert missing.status == "not_found" and missing.verdict == "unknown"
    with pytest.raises(ProviderResponseError):
        parse_urlhaus("url", {"query_status": "invalid_url"})


def test_otx_pulses_whitelist_and_empty():
    payload = {"pulse_info": {"count": 2, "pulses": [
        {"name": "Campaign A", "tags": ["apt"], "created": "2024-01-01T00:00:00.000000",
         "modified": "2024-02-01T00:00:00.000000", "malware_families": [{"display_name": "Emotet"}]},
        {"name": "Campaign B", "tags": ["APT", "c2"], "created": "2023-06-01T00:00:00",
         "modified": "2023-07-01T00:00:00", "malware_families": ["Qakbot"]}]},
        "country_code": "DE", "latitude": 51.0, "longitude": 9.0}
    r = parse_otx("ipv4", "8.8.8.8", payload, "ip")
    assert r.verdict == "suspicious" and r.detections["pulse_count"] == 2
    assert r.malware == ["Emotet", "Qakbot"] and r.tags == ["apt", "c2"]
    assert r.first_seen.year == 2023 and r.last_seen.month == 2
    assert r.geo == {"country_code": "DE", "latitude": 51.0, "longitude": 9.0}

    whitelisted = parse_otx("domain", "example.com", {**payload, "validation": [{"source": "majestic", "name": "Whitelisted domain"}]}, "domain")
    assert whitelisted.verdict == "unknown" and whitelisted.detections["otx_validation"] == ["Whitelisted domain"]

    empty = parse_otx("domain", "example.com", {"pulse_info": {"count": 0, "pulses": []}}, "domain")
    assert empty.status == "not_found"
    with pytest.raises(ProviderResponseError):
        parse_otx("domain", "example.com", {"detail": "endpoint not found"}, "domain")


def test_aggregate_takes_worst_attributed_verdict():
    one = aggregate([SourceResult(source="virustotal", verdict="malicious", score=60, categories=["trojan"]),
                     SourceResult(source="otx", verdict="suspicious", malware=["Emotet"]),
                     SourceResult(source="urlhaus", status="not_found")])
    assert (one.verdict, one.severity, one.score, one.source_count) == ("malicious", "high", 60, 2)
    assert one.categories == ["trojan"] and one.malware == ["Emotet"]
    two = aggregate([SourceResult(source="virustotal", verdict="malicious"),
                     SourceResult(source="abuseipdb", verdict="malicious", score=90)])
    assert two.severity == "critical"
    assert aggregate([SourceResult(source="otx", verdict="suspicious")]).severity == "medium"
    clean = aggregate([SourceResult(source="virustotal", verdict="clean", score=0)])
    assert (clean.verdict, clean.severity) == ("clean", None)
    none = aggregate([SourceResult(source="x", status="not_found")])
    assert (none.verdict, none.severity, none.source_count) == ("unknown", None, 0)
