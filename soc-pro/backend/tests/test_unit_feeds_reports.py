import json

import pytest

from app.feed_parsers import (FeedParseError, parse_feodo_json, parse_plaintext, parse_threatfox_json,
                              parse_urlhaus_csv)
from app.reports import GEO_DISCLAIMER, render_json, render_markdown, render_pdf

URLHAUS_CSV = """################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)        #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3001","2024-05-01 10:00:00","http://evil.example.com/bin.sh","online","2024-05-02 08:00:00","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/3001/","reporter1"
"3002","2024-05-01 11:00:00","http://203.0.113.9/a,b.exe","offline","","malware_download","None","https://urlhaus.abuse.ch/url/3002/","reporter2"
short,row
"""


def test_urlhaus_csv():
    items = parse_urlhaus_csv(URLHAUS_CSV)
    assert [i.value for i in items] == ["http://evil.example.com/bin.sh", "http://203.0.113.9/a,b.exe"]
    first, second = items
    assert first.type_hint == "url" and first.tags == ["elf", "mirai"] and first.categories == ["malware_download"]
    assert first.first_seen.isoformat() == "2024-05-01T10:00:00+00:00"
    assert first.last_seen.isoformat() == "2024-05-02T08:00:00+00:00"
    assert first.reference_url == "https://urlhaus.abuse.ch/url/3001/"
    assert second.tags == [] and second.last_seen is None and second.detections == {"url_status": "offline"}


def test_feodo_json():
    items = parse_feodo_json(json.dumps([
        {"ip_address": "45.66.230.5", "port": 443, "status": "online", "hostname": None, "as_number": 1,
         "as_name": "EXAMPLE", "country": "NL", "first_seen": "2024-04-01 12:00:00", "last_online": "2024-05-01",
         "malware": "QakBot"},
        {"port": 80}, "junk"]))
    assert len(items) == 1
    item = items[0]
    assert (item.value, item.type_hint, item.country_code) == ("45.66.230.5", "ip", "NL")
    assert item.malware == ["QakBot"] and item.categories == ["botnet_cc"]
    assert item.last_seen.isoformat() == "2024-05-01T00:00:00+00:00" and item.detections["port"] == 443
    with pytest.raises(FeedParseError):
        parse_feodo_json("<html>blocked</html>")
    with pytest.raises(FeedParseError):
        parse_feodo_json("{}")


def test_threatfox_export_and_api_shapes():
    export = {"1802589": [{"ioc_value": "158.94.211.33:7017", "ioc_type": "ip:port", "threat_type": "botnet_cc",
                           "malware": "win.xworm", "malware_printable": "XWorm", "first_seen_utc": "2024-05-01 00:00:00",
                           "last_seen_utc": None, "confidence_level": 75, "tags": "xworm,rat"}],
              "1802590": [{"ioc_value": "evil.example.net", "ioc_type": "domain", "threat_type": "payload_delivery",
                           "malware": "win.unknown"}],
              "1802591": [{"ioc_value": "aa" * 48, "ioc_type": "sha3_384_hash"}]}
    items = parse_threatfox_json(json.dumps(export))
    assert [(i.value, i.type_hint) for i in items] == [("158.94.211.33", "ip"), ("evil.example.net", "domain")]
    assert items[0].malware == ["XWorm"] and items[0].tags == ["xworm", "rat"]
    assert items[0].reference_url == "https://threatfox.abuse.ch/ioc/1802589/"
    assert items[0].detections == {"confidence_level": 75} and items[0].last_seen is None
    api = {"query_status": "ok", "data": [{"id": "9", "ioc": "http://evil.example.net/x", "ioc_type": "url",
                                          "threat_type": "payload_delivery", "first_seen": "2024-05-01 00:00:00 UTC"}]}
    api_items = parse_threatfox_json(json.dumps(api))
    assert api_items[0].value == "http://evil.example.net/x" and api_items[0].first_seen.year == 2024


def test_plaintext():
    items = parse_plaintext("# comment\n; other\n\nhttp://phish.example.org/login\n198.51.100.7:8080\n"
                            "evil.example.org  # trailing\n2001:db8::1\n")
    assert [i.value for i in items] == ["http://phish.example.org/login", "198.51.100.7", "evil.example.org", "2001:db8::1"]


REPORT = {
    "generated_at": "2024-05-02T00:00:00+00:00", "generated_by": "Ana Lyst",
    "case": {"id": 7, "title": "Phish | wave <b>", "description": "Line one\nLine two & more", "status": "open",
             "priority": "high", "created_by": "Ana Lyst", "assignee": None,
             "created_at": "2024-05-01T00:00:00+00:00", "closed_at": None},
    "indicators": [{
        "type": "url", "defanged": "hxxp://evil[.]example[.]com/a", "verdict": "malicious", "severity": "high",
        "categories": ["malware_download"], "malware_families": ["Mirai"], "first_seen": "2024-05-01T10:00:00+00:00",
        "last_seen": None, "country_code": "NL", "geo_source": "virustotal",
        "sources": [{"source_name": "URLhaus recent URLs", "source_type": "feed", "status": "ok",
                     "verdict": "malicious", "score": None, "first_seen": "2024-05-01T10:00:00+00:00", "last_seen": None}]}],
    "relationships": [{"source": "hxxp://evil[.]example[.]com/a", "target": "evil[.]example[.]com",
                       "relation_type": "hosts", "note": "seen in <sandbox>"}],
    "alerts": [{"id": 1, "title": "Malicious URL", "severity": "high", "status": "open", "alert_type": "suspicious_url",
                "created_at": "2024-05-01T10:00:00+00:00"}],
    "notes": [{"author": "Ana Lyst", "created_at": "2024-05-01T11:00:00+00:00", "body": "Blocked at proxy <ok> & logged"}],
}


def test_markdown_report_is_defanged_and_attributed():
    text = render_markdown(REPORT).decode()
    assert "# Investigation report: Phish \\| wave <b>" in text
    assert "hxxp://evil[.]example[.]com/a" in text and "http://evil.example.com" not in text
    assert "URLhaus recent URLs" in text and "Mirai" in text and "Blocked at proxy" in text
    assert "Approximate geolocation:** NL (source: virustotal)" in text and GEO_DISCLAIMER in text


def test_json_and_pdf_reports():
    assert json.loads(render_json(REPORT))["case"]["id"] == 7
    pdf = render_pdf(REPORT)
    assert pdf.startswith(b"%PDF-") and len(pdf) > 1500
    empty = {**REPORT, "indicators": [], "relationships": [], "alerts": [], "notes": []}
    assert render_pdf(empty).startswith(b"%PDF-")
    assert b"No indicators linked" in render_markdown(empty)
