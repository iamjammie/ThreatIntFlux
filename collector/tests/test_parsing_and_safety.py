"""Unit tests: sanitisation, extraction and source parsers (TEST FIXTURE data only)."""
import pytest

from fixtures import factory
from tifcollect import connectors, extract, net
from tifcollect.sanitize import canonical_url, classify_ioc, clean_text, defang, first_sentence, safe_url


def test_clean_text_strips_markup_and_controls():
    assert clean_text("<p>Hello <b>world</b></p><script>alert(1)</script>") == "Hello world"
    assert clean_text("a\u202eb\x00c   d") == "abc d"
    assert clean_text("&lt;img src=x onerror=1&gt;") == "\u2039img src=x onerror=1\u203a"  # never becomes markup
    assert clean_text("[APT29](https://attack.mitre.org/groups/G0016) uses (Citation: X) tools") == "APT29 uses tools"
    assert clean_text("x" * 50, 10).endswith("\u2026") and len(clean_text("x" * 50, 10)) <= 10
    assert clean_text("   ") is None and clean_text(None) is None
    assert first_sentence("Short. " + "Long sentence that keeps going for a while to pass forty chars. Next.").startswith("Short.")


@pytest.mark.parametrize("url,ok", [
    ("https://a.example/x?y=1", True), ("http://a.example", True), ("javascript:alert(1)", False),
    ("data:text/html,<b>", False), ("https://user:pw@a.example/", False), ("https://a.example/a b", False), ("ftp://a.example", False),
])
def test_safe_url(url, ok):
    assert (safe_url(url) is not None) is ok


def test_canonical_url_for_dedup():
    assert canonical_url("https://WWW.Example.com/post/?utm_source=rss&id=3#frag") == canonical_url("https://example.com/post?id=3")


def test_defang_and_classify():
    assert defang("url", "https://evil.example.com/a.b") == "hxxps[://]evil[.]example[.]com/a.b"
    assert defang("domain", "evil.example") == "evil[.]example"
    assert defang("ipv4", "198.51.100.1") == "198[.]51[.]100[.]1"
    assert classify_ioc("198.51.100.23:8443") == "ipv4"
    assert classify_ioc("2001:db8::1") == "ipv6"
    assert classify_ioc("d41d8cd98f00b204e9800998ecf8427e") == "md5"
    assert classify_ioc("http://x.example/a") == "url"
    assert classify_ioc("<script>alert(1)</script>") is None


def test_extraction_is_explicit_and_validated():
    assert extract.cves("cve-2099-1111 and CVE-2099-0001234, CVE-99-1") == ["CVE-2099-0001234", "CVE-2099-1111"]
    assert extract.attack_ids("T1190, T1566.001 and T9999", {"T1190", "T1566.001"}) == ["T1190", "T1566.001"]
    m = extract.Matcher({"SAP": ["sap"], "India": ["india", "indian"]})
    assert m.match("Sapphire and sapling") == []  # word boundaries
    assert m.match("SAP NetWeaver flaw hits Indian banks") == ["India", "SAP"]
    assert extract.actor_terms("Gold", ["Gold", "APT", "x1"]) == []  # generic or too-short names never match
    assert extract.Matcher({"APT1": extract.actor_terms("APT1", [])}).match("APT10 activity") == []
    assert extract.actor_terms("APT29", ["Cozy Bear", "The Dukes"]) == ["APT29", "Cozy Bear", "The Dukes"]


def test_parse_kev_is_faithful_and_sanitized():
    res = connectors.parse_kev(factory.kev_payload())
    assert res.meta["count"] == 12 and res.meta["catalog_version"] == "2099.01.01"
    first = res.records[0]
    assert first["cve"] == "CVE-2099-1111" and first["vendor"] == "Fortinet"
    assert first["name"] == "Fixture vulnerability 0 bold" and "<" not in first["description"]
    assert first["references"] == ["https://vendor.example/advisory", "https://nvd.nist.gov/vuln/detail/CVE-2099-1111"]
    assert first["cwes"] == ["CWE-78"] and first["ransomware_use"] == "Known"
    with pytest.raises(connectors.ConnectorError):
        connectors.parse_kev({"error": "nope"})


def test_parse_attack_reference_model():
    res = connectors.parse_attack(factory.attack_bundle())
    data = res.records
    assert data["version"] == "99.0" and [t["id"] for t in data["tactics"]] == ["TA0001", "TA0002"]
    assert [t["id"] for t in data["techniques"]] == ["T1190", "T1566", "T1566.001"]  # deprecated excluded
    apt = next(g for g in data["groups"] if g["name"] == "APT29")
    assert apt["techniques"] == ["T1190", "T1566.001"] and apt["software"] == ["FixtureRAT"]
    assert apt["campaigns"] == ["Fixture Campaign"] and apt["aliases"] == ["APT29", "Cozy Bear", "The Dukes"]
    assert apt["description"] == "APT29 is a fixture group. More text."  # links and citations stripped
    assert next(t for t in data["techniques"] if t["id"] == "T1190")["mitigations"] == ["M1051"]
    camp = data["campaigns"][0]
    assert (camp["first_seen"], camp["last_seen"], camp["groups"]) == ("2026-01-01", "2026-11-01", ["APT29"])


def test_parse_feeds_rss_atom_and_hostile_content():
    items = connectors.parse_feed(factory.read("hostile_rss.xml"))
    titles = [i["title"] for i in items]
    assert not any("javascript" in i["url"] for i in items)  # javascript: link dropped entirely
    assert len(items) == 3 and all("<" not in t for t in titles)
    first = items[0]
    assert first["published"] == "2026-12-16T08:00:00+00:00"
    assert "script" not in (first["summary_text"] or "").lower() or "\u2039" in first["summary_text"]
    assert "onerror" not in (first["summary_text"] or "")
    atom = connectors.parse_feed(factory.read("gov_atom.xml"))
    assert atom[0]["url"] == "https://cert.test/advisories/2099-001" and atom[1]["published"] is None


@pytest.mark.parametrize("name", ["billion_laughs.xml", "xxe.xml"])
def test_entity_attacks_are_refused(name):
    with pytest.raises(connectors.ConnectorError):
        connectors.parse_feed(factory.read(name))


def test_ioc_parsers_defang_and_drop_garbage():
    src = {"id": "abusech-threatfox"}
    items = connectors.parse_threatfox(factory.threatfox_payload(), src, 100)
    values = {i["type"]: i["value"] for i in items}
    assert values == {"domain": "evil-fixture[.]example", "url": "hxxp[://]evil-fixture[.]example/payload.bin",
                      "ipv4": "198[.]51[.]100[.]23", "md5": "d41d8cd98f00b204e9800998ecf8427e"}
    assert items[0]["confidence"] == 75 and items[0]["tags"] == ["fixture"]  # markup-only tag dropped
    assert items[1]["last_seen"] is None  # not invented
    with pytest.raises(connectors.ConnectorError):
        connectors.parse_threatfox({"query_status": "illegal_search_term"}, src, 10)


def test_epss_nvd_ghsa_parsers():
    scores = connectors.parse_epss({"data": [{"cve": "CVE-2099-1111", "epss": "0.12345678", "percentile": "0.9", "date": "2026-12-16"}, {"cve": "bad"}]})
    assert scores == {"CVE-2099-1111": {"epss": 0.12346, "percentile": 0.9, "date": "2026-12-16"}}
    nvd = connectors.parse_nvd({"vulnerabilities": [{"cve": {"id": "CVE-2099-1111", "published": "2099-01-01T00:00:00.000",
        "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}]})
    assert nvd["CVE-2099-1111"]["cvss"] == {"score": 9.8, "version": "3.1", "severity": "CRITICAL", "source": "nvd@nist.gov"}
    ghsa = connectors.parse_ghsa([{"ghsa_id": "GHSA-xxxx-yyyy-zzzz", "summary": "<b>x</b>", "html_url": "javascript:x",
                                   "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "left-pad"}}]}])
    assert ghsa[0]["url"] is None and ghsa[0]["summary"] == "x" and ghsa[0]["packages"] == ["npm:left-pad"]


def test_required_auth_is_reported_not_guessed(monkeypatch):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    with pytest.raises(connectors.NotConfigured):
        connectors.collect_threatfox({"id": "t", "url": "https://tf.test/", "auth": {"env": "ABUSECH_AUTH_KEY", "required": True, "header": "Auth-Key"}}, {})


def test_network_policy():
    net.configure({"allowed.test"})
    for url in ("http://allowed.test/x", "https://evil.test/x", "file:///etc/passwd"):
        with pytest.raises(net.FetchError):
            net.fetch(url)

    class Req:
        full_url = "https://allowed.test/a"
        headers = {}
    with pytest.raises(net.FetchError):  # redirect to a host outside the registry is refused
        net._Redirects().redirect_request(Req(), None, 302, "Found", {}, "https://evil.test/b")
