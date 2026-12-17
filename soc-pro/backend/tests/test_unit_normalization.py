import pytest

from app.normalization import defang, detect_type, normalize, refang
from app.timeutil import parse_ts


@pytest.mark.parametrize("raw,expected", [
    ("8.8.8.8", ("ipv4", "8.8.8.8")),
    (" 8[.]8[.]8[.]8 ", ("ipv4", "8.8.8.8")),
    ("2001:4860:4860:0:0:0:0:8888", ("ipv6", "2001:4860:4860::8888")),
    ("::ffff:8.8.4.4", ("ipv4", "8.8.4.4")),
    ("Example.COM.", ("domain", "example.com")),
    ("evil[.]example[.]net", ("domain", "evil.example.net")),
    ("bücher.example", ("domain", "xn--bcher-kva.example")),
    ("hxxps://Evil.Example.com:443/Path?q=1#frag", ("url", "https://evil.example.com/Path?q=1")),
    ("hxxp://example[.]com", ("url", "http://example.com/")),
    ("http://93.184.216.34:8080/a.exe", ("url", "http://93.184.216.34:8080/a.exe")),
    ("D41D8CD98F00B204E9800998ECF8427E", ("md5", "d41d8cd98f00b204e9800998ecf8427e")),
    ("da39a3ee5e6b4b0d3255bfef95601890afd80709", ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709")),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")),
])
def test_normalize_valid(raw, expected):
    assert normalize(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "   ", "10.0.0.1", "127.0.0.1", "192.168.1.5", "::1", "fe80::1", "999.1.1.1",
    "localhost", "no spaces.com x", "-bad-.example.com", "example.123",
    "javascript://alert(1)", "http://", "http://exa mple.com/", "abc123", "g" * 32,
    "http://example.com/" + "a" * 3000,
])
def test_normalize_rejects(raw):
    with pytest.raises(ValueError):
        normalize(raw)


def test_type_hint_is_enforced():
    assert normalize("d41d8cd98f00b204e9800998ecf8427e", "md5")[0] == "md5"
    with pytest.raises(ValueError):
        normalize("d41d8cd98f00b204e9800998ecf8427e", "sha256")
    with pytest.raises(ValueError):
        normalize("8.8.8.8", "ipv6")
    with pytest.raises(ValueError):
        normalize("example.com", "bogus")
    assert normalize("2001:4860:4860::8888", "ip")[0] == "ipv6"


def test_detect_and_refang():
    assert detect_type("hxxp://a.example/x") == "url"
    assert detect_type("1.1.1.1") == "ipv4"
    assert detect_type("a.example") == "domain"
    assert refang("hXXps[:]//a[.]example") == "https://a.example"


def test_defang_never_leaves_a_clickable_value():
    assert defang("url", "https://evil.example.com/a.b") == "hxxps://evil[.]example[.]com/a.b"
    assert defang("domain", "evil.example.com") == "evil[.]example[.]com"
    assert defang("ipv4", "8.8.8.8") == "8[.]8[.]8[.]8"
    assert defang("sha256", "ab" * 32) == "ab" * 32
    # defang -> normalize round-trips
    assert normalize(defang("url", "https://evil.example.com/a.b"))[1] == "https://evil.example.com/a.b"


def test_parse_ts_shapes():
    assert parse_ts(1700000000).isoformat() == "2023-11-14T22:13:20+00:00"
    assert parse_ts("2024-03-01 10:20:30 UTC").isoformat() == "2024-03-01T10:20:30+00:00"
    assert parse_ts("2024-03-01 10:20:30").isoformat() == "2024-03-01T10:20:30+00:00"
    assert parse_ts("2024-03-01T10:20:30Z").isoformat() == "2024-03-01T10:20:30+00:00"
    assert parse_ts("2024-03-01T12:20:30+02:00").isoformat() == "2024-03-01T10:20:30+00:00"
    assert parse_ts("2024-03-01").isoformat() == "2024-03-01T00:00:00+00:00"
    for missing in (None, "", "not a date", 0, True, [], "None"):
        assert parse_ts(missing) is None
