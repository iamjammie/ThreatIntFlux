"""Indicator validation and normalization. Pure stdlib.

Nothing in this module (or anywhere else in ThreatIntFlux) resolves, visits or
downloads an indicator. Indicators are only ever treated as strings.
"""
import ipaddress
import re
from typing import Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

INDICATOR_TYPES = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256")
IP_TYPES = ("ipv4", "ipv6")
HASH_TYPES = ("md5", "sha1", "sha256")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
MAX_URL_LENGTH = 2048
DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_DEFANGED_SCHEME = re.compile(r"^h[x*]{2}p(s?)(?:\[?:\]?)//", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x20\x7f]")


def refang(value: str) -> str:
    """Undo common analyst defanging (hxxp://, [.] , (dot), [:])."""
    v = value.strip().strip("\"'<>`")
    v = _DEFANGED_SCHEME.sub(lambda m: f"http{m.group(1)}://", v)
    for old, new in (
        ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."),
        ("[://]", "://"), ("[:]", ":"),
    ):
        v = v.replace(old, new)
    return v


def defang(ind_type: str, value: str) -> str:
    """Render an indicator so it cannot be clicked or auto-linked."""
    if ind_type == "url":
        scheme, sep, rest = value.partition("://")
        if not sep:
            return value.replace(".", "[.]")
        host, slash, tail = rest.partition("/")
        scheme = scheme.replace("http", "hxxp").replace("ftp", "fxp")
        return f"{scheme}://{host.replace('.', '[.]')}{slash}{tail}"
    if ind_type in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    return value


def _normalize_ip(value: str, require_public: bool = True) -> Tuple[str, str]:
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError("not a valid IP address") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if require_public and not ip.is_global:
        raise ValueError("address is private, reserved or otherwise not publicly routable")
    if isinstance(ip, ipaddress.IPv4Address):
        return "ipv4", str(ip)
    return "ipv6", ip.compressed


def _normalize_domain(value: str) -> str:
    text = value.strip().lower().rstrip(".")
    if not text:
        raise ValueError("empty domain")
    if not text.isascii():
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("domain is not valid IDNA") from exc
    if len(text) > 253:
        raise ValueError("domain is too long")
    labels = text.split(".")
    if len(labels) < 2:
        raise ValueError("domain must contain at least two labels")
    if not all(_LABEL.match(label) for label in labels):
        raise ValueError("domain contains an invalid label")
    if not _TLD.match(labels[-1]):
        raise ValueError("domain has an invalid top-level label")
    return text


def _normalize_url(value: str) -> str:
    text = value.strip()
    if _CONTROL.search(text):
        raise ValueError("URL contains whitespace or control characters")
    if len(text) > MAX_URL_LENGTH:
        raise ValueError("URL is too long")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise ValueError("URL could not be parsed") from exc
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ValueError("URL scheme must be http, https or ftp")
    host = parts.hostname
    if not host:
        raise ValueError("URL has no host")
    try:
        ip_type, host = _normalize_ip(host, require_public=False)
        if ip_type == "ipv6":
            host = f"[{host}]"
    except ValueError:
        host = _normalize_domain(host)
    netloc = host
    if port is not None and port != DEFAULT_PORTS[scheme]:
        netloc = f"{netloc}:{port}"
    if parts.username:
        userinfo = parts.username + (f":{parts.password}" if parts.password else "")
        netloc = f"{userinfo}@{netloc}"
    normalized = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    if len(normalized) > MAX_URL_LENGTH:
        raise ValueError("URL is too long")
    return normalized


def _normalize_hash(value: str, expected: Optional[str] = None) -> Tuple[str, str]:
    text = value.strip()
    if not _HEX.match(text) or len(text) not in HASH_LENGTHS:
        raise ValueError("hash must be 32 (MD5), 40 (SHA1) or 64 (SHA256) hex characters")
    hash_type = HASH_LENGTHS[len(text)]
    if expected and expected != hash_type:
        raise ValueError(f"value is not a valid {expected.upper()} hash")
    return hash_type, text.lower()


def detect_type(value: str) -> str:
    text = refang(value)
    if "://" in text:
        return "url"
    try:
        return _normalize_ip(text, require_public=False)[0]
    except ValueError:
        pass
    if _HEX.match(text) and len(text) in HASH_LENGTHS:
        return HASH_LENGTHS[len(text)]
    return "domain"


def normalize(value: str, type_hint: Optional[str] = None) -> Tuple[str, str]:
    """Return (type, canonical_value) or raise ValueError with a reason."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("empty indicator")
    text = refang(value)
    hint = (type_hint or "").lower() or None
    if hint == "ip":
        return _normalize_ip(text)
    if hint and hint not in INDICATOR_TYPES:
        raise ValueError(f"unsupported indicator type: {type_hint}")
    kind = hint or detect_type(text)
    if kind in IP_TYPES:
        ip_type, ip_value = _normalize_ip(text)
        if hint and hint != ip_type:
            raise ValueError(f"value is not a valid {hint} address")
        return ip_type, ip_value
    if kind in HASH_TYPES:
        return _normalize_hash(text, kind if hint else None)
    if kind == "url":
        return "url", _normalize_url(text)
    return "domain", _normalize_domain(text)
