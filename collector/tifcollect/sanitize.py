"""Turn untrusted feed content into inert, bounded plain text.

Everything a source returns is treated as hostile data: markup is removed (never
rendered), control characters are dropped, lengths are capped, and links are
reduced to plain http(s) URLs without credentials. Instructions that appear in
feed text are just text; nothing here (or anywhere in the collector) acts on them.
"""
import html
import ipaddress
import re
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_WS = re.compile(r"\s+")
_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]{1,200})\]\((?:https?://[^)\s]{1,500})\)")
_TRACKING = re.compile(r"^(utm_|fbclid$|gclid$|mc_cid$|mc_eid$|ref$|source$)")


class _TextOnly(HTMLParser):
    SKIP = {"script", "style", "noscript", "template", "iframe", "object", "svg", "math"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list = []
        self.skipping = 0

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag in self.SKIP:
            self.skipping += 1
        elif tag in ("br", "p", "li", "div", "tr", "h1", "h2", "h3", "h4"):
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIP and self.skipping:
            self.skipping -= 1

    def handle_data(self, data: str) -> None:
        if not self.skipping:
            self.parts.append(data)


def clean_text(value: Any, max_len: int = 500) -> Optional[str]:
    """Plain, single-line, length-capped text, or None when nothing remains."""
    if value is None:
        return None
    text = str(value)
    if "<" in text or "&" in text:
        parser = _TextOnly()
        try:
            parser.feed(text)
            parser.close()
            text = "".join(parser.parts)
        except Exception:
            text = re.sub(r"<[^>]*>", " ", text)
        text = html.unescape(text)
    text = _CITATION.sub("", text)
    text = _MD_LINK.sub(r"\1", text)
    text = _CONTROL.sub("", text)
    text = _WS.sub(" ", text).strip()
    # Neutralise anything that could still look like markup if a consumer misbehaves.
    text = text.replace("<", "\u2039").replace(">", "\u203a")
    if not text:
        return None
    if len(text) > max_len:
        cut = text[: max_len - 1]
        space = cut.rfind(" ")
        text = (cut[:space] if space > max_len * 0.6 else cut).rstrip(" ,;:") + "\u2026"
    return text


def first_sentence(value: Any, max_len: int = 320) -> Optional[str]:
    text = clean_text(value, max_len=4000)
    if not text:
        return None
    match = re.search(r"(.{40,}?[.!?])(\s|$)", text)
    return clean_text(match.group(1) if match else text, max_len)


def safe_url(value: Any, max_len: int = 1024) -> Optional[str]:
    """A plain http(s) reference link, or None. Used only for source/report links."""
    if not isinstance(value, str):
        return None
    text = _CONTROL.sub("", value.strip())
    if not text or len(text) > max_len or re.search(r"\s", text):
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        return None
    return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path, parts.query, parts.fragment))


def canonical_url(value: Optional[str]) -> Optional[str]:
    """Strip fragments, tracking parameters and trailing slashes for deduplication."""
    url = safe_url(value)
    if not url:
        return None
    parts = urlsplit(url)
    query = urlencode([(k, v) for k, v in parse_qsl(parts.query) if not _TRACKING.match(k.lower())])
    host = parts.netloc.lower().removeprefix("www.")
    return urlunsplit(("https", host, parts.path.rstrip("/") or "/", query, ""))


def defang(ind_type: str, value: str) -> str:
    """Render an IOC so it cannot be clicked, auto-linked or resolved by accident."""
    if ind_type == "url":
        scheme, sep, rest = value.partition("://")
        if not sep:
            return value.replace(".", "[.]")
        host, slash, tail = rest.partition("/")
        scheme = scheme.lower().replace("http", "hxxp").replace("ftp", "fxp")
        return f"{scheme}[://]{host.replace('.', '[.]')}{slash}{tail}"
    if ind_type in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    if ind_type == "ipv6":
        return value.replace(":", "[:]")
    return value


_HASH = {32: "md5", 40: "sha1", 64: "sha256"}


def classify_ioc(value: str) -> Optional[str]:
    """Best-effort type of a feed-supplied IOC string (never resolved)."""
    text = value.strip()
    if "://" in text:
        return "url"
    host = text.rsplit(":", 1)[0] if text.count(":") == 1 else text
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]+", text) and len(text) in _HASH:
        return _HASH[len(text)]
    if re.fullmatch(r"(?=.{4,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}", text):
        return "domain"
    return None
