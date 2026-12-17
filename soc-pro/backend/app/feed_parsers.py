"""Parsers for public threat-feed formats. Pure stdlib.

Each parser returns the feed's own data only. Values are validated and
normalized later by the ingestion service.
"""
import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from app.scoring import unique
from app.timeutil import parse_ts

THREATFOX_TYPES = {"domain": "domain", "url": "url", "md5_hash": "md5", "sha1_hash": "sha1",
                   "sha256_hash": "sha256", "ip:port": "ip"}


class FeedParseError(ValueError):
    pass


@dataclass
class ParsedItem:
    value: str
    type_hint: Optional[str] = None
    categories: List[str] = field(default_factory=list)
    malware: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    reference_url: Optional[str] = None
    country_code: Optional[str] = None
    detections: Dict[str, Any] = field(default_factory=dict)


def _strip_port(value: str) -> str:
    """'1.2.3.4:8080' -> '1.2.3.4'; '[2001:db8::1]:443' -> '2001:db8::1'."""
    text = value.strip()
    if text.startswith("["):
        return text[1:].split("]", 1)[0]
    if text.count(":") == 1:
        return text.split(":", 1)[0]
    return text


def _split_tags(value: Any) -> List[str]:
    if isinstance(value, list):
        return unique(value)
    if isinstance(value, str) and value.strip() and value.strip().lower() != "none":
        return unique(value.split(","))
    return []


def parse_plaintext(text: str) -> List[ParsedItem]:
    """One indicator per line. '#' and ';' start comments."""
    items: List[ParsedItem] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        token = line.split()[0]
        if "://" not in token and token.count(":") == 1:
            token = _strip_port(token)
        items.append(ParsedItem(value=token))
    return items


def parse_urlhaus_csv(text: str) -> List[ParsedItem]:
    """URLhaus CSV dump: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter"""
    rows = (line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))
    items: List[ParsedItem] = []
    for row in csv.reader(rows, skipinitialspace=True):
        if len(row) < 8 or row[0].strip().lower() == "id":
            continue
        _id, date_added, url, url_status, last_online, threat, tags, link = (c.strip() for c in row[:8])
        items.append(ParsedItem(
            value=url, type_hint="url",
            categories=unique([threat]), tags=_split_tags(tags),
            first_seen=parse_ts(date_added), last_seen=parse_ts(last_online),
            reference_url=link or None,
            detections={"url_status": url_status} if url_status else {},
        ))
    return items


def parse_feodo_json(text: str) -> List[ParsedItem]:
    """Feodo Tracker botnet C2 blocklist (JSON array)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FeedParseError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(data, list):
        raise FeedParseError("expected a JSON array")
    items: List[ParsedItem] = []
    for entry in data:
        if not isinstance(entry, dict) or not entry.get("ip_address"):
            continue
        detections = {k: entry[k] for k in ("port", "status", "as_number", "as_name") if entry.get(k) is not None}
        items.append(ParsedItem(
            value=str(entry["ip_address"]), type_hint="ip",
            categories=["botnet_cc"], malware=unique([entry.get("malware")]),
            first_seen=parse_ts(entry.get("first_seen")), last_seen=parse_ts(entry.get("last_online")),
            reference_url=f"https://feodotracker.abuse.ch/browse/host/{entry['ip_address']}/",
            country_code=entry.get("country") or None, detections=detections,
        ))
    return items


def parse_threatfox_json(text: str) -> List[ParsedItem]:
    """ThreatFox JSON export ({id: [ioc, ...]}) or API response ({data: [...]})."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FeedParseError(f"invalid JSON: {exc.msg}") from exc
    entries: List[Dict[str, Any]] = []
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        entries = [e for e in data["data"] if isinstance(e, dict)]
    elif isinstance(data, dict):
        for ioc_id, group in data.items():
            for entry in group if isinstance(group, list) else [group]:
                if isinstance(entry, dict):
                    entries.append({"id": ioc_id, **entry})
    elif isinstance(data, list):
        entries = [e for e in data if isinstance(e, dict)]
    else:
        raise FeedParseError("unexpected ThreatFox structure")
    items: List[ParsedItem] = []
    for entry in entries:
        value = entry.get("ioc_value") or entry.get("ioc")
        hint = THREATFOX_TYPES.get(str(entry.get("ioc_type", "")).lower())
        if not value or not hint:
            continue
        if hint == "ip":
            value = _strip_port(str(value))
        detections = {k: entry[k] for k in ("confidence_level", "threat_type_desc") if entry.get(k) is not None}
        ioc_id = entry.get("id")
        items.append(ParsedItem(
            value=str(value), type_hint=hint,
            categories=unique([entry.get("threat_type")]),
            malware=unique([entry.get("malware_printable") or entry.get("malware")]),
            tags=_split_tags(entry.get("tags")),
            first_seen=parse_ts(entry.get("first_seen_utc") or entry.get("first_seen")),
            last_seen=parse_ts(entry.get("last_seen_utc") or entry.get("last_seen")),
            reference_url=f"https://threatfox.abuse.ch/ioc/{ioc_id}/" if ioc_id else None,
            detections=detections,
        ))
    return items


PARSERS: Dict[str, Callable[[str], List[ParsedItem]]] = {
    "plaintext": parse_plaintext,
    "urlhaus_csv": parse_urlhaus_csv,
    "feodo_json": parse_feodo_json,
    "threatfox_json": parse_threatfox_json,
}
