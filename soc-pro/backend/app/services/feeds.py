"""Threat-feed download and ingestion.

Only the configured feed URL is requested. Indicators found inside a feed are
stored as text and are never resolved, visited or downloaded.
"""
import ipaddress
import logging
import socket
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, urljoin, urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.feed_parsers import PARSERS, ParsedItem
from app.models import FeedUpdateLog, Indicator, IndicatorSource, ThreatFeed
from app.normalization import normalize
from app.scoring import SourceResult
from app.services import alerts, enrichment
from app.timeutil import utcnow

log = logging.getLogger(__name__)
settings = get_settings()

AUTH_PLACEHOLDER = "{auth_key}"
MAX_REDIRECTS = 3
CHUNK = 500
Fetcher = Callable[[str, Dict[str, str]], str]

DEFAULT_FEEDS = [
    dict(name="URLhaus recent URLs", format="urlhaus_csv", interval_minutes=30, enabled=True,
         url="https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv",
         description="abuse.ch URLhaus: malware distribution URLs added in the last 30 days. Requires an abuse.ch Auth-Key."),
    dict(name="Feodo Tracker C2", format="feodo_json", interval_minutes=60, enabled=True,
         url="https://feodotracker.abuse.ch/downloads/ipblocklist.json",
         description="abuse.ch Feodo Tracker: botnet command-and-control IP addresses."),
    dict(name="ThreatFox recent IOCs", format="threatfox_json", interval_minutes=60, enabled=False,
         url="https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/recent.json",
         description="abuse.ch ThreatFox IOC export. Disabled by default: confirm the export file name on "
                     "threatfox.abuse.ch/export (login required) before enabling."),
    dict(name="OpenPhish community", format="plaintext", interval_minutes=360, enabled=True,
         url="https://openphish.com/feed.txt",
         description="OpenPhish community feed of phishing URLs."),
]


class FeedError(Exception):
    pass


def assert_public_https(url: str) -> None:
    """SSRF guard: feeds must be https and resolve only to public addresses."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise FeedError("feed URL must be an https:// URL")
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise FeedError("feed host could not be resolved") from exc
    for info in infos:
        if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
            raise FeedError("feed host resolves to a non-public address")


def fetch_feed(url: str, headers: Dict[str, str]) -> str:
    """Download a feed with a size cap, validating every redirect hop."""
    with httpx.Client(timeout=settings.feed_timeout_seconds, follow_redirects=False) as client:
        for _ in range(MAX_REDIRECTS + 1):
            assert_public_https(url)
            with client.stream("GET", url, headers=headers) as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    location = response.headers.get("location")
                    if not location:
                        raise FeedError("redirect without a Location header")
                    url = urljoin(url, location)
                    headers = {k: v for k, v in headers.items() if k.lower() != "auth-key"}
                    continue
                if response.status_code in (401, 403):
                    raise FeedError(f"feed rejected the request (HTTP {response.status_code}); check the Auth-Key")
                if response.status_code != 200:
                    raise FeedError(f"feed returned HTTP {response.status_code}")
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > settings.feed_max_bytes:
                        raise FeedError(f"feed exceeds the {settings.feed_max_bytes} byte limit")
                return bytes(body).decode("utf-8", errors="replace")
    raise FeedError("too many redirects")


def _store(db: Session, feed: ThreatFeed, items: List[ParsedItem]) -> Dict[str, int]:
    stats = {"new": 0, "updated": 0, "duplicate": 0, "invalid": 0}
    seen = set()
    normalized: List[Tuple[str, str, ParsedItem]] = []
    for item in items:
        try:
            key = normalize(item.value, item.type_hint)
        except ValueError:
            stats["invalid"] += 1
            continue
        if key in seen:
            stats["duplicate"] += 1
            continue
        seen.add(key)
        normalized.append((key[0], key[1], item))

    for start in range(0, len(normalized), CHUNK):
        chunk = normalized[start:start + CHUNK]
        by_type: Dict[str, List[str]] = {}
        for ind_type, value, _item in chunk:
            by_type.setdefault(ind_type, []).append(value)
        existing: Dict[Tuple[str, str], Indicator] = {}
        for ind_type, values in by_type.items():
            for indicator in db.scalars(select(Indicator).where(Indicator.type == ind_type, Indicator.value.in_(values))):
                existing[(ind_type, indicator.value)] = indicator
        own_sources: Dict[int, IndicatorSource] = {}
        if existing:
            ids = [i.id for i in existing.values()]
            for src in db.scalars(select(IndicatorSource).where(
                    IndicatorSource.indicator_id.in_(ids), IndicatorSource.source_name == feed.name)):
                own_sources[src.indicator_id] = src

        for ind_type, value, item in chunk:
            result = SourceResult(
                source=feed.name, verdict=feed.asserted_verdict, detections=item.detections,
                categories=item.categories, malware=item.malware, tags=item.tags,
                first_seen=item.first_seen, last_seen=item.last_seen, reference_url=item.reference_url,
                geo={"country_code": item.country_code} if item.country_code else None)
            indicator = existing.get((ind_type, value))
            if indicator is None:
                indicator, _ = enrichment.get_or_create_indicator(db, ind_type, value, origin=f"feed:{feed.name}")
                src = enrichment.apply_result(db, indicator, result, "feed", feed.id, lookup_existing=False)
                enrichment.recompute(db, indicator, sources=[src])
                stats["new"] += 1
                continue
            known = own_sources.get(indicator.id)
            enrichment.apply_result(db, indicator, result, "feed", feed.id, existing=known, lookup_existing=False)
            previous = enrichment.recompute(db, indicator)
            if known is not None:
                stats["duplicate"] += 1  # already attributed to this feed: refreshed, not re-added
            else:
                stats["updated"] += 1  # known indicator, newly attributed to this feed
                enrichment.add_event(db, indicator, "feed_sighting", {"feed": feed.name})
            if previous != indicator.verdict:
                enrichment.add_event(db, indicator, "verdict_changed", {"from": previous, "to": indicator.verdict})
                alerts.evaluate_indicator(db, indicator, previous)
        db.commit()
    return stats


def run_feed(db: Session, feed_id: int, fetcher: Optional[Fetcher] = None) -> FeedUpdateLog:
    """Run one feed update end-to-end and record the outcome. Never raises for feed errors."""
    feed = db.get(ThreatFeed, feed_id)
    if feed is None:
        raise FeedError(f"feed {feed_id} does not exist")
    run = FeedUpdateLog(feed_id=feed.id, status="running", started_at=utcnow())
    db.add(run)
    db.commit()
    secret: Optional[str] = None
    try:
        parser = PARSERS.get(feed.format)
        if parser is None:
            raise FeedError(f"unsupported feed format: {feed.format}")
        url = feed.url
        headers = {"User-Agent": "ThreatIntFlux/1.0", "Accept": "*/*"}
        host = (urlsplit(url.replace(AUTH_PLACEHOLDER, "x")).hostname or "").lower()
        is_abusech = host == "abuse.ch" or host.endswith(".abuse.ch")
        if AUTH_PLACEHOLDER in url or is_abusech:
            secret = enrichment.get_api_key(db, "abusech")
        if AUTH_PLACEHOLDER in url:
            if not is_abusech:
                raise FeedError("{auth_key} is only supported for abuse.ch feed URLs")
            if not secret:
                raise FeedError("abuse.ch Auth-Key is not configured (Settings > Integrations)")
            url = url.replace(AUTH_PLACEHOLDER, quote(secret, safe=""))
        elif secret and is_abusech:
            headers["Auth-Key"] = secret
        text = (fetcher or fetch_feed)(url, headers)
        items = parser(text)
        run.fetched_count = len(items)
        if not items and text.strip():
            log.warning("feed %s parsed to zero indicators", feed.name)
        stats = _store(db, feed, items[: settings.feed_max_indicators])
        run.new_count, run.updated_count = stats["new"], stats["updated"]
        run.duplicate_count, run.invalid_count = stats["duplicate"], stats["invalid"]
        if len(items) > settings.feed_max_indicators:
            run.error = f"truncated to the first {settings.feed_max_indicators} indicators"
        run.status = "success"
        feed.last_success_at = utcnow()
        feed.last_error = None
        alerts.feed_summary_alert(db, feed.name, feed.id, stats["new"], feed.asserted_verdict)
    except Exception as exc:  # recorded, not raised: one bad feed must not stop the scheduler
        db.rollback()
        message = str(exc) or type(exc).__name__
        if secret:
            message = message.replace(secret, "***").replace(quote(secret, safe=""), "***")
        if not isinstance(exc, (FeedError, ValueError, httpx.HTTPError)):
            log.exception("unexpected error while updating feed %s", feed_id)
            message = f"internal error ({type(exc).__name__})"
        elif isinstance(exc, httpx.HTTPError):
            message = f"network error ({type(exc).__name__})"
        run = db.get(FeedUpdateLog, run.id)
        feed = db.get(ThreatFeed, feed_id)
        run.status = "failed"
        run.error = message[:500]
        feed.last_error = message[:500]
    run.finished_at = utcnow()
    feed.last_run_at = run.finished_at
    feed.last_status = run.status
    db.commit()
    return run


def due_feeds(db: Session) -> List[ThreatFeed]:
    now = utcnow()
    feeds = db.scalars(select(ThreatFeed).where(ThreatFeed.enabled.is_(True))).all()
    return [f for f in feeds
            if f.last_run_at is None or (now - f.last_run_at).total_seconds() >= f.interval_minutes * 60]


def seed_default_feeds(db: Session) -> int:
    if db.scalar(select(ThreatFeed.id).limit(1)) is not None:
        return 0
    for spec in DEFAULT_FEEDS:
        db.add(ThreatFeed(asserted_verdict="malicious", **spec))
    db.commit()
    return len(DEFAULT_FEEDS)
