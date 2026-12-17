"""Indicator storage, source attribution and provider enrichment."""
import logging
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ApiCredential, Indicator, IndicatorEvent, IndicatorSource, User
from app.providers import clients
from app.scoring import SourceResult, aggregate
from app.security import decrypt_secret
from app.services import alerts
from app.timeutil import earliest, latest, utcnow

log = logging.getLogger(__name__)
settings = get_settings()

ANALYST_SOURCE = "analyst-submission"
_ENV_KEYS = {"virustotal": "virustotal_api_key", "abuseipdb": "abuseipdb_api_key",
             "abusech": "abusech_auth_key", "otx": "otx_api_key"}


def get_api_key(db: Session, credential: str) -> Optional[str]:
    """Stored (encrypted) key first, environment fallback second."""
    row = db.scalar(select(ApiCredential).where(ApiCredential.provider == credential))
    if row is not None:
        key = decrypt_secret(row.encrypted_key)
        if key:
            return key
        log.error("stored credential for %s could not be decrypted", credential)
    return getattr(settings, _ENV_KEYS[credential], "") or None


def add_event(db: Session, indicator: Indicator, event_type: str, detail: Optional[Dict[str, Any]] = None,
              actor: Optional[User] = None) -> None:
    db.add(IndicatorEvent(indicator_id=indicator.id, event_type=event_type, detail=detail or {},
                          actor_id=actor.id if actor else None))


def get_or_create_indicator(db: Session, ind_type: str, value: str, actor: Optional[User] = None,
                            origin: str = "analyst") -> Tuple[Indicator, bool]:
    indicator = db.scalar(select(Indicator).where(Indicator.type == ind_type, Indicator.value == value))
    if indicator is not None:
        return indicator, False
    indicator = Indicator(type=ind_type, value=value, verdict="unknown", categories=[], malware_families=[], tags=[])
    db.add(indicator)
    db.flush()
    add_event(db, indicator, "created", {"origin": origin}, actor)
    return indicator, True


def mark_analyst_submission(db: Session, indicator: Indicator, actor: Optional[User]) -> None:
    """Attribution for analyst-submitted indicators (never counts towards the verdict)."""
    existing = db.scalar(select(IndicatorSource).where(
        IndicatorSource.indicator_id == indicator.id, IndicatorSource.source_name == ANALYST_SOURCE))
    if existing is None:
        db.add(IndicatorSource(
            indicator_id=indicator.id, source_name=ANALYST_SOURCE, source_type="analyst", status="submitted",
            verdict="unknown", detections={"submitted_by": actor.email if actor else None},
            categories=[], malware=[], tags=[]))


def apply_result(db: Session, indicator: Indicator, result: SourceResult, source_type: str = "provider",
                 feed_id: Optional[int] = None, existing: Optional[IndicatorSource] = None,
                 lookup_existing: bool = True) -> IndicatorSource:
    """Insert or refresh the attribution row for one source."""
    src = existing
    if src is None and lookup_existing:
        src = db.scalar(select(IndicatorSource).where(
            IndicatorSource.indicator_id == indicator.id, IndicatorSource.source_name == result.source))
    if src is None:
        src = IndicatorSource(indicator_id=indicator.id, source_name=result.source, source_type=source_type,
                              feed_id=feed_id)
        db.add(src)
    src.status = result.status
    src.verdict = result.verdict
    src.score = result.score
    src.detections = result.detections or {}
    src.categories = result.categories or []
    src.malware = result.malware or []
    src.tags = result.tags or []
    src.first_seen = earliest(src.first_seen, result.first_seen)
    src.last_seen = latest(src.last_seen, result.last_seen)
    src.reference_url = result.reference_url
    src.fetched_at = utcnow()
    geo = result.geo or {}
    if geo.get("country_code") and (indicator.country_code is None or geo.get("latitude") is not None):
        indicator.country_code = str(geo["country_code"])[:2].upper()
        indicator.geo_source = result.source
        lat, lon = geo.get("latitude"), geo.get("longitude")
        if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and not (lat == 0 and lon == 0):
            indicator.latitude, indicator.longitude = float(lat), float(lon)
    return src


def recompute(db: Session, indicator: Indicator, sources: Optional[Sequence[IndicatorSource]] = None) -> str:
    """Recalculate the roll-up from attached sources. Returns the previous verdict."""
    if sources is None:
        db.flush()
        sources = db.scalars(select(IndicatorSource).where(IndicatorSource.indicator_id == indicator.id)).all()
    agg = aggregate(sources)
    previous = indicator.verdict
    indicator.verdict = agg.verdict
    indicator.severity = agg.severity
    indicator.score = agg.score
    indicator.source_count = agg.source_count
    indicator.categories = agg.categories
    indicator.malware_families = agg.malware
    indicator.tags = agg.tags
    indicator.first_seen = agg.first_seen
    indicator.last_seen = agg.last_seen
    return previous


def enrich_indicator(db: Session, indicator: Indicator, actor: Optional[User] = None,
                     http_client: Any = None) -> List[Dict[str, Any]]:
    """Query every configured provider that supports this indicator type.

    Returns one status entry per provider so the analyst can see exactly which
    sources answered, which were skipped and why. Commits.
    """
    statuses: List[Dict[str, Any]] = []
    for provider in clients.PROVIDERS:
        entry: Dict[str, Any] = {"provider": provider, "label": clients.LABELS[provider]}
        if indicator.type not in clients.SUPPORTED[provider]:
            entry.update(status="unsupported", message=f"Does not support {indicator.type} indicators")
        else:
            key = get_api_key(db, clients.CREDENTIAL[provider])
            if not key:
                entry.update(status="not_configured", message="No API key configured")
            else:
                try:
                    result = clients.lookup(provider, indicator.type, indicator.value, key, client=http_client)
                    apply_result(db, indicator, result)
                    entry.update(status=result.status, verdict=result.verdict if result.status == "ok" else None)
                except clients.ProviderError as exc:
                    entry.update(status="error", message=str(exc).replace(key, "***"))
        statuses.append(entry)
    previous = recompute(db, indicator)
    indicator.last_analyzed_at = utcnow()
    add_event(db, indicator, "enriched", {"providers": statuses, "verdict": indicator.verdict}, actor)
    if previous != indicator.verdict:
        add_event(db, indicator, "verdict_changed", {"from": previous, "to": indicator.verdict}, actor)
        alerts.evaluate_indicator(db, indicator, previous)
    db.commit()
    return statuses
