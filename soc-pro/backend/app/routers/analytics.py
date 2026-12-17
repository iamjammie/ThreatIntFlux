"""Dashboard and analytics. Every number is computed from database rows at request time."""
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert, FeedUpdateLog, Indicator, IndicatorSource, ThreatFeed, User
from app.normalization import HASH_TYPES, IP_TYPES, defang
from app.reports import GEO_DISCLAIMER
from app.security import require_viewer
from app.serializers import alert_out, iso
from app.timeutil import utcnow

router = APIRouter(tags=["analytics"])
VERDICTS = ("malicious", "suspicious", "clean", "unknown")
SEVERITIES = ("critical", "high", "medium", "low")


def _days(days: int) -> List[str]:
    today = utcnow().date()
    return [(today - timedelta(days=offset)).isoformat() for offset in range(days - 1, -1, -1)]


def _since(days: int) -> datetime:
    start: date = utcnow().date() - timedelta(days=days - 1)
    return datetime(start.year, start.month, start.day, tzinfo=timezone.utc)


def _day_key(value: Any) -> str:
    return str(value)[:10]


def _count(db: Session, model_id: Any, *conditions: Any) -> int:
    return db.scalar(select(func.count(model_id)).where(*conditions)) or 0


@router.get("/dashboard/summary")
def dashboard_summary(days: int = Query(14, ge=1, le=90), db: Session = Depends(get_db),
                      _: User = Depends(require_viewer)) -> Dict[str, Any]:
    since, labels = _since(days), _days(days)
    flagged = Indicator.verdict.in_(("malicious", "suspicious"))
    severity_rows = db.execute(select(Alert.severity, func.count(Alert.id)).where(Alert.status != "resolved")
                               .group_by(Alert.severity)).all()
    severity = {row[0]: row[1] for row in severity_rows}

    ind_day = func.date(Indicator.created_at)
    new_by_day = {_day_key(r[0]): r[1] for r in db.execute(
        select(ind_day, func.count(Indicator.id)).where(Indicator.created_at >= since).group_by(ind_day))}
    flagged_by_day = {_day_key(r[0]): r[1] for r in db.execute(
        select(ind_day, func.count(Indicator.id)).where(Indicator.created_at >= since, flagged).group_by(ind_day))}
    alert_day = func.date(Alert.created_at)
    alerts_by_day = {_day_key(r[0]): r[1] for r in db.execute(
        select(alert_day, func.count(Alert.id)).where(Alert.created_at >= since).group_by(alert_day))}

    recent_alerts = db.scalars(select(Alert).where(Alert.status != "resolved")
                               .order_by(Alert.created_at.desc()).limit(8)).all()
    return {
        "generated_at": iso(utcnow()),
        "totals": {
            "indicators": _count(db, Indicator.id),
            "malicious_ips": _count(db, Indicator.id, Indicator.type.in_(IP_TYPES), Indicator.verdict == "malicious"),
            "suspicious_domains": _count(db, Indicator.id, Indicator.type == "domain", flagged),
            "malicious_urls": _count(db, Indicator.id, Indicator.type == "url", Indicator.verdict == "malicious"),
            "file_hashes": _count(db, Indicator.id, Indicator.type.in_(HASH_TYPES)),
            "active_alerts": sum(severity.values()),
        },
        "severity_distribution": [{"severity": s, "count": severity.get(s, 0)} for s in SEVERITIES],
        "activity": [{"date": d, "new_indicators": new_by_day.get(d, 0),
                      "flagged_indicators": flagged_by_day.get(d, 0), "alerts": alerts_by_day.get(d, 0)}
                     for d in labels],
        "recent_alerts": [alert_out(a) for a in recent_alerts],
    }


@router.get("/analytics/overview")
def analytics_overview(days: int = Query(30, ge=1, le=365), db: Session = Depends(get_db),
                       _: User = Depends(require_viewer)) -> Dict[str, Any]:
    since, labels = _since(days), _days(days)

    # Threat trend: new indicators per day, split by their current source-backed verdict.
    ind_day = func.date(Indicator.created_at)
    trend: Dict[str, Dict[str, int]] = {d: {v: 0 for v in VERDICTS} for d in labels}
    for day, verdict, count in db.execute(
            select(ind_day, Indicator.verdict, func.count(Indicator.id))
            .where(Indicator.created_at >= since).group_by(ind_day, Indicator.verdict)):
        if _day_key(day) in trend and verdict in VERDICTS:
            trend[_day_key(day)][verdict] = count

    types = {r[0]: r[1] for r in db.execute(select(Indicator.type, func.count(Indicator.id)).group_by(Indicator.type))}
    verdicts = {r[0]: r[1] for r in db.execute(
        select(Indicator.verdict, func.count(Indicator.id)).group_by(Indicator.verdict))}

    # Categories and malware families exactly as reported by sources (window-limited sample).
    categories: Counter = Counter()
    malware: Counter = Counter()
    for cats, fams in db.execute(select(Indicator.categories, Indicator.malware_families)
                                 .where(Indicator.created_at >= since, Indicator.verdict.in_(("malicious", "suspicious")))
                                 .order_by(Indicator.id.desc()).limit(50_000)):
        categories.update(c for c in (cats or []) if c)
        malware.update(m for m in (fams or []) if m)

    alert_sev = {r[0]: r[1] for r in db.execute(
        select(Alert.severity, func.count(Alert.id)).where(Alert.created_at >= since).group_by(Alert.severity))}
    alert_day = func.date(Alert.created_at)
    alerts_by_day = {_day_key(r[0]): r[1] for r in db.execute(
        select(alert_day, func.count(Alert.id)).where(Alert.created_at >= since).group_by(alert_day))}

    # Daily ingestion per feed, from the feed update log.
    log_day = func.date(FeedUpdateLog.started_at)
    ingestion: Dict[str, Dict[str, int]] = {d: {} for d in labels}
    feed_names: List[str] = []
    for day, name, new_count in db.execute(
            select(log_day, ThreatFeed.name, func.coalesce(func.sum(FeedUpdateLog.new_count), 0))
            .join(ThreatFeed, ThreatFeed.id == FeedUpdateLog.feed_id)
            .where(FeedUpdateLog.started_at >= since).group_by(log_day, ThreatFeed.name)):
        if _day_key(day) in ingestion:
            ingestion[_day_key(day)][name] = int(new_count)
            if name not in feed_names:
                feed_names.append(name)

    # Source comparison: measured facts only (coverage, verdict mix, overlap, feed run success).
    sources: Dict[str, Dict[str, Any]] = {}
    for name, source_type, verdict, count, last in db.execute(
            select(IndicatorSource.source_name, IndicatorSource.source_type, IndicatorSource.verdict,
                   func.count(IndicatorSource.id), func.max(IndicatorSource.fetched_at))
            .where(IndicatorSource.status == "ok")
            .group_by(IndicatorSource.source_name, IndicatorSource.source_type, IndicatorSource.verdict)):
        entry = sources.setdefault(name, {"source": name, "source_type": source_type, "indicators": 0,
                                          "malicious": 0, "suspicious": 0, "clean": 0, "unknown": 0,
                                          "corroborated": 0, "last_update": None, "run_success_rate": None, "runs": 0})
        entry["indicators"] += count
        entry[verdict if verdict in VERDICTS else "unknown"] += count
        stamp = iso(last) if isinstance(last, datetime) else (str(last) if last else None)
        if stamp and (entry["last_update"] is None or stamp > entry["last_update"]):
            entry["last_update"] = stamp
    for name, count in db.execute(
            select(IndicatorSource.source_name, func.count(IndicatorSource.id))
            .join(Indicator, Indicator.id == IndicatorSource.indicator_id)
            .where(IndicatorSource.status == "ok", Indicator.source_count > 1)
            .group_by(IndicatorSource.source_name)):
        if name in sources:
            sources[name]["corroborated"] = count
    for name, run_status, count in db.execute(
            select(ThreatFeed.name, FeedUpdateLog.status, func.count(FeedUpdateLog.id))
            .join(ThreatFeed, ThreatFeed.id == FeedUpdateLog.feed_id)
            .where(FeedUpdateLog.started_at >= since, FeedUpdateLog.status.in_(("success", "failed")))
            .group_by(ThreatFeed.name, FeedUpdateLog.status)):
        entry = sources.get(name)
        if entry is not None:
            entry["runs"] += count
            entry["_ok"] = entry.get("_ok", 0) + (count if run_status == "success" else 0)
    for entry in sources.values():
        ok = entry.pop("_ok", None)
        if entry["runs"]:
            entry["run_success_rate"] = round(100 * (ok or 0) / entry["runs"], 1)
        entry["corroboration_rate"] = round(100 * entry["corroborated"] / entry["indicators"], 1) if entry["indicators"] else None

    return {
        "generated_at": iso(utcnow()), "days": days,
        "trend": [{"date": d, **trend[d]} for d in labels],
        "indicator_types": [{"type": t, "count": c} for t, c in sorted(types.items(), key=lambda kv: -kv[1])],
        "verdicts": [{"verdict": v, "count": verdicts.get(v, 0)} for v in VERDICTS],
        "categories": [{"category": c, "count": n} for c, n in categories.most_common(12)],
        "malware_families": [{"family": m, "count": n} for m, n in malware.most_common(12)],
        "alert_severity": [{"severity": s, "count": alert_sev.get(s, 0)} for s in SEVERITIES],
        "alerts_by_day": [{"date": d, "alerts": alerts_by_day.get(d, 0)} for d in labels],
        "ingestion": {"feeds": feed_names, "series": [{"date": d, **ingestion[d]} for d in labels]},
        "sources": sorted(sources.values(), key=lambda s: -s["indicators"]),
    }


@router.get("/analytics/geo")
def analytics_geo(db: Session = Depends(get_db), _: User = Depends(require_viewer)) -> Dict[str, Any]:
    """Approximate, registration-based geolocation of flagged IP indicators."""
    flagged = Indicator.verdict.in_(("malicious", "suspicious"))
    countries = db.execute(
        select(Indicator.country_code, func.count(Indicator.id))
        .where(flagged, Indicator.country_code.is_not(None))
        .group_by(Indicator.country_code).order_by(func.count(Indicator.id).desc()).limit(250)).all()
    points = db.scalars(select(Indicator).where(flagged, Indicator.latitude.is_not(None))
                        .order_by(Indicator.updated_at.desc()).limit(500)).all()
    return {
        "approximate": True, "notice": GEO_DISCLAIMER,
        "countries": [{"country_code": r[0], "count": r[1]} for r in countries],
        "points": [{"id": p.id, "defanged": defang(p.type, p.value), "verdict": p.verdict,
                    "latitude": p.latitude, "longitude": p.longitude, "country_code": p.country_code,
                    "geo_source": p.geo_source} for p in points],
    }
