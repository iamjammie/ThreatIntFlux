"""ORM -> JSON-safe dict helpers shared by the routers and the report builder."""
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from app.models import (Alert, AuditLog, FeedUpdateLog, Indicator, IndicatorEvent, IndicatorRelationship,
                        IndicatorSource, Investigation, InvestigationNote, Notification, ThreatFeed, User)
from app.normalization import defang


def iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def user_out(user: User) -> Dict[str, Any]:
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role,
            "is_active": user.is_active, "notify_in_app": user.notify_in_app, "notify_email": user.notify_email,
            "min_severity": user.min_severity, "created_at": iso(user.created_at),
            "last_login_at": iso(user.last_login_at)}


def user_ref(user: Optional[User]) -> Optional[Dict[str, Any]]:
    return {"id": user.id, "full_name": user.full_name, "email": user.email} if user else None


def source_out(src: IndicatorSource) -> Dict[str, Any]:
    return {"id": src.id, "source_name": src.source_name, "source_type": src.source_type, "status": src.status,
            "verdict": src.verdict, "score": src.score, "detections": src.detections or {},
            "categories": src.categories or [], "malware": src.malware or [], "tags": src.tags or [],
            "first_seen": iso(src.first_seen), "last_seen": iso(src.last_seen),
            "reference_url": src.reference_url, "fetched_at": iso(src.fetched_at)}


def indicator_out(ind: Indicator, source_names: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": ind.id, "type": ind.type, "value": ind.value, "defanged": defang(ind.type, ind.value),
        "verdict": ind.verdict, "severity": ind.severity, "score": ind.score, "source_count": ind.source_count,
        "categories": ind.categories or [], "malware_families": ind.malware_families or [], "tags": ind.tags or [],
        "first_seen": iso(ind.first_seen), "last_seen": iso(ind.last_seen),
        "country_code": ind.country_code, "latitude": ind.latitude, "longitude": ind.longitude,
        "geo_source": ind.geo_source, "created_at": iso(ind.created_at), "updated_at": iso(ind.updated_at),
        "last_analyzed_at": iso(ind.last_analyzed_at)}
    if source_names is not None:
        data["source_names"] = sorted(source_names)
    return data


def event_out(event: IndicatorEvent) -> Dict[str, Any]:
    return {"id": event.id, "event_type": event.event_type, "detail": event.detail or {},
            "actor": event.actor.full_name if event.actor else None, "created_at": iso(event.created_at)}


def note_out(note: InvestigationNote) -> Dict[str, Any]:
    return {"id": note.id, "body": note.body, "author": note.author.full_name if note.author else None,
            "investigation_id": note.investigation_id, "indicator_id": note.indicator_id,
            "created_at": iso(note.created_at)}


def relationship_out(rel: IndicatorRelationship) -> Dict[str, Any]:
    def ref(ind: Indicator) -> Dict[str, Any]:
        return {"id": ind.id, "type": ind.type, "defanged": defang(ind.type, ind.value), "verdict": ind.verdict}

    return {"id": rel.id, "relation_type": rel.relation_type, "note": rel.note,
            "source": ref(rel.source_indicator), "target": ref(rel.target_indicator),
            "created_at": iso(rel.created_at)}


def feed_out(feed: ThreatFeed) -> Dict[str, Any]:
    return {"id": feed.id, "name": feed.name, "description": feed.description, "url": feed.url,
            "format": feed.format, "asserted_verdict": feed.asserted_verdict, "enabled": feed.enabled,
            "interval_minutes": feed.interval_minutes, "last_run_at": iso(feed.last_run_at),
            "last_success_at": iso(feed.last_success_at), "last_status": feed.last_status,
            "last_error": feed.last_error}


def feed_log_out(run: FeedUpdateLog) -> Dict[str, Any]:
    return {"id": run.id, "feed_id": run.feed_id, "feed_name": run.feed.name if run.feed else None,
            "started_at": iso(run.started_at), "finished_at": iso(run.finished_at), "status": run.status,
            "fetched_count": run.fetched_count, "new_count": run.new_count, "updated_count": run.updated_count,
            "duplicate_count": run.duplicate_count, "invalid_count": run.invalid_count, "error": run.error}


def alert_out(alert: Alert) -> Dict[str, Any]:
    ind = alert.indicator
    return {"id": alert.id, "alert_type": alert.alert_type, "severity": alert.severity, "status": alert.status,
            "title": alert.title, "description": alert.description, "source_names": alert.source_names or [],
            "indicator": ({"id": ind.id, "type": ind.type, "defanged": defang(ind.type, ind.value),
                           "verdict": ind.verdict} if ind else None),
            "investigation_id": alert.investigation_id, "created_at": iso(alert.created_at),
            "acknowledged_by": alert.acknowledged_by.full_name if alert.acknowledged_by else None,
            "acknowledged_at": iso(alert.acknowledged_at),
            "resolved_by": alert.resolved_by.full_name if alert.resolved_by else None,
            "resolved_at": iso(alert.resolved_at), "resolution_note": alert.resolution_note}


def investigation_out(inv: Investigation, detail: bool = False) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": inv.id, "title": inv.title, "description": inv.description, "status": inv.status,
        "priority": inv.priority, "created_by": user_ref(inv.created_by), "assignee": user_ref(inv.assignee),
        "created_at": iso(inv.created_at), "updated_at": iso(inv.updated_at), "closed_at": iso(inv.closed_at),
        "indicator_count": len(inv.indicators), "alert_count": len(inv.alerts), "note_count": len(inv.notes)}
    if detail:
        data["indicators"] = [indicator_out(i, [s.source_name for s in i.sources if s.status != "not_found"]) for i in inv.indicators]
        data["notes"] = [note_out(n) for n in inv.notes]
        data["alerts"] = [alert_out(a) for a in inv.alerts]
    return data


def notification_out(n: Notification) -> Dict[str, Any]:
    return {"id": n.id, "title": n.title, "body": n.body, "severity": n.severity, "alert_id": n.alert_id,
            "investigation_id": n.investigation_id, "is_read": n.is_read, "created_at": iso(n.created_at)}


def audit_out(row: AuditLog) -> Dict[str, Any]:
    return {"id": row.id, "user_email": row.user_email, "action": row.action, "resource_type": row.resource_type,
            "resource_id": row.resource_id, "detail": row.detail or {}, "ip_address": row.ip_address,
            "created_at": iso(row.created_at)}


def page(items: List[Any], total: int, page_number: int, page_size: int) -> Dict[str, Any]:
    return {"items": items, "total": total, "page": page_number, "page_size": page_size}
