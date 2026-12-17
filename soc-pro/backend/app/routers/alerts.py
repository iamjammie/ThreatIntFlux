from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app import schemas
from app.audit import audit
from app.database import get_db
from app.models import Alert, Indicator, Investigation, User
from app.security import require_analyst, require_viewer
from app.serializers import alert_out, page
from app.services.alerts import ALERT_TYPES
from app.timeutil import utcnow

router = APIRouter(prefix="/alerts", tags=["alerts"])

SEVERITY_ORDER = case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=Alert.severity, else_=0)


def _get(db: Session, alert_id: int) -> Alert:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    return alert


def _open_only(alert: Alert) -> None:
    if alert.status == "resolved":
        raise HTTPException(status.HTTP_409_CONFLICT, "Alert is already resolved")


@router.get("")
def list_alerts(
    status_filter: Optional[str] = Query(None, alias="status", pattern="^(open|acknowledged|investigating|resolved|active)$"),
    severity: Optional[schemas.Severity] = None,
    alert_type: Optional[str] = Query(None, max_length=32),
    q: Optional[str] = Query(None, max_length=200),
    sort: str = Query("newest", pattern="^(newest|severity)$"),
    page_number: int = Query(1, ge=1, alias="page"),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db), _: User = Depends(require_viewer),
) -> Dict[str, Any]:
    conditions: List[Any] = []
    if status_filter == "active":
        conditions.append(Alert.status != "resolved")
    elif status_filter:
        conditions.append(Alert.status == status_filter)
    if severity:
        conditions.append(Alert.severity == severity)
    if alert_type:
        if alert_type not in ALERT_TYPES:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown alert type")
        conditions.append(Alert.alert_type == alert_type)
    if q:
        escaped = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conditions.append(Alert.title.ilike(f"%{escaped}%", escape="\\"))
    order = [SEVERITY_ORDER.desc(), Alert.created_at.desc()] if sort == "severity" else [Alert.created_at.desc()]
    total = db.scalar(select(func.count(Alert.id)).where(*conditions)) or 0
    rows = db.scalars(select(Alert).where(*conditions).order_by(*order, Alert.id.desc())
                      .offset((page_number - 1) * page_size).limit(page_size)).all()
    return page([alert_out(a) for a in rows], total, page_number, page_size)


@router.get("/{alert_id}")
def get_alert(alert_id: int, db: Session = Depends(get_db), _: User = Depends(require_viewer)) -> Dict[str, Any]:
    return alert_out(_get(db, alert_id))


@router.post("/{alert_id}/acknowledge")
def acknowledge(alert_id: int, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_analyst)) -> Dict[str, Any]:
    alert = _get(db, alert_id)
    _open_only(alert)
    if alert.status != "open":
        raise HTTPException(status.HTTP_409_CONFLICT, f"Alert is already {alert.status}")
    alert.status = "acknowledged"
    alert.acknowledged_by_id, alert.acknowledged_at = user.id, utcnow()
    audit(db, user, "alert.acknowledged", "alert", alert.id, request=request)
    db.commit()
    db.refresh(alert)
    return alert_out(alert)


@router.post("/{alert_id}/investigate")
def investigate(alert_id: int, body: schemas.AlertAction, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_analyst)) -> Dict[str, Any]:
    """Move an alert to 'investigating', optionally opening or linking a case."""
    alert = _get(db, alert_id)
    _open_only(alert)
    if alert.acknowledged_at is None:
        alert.acknowledged_by_id, alert.acknowledged_at = user.id, utcnow()
    alert.status = "investigating"
    case_obj: Optional[Investigation] = None
    if body.investigation_id is not None:
        case_obj = db.get(Investigation, body.investigation_id)
        if case_obj is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Investigation not found")
    elif body.create_case:
        case_obj = Investigation(title=alert.title[:200], description=body.note or alert.description,
                                 priority=alert.severity, created_by_id=user.id, assignee_id=user.id,
                                 status="in_progress")
        db.add(case_obj)
        db.flush()
    if case_obj is not None:
        alert.investigation_id = case_obj.id
        if alert.indicator_id is not None:
            indicator = db.get(Indicator, alert.indicator_id)
            if indicator is not None and indicator not in case_obj.indicators:
                case_obj.indicators.append(indicator)
    audit(db, user, "alert.investigating", "alert", alert.id, {"investigation_id": alert.investigation_id}, request)
    db.commit()
    db.refresh(alert)
    return alert_out(alert)


@router.post("/{alert_id}/resolve")
def resolve(alert_id: int, body: schemas.AlertAction, request: Request, db: Session = Depends(get_db),
            user: User = Depends(require_analyst)) -> Dict[str, Any]:
    alert = _get(db, alert_id)
    _open_only(alert)
    alert.status = "resolved"
    alert.resolved_by_id, alert.resolved_at = user.id, utcnow()
    alert.resolution_note = body.note
    audit(db, user, "alert.resolved", "alert", alert.id, {"has_note": bool(body.note)}, request)
    db.commit()
    db.refresh(alert)
    return alert_out(alert)
