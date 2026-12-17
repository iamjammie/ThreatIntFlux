from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app import schemas
from app.audit import audit
from app.database import get_db
from app.models import Alert, Indicator, IndicatorRelationship, Investigation, InvestigationNote, User
from app.normalization import defang
from app.reports import GEO_DISCLAIMER, RENDERERS
from app.security import require_analyst, require_viewer
from app.serializers import indicator_out, investigation_out, iso, note_out, page, source_out
from app.services import enrichment, notifications
from app.timeutil import utcnow

router = APIRouter(prefix="/investigations", tags=["investigations"])


def _get(db: Session, investigation_id: int) -> Investigation:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Investigation not found")
    return inv


def _assignee(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None or not user.is_active or user.role not in ("analyst", "admin"):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Assignee must be an active analyst or admin")
    return user


def _notify_assignment(db: Session, inv: Investigation, actor: User) -> None:
    if inv.assignee_id and inv.assignee_id != actor.id:
        notifications.notify_user(db, inv.assignee_id, f"Case assigned to you: {inv.title}",
                                  f"{actor.full_name} assigned investigation #{inv.id} to you.", inv.id)


@router.get("")
def list_investigations(
    status_filter: Optional[str] = Query(None, alias="status", pattern="^(open|in_progress|closed)$"),
    assignee_id: Optional[int] = Query(None, ge=1),
    q: Optional[str] = Query(None, max_length=200),
    page_number: int = Query(1, ge=1, alias="page"),
    page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db), _: User = Depends(require_viewer),
) -> Dict[str, Any]:
    conditions: List[Any] = []
    if status_filter:
        conditions.append(Investigation.status == status_filter)
    if assignee_id:
        conditions.append(Investigation.assignee_id == assignee_id)
    if q:
        escaped = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conditions.append(Investigation.title.ilike(f"%{escaped}%", escape="\\"))
    total = db.scalar(select(func.count(Investigation.id)).where(*conditions)) or 0
    rows = db.scalars(select(Investigation).where(*conditions).order_by(Investigation.updated_at.desc())
                      .offset((page_number - 1) * page_size).limit(page_size)).all()
    return page([investigation_out(i) for i in rows], total, page_number, page_size)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_investigation(body: schemas.InvestigationCreate, request: Request, db: Session = Depends(get_db),
                         user: User = Depends(require_analyst)) -> Dict[str, Any]:
    inv = Investigation(title=body.title, description=body.description, priority=body.priority,
                        created_by_id=user.id)
    if body.assignee_id is not None:
        inv.assignee_id = _assignee(db, body.assignee_id).id
    if body.indicator_ids:
        found = db.scalars(select(Indicator).where(Indicator.id.in_(set(body.indicator_ids)))).all()
        if len(found) != len(set(body.indicator_ids)):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "One or more indicators do not exist")
        inv.indicators = list(found)
    db.add(inv)
    db.flush()
    if body.alert_id is not None:
        alert = db.get(Alert, body.alert_id)
        if alert is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Alert does not exist")
        alert.investigation_id = inv.id
    _notify_assignment(db, inv, user)
    audit(db, user, "investigation.created", "investigation", inv.id, {"title": inv.title}, request)
    db.commit()
    db.refresh(inv)
    return investigation_out(inv, detail=True)


@router.get("/{investigation_id}")
def get_investigation(investigation_id: int, db: Session = Depends(get_db),
                      _: User = Depends(require_viewer)) -> Dict[str, Any]:
    return investigation_out(_get(db, investigation_id), detail=True)


@router.patch("/{investigation_id}")
def update_investigation(investigation_id: int, body: schemas.InvestigationUpdate, request: Request,
                         db: Session = Depends(get_db), user: User = Depends(require_analyst)) -> Dict[str, Any]:
    inv = _get(db, investigation_id)
    changes = body.model_dump(exclude_unset=True)
    for key in ("title", "priority"):
        if changes.get(key) is not None:
            setattr(inv, key, changes[key])
    if "description" in changes:
        inv.description = changes["description"]
    if changes.get("status") is not None and changes["status"] != inv.status:
        inv.status = changes["status"]
        inv.closed_at = utcnow() if inv.status == "closed" else None
    if "assignee_id" in changes and changes["assignee_id"] != inv.assignee_id:
        inv.assignee_id = _assignee(db, changes["assignee_id"]).id if changes["assignee_id"] is not None else None
        _notify_assignment(db, inv, user)
    audit(db, user, "investigation.updated", "investigation", inv.id,
          {k: v for k, v in changes.items() if k != "description"}, request)
    db.commit()
    db.refresh(inv)
    return investigation_out(inv, detail=True)


@router.post("/{investigation_id}/indicators")
def add_indicator(investigation_id: int, body: schemas.CaseIndicatorIn, request: Request,
                  db: Session = Depends(get_db), user: User = Depends(require_analyst)) -> Dict[str, Any]:
    inv = _get(db, investigation_id)
    indicator = db.get(Indicator, body.indicator_id)
    if indicator is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Indicator not found")
    if indicator not in inv.indicators:
        inv.indicators.append(indicator)
        enrichment.add_event(db, indicator, "added_to_case", {"investigation_id": inv.id}, user)
        audit(db, user, "investigation.indicator_added", "investigation", inv.id, {"indicator_id": indicator.id}, request)
        db.commit()
        db.refresh(inv)
    return investigation_out(inv, detail=True)


@router.delete("/{investigation_id}/indicators/{indicator_id}")
def remove_indicator(investigation_id: int, indicator_id: int, request: Request, db: Session = Depends(get_db),
                     user: User = Depends(require_analyst)) -> Dict[str, Any]:
    inv = _get(db, investigation_id)
    indicator = next((i for i in inv.indicators if i.id == indicator_id), None)
    if indicator is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Indicator is not part of this investigation")
    inv.indicators.remove(indicator)
    audit(db, user, "investigation.indicator_removed", "investigation", inv.id, {"indicator_id": indicator_id}, request)
    db.commit()
    db.refresh(inv)
    return investigation_out(inv, detail=True)


@router.post("/{investigation_id}/notes", status_code=status.HTTP_201_CREATED)
def add_note(investigation_id: int, body: schemas.NoteIn, request: Request, db: Session = Depends(get_db),
             user: User = Depends(require_analyst)) -> Dict[str, Any]:
    inv = _get(db, investigation_id)
    note = InvestigationNote(investigation_id=inv.id, author_id=user.id, body=body.body)
    db.add(note)
    inv.updated_at = utcnow()
    db.flush()
    audit(db, user, "investigation.note_added", "investigation", inv.id, {"note_id": note.id}, request)
    db.commit()
    return note_out(note)


def build_report(db: Session, inv: Investigation, generated_by: User) -> Dict[str, Any]:
    ids = [i.id for i in inv.indicators]
    relationships: List[Dict[str, Any]] = []
    indicator_notes: List[InvestigationNote] = []
    if ids:
        rels = db.scalars(select(IndicatorRelationship).where(or_(
            IndicatorRelationship.source_indicator_id.in_(ids),
            IndicatorRelationship.target_indicator_id.in_(ids)))).all()
        relationships = [{
            "source": defang(r.source_indicator.type, r.source_indicator.value),
            "target": defang(r.target_indicator.type, r.target_indicator.value),
            "relation_type": r.relation_type, "note": r.note, "attribution": "analyst-asserted"} for r in rels]
        indicator_notes = list(db.scalars(select(InvestigationNote).where(
            InvestigationNote.indicator_id.in_(ids), InvestigationNote.investigation_id.is_(None))))
    notes = sorted(list(inv.notes) + indicator_notes, key=lambda n: n.created_at)
    indicators = []
    for ind in inv.indicators:
        entry = indicator_out(ind)
        entry.pop("value")  # reports carry the defanged form only
        entry["sources"] = [source_out(s) for s in ind.sources]
        indicators.append(entry)
    return {
        "generated_at": iso(utcnow()), "generated_by": generated_by.full_name,
        "geolocation_notice": GEO_DISCLAIMER,
        "case": {"id": inv.id, "title": inv.title, "description": inv.description, "status": inv.status,
                 "priority": inv.priority, "created_by": inv.created_by.full_name if inv.created_by else None,
                 "assignee": inv.assignee.full_name if inv.assignee else None,
                 "created_at": iso(inv.created_at), "closed_at": iso(inv.closed_at)},
        "indicators": indicators, "relationships": relationships,
        "alerts": [{"id": a.id, "title": a.title, "severity": a.severity, "status": a.status,
                    "alert_type": a.alert_type, "created_at": iso(a.created_at)} for a in inv.alerts],
        "notes": [{"author": n.author.full_name if n.author else None, "created_at": iso(n.created_at),
                   "body": n.body, "indicator_id": n.indicator_id} for n in notes],
    }


@router.get("/{investigation_id}/report")
def export_report(investigation_id: int, request: Request,
                  fmt: str = Query("md", alias="format", pattern="^(md|json|pdf)$"),
                  db: Session = Depends(get_db), user: User = Depends(require_viewer)) -> Response:
    inv = _get(db, investigation_id)
    renderer, media_type = RENDERERS[fmt]
    content = renderer(build_report(db, inv, user))
    audit(db, user, "investigation.report_exported", "investigation", inv.id, {"format": fmt}, request)
    db.commit()
    return Response(content=content, media_type=media_type, headers={
        "Content-Disposition": f'attachment; filename="threatintflux-case-{inv.id}.{fmt}"'})
