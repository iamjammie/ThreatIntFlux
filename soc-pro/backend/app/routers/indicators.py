from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app import schemas
from app.audit import audit
from app.database import get_db
from app.models import (Alert, Indicator, IndicatorEvent, IndicatorRelationship, IndicatorSource, Investigation,
                        InvestigationNote, User, investigation_indicators)
from app.normalization import normalize
from app.ratelimit import rate_limit
from app.security import require_analyst, require_viewer
from app.serializers import (alert_out, event_out, indicator_out, note_out, page, relationship_out, source_out)
from app.services import enrichment

router = APIRouter(prefix="/indicators", tags=["indicators"])

SORTS = {
    "newest": Indicator.created_at.desc(),
    "oldest": Indicator.created_at.asc(),
    "last_seen": Indicator.last_seen.desc().nulls_last(),
    "score": Indicator.score.desc().nulls_last(),
}


def _like(term: str) -> str:
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _get(db: Session, indicator_id: int) -> Indicator:
    indicator = db.get(Indicator, indicator_id)
    if indicator is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Indicator not found")
    return indicator


def _detail(db: Session, indicator: Indicator) -> Dict[str, Any]:
    sources = db.scalars(select(IndicatorSource).where(IndicatorSource.indicator_id == indicator.id)
                         .order_by(IndicatorSource.source_type, IndicatorSource.source_name)).all()
    events = db.scalars(select(IndicatorEvent).where(IndicatorEvent.indicator_id == indicator.id)
                        .options(selectinload(IndicatorEvent.actor))
                        .order_by(IndicatorEvent.created_at.desc(), IndicatorEvent.id.desc()).limit(200)).all()
    notes = db.scalars(select(InvestigationNote).where(InvestigationNote.indicator_id == indicator.id)
                       .order_by(InvestigationNote.created_at.desc())).all()
    relationships = db.scalars(select(IndicatorRelationship).where(or_(
        IndicatorRelationship.source_indicator_id == indicator.id,
        IndicatorRelationship.target_indicator_id == indicator.id)).order_by(IndicatorRelationship.id)).all()
    cases = db.execute(select(Investigation.id, Investigation.title, Investigation.status)
                       .join(investigation_indicators, investigation_indicators.c.investigation_id == Investigation.id)
                       .where(investigation_indicators.c.indicator_id == indicator.id)).all()
    alerts = db.scalars(select(Alert).where(Alert.indicator_id == indicator.id)
                        .order_by(Alert.created_at.desc()).limit(50)).all()
    data = indicator_out(indicator, [s.source_name for s in sources if s.status != "not_found"])
    data.update(
        sources=[source_out(s) for s in sources], history=[event_out(e) for e in events],
        notes=[note_out(n) for n in notes], relationships=[relationship_out(r) for r in relationships],
        investigations=[{"id": c[0], "title": c[1], "status": c[2]} for c in cases],
        alerts=[alert_out(a) for a in alerts])
    return data


@router.post("/analyze", dependencies=[Depends(rate_limit("analyze", "analyze_rate_limit_per_minute"))])
def analyze(body: schemas.AnalyzeIn, request: Request, db: Session = Depends(get_db),
            user: User = Depends(require_analyst)) -> Dict[str, Any]:
    """Validate, store and enrich one indicator against the configured providers."""
    try:
        ind_type, value = normalize(body.value, body.type)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Invalid indicator: {exc}")
    indicator, created = enrichment.get_or_create_indicator(db, ind_type, value, actor=user)
    enrichment.mark_analyst_submission(db, indicator, user)
    audit(db, user, "indicator.analyzed", "indicator", indicator.id, {"type": ind_type, "new": created}, request)
    provider_status = enrichment.enrich_indicator(db, indicator, actor=user)
    data = _detail(db, indicator)
    data.update(created=created, provider_status=provider_status)
    return data


@router.get("")
def search(
    q: Optional[str] = Query(None, max_length=2100),
    type: Optional[schemas.IndicatorType] = None,
    verdict: Optional[str] = Query(None, pattern="^(unknown|clean|suspicious|malicious)$"),
    severity: Optional[schemas.Severity] = None,
    source: Optional[str] = Query(None, max_length=64),
    country: Optional[str] = Query(None, min_length=2, max_length=2),
    sort: str = Query("newest", pattern="^(newest|oldest|last_seen|score)$"),
    page_number: int = Query(1, ge=1, alias="page"),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db), _: User = Depends(require_viewer),
) -> Dict[str, Any]:
    conditions: List[Any] = []
    if q:
        term = q.strip()
        try:  # accept defanged input; fall back to a substring match
            term = normalize(term)[1]
        except ValueError:
            pass
        conditions.append(Indicator.value.ilike(_like(term), escape="\\"))
    if type:
        conditions.append(Indicator.type == type)
    if verdict:
        conditions.append(Indicator.verdict == verdict)
    if severity:
        conditions.append(Indicator.severity == severity)
    if country:
        conditions.append(Indicator.country_code == country.upper())
    if source:
        conditions.append(Indicator.id.in_(select(IndicatorSource.indicator_id)
                                           .where(IndicatorSource.source_name == source,
                                                  IndicatorSource.status != "not_found")))
    total = db.scalar(select(func.count(Indicator.id)).where(*conditions)) or 0
    rows = db.scalars(select(Indicator).where(*conditions).order_by(SORTS[sort], Indicator.id.desc())
                      .offset((page_number - 1) * page_size).limit(page_size)).all()
    names: Dict[int, List[str]] = {}
    if rows:
        for indicator_id, name in db.execute(select(IndicatorSource.indicator_id, IndicatorSource.source_name)
                                             .where(IndicatorSource.indicator_id.in_([r.id for r in rows]),
                                                    IndicatorSource.status != "not_found")):
            names.setdefault(indicator_id, []).append(name)
    return page([indicator_out(r, names.get(r.id, [])) for r in rows], total, page_number, page_size)


@router.get("/sources")
def source_names(db: Session = Depends(get_db), _: User = Depends(require_viewer)) -> List[str]:
    return list(db.scalars(select(IndicatorSource.source_name).where(IndicatorSource.status != "not_found")
                           .distinct().order_by(IndicatorSource.source_name)))


@router.get("/{indicator_id}")
def get_indicator(indicator_id: int, db: Session = Depends(get_db), _: User = Depends(require_viewer)) -> Dict[str, Any]:
    return _detail(db, _get(db, indicator_id))


@router.post("/{indicator_id}/reanalyze", dependencies=[Depends(rate_limit("analyze", "analyze_rate_limit_per_minute"))])
def reanalyze(indicator_id: int, request: Request, db: Session = Depends(get_db),
              user: User = Depends(require_analyst)) -> Dict[str, Any]:
    indicator = _get(db, indicator_id)
    audit(db, user, "indicator.reanalyzed", "indicator", indicator.id, request=request)
    provider_status = enrichment.enrich_indicator(db, indicator, actor=user)
    data = _detail(db, indicator)
    data["provider_status"] = provider_status
    return data


@router.post("/{indicator_id}/notes", status_code=status.HTTP_201_CREATED)
def add_note(indicator_id: int, body: schemas.NoteIn, request: Request, db: Session = Depends(get_db),
             user: User = Depends(require_analyst)) -> Dict[str, Any]:
    indicator = _get(db, indicator_id)
    note = InvestigationNote(indicator_id=indicator.id, author_id=user.id, body=body.body)
    db.add(note)
    db.flush()
    enrichment.add_event(db, indicator, "note_added", {"note_id": note.id}, user)
    audit(db, user, "indicator.note_added", "indicator", indicator.id, {"note_id": note.id}, request)
    db.commit()
    return note_out(note)


@router.post("/{indicator_id}/relationships", status_code=status.HTTP_201_CREATED)
def link_indicator(indicator_id: int, body: schemas.RelationshipIn, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_analyst)) -> Dict[str, Any]:
    """Link this indicator to another one (created on the fly if it is not known yet)."""
    indicator = _get(db, indicator_id)
    try:
        target_type, target_value = normalize(body.target_value, body.target_type)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Invalid target indicator: {exc}")
    target, created = enrichment.get_or_create_indicator(db, target_type, target_value, actor=user)
    if created:
        enrichment.mark_analyst_submission(db, target, user)
    if target.id == indicator.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "An indicator cannot be linked to itself")
    duplicate = db.scalar(select(IndicatorRelationship.id).where(
        IndicatorRelationship.source_indicator_id == indicator.id,
        IndicatorRelationship.target_indicator_id == target.id,
        IndicatorRelationship.relation_type == body.relation_type))
    if duplicate is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This relationship already exists")
    rel = IndicatorRelationship(source_indicator_id=indicator.id, target_indicator_id=target.id,
                                relation_type=body.relation_type, note=body.note, created_by_id=user.id)
    db.add(rel)
    db.flush()
    detail = {"relationship_id": rel.id, "relation_type": rel.relation_type, "analyst_asserted": True}
    enrichment.add_event(db, indicator, "linked", {**detail, "other_indicator_id": target.id}, user)
    enrichment.add_event(db, target, "linked", {**detail, "other_indicator_id": indicator.id}, user)
    audit(db, user, "indicator.linked", "indicator", indicator.id, {**detail, "target_id": target.id}, request)
    db.commit()
    db.refresh(rel)
    return relationship_out(rel)


@router.delete("/relationships/{relationship_id}", status_code=status.HTTP_204_NO_CONTENT)
def unlink(relationship_id: int, request: Request, db: Session = Depends(get_db),
           user: User = Depends(require_analyst)) -> None:
    rel = db.get(IndicatorRelationship, relationship_id)
    if rel is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Relationship not found")
    audit(db, user, "indicator.unlinked", "indicator", rel.source_indicator_id,
          {"relationship_id": rel.id, "target_id": rel.target_indicator_id}, request)
    db.delete(rel)
    db.commit()
