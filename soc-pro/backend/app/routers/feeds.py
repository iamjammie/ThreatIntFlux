from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import schemas
from app.audit import audit
from app.config import get_settings
from app.database import get_db
from app.models import FeedUpdateLog, ThreatFeed, User
from app.security import require_admin, require_analyst, require_viewer
from app.serializers import feed_log_out, feed_out
from app.services import feeds as feed_service

settings = get_settings()
router = APIRouter(prefix="/feeds", tags=["feeds"])


def _get(db: Session, feed_id: int) -> ThreatFeed:
    feed = db.get(ThreatFeed, feed_id)
    if feed is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Feed not found")
    return feed


@router.get("")
def list_feeds(db: Session = Depends(get_db), _: User = Depends(require_viewer)) -> List[Dict[str, Any]]:
    return [feed_out(f) for f in db.scalars(select(ThreatFeed).order_by(ThreatFeed.name)).all()]


@router.get("/logs")
def list_logs(feed_id: Optional[int] = None, limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db),
              _: User = Depends(require_viewer)) -> List[Dict[str, Any]]:
    query = select(FeedUpdateLog).options(selectinload(FeedUpdateLog.feed))
    if feed_id is not None:
        query = query.where(FeedUpdateLog.feed_id == feed_id)
    runs = db.scalars(query.order_by(FeedUpdateLog.started_at.desc(), FeedUpdateLog.id.desc()).limit(limit)).all()
    return [feed_log_out(r) for r in runs]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_feed(body: schemas.FeedCreate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(require_admin)) -> Dict[str, Any]:
    if db.scalar(select(ThreatFeed.id).where(ThreatFeed.name == body.name)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "A feed with this name already exists")
    feed = ThreatFeed(**body.model_dump())
    db.add(feed)
    db.flush()
    audit(db, admin, "feed.created", "feed", feed.id, {"name": feed.name, "url": feed.url}, request)
    db.commit()
    return feed_out(feed)


@router.patch("/{feed_id}")
def update_feed(feed_id: int, body: schemas.FeedUpdate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(require_admin)) -> Dict[str, Any]:
    feed = _get(db, feed_id)
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(feed, key, value)
    audit(db, admin, "feed.updated", "feed", feed.id, changes, request)
    db.commit()
    return feed_out(feed)


@router.post("/{feed_id}/run", status_code=status.HTTP_202_ACCEPTED)
def run_feed(feed_id: int, request: Request, db: Session = Depends(get_db),
             user: User = Depends(require_analyst)) -> Dict[str, Any]:
    """Trigger an update now. Queued on the worker; the result appears in the update log."""
    feed = _get(db, feed_id)
    audit(db, user, "feed.run_requested", "feed", feed.id, {"name": feed.name}, request)
    db.commit()
    if settings.tasks_inline:
        return {"queued": False, "log": feed_log_out(feed_service.run_feed(db, feed.id))}
    try:
        from app.worker import run_feed_task

        run_feed_task.delay(feed.id)
    except Exception:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Background worker queue is unavailable")
    return {"queued": True, "log": None}
