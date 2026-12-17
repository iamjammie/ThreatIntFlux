"""Celery application, scheduled jobs and background tasks.

Hardening: JSON-only serialization (no pickle), hard/soft time limits, tasks
take primitive IDs only and re-load state from the database, feed runs are
guarded by a Redis lock, and the worker container runs as a non-root user.
"""
import logging
from datetime import timedelta
from typing import List

import redis
from celery import Celery
from sqlalchemy import select

from app.config import get_settings
from app.database import SessionLocal
from app.models import Indicator, IndicatorSource
from app.services import enrichment, feeds, notifications
from app.timeutil import utcnow

log = logging.getLogger(__name__)
settings = get_settings()

celery_app = Celery("threatintflux", broker=settings.redis_url, backend=settings.redis_url)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_time_limit=900,
    task_soft_time_limit=840,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=200,
    result_expires=3600,
    broker_connection_retry_on_startup=True,
    beat_schedule={
        "dispatch-due-feeds": {"task": "threatintflux.dispatch_due_feeds", "schedule": 60.0},
        "reenrich-stale-indicators": {"task": "threatintflux.reenrich_stale", "schedule": 1800.0},
    },
)

_redis = redis.Redis.from_url(settings.redis_url)


@celery_app.task(name="threatintflux.run_feed")
def run_feed_task(feed_id: int) -> str:
    lock = _redis.lock(f"threatintflux:feed-lock:{int(feed_id)}", timeout=900, blocking=False)
    if not lock.acquire(blocking=False):
        return "skipped: already running"
    try:
        with SessionLocal() as db:
            return feeds.run_feed(db, int(feed_id)).status
    finally:
        try:
            lock.release()
        except redis.exceptions.LockError:
            pass


@celery_app.task(name="threatintflux.dispatch_due_feeds")
def dispatch_due_feeds() -> int:
    with SessionLocal() as db:
        due = feeds.due_feeds(db)
    for feed in due:
        run_feed_task.delay(feed.id)
    return len(due)


@celery_app.task(name="threatintflux.enrich_indicator", rate_limit="30/m")
def enrich_indicator_task(indicator_id: int) -> str:
    with SessionLocal() as db:
        indicator = db.get(Indicator, int(indicator_id))
        if indicator is None:
            return "missing"
        enrichment.enrich_indicator(db, indicator)
        return indicator.verdict


@celery_app.task(name="threatintflux.reenrich_stale")
def reenrich_stale() -> int:
    """Re-check analyst-submitted indicators so intelligence changes raise alerts.

    Feed-only indicators are not re-queried automatically to protect API quotas.
    """
    cutoff = utcnow() - timedelta(hours=settings.reenrich_after_hours)
    with SessionLocal() as db:
        ids = db.scalars(
            select(Indicator.id)
            .join(IndicatorSource, IndicatorSource.indicator_id == Indicator.id)
            .where(IndicatorSource.source_type == "analyst", Indicator.last_analyzed_at < cutoff)
            .order_by(Indicator.last_analyzed_at).limit(settings.reenrich_batch)).all()
    for indicator_id in ids:
        enrich_indicator_task.delay(indicator_id)
    return len(ids)


@celery_app.task(name="threatintflux.send_email", autoretry_for=(OSError,), retry_backoff=True, max_retries=3)
def send_email_task(recipients: List[str], subject: str, body: str) -> int:
    notifications.send_email([str(r) for r in recipients][:200], str(subject), str(body))
    return len(recipients)
