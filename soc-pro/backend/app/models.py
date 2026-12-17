from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (JSON, Column, DateTime, Float, ForeignKey, Index, Integer, String, Table, Text,
                        UniqueConstraint)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from app.timeutil import utcnow

JSONType = JSON().with_variant(JSONB(), "postgresql")


class UTCDateTime(TypeDecorator):
    """Timezone-aware UTC datetimes on every backend (SQLite returns naive values)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: Optional[datetime], dialect: Any) -> Optional[datetime]:
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value

    def process_result_value(self, value: Optional[datetime], dialect: Any) -> Optional[datetime]:
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120))
    hashed_password: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="analyst")  # admin | analyst | viewer
    is_active: Mapped[bool] = mapped_column(default=True)
    notify_in_app: Mapped[bool] = mapped_column(default=True)
    notify_email: Mapped[bool] = mapped_column(default=False)
    min_severity: Mapped[str] = mapped_column(String(10), default="medium")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("type", "value", name="uq_indicator_type_value"),
        Index("ix_indicator_verdict_type", "verdict", "type"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    type: Mapped[str] = mapped_column(String(10), index=True)
    value: Mapped[str] = mapped_column(String(2048))
    # Roll-up of the attached sources (see app.scoring). Never set by hand.
    verdict: Mapped[str] = mapped_column(String(12), default="unknown", index=True)
    severity: Mapped[Optional[str]] = mapped_column(String(10))
    score: Mapped[Optional[int]] = mapped_column(Integer)
    source_count: Mapped[int] = mapped_column(Integer, default=0)
    categories: Mapped[List[str]] = mapped_column(JSONType, default=list)
    malware_families: Mapped[List[str]] = mapped_column(JSONType, default=list)
    tags: Mapped[List[str]] = mapped_column(JSONType, default=list)
    first_seen: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    last_seen: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    # Approximate, registration-based geolocation as reported by geo_source.
    country_code: Mapped[Optional[str]] = mapped_column(String(2), index=True)
    latitude: Mapped[Optional[float]] = mapped_column(Float)
    longitude: Mapped[Optional[float]] = mapped_column(Float)
    geo_source: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    last_analyzed_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)

    sources: Mapped[List["IndicatorSource"]] = relationship(
        back_populates="indicator", cascade="all, delete-orphan", order_by="IndicatorSource.source_name")


class IndicatorSource(Base):
    """Source attribution: what one named source reported about one indicator."""

    __tablename__ = "indicator_sources"
    __table_args__ = (UniqueConstraint("indicator_id", "source_name", name="uq_source_per_indicator"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    source_name: Mapped[str] = mapped_column(String(64), index=True)
    source_type: Mapped[str] = mapped_column(String(10))  # provider | feed | analyst
    feed_id: Mapped[Optional[int]] = mapped_column(ForeignKey("threat_feeds.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(12), default="ok")  # ok | not_found | submitted
    verdict: Mapped[str] = mapped_column(String(12), default="unknown")
    score: Mapped[Optional[int]] = mapped_column(Integer)
    detections: Mapped[dict] = mapped_column(JSONType, default=dict)
    categories: Mapped[List[str]] = mapped_column(JSONType, default=list)
    malware: Mapped[List[str]] = mapped_column(JSONType, default=list)
    tags: Mapped[List[str]] = mapped_column(JSONType, default=list)
    first_seen: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    last_seen: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    reference_url: Mapped[Optional[str]] = mapped_column(String(2048))
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    indicator: Mapped[Indicator] = relationship(back_populates="sources")


class IndicatorEvent(Base):
    """Indicator history: creation, enrichment, verdict changes, feed sightings, links."""

    __tablename__ = "indicator_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    event_type: Mapped[str] = mapped_column(String(32))
    detail: Mapped[dict] = mapped_column(JSONType, default=dict)
    actor_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    actor: Mapped[Optional[User]] = relationship()


class IndicatorRelationship(Base):
    __tablename__ = "indicator_relationships"
    __table_args__ = (UniqueConstraint("source_indicator_id", "target_indicator_id", "relation_type",
                                       name="uq_indicator_relationship"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    source_indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    target_indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    relation_type: Mapped[str] = mapped_column(String(32))
    note: Mapped[Optional[str]] = mapped_column(String(500))
    created_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    source_indicator: Mapped[Indicator] = relationship(foreign_keys=[source_indicator_id])
    target_indicator: Mapped[Indicator] = relationship(foreign_keys=[target_indicator_id])


class ThreatFeed(Base):
    __tablename__ = "threat_feeds"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[Optional[str]] = mapped_column(String(500))
    # May contain the literal placeholder {auth_key}; the key itself is never stored here.
    url: Mapped[str] = mapped_column(String(1024))
    format: Mapped[str] = mapped_column(String(32))
    # What being listed in this feed means, as stated by the feed's publisher.
    asserted_verdict: Mapped[str] = mapped_column(String(12), default="malicious")
    enabled: Mapped[bool] = mapped_column(default=True)
    interval_minutes: Mapped[int] = mapped_column(Integer, default=60)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    last_status: Mapped[Optional[str]] = mapped_column(String(12))
    last_error: Mapped[Optional[str]] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class FeedUpdateLog(Base):
    __tablename__ = "feed_update_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    feed_id: Mapped[int] = mapped_column(ForeignKey("threat_feeds.id", ondelete="CASCADE"), index=True)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    status: Mapped[str] = mapped_column(String(12), default="running")  # running | success | failed
    fetched_count: Mapped[int] = mapped_column(Integer, default=0)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0)
    invalid_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[Optional[str]] = mapped_column(String(500))

    feed: Mapped[ThreatFeed] = relationship()


investigation_indicators = Table(
    "investigation_indicators", Base.metadata,
    Column("investigation_id", ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True),
    Column("indicator_id", ForeignKey("indicators.id", ondelete="CASCADE"), primary_key=True),
)


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(12), default="open", index=True)  # open | in_progress | closed
    priority: Mapped[str] = mapped_column(String(10), default="medium")
    created_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    assignee_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    closed_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)

    created_by: Mapped[Optional[User]] = relationship(foreign_keys=[created_by_id])
    assignee: Mapped[Optional[User]] = relationship(foreign_keys=[assignee_id])
    indicators: Mapped[List[Indicator]] = relationship(secondary=investigation_indicators, order_by="Indicator.id")
    notes: Mapped[List["InvestigationNote"]] = relationship(
        back_populates="investigation", order_by="InvestigationNote.created_at")
    alerts: Mapped[List["Alert"]] = relationship(back_populates="investigation", order_by="Alert.created_at")


class InvestigationNote(Base):
    """Analyst note attached to a case and/or directly to an indicator."""

    __tablename__ = "investigation_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    investigation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    indicator_id: Mapped[Optional[int]] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    author: Mapped[Optional[User]] = relationship()
    investigation: Mapped[Optional[Investigation]] = relationship(back_populates="notes")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alert_status_severity", "status", "severity"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_type: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(14), default="open")  # open | acknowledged | investigating | resolved
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[Optional[str]] = mapped_column(Text)
    source_names: Mapped[List[str]] = mapped_column(JSONType, default=list)
    dedup_key: Mapped[str] = mapped_column(String(128), index=True)
    indicator_id: Mapped[Optional[int]] = mapped_column(ForeignKey("indicators.id", ondelete="SET NULL"), index=True)
    investigation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("investigations.id", ondelete="SET NULL"), index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    acknowledged_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    resolved_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    resolved_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime)
    resolution_note: Mapped[Optional[str]] = mapped_column(Text)

    indicator: Mapped[Optional[Indicator]] = relationship()
    investigation: Mapped[Optional[Investigation]] = relationship(back_populates="alerts")
    acknowledged_by: Mapped[Optional[User]] = relationship(foreign_keys=[acknowledged_by_id])
    resolved_by: Mapped[Optional[User]] = relationship(foreign_keys=[resolved_by_id])


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    body: Mapped[Optional[str]] = mapped_column(Text)
    severity: Mapped[Optional[str]] = mapped_column(String(10))
    alert_id: Mapped[Optional[int]] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"))
    investigation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"))
    is_read: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class ApiCredential(Base):
    """Third-party API keys, encrypted at rest with Fernet."""

    __tablename__ = "api_credentials"

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), unique=True)
    encrypted_key: Mapped[str] = mapped_column(Text)
    updated_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    user_email: Mapped[Optional[str]] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(64), index=True)
    resource_type: Mapped[Optional[str]] = mapped_column(String(32))
    resource_id: Mapped[Optional[str]] = mapped_column(String(64))
    detail: Mapped[dict] = mapped_column(JSONType, default=dict)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
