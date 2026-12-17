"""Timestamp helpers. Pure stdlib so they can be unit-tested in isolation."""
from datetime import datetime, timezone
from typing import Any, Optional

_FORMATS = (
    "%Y-%m-%d %H:%M:%S UTC",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d",
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def parse_ts(value: Any) -> Optional[datetime]:
    """Parse the timestamp shapes used by the supported providers and feeds.

    Returns None (never a guess) when the value is missing or unparseable.
    """
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return as_utc(value)
    if isinstance(value, (int, float)):
        if value <= 0:
            return None
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return as_utc(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        pass
    for fmt in _FORMATS:
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def earliest(*values: Optional[datetime]) -> Optional[datetime]:
    present = [as_utc(v) for v in values if v is not None]
    return min(present) if present else None


def latest(*values: Optional[datetime]) -> Optional[datetime]:
    present = [as_utc(v) for v in values if v is not None]
    return max(present) if present else None
