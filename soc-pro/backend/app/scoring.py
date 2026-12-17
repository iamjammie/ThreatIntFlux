"""Roll-up of per-source results into one indicator verdict. Pure stdlib.

ThreatIntFlux never invents a classification. Every verdict here is derived from
what a named source actually returned; the roll-up rule is simply "the most
severe verdict any source reported", and the contributing sources stay
attached to the indicator so an analyst can see exactly why.
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from app.timeutil import earliest, latest

VERDICTS = ("unknown", "clean", "suspicious", "malicious")
VERDICT_RANK = {name: rank for rank, name in enumerate(VERDICTS)}
SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES, start=1)}


@dataclass
class SourceResult:
    """What one source said about one indicator."""

    source: str
    status: str = "ok"  # ok | not_found
    verdict: str = "unknown"
    score: Optional[int] = None  # 0-100 as reported/derived from the source's own numbers
    detections: Dict[str, Any] = field(default_factory=dict)
    categories: List[str] = field(default_factory=list)
    malware: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    reference_url: Optional[str] = None
    geo: Optional[Dict[str, Any]] = None


@dataclass
class Aggregate:
    verdict: str = "unknown"
    severity: Optional[str] = None
    score: Optional[int] = None
    categories: List[str] = field(default_factory=list)
    malware: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    source_count: int = 0


def unique(values: Iterable[Any], limit: int = 50) -> List[str]:
    seen: Dict[str, str] = {}
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text and text.lower() not in seen:
            seen[text.lower()] = text
    return list(seen.values())[:limit]


def aggregate(sources: Iterable[Any]) -> Aggregate:
    """Combine sources (objects with SourceResult-like attributes, status == ok)."""
    rows = [s for s in sources if getattr(s, "status", "ok") == "ok"]
    agg = Aggregate(source_count=len(rows))
    if not rows:
        return agg
    agg.verdict = max((s.verdict or "unknown" for s in rows), key=lambda v: VERDICT_RANK.get(v, 0))
    malicious_sources = sum(1 for s in rows if s.verdict == "malicious")
    if agg.verdict == "malicious":
        agg.severity = "critical" if malicious_sources >= 2 else "high"
    elif agg.verdict == "suspicious":
        agg.severity = "medium"
    scores = [s.score for s in rows if s.score is not None]
    agg.score = max(scores) if scores else None
    agg.categories = unique(c for s in rows for c in (s.categories or []))
    agg.malware = unique(m for s in rows for m in (getattr(s, "malware", None) or []))
    agg.tags = unique(t for s in rows for t in (s.tags or []))
    agg.first_seen = earliest(*(s.first_seen for s in rows))
    agg.last_seen = latest(*(s.last_seen for s in rows))
    return agg
