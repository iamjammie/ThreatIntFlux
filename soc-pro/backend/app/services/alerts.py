"""Alert generation. Alerts are only ever raised from source-attributed verdicts."""
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Indicator, IndicatorSource
from app.normalization import HASH_TYPES, IP_TYPES, defang
from app.scoring import VERDICT_RANK
from app.services import notifications

ALERT_TYPES = ("new_malicious_indicator", "high_risk_domain", "malicious_ip", "suspicious_url", "intel_change")
STATUSES = ("open", "acknowledged", "investigating", "resolved")


def create_alert(db: Session, *, alert_type: str, severity: str, title: str, description: str, dedup_key: str,
                 indicator: Optional[Indicator] = None, source_names: Optional[List[str]] = None) -> Optional[Alert]:
    """Create an alert unless an unresolved one with the same dedup key exists."""
    existing = db.scalar(select(Alert).where(Alert.dedup_key == dedup_key, Alert.status != "resolved"))
    if existing is not None:
        return None
    alert = Alert(alert_type=alert_type, severity=severity, title=title[:300], description=description,
                  dedup_key=dedup_key, indicator_id=indicator.id if indicator else None,
                  source_names=source_names or [], status="open")
    db.add(alert)
    db.flush()
    notifications.notify_alert(db, alert)
    return alert


def _sources_for(db: Session, indicator: Indicator, verdict: str) -> List[str]:
    db.flush()
    rows = db.scalars(select(IndicatorSource.source_name).where(
        IndicatorSource.indicator_id == indicator.id, IndicatorSource.status == "ok",
        IndicatorSource.verdict == verdict)).all()
    return sorted(rows)


def evaluate_indicator(db: Session, indicator: Indicator, previous_verdict: Optional[str]) -> Optional[Alert]:
    """Raise an alert when an indicator's source-backed verdict changes."""
    verdict = indicator.verdict
    previous = previous_verdict or "unknown"
    if verdict == previous:
        return None
    shown = defang(indicator.type, indicator.value)
    sources = _sources_for(db, indicator, verdict)
    cited = ", ".join(sources) or "no remaining source"
    first_classification = previous == "unknown"

    if first_classification and verdict == "malicious":
        if indicator.type in IP_TYPES:
            alert_type, label = "malicious_ip", "Known malicious IP address"
        elif indicator.type == "domain":
            alert_type, label = "high_risk_domain", "High-risk domain"
        elif indicator.type == "url":
            alert_type, label = "suspicious_url", "Malicious URL"
        else:
            alert_type, label = "new_malicious_indicator", "Newly detected malicious file hash"
        severity = indicator.severity or "high"
        description = f"{shown} is reported as malicious by: {cited}."
    elif first_classification and verdict == "suspicious" and indicator.type == "url":
        alert_type, label, severity = "suspicious_url", "Suspicious URL", "medium"
        description = f"{shown} is reported as suspicious by: {cited}."
    elif first_classification:
        return None  # clean results and non-URL "suspicious" first sightings do not page anyone
    else:
        alert_type = "intel_change"
        escalated = VERDICT_RANK.get(verdict, 0) > VERDICT_RANK.get(previous, 0)
        label = "Threat intelligence escalated" if escalated else "Threat intelligence downgraded"
        if not escalated:
            severity = "low"
        elif verdict == "malicious":
            severity = indicator.severity or "high"
        else:
            severity = "medium"
        description = (f"Verdict for {shown} changed from {previous} to {verdict}. "
                       f"Sources currently reporting '{verdict}': {cited}.")
    return create_alert(
        db, alert_type=alert_type, severity=severity, title=f"{label}: {shown}", description=description,
        dedup_key=f"{alert_type}:{indicator.id}:{verdict}", indicator=indicator, source_names=sources)


def feed_summary_alert(db: Session, feed_name: str, feed_id: int, new_count: int, asserted_verdict: str) -> Optional[Alert]:
    """One open summary alert per feed instead of one alert per ingested indicator."""
    if new_count <= 0:
        return None
    severity = "medium" if asserted_verdict == "malicious" else "low"
    return create_alert(
        db, alert_type="new_malicious_indicator", severity=severity,
        title=f"{feed_name}: {new_count} new {asserted_verdict} indicators ingested",
        description=(f"The latest update of the '{feed_name}' feed added {new_count} indicators that the feed "
                     f"lists as {asserted_verdict}. Filter indicators by this source to review them. "
                     "Further updates will not raise a new alert until this one is resolved."),
        dedup_key=f"feed-summary:{feed_id}", source_names=[feed_name])
