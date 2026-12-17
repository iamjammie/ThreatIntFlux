"""In-app and SMTP notifications, filtered by each user's severity preference."""
import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Alert, Notification, User
from app.scoring import SEVERITY_RANK

log = logging.getLogger(__name__)
settings = get_settings()


def smtp_configured() -> bool:
    return bool(settings.smtp_host)


def send_email(recipients: List[str], subject: str, body: str) -> None:
    """Send one plain-text message through the configured SMTP server."""
    if not smtp_configured() or not recipients:
        return
    message = EmailMessage()
    message["From"] = settings.smtp_from
    message["To"] = settings.smtp_from  # recipients are BCC'd so analysts do not see each other
    message["Subject"] = subject.replace("\r", " ").replace("\n", " ")[:200]
    message.set_content(body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as smtp:
        if settings.smtp_starttls:
            smtp.starttls(context=ssl.create_default_context())
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(message, to_addrs=recipients)


def _queue_email(recipients: List[str], subject: str, body: str) -> None:
    if not smtp_configured() or not recipients:
        return
    try:
        if settings.tasks_inline:
            send_email(recipients, subject, body)
        else:
            from app.worker import send_email_task

            send_email_task.delay(recipients, subject, body)
    except Exception:  # notification failure must never break alerting
        log.exception("could not queue alert email")


def notify_alert(db: Session, alert: Alert) -> int:
    """Fan an alert out to every active user whose threshold it meets."""
    rank = SEVERITY_RANK.get(alert.severity, 0)
    users = db.scalars(select(User).where(User.is_active.is_(True))).all()
    emails: List[str] = []
    created = 0
    for user in users:
        if rank < SEVERITY_RANK.get(user.min_severity, 2):
            continue
        if user.notify_in_app:
            db.add(Notification(user_id=user.id, title=alert.title, body=alert.description,
                                severity=alert.severity, alert_id=alert.id))
            created += 1
        if user.notify_email:
            emails.append(user.email)
    if emails:
        body = (f"{alert.title}\n\nSeverity: {alert.severity}\nType: {alert.alert_type}\n"
                f"Sources: {', '.join(alert.source_names or []) or 'n/a'}\n\n{alert.description or ''}\n\n"
                f"Open in ThreatIntFlux: {settings.public_url}/alerts?id={alert.id}\n\n"
                "Indicators in this message are defanged. Do not visit them.")
        _queue_email(emails, f"[ThreatIntFlux][{alert.severity.upper()}] {alert.title}", body)
    return created


def notify_user(db: Session, user_id: int, title: str, body: Optional[str] = None,
                investigation_id: Optional[int] = None) -> None:
    db.add(Notification(user_id=user_id, title=title[:300], body=body, investigation_id=investigation_id))
