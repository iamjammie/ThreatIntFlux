"""Notifications, provider credentials and the audit trail."""
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app import schemas
from app.audit import audit
from app.config import get_settings
from app.database import get_db
from app.models import ApiCredential, AuditLog, Notification, User
from app.providers.clients import CREDENTIAL, LABELS, SUPPORTED
from app.security import encrypt_secret, get_current_user, require_admin
from app.serializers import audit_out, iso, notification_out, page
from app.services import enrichment
from app.services.notifications import smtp_configured

settings = get_settings()
router = APIRouter(tags=["admin"])

CREDENTIALS = {
    "virustotal": "VirusTotal API key",
    "abuseipdb": "AbuseIPDB API key",
    "abusech": "abuse.ch Auth-Key (URLhaus lookups and abuse.ch feeds)",
    "otx": "AlienVault OTX API key",
}


@router.get("/notifications")
def list_notifications(unread_only: bool = False, limit: int = Query(30, ge=1, le=200),
                       db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> Dict[str, Any]:
    query = select(Notification).where(Notification.user_id == user.id)
    if unread_only:
        query = query.where(Notification.is_read.is_(False))
    rows = db.scalars(query.order_by(Notification.created_at.desc(), Notification.id.desc()).limit(limit)).all()
    unread = db.scalar(select(func.count(Notification.id)).where(
        Notification.user_id == user.id, Notification.is_read.is_(False))) or 0
    return {"items": [notification_out(n) for n in rows], "unread": unread}


@router.post("/notifications/read-all", status_code=status.HTTP_204_NO_CONTENT)
def read_all(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> None:
    db.execute(update(Notification).where(Notification.user_id == user.id, Notification.is_read.is_(False))
               .values(is_read=True))
    db.commit()


@router.post("/notifications/{notification_id}/read", status_code=status.HTTP_204_NO_CONTENT)
def read_one(notification_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> None:
    notification = db.get(Notification, notification_id)
    if notification is None or notification.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Notification not found")
    notification.is_read = True
    db.commit()


@router.get("/integrations")
def list_integrations(db: Session = Depends(get_db), _: User = Depends(require_admin)) -> Dict[str, Any]:
    """Configuration status only. Key material is never returned by the API."""
    stored = {c.provider: c for c in db.scalars(select(ApiCredential)).all()}
    items: List[Dict[str, Any]] = []
    for name, label in CREDENTIALS.items():
        row = stored.get(name)
        from_env = bool(enrichment.get_api_key(db, name)) and row is None
        used_by = [LABELS[p] for p, cred in CREDENTIAL.items() if cred == name]
        items.append({"provider": name, "label": label, "configured": row is not None or from_env,
                      "origin": "database" if row is not None else ("environment" if from_env else None),
                      "updated_at": iso(row.updated_at) if row else None, "used_by": used_by,
                      "indicator_types": sorted({t for p, cred in CREDENTIAL.items() if cred == name for t in SUPPORTED[p]})})
    return {"items": items, "smtp_configured": smtp_configured(), "smtp_host": settings.smtp_host or None}


@router.put("/integrations/{provider}")
def set_credential(provider: schemas.Provider, body: schemas.CredentialIn, request: Request,
                   db: Session = Depends(get_db), admin: User = Depends(require_admin)) -> Dict[str, Any]:
    row = db.scalar(select(ApiCredential).where(ApiCredential.provider == provider))
    if row is None:
        row = ApiCredential(provider=provider, encrypted_key="")
        db.add(row)
    row.encrypted_key = encrypt_secret(body.api_key)
    row.updated_by_id = admin.id
    audit(db, admin, "integration.credential_set", "integration", provider, request=request)
    db.commit()
    return {"provider": provider, "configured": True}


@router.delete("/integrations/{provider}", status_code=status.HTTP_204_NO_CONTENT)
def delete_credential(provider: schemas.Provider, request: Request, db: Session = Depends(get_db),
                      admin: User = Depends(require_admin)) -> None:
    row = db.scalar(select(ApiCredential).where(ApiCredential.provider == provider))
    if row is not None:
        db.delete(row)
        audit(db, admin, "integration.credential_deleted", "integration", provider, request=request)
        db.commit()


@router.get("/audit-logs")
def list_audit_logs(
    action: Optional[str] = Query(None, max_length=64),
    user_email: Optional[str] = Query(None, max_length=255),
    page_number: int = Query(1, ge=1, alias="page"),
    page_size: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db), _: User = Depends(require_admin),
) -> Dict[str, Any]:
    conditions: List[Any] = []
    if action:
        conditions.append(AuditLog.action.startswith(action, autoescape=True))
    if user_email:
        conditions.append(AuditLog.user_email == user_email.strip().lower())
    total = db.scalar(select(func.count(AuditLog.id)).where(*conditions)) or 0
    rows = db.scalars(select(AuditLog).where(*conditions).order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                      .offset((page_number - 1) * page_size).limit(page_size)).all()
    return page([audit_out(r) for r in rows], total, page_number, page_size)
