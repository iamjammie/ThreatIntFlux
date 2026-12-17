from typing import Any, Dict, Optional

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog, User
from app.ratelimit import client_ip


def audit(db: Session, user: Optional[User], action: str, resource_type: Optional[str] = None,
          resource_id: Any = None, detail: Optional[Dict[str, Any]] = None,
          request: Optional[Request] = None, email: Optional[str] = None) -> None:
    """Queue an audit row on the session; the caller commits it with its own change.

    Never pass secrets (passwords, API keys, tokens) in `detail`.
    """
    db.add(AuditLog(
        user_id=user.id if user else None,
        user_email=user.email if user else email,
        action=action, resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        detail=detail or {},
        ip_address=client_ip(request) if request is not None else None,
    ))
