import hashlib
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import schemas
from app.audit import audit
from app.config import get_settings
from app.database import get_db
from app.models import User
from app.ratelimit import enforce, rate_limit
from app.security import (create_access_token, get_current_user, hash_password, require_admin, require_analyst,
                          verify_password)
from app.serializers import user_out, user_ref
from app.timeutil import utcnow

settings = get_settings()
router = APIRouter(tags=["auth"])
# Verified against when the account does not exist, so response time does not reveal valid emails.
_DUMMY_HASH = hash_password("threatintflux-timing-equaliser")


@router.post("/auth/login", dependencies=[Depends(rate_limit("login-ip", "auth_rate_limit_per_minute"))])
def login(body: schemas.LoginIn, request: Request, db: Session = Depends(get_db)) -> Dict[str, Any]:
    # Second bucket per account so a distributed guesser is throttled too.
    enforce("login-acct:" + hashlib.sha256(body.email.encode()).hexdigest()[:24], settings.auth_rate_limit_per_minute)
    user = db.scalar(select(User).where(User.email == body.email))
    valid = verify_password(body.password, user.hashed_password if user else _DUMMY_HASH)
    if user is None or not valid or not user.is_active:
        audit(db, None, "auth.login_failed", "user", user.id if user else None, request=request, email=body.email)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Incorrect email or password")
    user.last_login_at = utcnow()
    audit(db, user, "auth.login", "user", user.id, request=request)
    db.commit()
    return {"access_token": create_access_token(user), "token_type": "bearer",
            "expires_in": settings.access_token_minutes * 60, "user": user_out(user)}


@router.get("/auth/me")
def me(user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return user_out(user)


@router.patch("/auth/me/preferences")
def update_preferences(body: schemas.PreferencesIn, request: Request, db: Session = Depends(get_db),
                       user: User = Depends(get_current_user)) -> Dict[str, Any]:
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(user, key, value)
    audit(db, user, "user.preferences_updated", "user", user.id, changes, request)
    db.commit()
    return user_out(user)


@router.post("/auth/change-password", status_code=status.HTTP_204_NO_CONTENT,
             dependencies=[Depends(rate_limit("password", "auth_rate_limit_per_minute"))])
def change_password(body: schemas.PasswordChange, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)) -> None:
    if not verify_password(body.current_password, user.hashed_password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    user.hashed_password = hash_password(body.new_password)
    audit(db, user, "user.password_changed", "user", user.id, request=request)
    db.commit()


@router.get("/users/analysts")
def list_assignable(db: Session = Depends(get_db), _: User = Depends(require_analyst)) -> List[Dict[str, Any]]:
    """Active analysts and admins, for case assignment."""
    users = db.scalars(select(User).where(User.is_active.is_(True), User.role.in_(("analyst", "admin")))
                       .order_by(User.full_name)).all()
    return [user_ref(u) for u in users]


@router.get("/users")
def list_users(db: Session = Depends(get_db), _: User = Depends(require_admin)) -> List[Dict[str, Any]]:
    return [user_out(u) for u in db.scalars(select(User).order_by(User.id)).all()]


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(body: schemas.UserCreate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(require_admin)) -> Dict[str, Any]:
    if db.scalar(select(User.id).where(User.email == body.email)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "A user with this email already exists")
    user = User(email=body.email, full_name=body.full_name, role=body.role,
                hashed_password=hash_password(body.password))
    db.add(user)
    db.flush()
    audit(db, admin, "user.created", "user", user.id, {"email": user.email, "role": user.role}, request)
    db.commit()
    return user_out(user)


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: schemas.UserUpdate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(require_admin)) -> Dict[str, Any]:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    changes = body.model_dump(exclude_none=True)
    losing_admin = user.role == "admin" and user.is_active and (
        changes.get("role", "admin") != "admin" or changes.get("is_active") is False)
    if losing_admin:
        other_admins = db.scalar(select(func.count(User.id)).where(
            User.role == "admin", User.is_active.is_(True), User.id != user.id))
        if not other_admins:
            raise HTTPException(status.HTTP_409_CONFLICT, "Cannot remove the last active administrator")
    if "password" in changes:
        user.hashed_password = hash_password(changes.pop("password"))
        changes["password_reset"] = True
    for key in ("full_name", "role", "is_active"):
        if key in changes:
            setattr(user, key, changes[key])
    audit(db, admin, "user.updated", "user", user.id, changes, request)
    db.commit()
    return user_out(user)
