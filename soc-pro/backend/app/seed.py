"""One-shot bootstrap: create tables, the first administrator and the default feeds.

Run with `python -m app.seed` (Docker Compose does this in the `migrate` service).
It is idempotent and inserts no indicators, alerts or other sample data.
"""
import logging
import sys

from sqlalchemy import select

from app.config import get_settings
from app.database import SessionLocal, engine
from app.models import Base, User
from app.security import hash_password
from app.services.feeds import seed_default_feeds

log = logging.getLogger("threatintflux.seed")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    settings = get_settings()
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if db.scalar(select(User.id).limit(1)) is None:
            email, password = settings.initial_admin_email.strip().lower(), settings.initial_admin_password
            if not email or len(password) < 12:
                log.error("No users exist. Set INITIAL_ADMIN_EMAIL and INITIAL_ADMIN_PASSWORD (12+ characters).")
                return 1
            db.add(User(email=email, full_name="Administrator", role="admin", hashed_password=hash_password(password)))
            db.commit()
            log.info("created initial administrator %s - change the password after first login", email)
        added = seed_default_feeds(db)
        if added:
            log.info("registered %d default threat feeds", added)
    return 0


if __name__ == "__main__":
    sys.exit(main())
