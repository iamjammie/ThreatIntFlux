"""Shared fixtures. Environment is set before any app module is imported.

The API tests run against in-memory SQLite with background tasks inline and
provider HTTP calls replaced by fakes: no test touches the network.
"""
import os

from cryptography.fernet import Fernet

os.environ.update({
    "DATABASE_URL": "sqlite://",
    "REDIS_URL": "",
    "SECRET_KEY": "test-secret-key-0123456789-abcdefghijklmnop",
    "CREDENTIAL_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "TASKS_INLINE": "true",
    "ENVIRONMENT": "test",
    "RATE_LIMIT_PER_MINUTE": "100000",
    "ANALYZE_RATE_LIMIT_PER_MINUTE": "100000",
    "AUTH_RATE_LIMIT_PER_MINUTE": "8",
    "SMTP_HOST": "",
    "VIRUSTOTAL_API_KEY": "", "ABUSEIPDB_API_KEY": "", "ABUSECH_AUTH_KEY": "", "OTX_API_KEY": "",
})

import pytest  # noqa: E402

PASSWORD = "correct-horse-battery-staple"


@pytest.fixture()
def db_setup():
    from app.database import engine
    from app.models import Base
    from app.ratelimit import limiter

    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    limiter.reset()
    yield


@pytest.fixture()
def db(db_setup):
    from app.database import SessionLocal

    session = SessionLocal()
    yield session
    session.close()


@pytest.fixture()
def client(db_setup):
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def users(db):
    from app.models import User
    from app.security import hash_password

    hashed = hash_password(PASSWORD)
    created = {}
    for role in ("admin", "analyst", "viewer"):
        user = User(email=f"{role}@example.org", full_name=role.title(), role=role, hashed_password=hashed,
                    min_severity="low")
        db.add(user)
        created[role] = user
    db.commit()
    return created


def _headers(client, role):
    response = client.post("/api/v1/auth/login", json={"email": f"{role}@example.org", "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture()
def admin(client, users):
    return _headers(client, "admin")


@pytest.fixture()
def analyst(client, users):
    return _headers(client, "analyst")


@pytest.fixture()
def viewer(client, users):
    return _headers(client, "viewer")


@pytest.fixture()
def providers(monkeypatch):
    """Replace provider lookups. Map (provider, value) -> SourceResult or Exception."""
    from app.scoring import SourceResult
    from app.services import enrichment

    responses = {}

    def fake_lookup(provider, ind_type, value, api_key, client=None):
        result = responses.get((provider, value))
        if result is None:
            return SourceResult(source=provider, status="not_found")
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(enrichment.clients, "lookup", fake_lookup)
    monkeypatch.setattr(enrichment, "get_api_key", lambda db, credential: "test-key-value")
    return responses
