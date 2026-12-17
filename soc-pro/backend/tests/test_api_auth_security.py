from sqlalchemy import select

from tests.conftest import PASSWORD

API = "/api/v1"


def test_login_me_and_bad_credentials(client, users):
    ok = client.post(f"{API}/auth/login", json={"email": "Analyst@Example.org", "password": PASSWORD})
    assert ok.status_code == 200
    body = ok.json()
    assert body["user"]["role"] == "analyst" and "hashed_password" not in body["user"]
    me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.json()["email"] == "analyst@example.org"

    assert client.post(f"{API}/auth/login", json={"email": "analyst@example.org", "password": "wrong"}).status_code == 401
    assert client.post(f"{API}/auth/login", json={"email": "nobody@example.org", "password": PASSWORD}).status_code == 401
    assert client.get(f"{API}/auth/me").status_code == 401
    assert client.get(f"{API}/auth/me", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401


def test_login_is_rate_limited(client, users):
    codes = [client.post(f"{API}/auth/login", json={"email": "viewer@example.org", "password": "nope"}).status_code
             for _ in range(20)]
    assert codes[0] == 401 and 429 in codes


def test_rbac(client, admin, analyst, viewer):
    # viewer: read-only
    assert client.get(f"{API}/indicators", headers=viewer).status_code == 200
    assert client.post(f"{API}/indicators/analyze", headers=viewer, json={"value": "8.8.8.8"}).status_code == 403
    assert client.post(f"{API}/investigations", headers=viewer, json={"title": "Nope nope"}).status_code == 403
    # analyst: no administration
    assert client.get(f"{API}/users", headers=analyst).status_code == 403
    assert client.get(f"{API}/integrations", headers=analyst).status_code == 403
    assert client.get(f"{API}/audit-logs", headers=analyst).status_code == 403
    assert client.post(f"{API}/feeds", headers=analyst, json={
        "name": "x feed", "url": "https://feeds.example.org/a.txt", "format": "plaintext"}).status_code == 403
    assert client.get(f"{API}/users", headers=admin).status_code == 200


def test_user_management_and_deactivation(client, admin):
    weak = client.post(f"{API}/users", headers=admin, json={
        "email": "new@example.org", "full_name": "New", "password": "short", "role": "analyst"})
    assert weak.status_code == 422
    created = client.post(f"{API}/users", headers=admin, json={
        "email": "new@example.org", "full_name": "New", "password": "a-long-enough-passphrase", "role": "analyst"})
    assert created.status_code == 201
    assert client.post(f"{API}/users", headers=admin, json={
        "email": "new@example.org", "full_name": "Dup", "password": "a-long-enough-passphrase"}).status_code == 409
    login = client.post(f"{API}/auth/login", json={"email": "new@example.org", "password": "a-long-enough-passphrase"})
    token = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.patch(f"{API}/users/{created.json()['id']}", headers=admin, json={"is_active": False}).status_code == 200
    assert client.get(f"{API}/auth/me", headers=token).status_code == 401  # existing token stops working

    admin_id = client.get(f"{API}/auth/me", headers=admin).json()["id"]
    assert client.patch(f"{API}/users/{admin_id}", headers=admin, json={"role": "viewer"}).status_code == 409


def test_credentials_are_encrypted_and_never_returned(client, admin, db):
    from app.models import ApiCredential, AuditLog
    from app.security import decrypt_secret
    from app.services.enrichment import get_api_key

    secret = "vt-super-secret-key-123456"
    assert client.put(f"{API}/integrations/virustotal", headers=admin, json={"api_key": secret}).status_code == 200
    assert client.put(f"{API}/integrations/unknown", headers=admin, json={"api_key": secret}).status_code == 422

    row = db.scalar(select(ApiCredential).where(ApiCredential.provider == "virustotal"))
    assert secret not in row.encrypted_key and decrypt_secret(row.encrypted_key) == secret
    assert get_api_key(db, "virustotal") == secret

    listing = client.get(f"{API}/integrations", headers=admin)
    assert secret not in listing.text
    status = {i["provider"]: i for i in listing.json()["items"]}
    assert status["virustotal"]["configured"] is True and status["otx"]["configured"] is False

    audit_text = client.get(f"{API}/audit-logs", headers=admin).text
    assert "integration.credential_set" in audit_text and secret not in audit_text
    assert db.scalar(select(AuditLog).where(AuditLog.action == "auth.login")) is not None

    assert client.delete(f"{API}/integrations/virustotal", headers=admin).status_code == 204
    db.expire_all()
    assert get_api_key(db, "virustotal") is None


def test_preferences_and_password_change(client, analyst):
    updated = client.patch(f"{API}/auth/me/preferences", headers=analyst,
                           json={"min_severity": "critical", "notify_email": True})
    assert updated.json()["min_severity"] == "critical" and updated.json()["notify_email"] is True
    assert client.patch(f"{API}/auth/me/preferences", headers=analyst, json={"min_severity": "urgent"}).status_code == 422
    assert client.patch(f"{API}/auth/me/preferences", headers=analyst, json={"role": "admin"}).status_code == 422

    assert client.post(f"{API}/auth/change-password", headers=analyst, json={
        "current_password": "wrong", "new_password": "another-long-passphrase"}).status_code == 400
    assert client.post(f"{API}/auth/change-password", headers=analyst, json={
        "current_password": PASSWORD, "new_password": "another-long-passphrase"}).status_code == 204
    assert client.post(f"{API}/auth/login", json={
        "email": "analyst@example.org", "password": "another-long-passphrase"}).status_code == 200


def test_security_headers_and_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
