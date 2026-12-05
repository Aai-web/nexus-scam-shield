"""Security regression tests: anti-junk DB validation, secret validation, rate limits, and row-level isolation."""

import pytest

from app.config import Settings, validate_server_secrets
from app.security import create_access_token, decode_access_token


def _register_user(client, identifier: str, name: str):
    resp = client.post(
        "/api/auth/register",
        json={
            "identifier": identifier,
            "password": "StrongPassword123!",
            "display_name": name,
            "preferred_language": "en",
            "consent_accepted": True,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_unauthenticated_scans_blocked_no_orphan_db_rows(client):
    assert client.post("/api/scan/text", json={"text": "Fake Salik fine link"}).status_code == 401
    assert client.post("/api/scan/link", json={"url": "https://salik-pay.xyz"}).status_code == 401
    assert client.post("/api/device/assess", json={"language": "en"}).status_code == 401


def test_rejects_junk_and_random_inputs_before_db(client):
    token = _register_user(client, "alice@example.com", "Alice")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Junk/repeated/short scan text rejected (422)
    assert client.post("/api/scan/text", headers=headers, json={"text": "aaaa"}).status_code == 422
    assert client.post("/api/scan/text", headers=headers, json={"text": "zzzzzzzzzzzzzz"}).status_code == 422
    assert client.post("/api/scan/text", headers=headers, json={"text": "!!!"}).status_code == 422

    # 2. Non-domain URL rejected (422) and XSS payload diverted to Phase 2 Clone (zero Main DB rows)
    assert client.post("/api/scan/link", headers=headers, json={"url": "notadomain"}).status_code == 422
    assert client.post("/api/scan/link", headers=headers, json={"url": "http://"}).status_code == 422
    xss_res = client.post("/api/scan/link", headers=headers, json={"url": "javascript:alert(1)"})
    assert xss_res.status_code == 200
    assert xss_res.json()["routed_to"] == "phase2_clone"
    assert xss_res.json()["data_leaked"] is False

    # 3. Corrupted image bytes pretending to be PNG rejected (400)
    bad_img = client.post(
        "/api/scan/image",
        headers=headers,
        files={"file": ("fake.png", b"this-is-junk-not-a-png", "image/png")},
        data={"language": "en"},
    )
    assert bad_img.status_code == 400

    # 4. Non-HTTPS push endpoint & invalid family contact rejected (422)
    assert (
        client.post(
            "/api/push/subscribe",
            headers=headers,
            json={"endpoint": "http://insecure.example/sub"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/family/invite",
            headers=headers,
            json={"member_name": "Dad", "contact_value": "randomjunk", "relationship_label": "Father"},
        ).status_code
        == 422
    )

    # Confirm zero junk rows landed in Alice's DB history
    assert client.get("/api/history", headers=headers).json() == []


def test_row_level_ownership_isolation_between_users(client):
    tok_a = _register_user(client, "usera@example.com", "User A")
    tok_b = _register_user(client, "userb@example.com", "User B")
    h_a = {"Authorization": f"Bearer {tok_a}"}
    h_b = {"Authorization": f"Bearer {tok_b}"}

    scan_a = client.post(
        "/api/scan/text",
        headers=h_a,
        json={"text": "Emirates NBD: Your OTP is 482910. Do not share."},
    ).json()
    fam_a = client.post(
        "/api/family/invite",
        headers=h_a,
        json={"member_name": "Mother", "contact_value": "+971501234567", "relationship_label": "Mother"},
    ).json()

    # User B must NEVER read or delete User A's scan or family member (IDOR protection)
    assert client.get(f"/api/history/{scan_a['scan_id']}", headers=h_b).status_code == 404
    assert client.delete(f"/api/history/{scan_a['scan_id']}", headers=h_b).status_code == 404
    assert client.delete(f"/api/family/members/{fam_a['id']}", headers=h_b).status_code == 404
    assert client.get("/api/history", headers=h_b).json() == []

    # User A can read and delete her own records
    assert client.get(f"/api/history/{scan_a['scan_id']}", headers=h_a).status_code == 200
    assert client.delete(f"/api/family/members/{fam_a['id']}", headers=h_a).status_code == 200


def test_auth_rate_limit_and_family_quota(client):
    token = _register_user(client, "quota@example.com", "Quota User")
    headers = {"Authorization": f"Bearer {token}"}

    # Family member quota (20 max)
    for idx in range(20):
        res = client.post(
            "/api/family/invite",
            headers=headers,
            json={
                "member_name": f"Member {idx}",
                "contact_value": f"+9715010000{idx:02d}",
                "relationship_label": "Relative",
            },
        )
        assert res.status_code == 200
    over = client.post(
        "/api/family/invite",
        headers=headers,
        json={"member_name": "Extra", "contact_value": "+971509999999", "relationship_label": "Relative"},
    )
    assert over.status_code == 400

    # Brute-force auth rate limit (>10/min)
    for _ in range(10):
        client.post("/api/auth/login", json={"identifier": "quota@example.com", "password": "wrong"})
    blocked = client.post("/api/auth/login", json={"identifier": "quota@example.com", "password": "wrong"})
    assert blocked.status_code == 429


def test_server_secret_validation_and_jwt_claims():
    prod_bad = Settings(environment="production")
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        validate_server_secrets(prod_bad)

    prod_good = Settings(
        environment="production",
        jwt_secret="x" * 40,
        telemetry_salt="y" * 24,
        admin_api_key="a" * 32,
        clone_internal_key="b" * 32,
    )
    validate_server_secrets(prod_good)

    tok = create_access_token(1, "user@example.com")
    claims = decode_access_token(tok)
    assert claims["iss"] == "nexus-scam-shield"
    assert claims["aud"] == "nexus-clients"


def test_https_hsts_and_no_store_security_headers(client):
    # Plain HTTP dev request does not emit HSTS, but auth endpoints still send no-store
    plain = client.get("/api/health")
    assert plain.status_code == 200
    assert "strict-transport-security" not in plain.headers
    assert plain.headers["x-content-type-options"] == "nosniff"
    assert plain.headers["x-frame-options"] == "DENY"

    # When behind HTTPS reverse proxy (Vercel / Render), HSTS is emitted automatically
    https_health = client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
    assert https_health.status_code == 200
    assert "max-age=63072000" in https_health.headers["strict-transport-security"]

    # Auth endpoints never allow caching
    auth_resp = client.post("/api/auth/login", json={"identifier": "nobody@example.com", "password": "WrongPassword123!"})
    assert auth_resp.headers.get("cache-control") == "no-store"


def test_first_time_registration_requires_privacy_consent_and_old_user_skips_reconsent(client):
    # First-time registration without Privacy Policy acceptance fails (400)
    rejected = client.post(
        "/api/auth/register",
        json={
            "identifier": "newuser.policy@example.com",
            "password": "StrongPassword123!",
            "display_name": "New Resident",
            "consent_accepted": False,
        },
    )
    assert rejected.status_code == 400

    # Accepting Privacy Policy on signup stores consent_accepted=True permanently
    accepted = client.post(
        "/api/auth/register",
        json={
            "identifier": "newuser.policy@example.com",
            "password": "StrongPassword123!",
            "display_name": "New Resident",
            "consent_accepted": True,
        },
    )
    assert accepted.status_code == 200
    assert accepted.json()["user"]["consent_accepted"] is True

    # Returning/old user login carries consent_accepted=True directly
    login = client.post(
        "/api/auth/login",
        json={"identifier": "newuser.policy@example.com", "password": "StrongPassword123!"},
    )
    assert login.status_code == 200
    assert login.json()["user"]["consent_accepted"] is True
