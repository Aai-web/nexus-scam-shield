"""Tests verifying that backend docs, internals, and clone logs are strictly restricted to Admin ID."""

import pytest

from app.config import Settings, get_settings, validate_server_secrets


def test_backend_docs_and_admin_endpoints_blocked_without_admin_id(client):
    settings = get_settings()

    # 1. Public /api/health returns minimal status without exposing DB dialect or LLM internals
    pub_health = client.get("/api/health")
    assert pub_health.status_code == 200
    assert pub_health.json() == {"status": "ok"}

    # 2. Unauthenticated access to /docs, /openapi.json, /api/admin/*, /api/shield/clone-status denied (401)
    assert client.get("/docs").status_code == 401
    assert client.get("/openapi.json").status_code == 401
    assert client.get("/api/admin/health").status_code == 401
    assert client.get("/api/admin/overview").status_code == 401
    assert client.get("/api/shield/clone-status").status_code == 401

    # 3. Normal registered user gets 403 Forbidden (cannot escalate or inspect backend)
    reg = client.post(
        "/api/auth/register",
        json={
            "identifier": "normal.user@example.com",
            "password": "StrongPassword123!",
            "display_name": "Normal User",
            "consent_accepted": True,
        },
    )
    assert reg.status_code == 200
    assert reg.json()["user"]["role"] == "user"
    user_hdrs = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    assert client.get("/docs", headers=user_hdrs).status_code == 403
    assert client.get("/openapi.json", headers=user_hdrs).status_code == 403
    assert client.get("/api/admin/health", headers=user_hdrs).status_code == 403
    assert client.get("/api/admin/overview", headers=user_hdrs).status_code == 403
    assert client.get("/api/shield/clone-status", headers=user_hdrs).status_code == 403

    # 4. Wrong Admin ID / key rejected (403)
    wrong_hdrs = {"X-Admin-ID": "hacker@example.com", "X-Admin-Key": "wrong"}
    assert client.get("/api/admin/overview", headers=wrong_hdrs).status_code == 403

    # 5. Valid Admin ID + key granted full backend access
    admin_hdrs = {"X-Admin-ID": settings.admin_id, "X-Admin-Key": settings.admin_api_key}
    assert client.get("/docs", headers=admin_hdrs).status_code == 200
    assert client.get("/openapi.json", headers=admin_hdrs).status_code == 200
    admin_health = client.get("/api/admin/health", headers=admin_hdrs)
    assert admin_health.status_code == 200
    assert "database_dialect" in admin_health.json()
    assert client.get("/api/admin/overview", headers=admin_hdrs).status_code == 200
    assert client.get("/api/shield/clone-status", headers=admin_hdrs).status_code == 200


def test_cannot_publicly_register_reserved_admin_id(client):
    settings = get_settings()
    resp = client.post(
        "/api/auth/register",
        json={
            "identifier": settings.admin_id,
            "password": "AttemptTakeover123!",
            "display_name": "Fake Admin",
            "consent_accepted": True,
        },
    )
    assert resp.status_code == 403


def test_production_requires_non_default_admin_and_clone_keys():
    bad = Settings(
        environment="production",
        jwt_secret="x" * 40,
        telemetry_salt="y" * 24,
    )
    with pytest.raises(RuntimeError, match="ADMIN_API_KEY"):
        validate_server_secrets(bad)
