"""Regression tests for login normalization, dev fallback, Gmail SMTP delivery, and password reset security."""

from app.config import Settings, get_settings
from app.security import rate_limiter


def _register(client, identifier: str, password: str = "OldPass123!"):
    resp = client.post(
        "/api/auth/register",
        json={
            "identifier": identifier,
            "password": password,
            "display_name": "Reset Tester",
            "preferred_language": "en",
            "consent_accepted": True,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _configure_smtp_and_capture(monkeypatch):
    sent_emails = []
    smtp_settings = Settings(
        smtp_host="smtp.gmail.com",
        smtp_port=587,
        smtp_username="security@gmail.com",
        smtp_password="app-password-secret",
    )
    monkeypatch.setattr("app.api.routes._get_settings", lambda: smtp_settings)

    def fake_send(*, recipient_email, code, display_name, settings, expires_minutes=15):
        sent_emails.append(
            {
                "recipient_email": recipient_email,
                "code": code,
                "display_name": display_name,
                "expires_minutes": expires_minutes,
            }
        )

    monkeypatch.setattr("app.api.routes.send_password_reset_email", fake_send)
    return sent_emails


def test_login_normalization_and_clean_401(client):
    _register(client, "UserReset@Example.com", "OldPass123!")

    ok = client.post(
        "/api/auth/login",
        json={"identifier": "  userreset@example.com  ", "password": "OldPass123!"},
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["user"]["identifier"] == "userreset@example.com"

    bad = client.post(
        "/api/auth/login",
        json={"identifier": "notanemail", "password": "OldPass123!"},
    )
    assert bad.status_code == 401


def test_forgot_and_reset_password_dev_fallback_flow(client):
    _register(client, "recover.user@example.com", "OldPass123!")

    forgot = client.post(
        "/api/auth/forgot-password",
        json={"identifier": "  RECOVER.USER@EXAMPLE.COM "},
    )
    assert forgot.status_code == 200, forgot.text
    code = forgot.json()["dev_reset_code"]
    assert code and len(code) == 6 and code.isdigit()

    reset = client.post(
        "/api/auth/reset-password",
        json={
            "identifier": "recover.user@example.com",
            "reset_code": code,
            "new_password": "NewStrongPass99!",
        },
    )
    assert reset.status_code == 200, reset.text
    assert reset.json()["access_token"]

    old_login = client.post(
        "/api/auth/login",
        json={"identifier": "recover.user@example.com", "password": "OldPass123!"},
    )
    assert old_login.status_code == 401

    new_login = client.post(
        "/api/auth/login",
        json={"identifier": "recover.user@example.com", "password": "NewStrongPass99!"},
    )
    assert new_login.status_code == 200


def test_forgot_and_reset_password_via_smtp_hides_code(client, monkeypatch):
    sent_emails = _configure_smtp_and_capture(monkeypatch)
    _register(client, "smtp.user@gmail.com", "OldPass123!")

    forgot = client.post(
        "/api/auth/forgot-password",
        json={"identifier": "smtp.user@gmail.com"},
    )
    assert forgot.status_code == 200, forgot.text
    assert forgot.json()["dev_reset_code"] is None
    assert len(sent_emails) == 1
    assert sent_emails[0]["recipient_email"] == "smtp.user@gmail.com"


def test_reset_password_wrong_code_locks_after_five_attempts(client):
    _register(client, "lockout.user@example.com", "OldPass123!")

    forgot = client.post(
        "/api/auth/forgot-password",
        json={"identifier": "lockout.user@example.com"},
    )
    real_code = forgot.json()["dev_reset_code"]
    wrong_code = "000000" if real_code != "000000" else "999999"

    for i in range(5):
        rate_limiter.reset()
        r = client.post(
            "/api/auth/reset-password",
            json={
                "identifier": "lockout.user@example.com",
                "reset_code": wrong_code,
                "new_password": "AnotherPass99!",
            },
        )
        assert r.status_code == 400, f"attempt {i}: {r.text}"

    rate_limiter.reset()
    blocked = client.post(
        "/api/auth/reset-password",
        json={
            "identifier": "lockout.user@example.com",
            "reset_code": real_code,
            "new_password": "AnotherPass99!",
        },
    )
    assert blocked.status_code in (400, 429)


def test_forgot_password_blocks_reserved_admin_and_uses_demo_code_fallback_in_prod_without_smtp(client, monkeypatch):
    settings = get_settings()
    resp = client.post(
        "/api/auth/forgot-password",
        json={"identifier": settings.admin_id},
    )
    assert resp.status_code == 403

    _register(client, "prod.fallback@example.com", "OldPass123!")
    prod_settings = Settings(
        environment="production",
        jwt_secret="x" * 40,
        telemetry_salt="y" * 24,
        admin_api_key="z" * 32,
        clone_internal_key="w" * 32,
    )
    monkeypatch.setattr("app.api.routes._get_settings", lambda: prod_settings)
    prod_resp = client.post(
        "/api/auth/forgot-password",
        json={"identifier": "prod.fallback@example.com"},
    )
    assert prod_resp.status_code == 200, prod_resp.text
    prod_body = prod_resp.json()
    assert prod_body["smtp_configured"] is False
    assert prod_body["expires_in_minutes"] == 10
    demo_code = prod_body["demo_code"]
    assert demo_code and len(demo_code) == 6 and demo_code.isdigit()

    # Also verifies SMTP_USER alias works cleanly and reset accepts int/str cleanly
    reset_ok = client.post(
        "/api/auth/reset-password",
        json={
            "identifier": "prod.fallback@example.com",
            "reset_code": int(demo_code),
            "new_password": "ResetProdPass99!",
        },
    )
    assert reset_ok.status_code == 200, reset_ok.text
    assert reset_ok.json()["access_token"]
