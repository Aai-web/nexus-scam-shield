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


def test_email_service_reads_smtp_user_env_and_falls_back_from_465_to_587(monkeypatch):
    import smtplib
    from app.services.email_service import is_smtp_configured, send_password_reset_email

    monkeypatch.delenv("BREVO_API_KEY", raising=False)
    monkeypatch.setenv("SMTP_USER", "nexus.alerts@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "abcd efgh ijkl mnop")
    cfg = Settings()
    assert is_smtp_configured(cfg) is True

    calls = []

    class FailSSL:
        def __init__(self, host, port, timeout=None):
            calls.append(("SMTP_SSL", host, port, timeout))
            raise OSError("Port 465 blocked")

    class FakeStartTLS:
        def __init__(self, host, port, timeout=None):
            self.host = host
            self.port = port
            calls.append(("SMTP", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def ehlo(self):
            calls.append(("ehlo",))

        def starttls(self):
            calls.append(("starttls",))

        def login(self, user, secret):
            assert user == "nexus.alerts@gmail.com"
            assert secret == "abcdefghijklmnop"
            calls.append(("login",))

        def send_message(self, msg):
            plain_part = msg.get_body(preferencelist=("plain",)).get_content()
            html_part = msg.get_body(preferencelist=("html",)).get_content()
            assert "123456" in plain_part and "10 minutes" in plain_part
            assert "123456" in html_part and "10 minutes" in html_part
            calls.append(("send_message", msg["To"]))

    monkeypatch.setattr(smtplib, "SMTP_SSL", FailSSL)
    monkeypatch.setattr(smtplib, "SMTP", FakeStartTLS)

    send_password_reset_email(
        recipient_email="user@gmail.com",
        code="123456",
        display_name="Asha",
        settings=cfg,
        expires_minutes=10,
    )
    assert ("SMTP_SSL", "smtp.gmail.com", 465, 15) in calls
    assert ("SMTP", "smtp.gmail.com", 587, 15) in calls
    assert ("starttls",) in calls
    assert ("send_message", "user@gmail.com") in calls


def test_email_service_sends_via_brevo_https_api_when_configured(client, monkeypatch):
    import httpx
    import smtplib
    from app.services.email_service import BREVO_SMTP_EMAIL_URL, is_smtp_configured

    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-test-secret-key")
    monkeypatch.setenv("SMTP_USER", "ajinkyahiray12@gmail.com")
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)

    cfg = Settings()
    assert is_smtp_configured(cfg) is True

    # Ensure raw smtplib is never touched when BREVO_API_KEY is active
    def fail_smtp(*_a, **_kw):
        raise AssertionError("Raw SMTP should not be called when BREVO_API_KEY is configured")

    monkeypatch.setattr(smtplib, "SMTP_SSL", fail_smtp)
    monkeypatch.setattr(smtplib, "SMTP", fail_smtp)

    captured = []

    class FakeResp:
        status_code = 201
        text = '{"messageId":"<brevo-msg-123>"}'

    class FakeHttpxClient:
        def __init__(self, timeout=None):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, url, headers=None, json=None):
            captured.append({"url": url, "headers": headers, "json": json, "timeout": self.timeout})
            return FakeResp()

    monkeypatch.setattr(httpx, "Client", FakeHttpxClient)

    _register(client, "brevo.tester@gmail.com", "OldPass123!")
    resp = client.post(
        "/api/auth/forgot-password",
        json={"identifier": "brevo.tester@gmail.com"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["smtp_configured"] is True
    assert body["demo_code"] is None
    assert body["dev_reset_code"] is None

    assert len(captured) == 1
    req = captured[0]
    assert req["url"] == BREVO_SMTP_EMAIL_URL
    assert req["headers"]["api-key"] == "xkeysib-test-secret-key"
    assert req["headers"]["content-type"] == "application/json"
    assert req["headers"]["accept"] == "application/json"
    assert req["json"]["sender"] == {"name": "Nexus Scam Shield", "email": "ajinkyahiray12@gmail.com"}
    assert req["json"]["to"] == [{"email": "brevo.tester@gmail.com"}]
    assert req["json"]["subject"] == "Nexus Scam Shield - Password Reset Code"
    assert "10 minutes" in req["json"]["htmlContent"]
