"""End-to-end FastAPI integration tests covering all required endpoints and privacy guarantees."""

import io
from PIL import Image


def _make_png_bytes() -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (64, 64), color=(220, 40, 40))
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_health_and_demo_auth_and_consent(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    demo = client.post("/api/auth/demo")
    assert demo.status_code == 200
    token = demo.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["is_demo"] is True

    consent = client.post(
        "/api/me/consent",
        headers=headers,
        json={"consent_accepted": True, "store_raw_opt_in": False, "preferred_language": "hi"},
    )
    assert consent.status_code == 200
    assert consent.json()["preferred_language"] == "hi"


def test_register_scan_family_trends_history_and_delete_my_data(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "identifier": "+971501112233",
            "password": "StrongPassword123!",
            "display_name": "Kiran",
            "preferred_language": "en",
            "consent_accepted": True,
            "store_raw_opt_in": False,
        },
    )
    assert reg.status_code == 200
    token = reg.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Scan scam text
    scam_res = client.post(
        "/api/scan/text",
        headers=headers,
        json={
            "text": "Salik toll unpaid! Pay at https://salik-uae-pay.xyz/fine within 24 hours",
            "language": "en",
            "source": "sms",
        },
    )
    assert scam_res.status_code == 200
    assert scam_res.json()["verdict"] == "scam"

    # 2. Scan genuine OTP -> must be safe
    otp_res = client.post(
        "/api/scan/text",
        headers=headers,
        json={"text": "Your ADCB OTP is 123456. Do not share it with anyone.", "language": "en"},
    )
    assert otp_res.status_code == 200
    assert otp_res.json()["verdict"] == "safe"

    # 3. Scan link
    link_res = client.post(
        "/api/scan/link",
        headers=headers,
        json={"url": "https://emiratesnbd-verify.top/kyc", "language": "en"},
    )
    assert link_res.status_code == 200
    assert link_res.json()["verdict"] == "scam"

    # 4. Scan screenshot image (multipart)
    img_res = client.post(
        "/api/scan/image",
        headers=headers,
        files={"file": ("shot.png", _make_png_bytes(), "image/png")},
        data={"language": "en", "caption_text": "Download prize.apk to claim 10000 AED"},
    )
    assert img_res.status_code == 200
    assert img_res.json()["verdict"] == "scam"

    # 5. DeviceGuard assess
    dev_res = client.post(
        "/api/device/assess",
        headers=headers,
        json={"language": "en", "installed_app": True, "remote_access_requested": True},
    )
    assert dev_res.status_code == 200
    assert dev_res.json()["risk_level"] == "high"

    # 6. Family invite + alert + push subscribe
    inv = client.post(
        "/api/family/invite",
        headers=headers,
        json={"member_name": "Dad", "contact_value": "+971509998877", "relationship_label": "Father"},
    )
    assert inv.status_code == 200

    sub = client.post(
        "/api/push/subscribe",
        headers=headers,
        json={"endpoint": "https://fcm.googleapis.com/fcm/send/example-sub-123"},
    )
    assert sub.status_code == 200

    alert = client.post(
        "/api/family/alert",
        headers=headers,
        json={"scam_type": "toll_utility_scam", "verdict": "scam", "risk_score": 90, "language": "en"},
    )
    assert alert.status_code == 200
    assert alert.json()["push_sent_count"] == 1
    assert "wa.me" in alert.json()["whatsapp_url"]

    # 7. Weekly trends
    trends = client.get("/api/trends/weekly")
    assert trends.status_code == 200
    assert trends.json()["total_reports"] >= 2

    # 8. History respects privacy default (raw_snippet is None!)
    hist = client.get("/api/history", headers=headers)
    assert hist.status_code == 200
    assert len(hist.json()) == 5
    assert all(item["raw_snippet"] is None for item in hist.json())

    # 9. Delete my data wipes everything cleanly
    deleted = client.delete("/api/me/data", headers=headers)
    assert deleted.status_code == 200
    assert deleted.json()["deleted_scans"] == 5
    assert deleted.json()["deleted_family_members"] == 1
    assert deleted.json()["deleted_alerts"] == 1
    assert deleted.json()["deleted_push_subscriptions"] == 1

    assert client.get("/api/history", headers=headers).json() == []


def test_database_url_normalization_for_neon_and_render():
    from app.database import normalize_database_url

    assert normalize_database_url("postgres://user:pass@ep-1.neon.tech/neondb?sslmode=require").startswith(
        ("postgresql+psycopg://", "postgresql+psycopg2://")
    )
    assert normalize_database_url("Postgresql://user:pass@ep-1.neon.tech/neondb").startswith(
        ("postgresql+psycopg://", "postgresql+psycopg2://")
    )
    assert normalize_database_url("postgresql://user:pass@localhost/db").startswith(
        ("postgresql+psycopg://", "postgresql+psycopg2://")
    )
    assert normalize_database_url("sqlite:///./nexus.db") == "sqlite:///./nexus.db"


def test_judge_demo_login_auto_provisions_in_production(client, monkeypatch):
    from app.config import Settings

    prod_settings = Settings(
        environment="production",
        jwt_secret="x" * 40,
        telemetry_salt="y" * 24,
        admin_api_key="z" * 32,
        clone_internal_key="w" * 32,
        allow_demo_login=False,
    )
    monkeypatch.setattr("app.api.routes.get_settings", lambda: prod_settings)

    res = client.post("/api/auth/demo-login")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["access_token"]
    assert body["user"]["identifier"] == "demo@nexusshield.ai"
    assert body["user"]["display_name"] == "Judge Demo"
    assert body["user"]["consent_accepted"] is True
    assert body["user"]["is_demo"] is True

    # Token immediately grants access to authenticated routes & idempotently reuses user
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.status_code == 200
    assert me.json()["identifier"] == "demo@nexusshield.ai"

    res2 = client.post("/api/auth/demo-login")
    assert res2.status_code == 200
    assert res2.json()["user"]["id"] == body["user"]["id"]
