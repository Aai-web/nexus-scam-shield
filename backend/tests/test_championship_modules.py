"""Tests for the 5 Championship autonomous agentic modules (Honeypot, Pre-Transaction Guardian, Multimodal, Registrar Takedown)."""

import io
from PIL import Image, ImageDraw
from app.agents.risk_engine import UnifiedRiskEngine


def _make_receipt_jpeg() -> bytes:
    img = Image.new("RGB", (600, 400), color=(248, 248, 248))
    draw = ImageDraw.Draw(img)
    draw.rectangle([40, 40, 560, 360], outline=(30, 60, 120), width=4)
    draw.text((80, 90), "EMIRATES NBD WIRE TRANSFER AED 18000", fill=(20, 20, 20))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92, exif=b"Exif\x00\x00Software: Adobe Photoshop\x00")
    return buf.getvalue()


def test_registrar_takedown_generated_with_domain_iocs():
    engine = UnifiedRiskEngine()
    res = engine.scan_text(
        raw_text="Emirates NBD Urgent: Verify UAE Pass at https://enbd-uae-verify.xyz/kyc within 2 hours.",
        allow_network=False,
    )
    assert res.autonomous_actions is not None
    assert res.autonomous_actions.cybercrime_takedown_report is not None
    assert res.autonomous_actions.bank_freeze_advisory is not None
    assert res.autonomous_actions.registrar_takedown is not None
    assert res.autonomous_actions.registrar_takedown["target_domain"] == "enbd-uae-verify.xyz"
    assert "URGENT PHISHING" in res.autonomous_actions.registrar_takedown["notice_en"]


def test_honeypot_prepay_and_multimodal_endpoints(client):
    demo = client.post("/api/auth/demo", json={})
    assert demo.status_code == 200
    headers = {"Authorization": f"Bearer {demo.json()['access_token']}"}

    # Feature 1: Counter-Scam Honeypot Engage
    hp = client.post(
        "/api/agents/honeypot-engage",
        headers=headers,
        json={
            "initial_scam_text": "Salik Fine Alert: Pay AED 250 within 12h at https://salik-uae-pay.xyz",
            "decoy_persona": "Busy Dubai Resident",
            "scam_type": "toll_utility_scam",
            "impersonated_brand": "Salik",
            "simulate_scammer_probe": True,
        },
    )
    assert hp.status_code == 200
    hp_data = hp.json()
    assert hp_data["decoy_reply_en"]
    assert hp_data["decoy_reply_ar"]
    assert len(hp_data["extracted_intel"]["ibans"]) >= 1
    assert len(hp_data["execution_trace"]) == 4

    # Feature 2: Pre-Transaction Guardian (RED Crypto Trap & GREEN Official Control)
    pre_red = client.post(
        "/api/agents/pre-transaction-check",
        headers=headers,
        json={
            "payment_target": "TJ9v8xK2pLmN4qRsT7uVwXyZ123456789a",
            "amount_aed": 4500,
            "payment_rail": "Crypto / USDT Wallet",
            "merchant_label": "Salik Fine Portal",
            "conversation_context": "Salik Final Warning: Pay AED 4,500 fine to USDT wallet within 2 hours!",
        },
    )
    assert pre_red.status_code == 200
    assert pre_red.json()["gate_color"] == "RED"
    assert pre_red.json()["cool_off_seconds"] >= 15

    pre_green = client.post(
        "/api/agents/pre-transaction-check",
        headers=headers,
        json={
            "payment_target": "https://salik.ae",
            "amount_aed": 120,
            "payment_rail": "Payment Link / QR",
            "merchant_label": "Salik Official",
            "conversation_context": "Monthly Salik auto-topup balance AED 120.",
        },
    )
    assert pre_green.status_code == 200
    assert pre_green.json()["gate_color"] == "GREEN"
    assert pre_green.json()["cool_off_seconds"] == 0

    # Feature 4: Multimodal Receipt & Voice-Note Forensics
    mm = client.post(
        "/api/agents/multimodal-analyze",
        headers=headers,
        files={"file": ("receipt.jpg", _make_receipt_jpeg(), "image/jpeg")},
        data={
            "transcript_text": "Fake Wire Receipt #9921: AED 18,000 pending clearance fee. Stay on the line and read your OTP.",
            "sender_header": "enbd-wire-alerts@gmail.com",
        },
    )
    assert mm.status_code == 200
    mm_data = mm.json()
    assert mm_data["verdict"] == "scam"
    assert mm_data["risk_score"] >= 75
    assert len(mm_data["execution_trace"]) >= 3
