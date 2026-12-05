"""Tests for autonomous agentic reasoning loop, modular tools, autonomous actions, and B2B/Impact APIs."""

from app.agents.agent_tools import extract_entities, social_engineering_profiler
from app.agents.link_guard import LinkGuardAgent
from app.agents.risk_engine import UnifiedRiskEngine


def test_extract_entities_and_social_engineering_profiler():
    sample = (
        "Emirates NBD Urgent: Verify UAE Pass within 2 hours at https://enbd-verify.xyz/kyc "
        "or call +971509988776. Transfer AED 4,500 fee to IBAN AE070331234567890123456 or TRON TJ9v8xK2pLmN4qRsT7uVwXyZ123456789a."
    )
    ent = extract_entities(sample)
    assert "enbd-verify.xyz" in ent["domains"]
    assert any("+971509988776" in p for p in ent["phone_numbers"])
    assert "AE070331234567890123456" in ent["ibans"]
    assert any(w.startswith("TJ9v") for w in ent["crypto_wallets"])
    assert "Emirates NBD" in ent["brands"]
    assert "UAE Pass" in ent["brands"]

    link_report = LinkGuardAgent().analyze(sample, allow_network=False)
    prof = social_engineering_profiler(sample, link_report=link_report, device_patterns=[], brand="Emirates NBD")
    assert prof["overall_manipulation_index"] >= 75
    assert prof["scores"]["urgency_fear"] >= 80
    assert prof["scores"]["authority_spoofing"] >= 80


def test_autonomous_agentic_loop_produces_trace_and_actions():
    engine = UnifiedRiskEngine()
    res = engine.scan_text(
        raw_text="Salik Alert: Unpaid toll AED 250! Share your OTP and verify at https://salik-uae-pay.xyz/fine within 24 hours.",
        language="en",
        allow_network=False,
    )
    assert res.verdict == "scam"
    assert res.risk_score >= 60
    phases = [step.phase for step in res.execution_trace]
    assert "Analyze Intent" in phases
    assert "Formulate Plan" in phases
    assert "Execute Tool" in phases
    assert "Synthesize Risk" in phases
    assert "Autonomous Action" in phases
    assert res.bilingual_summary is not None
    assert res.bilingual_summary.get("en")
    assert res.bilingual_summary.get("ar")
    assert res.autonomous_actions is not None
    assert res.autonomous_actions.cybercrime_takedown_report is not None
    assert "NSS-DXB-" in res.autonomous_actions.cybercrime_takedown_report["case_ref"]
    assert res.autonomous_actions.bank_freeze_advisory is not None


def test_impact_metrics_and_b2b_inspect_endpoints(client):
    impact_resp = client.get("/api/impact/metrics")
    assert impact_resp.status_code == 200
    imp = impact_resp.json()
    assert "loss_prevented_aed" in imp
    assert "loss_prevented_usd" in imp
    assert len(imp["enterprise_tiers"]) == 3

    demo = client.post("/api/auth/demo", json={})
    assert demo.status_code == 200
    headers = {"Authorization": f"Bearer {demo.json()['access_token']}"}

    block_resp = client.post(
        "/api/b2b/inspect",
        headers=headers,
        json={
            "channel": "bank_transfer",
            "transaction_amount_aed": 12000,
            "counterparty_domain": "enbd-kyc-update.xyz",
            "message_payload": "Emirates NBD Urgent: Share OTP within 2 hours at https://enbd-kyc-update.xyz/verify",
            "customer_tier": "elderly_protected",
            "language": "en",
        },
    )
    assert block_resp.status_code == 200
    b_data = block_resp.json()
    assert b_data["decision"] == "BLOCK_TRANSACTION"
    assert b_data["loss_prevented_aed"] == 12000.0
    assert len(b_data["execution_trace"]) >= 4

    allow_resp = client.post(
        "/api/b2b/inspect",
        headers=headers,
        json={
            "channel": "sms_gateway",
            "transaction_amount_aed": 500,
            "counterparty_domain": "",
            "message_payload": "Emirates NBD: Your OTP is 482910 for login. Do not share this code with anyone.",
            "customer_tier": "retail",
            "language": "en",
        },
    )
    assert allow_resp.status_code == 200
    assert allow_resp.json()["decision"] == "ALLOW"
