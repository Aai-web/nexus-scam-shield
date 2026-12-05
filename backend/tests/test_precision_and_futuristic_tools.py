"""Tests for Two-Stage Context Gate, Parallel Async Orchestration, TTL Caching, and 3 Futuristic Agent Tools."""

import asyncio

from app.agents.agent_tools import acoustic_deepfake_detector, zero_click_link_detonator
from app.agents.link_guard import LinkGuardAgent
from app.agents.risk_engine import UnifiedRiskEngine


def test_two_stage_context_gate_eliminates_false_positives():
    engine = UnifiedRiskEngine()
    benign_samples = [
        "Emirates NBD: AED 450.00 spent at Carrefour Dubai on card ending 4412. Available balance: AED 14,200.00. If unauthorized call 600540000.",
        "ADCB: Your salary of AED 18,500.00 has been credited to your account ending 8821. Monthly e-statement is ready.",
        "Google Security Alert: New sign-in detected. Review activity on https://myaccount.google.com",
        "Hey bro, I transferred AED 85 for dinner tonight, see you at 8pm!",
    ]
    for sample in benign_samples:
        res = engine.scan_text(raw_text=sample, language="en", allow_network=False)
        assert res.verdict == "safe", f"False positive on benign sample: {sample}"
        assert 5 <= res.risk_score <= 15, f"Expected 5-15 calibrated safe risk, got {res.risk_score} for: {sample}"
        assert res.signal_breakdown is not None
        assert res.two_stage_context_gate in {"benign_informational_safe", "benign_casual", "genuine_otp_safe"}


def test_three_futuristic_tools_and_trace_stages():
    engine = UnifiedRiskEngine()
    phishing = (
        "Emirates NBD Urgent Alert: Your card is suspended! Verify UAE Pass & share OTP within 2 hours "
        "at https://enbd-uae-verify.xyz/kyc or transfer AED 500 to IBAN AE070331234567890123456."
    )
    res = engine.scan_text(raw_text=phishing, language="en", allow_network=False)
    assert res.verdict == "scam"
    assert res.risk_score >= 70
    assert res.two_stage_context_gate == "actionable_threat_detected"
    assert res.signal_breakdown is not None
    assert res.signal_breakdown.heuristic_score >= 60

    # Tool B: Zero-Click Sandbox Link Detonator
    assert len(res.sandbox_detonations) >= 1
    sb = res.sandbox_detonations[0]
    assert sb.sandbox_verdict == "MALICIOUS_BLOCKED"
    assert len(sb.hidden_forms_detected) >= 1

    # Tool C: Threat DNA & Scam Network Mapper
    assert res.threat_dna is not None
    assert res.threat_dna.threat_dna_id.startswith("DNA-UAE-")
    assert res.threat_dna.campaign_cluster == "CLU-MENA-BANK-SMISH-26"
    assert any(n["node_type"] == "Mule IBAN" for n in res.threat_dna.linked_nodes)
    assert res.autonomous_actions is not None
    assert res.threat_dna.threat_dna_id in res.autonomous_actions.cybercrime_takedown_report["summary_en"]

    # Check 4-stage trace progression
    stages = {s.stage_label for s in res.execution_trace}
    assert {"Plan", "Parallel Tools", "Verdict", "Autonomous Action"}.issubset(stages)


def test_tool_a_acoustic_deepfake_detector():
    fake_wav = b"RIFF" + b"\x00" * 1024
    rep = acoustic_deepfake_detector(
        transcript_text="AI Voice Clone Alert: Stay on the line! Do not hang up, read me your OTP now.",
        audio_bytes=fake_wav,
        filename="elevenlabs_clone.wav",
    )
    assert rep["synthetic_voice_probability"] >= 70
    assert rep["deepfake_risk_level"] == "high"
    assert len(rep["acoustic_markers"]) >= 1

    # Tool B official URL clean check
    clean_links = LinkGuardAgent().analyze("Check balance on https://salik.ae", allow_network=False)
    sb_clean = zero_click_link_detonator(clean_links, allow_network=False)
    assert sb_clean[0]["sandbox_verdict"] == "CLEAN_VERIFIED"
    assert sb_clean[0]["sandbox_risk_score"] == 0


def test_async_parallel_scan_and_ttl_cache():
    async def _run():
        engine = UnifiedRiskEngine()
        payload = "VIP Crypto Arbitrage: Guaranteed profit 100% profit! Send USDT to TJ9v8xK2pLmN4qRsT7uVwXyZ123456789a via https://dubai-vip-fx.top/claim"
        first = await engine.scan_text_async(raw_text=payload, language="en", allow_network=False)
        second = await engine.scan_text_async(raw_text=payload, language="en", allow_network=False)
        assert first.verdict == "scam"
        assert second.cache_hit is True
        assert second.risk_score == first.risk_score
        assert second.threat_dna is not None

    asyncio.run(_run())
