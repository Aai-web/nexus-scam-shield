"""Tests for 4-Layer Universal Message Context & Intent Engine + SME Radar, Sealed Dossier & Resilience Profiler."""

import hashlib
import json

from fastapi.testclient import TestClient

from app.agents.brand_radar import compute_resilience_profile, run_sme_brand_radar, seal_forensic_dossier
from app.agents.link_guard import LinkGuardAgent, extract_urls, normalize_obfuscated_text
from app.agents.risk_engine import UnifiedRiskEngine
from app.main import app


def test_layer1_normalization_and_unicode_homoglyphs():
    obfuscated = "Urgent\u200b: visit h t t p s ://enbd[.]verify-kyc[.]xyz/login to avoid freeze."
    norm = normalize_obfuscated_text(obfuscated)
    assert "https://enbd.verify-kyc.xyz/login" in norm
    urls = extract_urls(obfuscated)
    assert urls == ["https://enbd.verify-kyc.xyz/login"]

    # Decimal amounts must stay untouched
    assert extract_urls("Paid INR 450.50 and AED 45.50 at Carrefour via https://salik.ae/ok") == [
        "https://salik.ae/ok"
    ]

    # Cyrillic 'а' homoglyph in apple.com must never match official Apple allowlist
    lg = LinkGuardAgent()
    rep = lg.analyze("Sign in to https://\u0430pple.com/secure-login", allow_network=False)
    assert rep.findings
    assert rep.findings[0].is_homograph_or_typosquat is True
    assert rep.findings[0].risk_score >= 80
    assert rep.findings[0].impersonated_brand == "Apple"


def test_layer2_and_layer3_speech_acts_and_cross_check():
    engine = UnifiedRiskEngine()

    # 1. Benign casual conversation (5-10%)
    casual = engine.scan_text("Hey, are we still meeting at 6pm near Downtown?", language="en", allow_network=False)
    assert casual.verdict == "safe"
    assert 2 <= casual.risk_score <= 15
    assert casual.speech_act == "BENIGN_CONVERSATION"
    assert casual.why_decided and casual.why_decided.get("en") and casual.why_decided.get("ar")

    # 2. Informational bank alert (5-15% SAFE)
    bank_alert = engine.scan_text(
        "HDFC Bank Alert: A/c XX4821 debited with INR 1,250.00 at Amazon. Avl Bal: INR 42,810.00.",
        language="en",
        allow_network=False,
    )
    assert bank_alert.verdict == "safe"
    assert 5 <= bank_alert.risk_score <= 15
    assert bank_alert.speech_act == "INFORMATIONAL_TRANSACTION_ALERT"

    # 3. Genuine OTP (5-15% SAFE)
    otp = engine.scan_text(
        "Your Emirates NBD OTP is 492817 for purchase of AED 120. Never share this code with anyone.",
        language="en",
        allow_network=False,
    )
    assert otp.verdict == "safe"
    assert 5 <= otp.risk_score <= 15
    assert otp.speech_act == "INFORMATIONAL_TRANSACTION_ALERT"

    # 4. Legitimate promotional marketing (10-22% SAFE)
    promo = engine.scan_text(
        "Amazon UAE Weekend Sale: Enjoy 25% off electronics limited-time offer at https://www.amazon.ae/deals",
        language="en",
        allow_network=False,
    )
    assert promo.verdict == "safe"
    assert 10 <= promo.risk_score <= 22
    assert promo.speech_act == "PROMOTIONAL_MARKETING"
    assert promo.entity_cross_check is not None
    assert promo.entity_cross_check.get("status") == "OFFICIAL_DOMAIN_MATCH"

    # 5. Subtle social engineering & brand-domain mismatch (SCAM >= 65)
    subtle_scam = engine.scan_text(
        "HDFC Bank notice: Please complete your PAN KYC update at https://hdfc-kyc-support.xyz/verify to keep banking active.",
        language="en",
        allow_network=False,
    )
    assert subtle_scam.verdict == "scam"
    assert subtle_scam.risk_score >= 65
    assert subtle_scam.entity_cross_check is not None
    assert subtle_scam.entity_cross_check.get("impersonation_mismatch") is True
    assert "HDFC" in (subtle_scam.why_decided or {}).get("en", "")


def test_sme_brand_radar_sealed_dossier_and_resilience_profiler():
    radar = run_sme_brand_radar(
        official_domain="almasood-logistics.ae",
        phone_handle="+971 4 800 5540",
        brand_name="Al Masood Logistics",
    )
    assert radar["exposure_score"] >= 70
    assert any("almasood-logistics-support.ae" == p["domain"] for p in radar["permutations"])
    assert "TDRA" in radar["takedown_notice"]

    dossier = seal_forensic_dossier(
        analyzed_content="Salik Urgent: Pay AED 25 fine at https://salik-pay-fine.xyz",
        verdict="scam",
        risk_score=91,
        scam_type="toll_utility_scam",
        impersonated_brand="Salik",
        speech_act="IMPERSONATION_COERCION",
        threat_dna_id="DNA-UAE-AB12CD34",
        sandbox_summary="MALICIOUS_BLOCKED (salik-pay-fine.xyz)",
        trace_summary=["[Plan] Identified link & brand impersonation cues"],
        extracted_entities={"domains": ["salik-pay-fine.xyz"]},
    )
    assert len(dossier["sha256_hash"]) == 64
    assert dossier["sealed_utc"].endswith("Z")
    assert dossier["packet_id"].startswith("PKT-UAE-")

    # Independent verification of canonical SHA-256 computation
    canonical = {
        "schema": "nexus-forensic-dossier-v1",
        "sealed_utc": dossier["sealed_utc"],
        "verdict": "scam",
        "risk_score": 91,
        "scam_type": "toll_utility_scam",
        "impersonated_brand": "Salik",
        "speech_act": "IMPERSONATION_COERCION",
        "threat_dna_id": "DNA-UAE-AB12CD34",
        "sandbox_summary": "MALICIOUS_BLOCKED (salik-pay-fine.xyz)",
        "extracted_entities": {"domains": ["salik-pay-fine.xyz"]},
        "trace_summary": ["[Plan] Identified link & brand impersonation cues"],
        "analyzed_content": "Salik Urgent: Pay AED 25 fine at https://salik-pay-fine.xyz",
    }
    expected = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    assert dossier["sha256_hash"] == expected

    # Resilience Profiler
    class _Row:
        def __init__(self, verdict: str, scam_type: str):
            self.verdict = verdict
            self.scam_type = scam_type

    prof = compute_resilience_profile(
        [_Row("scam", "bank_impersonation"), _Row("scam", "advance_fee_scam"), _Row("safe", "none")]
    )
    assert 35 <= prof["overall_score"] <= 96
    assert prof["total_scans_analyzed"] == 3
    assert prof["threats_intercepted"] == 2
    assert len(prof["categories"]) == 3


def test_part2_http_endpoints():
    with TestClient(app) as client:
        r1 = client.post(
            "/api/agents/brand-radar",
            json={"official_domain": "desertpay.ae", "phone_handle": "+971 50 111 2233", "brand_name": "DesertPay"},
        )
        assert r1.status_code == 200
        assert r1.json()["brand_name"] == "DesertPay"

        r2 = client.post(
            "/api/agents/seal-dossier",
            json={
                "analyzed_content": "Verify OTP at https://enbd-help.xyz",
                "verdict": "scam",
                "risk_score": 88,
                "scam_type": "bank_impersonation",
                "impersonated_brand": "Emirates NBD",
                "speech_act": "CREDENTIAL_HARVESTING",
            },
        )
        assert r2.status_code == 200
        assert len(r2.json()["sha256_hash"]) == 64

        r3 = client.get("/api/agents/resilience-profile")
        assert r3.status_code == 200
        assert 0 <= r3.json()["overall_score"] <= 100
