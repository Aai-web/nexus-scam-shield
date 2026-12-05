"""Unit tests for ScamGuardAgent (UAE scams, multilingual rules, OTP safeguard, LLM blend)."""

from app.agents.link_guard import LinkGuardReport
from app.agents.scam_guard import ScamGuardAgent
from app.llm.base import LLMAnalysisResult


def test_genuine_otp_messages_are_safe():
    agent = ScamGuardAgent()
    samples = [
        "Emirates NBD: Your OTP is 482910 for login. Do not share this code with anyone.",
        "ADCB: 839201 is your one-time password. Valid for 5 minutes. Never share your OTP.",
        "आपका ओटीपी 554120 है। कृपया इसे किसी के साथ साझा न करें।",
        "رمز التحقق الخاص بك هو 771920. لا تشاركه مع أي شخص.",
    ]
    for msg in samples:
        report = agent.analyze(msg, language="en", link_report=LinkGuardReport(), device_patterns=[])
        assert report.verdict == "safe", f"False positive on genuine OTP: {msg}"
        assert report.genuine_otp_protected is True
        assert report.risk_score <= 10


def test_uae_impersonation_and_otp_harvest_detected():
    agent = ScamGuardAgent()
    msg = (
        "URGENT: Your Emirates ID is suspended by ICP. Pay fine within 24 hours "
        "and share your OTP at http://icp-emiratesid-renew.xyz/verify"
    )
    link_rep = LinkGuardReport(max_risk=80, impersonated_brand="ICP / Emirates ID", fired=True)
    report = agent.analyze(msg, language="en", link_report=link_rep, device_patterns=[])
    assert report.verdict == "scam"
    assert report.risk_score >= 60
    assert report.impersonated_brand == "ICP / Emirates ID"


def test_hindi_and_marathi_localization_returned():
    agent = ScamGuardAgent()
    msg = "बधाई हो! आपने लॉटरी में 500,000 AED जीते हैं, तुरंत पैसे भेजें।"
    hi_rep = agent.analyze(msg, language="hi", link_report=LinkGuardReport(), device_patterns=[])
    mr_rep = agent.analyze(msg, language="mr", link_report=LinkGuardReport(), device_patterns=[])
    assert hi_rep.verdict == "scam"
    assert mr_rep.verdict == "scam"
    assert any("इनाम" in r or "पैसे" in r for r in hi_rep.reasons)
    assert any("बक्षीस" in r or "पैसे" in r for r in mr_rep.reasons)


def test_llm_cannot_override_genuine_otp_to_scam(monkeypatch):
    agent = ScamGuardAgent()
    fake_llm = LLMAnalysisResult(
        verdict="scam",
        risk=95,
        scam_type="phishing",
        reasons=["Contains digits"],
        advice=["Block"],
        language_detected="en",
    )
    monkeypatch.setattr(agent, "_call_llm_if_enabled", lambda text, language: (fake_llm, "gemini_live"))
    report = agent.analyze(
        "Your FAB OTP is 992104. Do not share it with anyone.",
        language="en",
        link_report=LinkGuardReport(),
        device_patterns=[],
    )
    assert report.verdict == "safe"
    assert report.risk_score <= 10
