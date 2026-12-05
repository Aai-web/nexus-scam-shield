"""Unit tests for DeviceGuardAgent (APK/remote-access/phishing URLs, browser posture, and symptoms)."""

from app.agents.device_guard import DeviceGuardAgent
from app.schemas import DeviceAssessRequest


def test_detects_remote_access_and_apk_patterns():
    agent = DeviceGuardAgent()
    finding = agent.analyze_text(
        "Install police_update.apk from unknown sources and share your AnyDesk code to verify.",
        language="en",
    )
    assert "apk_install" in finding.detected_patterns
    assert "remote_access" in finding.detected_patterns
    assert "permission_abuse" in finding.detected_patterns
    assert finding.risk_level == "high"
    assert "cannot scan" in finding.browser_limitation_note.lower()


def test_questionnaire_high_medium_low_levels():
    agent = DeviceGuardAgent()

    low_f, _ = agent.assess_questionnaire(DeviceAssessRequest(language="en"))
    assert low_f.risk_level == "low"
    assert low_f.risk_score == 0

    med_f, _ = agent.assess_questionnaire(DeviceAssessRequest(language="en", clicked_link=True))
    assert med_f.risk_level == "medium"
    assert med_f.risk_score >= 20

    high_f, _ = agent.assess_questionnaire(
        DeviceAssessRequest(
            language="hi",
            installed_app=True,
            remote_access_requested=True,
        )
    )
    assert high_f.risk_level == "high"
    assert high_f.risk_score >= 55
    assert any("Airplane Mode" in s for s in high_f.recovery_steps)


def test_assess_scores_phishing_urls_and_browser_posture():
    agent = DeviceGuardAgent()

    # Typosquat URL pasted in message_text should trigger LinkGuard + high score
    url_f, _ = agent.assess_questionnaire(
        DeviceAssessRequest(language="en", message_text="Pay toll at https://salik-uae-pay.xyz/login")
    )
    assert url_f.risk_level == "high"
    assert url_f.risk_score >= 70
    assert "suspicious_or_malicious_link" in url_f.detected_patterns

    # Insecure HTTP browser context + denied notifications raises posture risk score
    http_f, _ = agent.assess_questionnaire(
        DeviceAssessRequest(
            language="en",
            browser_secure_context=False,
            service_worker_active=False,
            notifications_denied=True,
        )
    )
    assert http_f.risk_level == "medium"
    assert http_f.risk_score >= 30
    assert "insecure_http_context" in http_f.detected_patterns

    # Surface shield threat score blends into overall device risk
    surf_f, _ = agent.assess_questionnaire(DeviceAssessRequest(language="en", surface_risk_score=75))
    assert surf_f.risk_level == "high"
    assert surf_f.risk_score >= 75
