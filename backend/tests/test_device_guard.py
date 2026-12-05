"""Unit & API tests for DeviceGuardAgent (APK manifest inspection, permissions, remote-access/phishing URLs, posture)."""

import io
import zipfile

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


def _make_fake_apk(manifest_bytes: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
    return buf.getvalue()


def test_apk_manifest_and_permissions_scoring():
    agent = DeviceGuardAgent()
    manifest_xml = (
        '<manifest package="com.fake.uaepass">'
        '<uses-permission android:name="android.permission.BIND_ACCESSIBILITY_SERVICE"/>'
        '<uses-permission android:name="android.permission.READ_SMS"/>'
        '<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>'
        "</manifest>"
    ).encode("utf-8")

    res = agent.scan_apk_and_permissions(
        apk_bytes=_make_fake_apk(manifest_xml),
        apk_filename="UAEPass_Verify.apk",
        app_name="UAEPass Verify",
    )
    assert res.apk_inspected is True
    assert res.manifest_found is True
    assert res.risk_level == "CRITICAL"
    assert res.risk_score >= 85
    assert "BIND_ACCESSIBILITY_SERVICE" in res.detected_permissions
    assert "READ_SMS" in res.detected_permissions
    assert "SYSTEM_ALERT_WINDOW" in res.detected_permissions
    assert any("CRITICAL COMBO" in r for r in res.detected_risks)

    # Also verifies UTF-16LE binary Android Binary XML (AXML) string pool decoding
    axml_sim = b"\x03\x00\x08\x00" + "android.permission.REQUEST_INSTALL_PACKAGES\x00android.permission.READ_CONTACTS".encode(
        "utf-16-le"
    )
    res_axml = agent.scan_apk_and_permissions(
        apk_bytes=_make_fake_apk(axml_sim),
        apk_filename="app.apk",
    )
    assert "REQUEST_INSTALL_PACKAGES" in res_axml.detected_permissions
    assert "READ_CONTACTS" in res_axml.detected_permissions
    assert res_axml.risk_level in {"MEDIUM", "HIGH"}


def test_device_guard_scan_endpoint_multipart(client):
    # 1) Manual permissions audit without APK upload (mobile browser/PWA mode)
    resp_manual = client.post(
        "/api/device-guard/scan",
        data={
            "app_name": "QuickSupport_Verify",
            "selected_permissions": "Accessibility Service, Read SMS, Install Unknown Apps",
        },
    )
    assert resp_manual.status_code == 200
    body = resp_manual.json()
    assert body["risk_level"] == "CRITICAL"
    assert body["risk_score"] >= 80
    assert "BIND_ACCESSIBILITY_SERVICE" in body["detected_permissions"]
    assert "READ_SMS" in body["detected_permissions"]
    assert "REQUEST_INSTALL_PACKAGES" in body["detected_permissions"]

    # 2) Valid .apk upload audit
    apk_bytes = _make_fake_apk(b'<manifest><uses-permission android:name="android.permission.RECORD_AUDIO"/></manifest>')
    resp_apk = client.post(
        "/api/device-guard/scan",
        data={"app_name": "VoiceHelper", "selected_permissions": ""},
        files={"apk_file": ("voice_helper.apk", apk_bytes, "application/vnd.android.package-archive")},
    )
    assert resp_apk.status_code == 200
    apk_body = resp_apk.json()
    assert apk_body["apk_inspected"] is True
    assert apk_body["manifest_found"] is True
    assert "RECORD_AUDIO" in apk_body["detected_permissions"]

    # 3) Corrupted non-zip .apk rejected with HTTP 400
    resp_bad = client.post(
        "/api/device-guard/scan",
        data={"app_name": "BrokenApp"},
        files={"apk_file": ("broken.apk", b"not-a-zip-file", "application/octet-stream")},
    )
    assert resp_bad.status_code == 400
