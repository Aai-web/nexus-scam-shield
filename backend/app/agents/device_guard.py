"""DeviceGuard Agent: detects mobile/desktop attack patterns, links, browser posture & compromise symptoms."""

import re

from app.agents.link_guard import LinkGuardAgent
from app.i18n import get_reason_text, load_lang_bundle
from app.schemas import DeviceAssessRequest, DeviceFinding

APK_PATTERN = re.compile(
    r"(\.apk\b|install\s+(this|the|our)\s+app|download\s+(the\s+)?apk|sideload|"
    r"apk\s+फाइल|ऐप\s+इंस्टॉल|अ‍ॅप\s+इन्स्टॉल|एपीके|ایپ\s+انسٹال|تثبيت\s+تطبيق)",
    re.IGNORECASE,
)

DANGEROUS_PAYLOAD_PATTERN = re.compile(
    r"(\.(exe|msi|bat|cmd|ps1|vbs|scr|dmg|pkg|ipa|mobileconfig|apkx)\b|"
    r"enable\s+(macros?|editing|content)|zip\s+password|password\s+for\s+zip)",
    re.IGNORECASE,
)

REMOTE_ACCESS_PATTERN = re.compile(
    r"(anydesk|teamviewer|team\s*viewer|quicksupport|rustdesk|ultraviewer|airmirror|"
    r"share\s+(your\s+)?screen|screen\s+mirror|remote\s+(access|support|control)|give\s+me\s+(the\s+)?code|"
    r"स्क्रीन\s+शेयर|एनीडेस्क|टीमव्यूअर|اسکرین\s+شیئر|مشاركة\s+الشاشة)",
    re.IGNORECASE,
)

QR_SCAM_PATTERN = re.compile(
    r"(scan\s+(this\s+|the\s+)?qr(\s+code)?|qr\s+(code\s+)?to\s+(receive|claim|verify|pay)|"
    r"क्यूआर\s+कोड|QR\s+स्कैन|QR\s+कोड\s+स्कॅन|کیو\s+آر|امسح\s+رمز\s+QR)",
    re.IGNORECASE,
)

PERMISSION_ABUSE_PATTERN = re.compile(
    r"(unknown\s+sources|install\s+unknown\s+apps|allow\s+all\s+permissions|"
    r"accessibility\s+(service|permission)|turn\s+off\s+play\s+protect|"
    r"अज्ञात\s+स्रोत|सभी\s+अनुमतियां|सर्व\s+परवानग्या|نامعلوم\s+ذرائع|مصادر\s+غير\s+معروفة)",
    re.IGNORECASE,
)

SIM_FORWARD_PATTERN = re.compile(
    r"(\*\*?21\*|\*\*?61\*|\*\*?67\*|\*401\*|call\s+forwarding|sim\s+swap|esim\s+transfer)",
    re.IGNORECASE,
)

CREDENTIAL_PHISH_PATTERN = re.compile(
    r"(verify\s+(your\s+)?(kyc|account|bank|card|emirates\s*id)|"
    r"(account|card)\s+(will\s+be\s+)?(suspended|blocked|frozen|deactivated)|"
    r"(share|send|enter|update|confirm)\s+(your\s+)?(otp|pin|cvv|kyc|pan|aadhaar|card)|"
    r"ओटीपी|पिन|सीवीवी|केवाईसी|खाता\s*बंद|अकाउंट\s*ब्लॉक)",
    re.IGNORECASE,
)

DEFENSIVE_OTP_RE = re.compile(
    r"(never\s+share|do\s+not\s+share|don'?t\s+share|not\s+to\s+share|कोणालाही\s+(सांगू|देऊ)\s*नका|किसी\s+को\s+न\s*बताएं)",
    re.IGNORECASE,
)


class DeviceGuardAgent:
    """Checks messages, URLs, browser posture, and user symptoms for device-attack risk."""

    def __init__(self) -> None:
        self._link_guard = LinkGuardAgent()

    def analyze_text(self, text: str, language: str = "en") -> DeviceFinding:
        bundle = load_lang_bundle(language)
        browser_note = bundle["device_recovery"]["browser_limitation"]
        if not text:
            return DeviceFinding(browser_limitation_note=browser_note)

        patterns: list[str] = []
        reasons: list[str] = []
        score = 0

        if APK_PATTERN.search(text):
            patterns.append("apk_install")
            reasons.append(get_reason_text(language, "apk_install"))
            score += 45

        if DANGEROUS_PAYLOAD_PATTERN.search(text):
            patterns.append("dangerous_file_payload")
            reasons.append("Suspicious executable, installer, or script payload reference detected.")
            score += 45

        if REMOTE_ACCESS_PATTERN.search(text):
            patterns.append("remote_access")
            reasons.append(get_reason_text(language, "remote_access"))
            score += 50

        if QR_SCAM_PATTERN.search(text):
            patterns.append("qr_scam")
            reasons.append(get_reason_text(language, "qr_scam"))
            score += 35

        if PERMISSION_ABUSE_PATTERN.search(text):
            patterns.append("permission_abuse")
            reasons.append(get_reason_text(language, "permission_abuse"))
            score += 40

        if SIM_FORWARD_PATTERN.search(text):
            patterns.append("sim_or_call_forwarding")
            reasons.append("USSD call-forwarding or SIM-swap hijack pattern detected.")
            score += 50

        if CREDENTIAL_PHISH_PATTERN.search(text) and not DEFENSIVE_OTP_RE.search(text):
            patterns.append("credential_harvesting")
            reasons.append("Urgency or credential/OTP/KYC harvesting language detected.")
            score += 35

        score = min(100, score)
        risk_level = "high" if score >= 50 else ("medium" if score >= 25 else "low")
        recovery_steps = (
            bundle["advice"]["scam_device"] if patterns else bundle["device_recovery"]["steps_low"]
        )

        return DeviceFinding(
            detected_patterns=patterns,
            risk_level=risk_level,
            risk_score=score,
            browser_limitation_note=browser_note,
            recovery_steps=recovery_steps if not reasons else reasons + recovery_steps,
        )

    def assess_questionnaire(self, req: DeviceAssessRequest) -> tuple[DeviceFinding, str]:
        """Score interactive compromise indicators, browser posture, surface risk, and message/URL text."""
        lang = req.language
        bundle = load_lang_bundle(lang)
        rec = bundle["device_recovery"]

        score = 0
        patterns: list[str] = []
        extra_reasons: list[str] = []

        # 1. Interactive compromise symptoms
        if req.clicked_link:
            score += 20
            patterns.append("clicked_link")
        if req.installed_app:
            score += 35
            patterns.append("installed_unknown_app")
        if req.shared_otp_or_pin:
            score += 35
            patterns.append("shared_otp_or_pin")
        if req.remote_access_requested:
            score += 35
            patterns.append("remote_access_requested")
        if req.phone_slow_or_hot:
            score += 15
            patterns.append("phone_anomaly")
        if req.unknown_logins_or_transactions:
            score += 45
            patterns.append("unknown_logins_or_transactions")

        # 2. Live browser security posture signals (only scored when reported by frontend)
        if req.browser_secure_context is False:
            score += 25
            patterns.append("insecure_http_context")
            extra_reasons.append("Page is running over unencrypted HTTP instead of HTTPS.")
        if req.notifications_denied is True:
            score += 5
            patterns.append("alerts_permission_blocked")
            extra_reasons.append("Browser push alerts are blocked — real-time family warnings will not pop up.")
        if req.service_worker_active is False:
            score += 5
            patterns.append("offline_shield_standby")
            extra_reasons.append("Offline PWA security shield is not active in this browser session.")
        if req.network_online is False:
            score += 5
            patterns.append("device_offline")

        # 3. Latest Website / Folder Threat Shield score
        if req.surface_risk_score > 0:
            score = max(score, req.surface_risk_score) + (10 if score > 0 and req.surface_risk_score >= 25 else 0)
            if req.surface_risk_score >= 25:
                patterns.append("surface_threat_detected")
                extra_reasons.append(
                    f"Website/Folder Threat Shield flagged elevated surface risk ({req.surface_risk_score}/100)."
                )

        # 4. Message text + embedded URLs via LinkGuardAgent
        if req.message_text:
            text_finding = self.analyze_text(req.message_text, lang)
            link_report = self._link_guard.analyze(req.message_text, lang)

            for pat in text_finding.detected_patterns:
                if pat not in patterns:
                    patterns.append(pat)

            if link_report.max_risk > 0:
                if "suspicious_or_malicious_link" not in patterns and link_report.max_risk >= 25:
                    patterns.append("suspicious_or_malicious_link")
                elif "external_link_caution" not in patterns and link_report.max_risk > 0:
                    patterns.append("external_link_caution")
                if link_report.impersonated_brand:
                    brand_tag = f"impersonation_{link_report.impersonated_brand.lower().replace(' ', '_')}"
                    if brand_tag not in patterns:
                        patterns.append(brand_tag)
                for lf in link_report.findings:
                    for reason in lf.reasons:
                        if reason not in extra_reasons:
                            extra_reasons.append(reason)

            msg_score = max(text_finding.risk_score, link_report.max_risk)
            if msg_score > 0:
                if score > 0:
                    score = max(score, msg_score) + min(20, min(score, msg_score) // 2)
                else:
                    score = msg_score
                if text_finding.detected_patterns and link_report.max_risk >= 25:
                    score = max(score, min(100, text_finding.risk_score + link_report.max_risk // 2))

        score = min(100, score)

        if (
            score >= 55
            or req.unknown_logins_or_transactions
            or (req.installed_app and req.remote_access_requested)
            or (req.installed_app and req.shared_otp_or_pin)
        ):
            risk_level = "high"
            summary = rec["risk_high"]
            steps = extra_reasons + rec["steps_high"]
        elif score >= 20 or req.clicked_link or req.shared_otp_or_pin:
            risk_level = "medium"
            summary = rec["risk_medium"]
            steps = extra_reasons + rec["steps_medium"]
        else:
            risk_level = "low"
            summary = rec["risk_low"]
            steps = extra_reasons + rec["steps_low"]

        finding = DeviceFinding(
            detected_patterns=patterns,
            risk_level=risk_level,
            risk_score=score,
            browser_limitation_note=rec["browser_limitation"],
            recovery_steps=steps,
        )
        return finding, summary
