"""DeviceGuard Agent: detects mobile/desktop attack patterns, links, browser posture, APK manifests & permissions."""

import io
import re
import zipfile

from app.agents.link_guard import LinkGuardAgent
from app.i18n import get_reason_text, load_lang_bundle
from app.schemas import DeviceAssessRequest, DeviceFinding, DeviceGuardScanResponse


MAX_MANIFEST_READ_BYTES = 4 * 1024 * 1024

DANGEROUS_ANDROID_PERMISSIONS: dict[str, dict[str, object]] = {
    "BIND_ACCESSIBILITY_SERVICE": {
        "weight": 38,
        "label": "Accessibility Service",
        "aliases": {"BIND_ACCESSIBILITY_SERVICE", "ACCESSIBILITY_SERVICE", "ACCESSIBILITY"},
        "reason": "BIND_ACCESSIBILITY_SERVICE allows reading OTPs/bank screens and performing silent auto-taps (banking trojan / RAT vector).",
    },
    "REQUEST_INSTALL_PACKAGES": {
        "weight": 28,
        "label": "Install Unknown Apps",
        "aliases": {"REQUEST_INSTALL_PACKAGES", "INSTALL_UNKNOWN_APPS", "INSTALL_PACKAGES"},
        "reason": "REQUEST_INSTALL_PACKAGES allows silent dropper updates or installing unverified secondary APKs.",
    },
    "SYSTEM_ALERT_WINDOW": {
        "weight": 24,
        "label": "Screen Overlay",
        "aliases": {"SYSTEM_ALERT_WINDOW", "SCREEN_OVERLAY", "DRAW_OVER_OTHER_APPS"},
        "reason": "SYSTEM_ALERT_WINDOW enables invisible or fake login overlays on top of banking and UAE PASS apps.",
    },
    "READ_SMS": {
        "weight": 25,
        "label": "Read SMS",
        "aliases": {"READ_SMS", "READ_SMS_MESSAGES"},
        "reason": "READ_SMS grants background access to incoming 2FA banking OTPs and transaction alerts.",
    },
    "RECEIVE_SMS": {
        "weight": 20,
        "label": "Receive SMS",
        "aliases": {"RECEIVE_SMS"},
        "reason": "RECEIVE_SMS can intercept and suppress verification SMS messages in real time.",
    },
    "READ_CONTACTS": {
        "weight": 15,
        "label": "Read Contacts",
        "aliases": {"READ_CONTACTS"},
        "reason": "READ_CONTACTS exposes personal address books for extortion threats or worm-like WhatsApp/SMS spreading.",
    },
    "RECORD_AUDIO": {
        "weight": 18,
        "label": "Record Audio",
        "aliases": {"RECORD_AUDIO"},
        "reason": "RECORD_AUDIO enables background microphone surveillance or voice-clone audio harvesting.",
    },
}

SUSPICIOUS_APP_NAME_RE = re.compile(
    r"(uae\s?pass|emirates\s?post|salik|dubai\s?police|cbuae|adcb|enbd|etisalat|mohre|icp|"
    r"anydesk|team\s?viewer|quicksupport|rustdesk|verify|kyc|update|support|modded|crack|vip|reward|loan|apk)",
    re.IGNORECASE,
)


def _normalize_permission_token(raw: str) -> str:
    token = raw.strip().upper().replace("-", "_").replace(" ", "_")
    if token.startswith("ANDROID.PERMISSION."):
        token = token[len("ANDROID.PERMISSION.") :]
    if token.startswith("ANDROID_PERMISSION_"):
        token = token[len("ANDROID_PERMISSION_") :]
    return token


def _decode_manifest_strings(manifest_bytes: bytes) -> str:
    """Extract readable ASCII/UTF-8/UTF-16LE strings from both plain XML and Android Binary XML (AXML)."""
    chunks = [
        manifest_bytes.decode("utf-8", errors="ignore"),
        manifest_bytes.decode("utf-16-le", errors="ignore"),
        re.sub(rb"\x00+", b"", manifest_bytes).decode("utf-8", errors="ignore"),
    ]
    return "\n".join(chunks)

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

    def scan_apk_and_permissions(
        self,
        *,
        apk_bytes: bytes | None = None,
        apk_filename: str = "",
        app_name: str = "",
        selected_permissions: str = "",
    ) -> DeviceGuardScanResponse:
        """Audit an uploaded .apk AndroidManifest.xml and/or manually selected permissions for mobile PWAs."""
        clean_app_name = app_name.strip()[:120]
        effective_label = clean_app_name or apk_filename.strip()[:120]

        apk_permissions: set[str] = set()
        manual_permissions: set[str] = set()
        detected_risks: list[str] = []
        apk_inspected = False
        manifest_found = False
        score = 0

        if apk_bytes:
            apk_inspected = True
            try:
                with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as zf:
                    manifest_entry = next(
                        (info for info in zf.infolist() if info.filename.lower() == "androidmanifest.xml"),
                        None,
                    )
                    if manifest_entry is None:
                        score += 25
                        detected_risks.append(
                            "AndroidManifest.xml is missing inside the .apk archive — non-standard or tampered Android package."
                        )
                    else:
                        manifest_found = True
                        with zf.open(manifest_entry, "r") as mf:
                            manifest_raw = mf.read(MAX_MANIFEST_READ_BYTES)
                        manifest_text = _decode_manifest_strings(manifest_raw)
                        manifest_upper = manifest_text.upper()
                        for perm_key in DANGEROUS_ANDROID_PERMISSIONS:
                            if perm_key in manifest_upper:
                                apk_permissions.add(perm_key)
            except zipfile.BadZipFile as exc:
                raise ValueError("Invalid .apk archive: file is not a valid Android APK/ZIP package.") from exc

        if selected_permissions.strip():
            for raw_item in re.split(r"[,;\n]+", selected_permissions):
                norm = _normalize_permission_token(raw_item)
                if not norm:
                    continue
                for perm_key, meta in DANGEROUS_ANDROID_PERMISSIONS.items():
                    aliases = meta["aliases"]
                    if isinstance(aliases, set) and norm in aliases:
                        manual_permissions.add(perm_key)
                        break

        all_permissions = [
            perm_key
            for perm_key in DANGEROUS_ANDROID_PERMISSIONS
            if perm_key in apk_permissions or perm_key in manual_permissions
        ]

        for perm_key in all_permissions:
            meta = DANGEROUS_ANDROID_PERMISSIONS[perm_key]
            score += int(meta["weight"])  # type: ignore[arg-type]
            source_tag = (
                "APK AndroidManifest.xml + Manual"
                if perm_key in apk_permissions and perm_key in manual_permissions
                else ("APK AndroidManifest.xml" if perm_key in apk_permissions else "Manual Selection")
            )
            detected_risks.append(f"[{source_tag}] {meta['reason']}")

        # Toxic permission combinations common in UAE banking trojans & screen-overlay RATs
        perm_set = set(all_permissions)
        if "BIND_ACCESSIBILITY_SERVICE" in perm_set and (
            "READ_SMS" in perm_set or "RECEIVE_SMS" in perm_set or "SYSTEM_ALERT_WINDOW" in perm_set
        ):
            score += 15
            detected_risks.append(
                "CRITICAL COMBO: Accessibility Service paired with SMS/Screen Overlay matches banking trojan & silent OTP-hijack malware."
            )
        if "REQUEST_INSTALL_PACKAGES" in perm_set and "BIND_ACCESSIBILITY_SERVICE" in perm_set:
            score += 12
            detected_risks.append(
                "HIGH-RISK COMBO: Unknown App Installation paired with Accessibility Service enables self-propagating dropper behavior."
            )

        # App name / APK filename impersonation & sideload lure check
        if effective_label:
            text_finding = self.analyze_text(effective_label, "en")
            if text_finding.detected_patterns or SUSPICIOUS_APP_NAME_RE.search(effective_label):
                score += 18
                detected_risks.append(
                    f"App identifier '{effective_label}' matches high-risk impersonation, remote-support, or sideload lure keywords."
                )

        if apk_inspected and manifest_found and not all_permissions and score == 0:
            score = 8
            detected_risks.append(
                "No dangerous Android permissions found in AndroidManifest.xml. Still verify Google Play Protect before installing sideloaded APKs."
            )
        elif not apk_inspected and not all_permissions and not clean_app_name:
            detected_risks.append(
                "No .apk uploaded or high-risk permissions selected. Tick permissions or upload a sideloaded .apk to audit 3rd-party app risk on mobile/PWA."
            )

        score = min(100, score)
        if score >= 75:
            risk_level = "CRITICAL"
            recommendation = (
                "DO NOT INSTALL OR OPEN THIS APP. Immediately delete the .apk file, disable 'Install unknown apps', "
                "revoke Accessibility permissions in Android Settings, and run Google Play Protect."
            )
        elif score >= 45:
            risk_level = "HIGH"
            recommendation = (
                "High spyware / banking-fraud risk. Avoid granting Accessibility, SMS, or Screen Overlay access and verify the publisher strictly via the official Google Play / App Store listing."
            )
        elif score >= 20:
            risk_level = "MEDIUM"
            recommendation = (
                "Elevated permission footprint detected. Grant sensitive permissions only if strictly required and avoid sideloading financial or government apps from WhatsApp/Telegram links."
            )
        else:
            risk_level = "LOW"
            recommendation = (
                "Low immediate permission risk detected. Keep Google Play Protect enabled and only install apps from official app stores."
            )

        source_mode = (
            "apk_and_permissions"
            if apk_inspected and manual_permissions
            else ("apk_manifest" if apk_inspected else ("manual_permissions" if manual_permissions else "pwa_baseline"))
        )
        agents_fired = ["DeviceGuard"]
        if apk_inspected:
            agents_fired.append("APKManifestInspector")
        if manual_permissions:
            agents_fired.append("PermissionRiskEngine")

        return DeviceGuardScanResponse(
            scan_id=None,
            app_name=effective_label,
            risk_score=score,
            risk_level=risk_level,
            recommendation=recommendation,
            detected_risks=detected_risks,
            detected_permissions=all_permissions,
            apk_inspected=apk_inspected,
            manifest_found=manifest_found,
            source_mode=source_mode,
            agents_fired=agents_fired,
        )
