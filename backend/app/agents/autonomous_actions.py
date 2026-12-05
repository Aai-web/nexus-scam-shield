"""Autonomous Protective Actions generator: UAE eCrime takedown report, bank freeze advisory, guardian alert."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.agents.response_guard import ResponseGuardAgent
from app.security import hash_salted


def build_autonomous_actions(
    *,
    verdict: str,
    risk_score: int,
    scam_type: str,
    impersonated_brand: str,
    entities: dict[str, list[str]],
    social_profile: dict[str, Any],
    response_guard: ResponseGuardAgent,
    language: str = "en",
    threat_dna: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build concrete takedown reports, card-freeze advisories, and guardian alerts triggered by verdict."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    indicator_seed = (
        (entities.get("domains") or [""])[0]
        or (entities.get("phone_numbers") or [""])[0]
        or f"{scam_type}:{impersonated_brand}"
    )
    case_ref = f"NSS-DXB-{hash_salted(indicator_seed)[:6].upper()}"
    dna_tag = (threat_dna or {}).get("threat_dna_id") or f"DNA-UAE-{hash_salted(indicator_seed)[:8].upper()}"
    cluster_tag = (threat_dna or {}).get("campaign_cluster") or "CLU-MENA-MONITOR"

    actionable = verdict in {"scam", "suspicious"} or risk_score >= 35
    brand_label = impersonated_brand if impersonated_brand != "none" else "Unverified Sender"
    scam_label = (scam_type or "suspected_fraud").replace("_", " ").title()

    domains_str = ", ".join(entities.get("domains", [])) or "None extracted"
    phones_str = ", ".join(entities.get("phone_numbers", [])) or "None extracted"
    wallets_str = ", ".join(entities.get("crypto_wallets", []) + entities.get("ibans", []) + entities.get("upi_ids", [])) or "None extracted"
    triggers_str = ", ".join(social_profile.get("active_triggers", [])) or "Baseline suspicious anomaly"

    takedown_report = None
    if actionable:
        takedown_report = {
            "case_ref": case_ref,
            "authority": "Dubai Police eCrime (ecrime.ae) & UAE TDRA",
            "status": "Prepared & Ready for 1-Click Submission",
            "summary_en": (
                f"CASE REF: {case_ref} | THREAT DNA: {dna_tag} ({cluster_tag}) | TIMESTAMP: {now_iso}\n"
                f"TARGET AUTHORITY: Dubai Police eCrime Portal (ecrime.ae) / UAE TDRA\n"
                f"THREAT CLASSIFICATION: {scam_label} (Risk Score: {risk_score}/100 — {verdict.upper()})\n"
                f"IMPERSONATED ENTITY: {brand_label}\n"
                f"PSYCHOLOGICAL TRIGGERS: {triggers_str}\n"
                f"INDICATORS TO BLOCK:\n"
                f"  - Domains / URLs: {domains_str}\n"
                f"  - Phone / Callback Numbers: {phones_str}\n"
                f"  - Financial / Crypto Wallets: {wallets_str}\n"
                f"RECOMMENDED TELECOM / CERT ACTION: Sinkhole malicious domain(s), quarantine SMS/WhatsApp sender, and preserve anonymized hash trace."
            ),
            "summary_ar": (
                f"مرجع البلاغ: {case_ref} | التوقيت: {now_iso}\n"
                f"الجهة المختصة: منصة شرطة دبي للجرائم الإلكترونية (ecrime.ae) وهيئة تنظيم الاتصالات (TDRA)\n"
                f"تصنيف التهديد: {scam_label} (درجة الخطورة: {risk_score}/100)\n"
                f"الجهة المنتحلة: {brand_label}\n"
                f"المؤشرات المطلوب حظرها:\n"
                f"  - النطاقات المشبوهة: {domains_str}\n"
                f"  - أرقام الهاتف المبلغ عنها: {phones_str}\n"
                f"  - الحسابات أو المحافظ الرقمية: {wallets_str}\n"
                f"الإجراء الموصى به: حجب الروابط الاحتيالية فوراً وإيقاف المرسل وحماية المستخدم."
            ),
        }

    financial_keywords = {
        "bank_impersonation",
        "otp_phishing",
        "investment_crypto_scam",
        "advance_fee_scam",
        "toll_utility_scam",
        "device_attack",
    }
    bank_brands = {"Emirates NBD", "ADCB", "FAB", "Mashreq", "Dubai Islamic Bank", "RAKBANK", "Central Bank UAE"}
    needs_bank_freeze = actionable and (
        scam_type in financial_keywords
        or impersonated_brand in bank_brands
        or bool(entities.get("ibans") or entities.get("crypto_wallets") or entities.get("amounts"))
        or risk_score >= 60
    )

    bank_freeze_advisory = None
    if needs_bank_freeze:
        target_bank = impersonated_brand if impersonated_brand in bank_brands else "Your UAE Bank / Card Issuer"
        bank_freeze_advisory = {
            "bank_name": target_bank,
            "urgency": "IMMEDIATE" if risk_score >= 65 else "RECOMMENDED",
            "action_title": "1-Click Card Freeze & Fraud Dispute Template",
            "template_en": (
                f"Subject: URGENT — Fraud & Phishing Incident Report (Ref: {case_ref})\n\n"
                f"Dear {target_bank} Fraud Response Team,\n"
                f"I received a high-risk {scam_label} attempt impersonating {brand_label} (Risk {risk_score}/100). "
                f"Please immediately place a temporary freeze/hold on my linked debit/credit cards, revoke active OTP/mobile sessions, "
                f"and block any outbound transfers to indicators: {domains_str} / {wallets_str}.\n"
                f"I am logging an official reference with Dubai Police eCrime ({case_ref})."
            ),
            "template_ar": (
                f"الموضوع: عاجل — بلاغ محاولة احتيال إلكتروني (مرجع: {case_ref})\n\n"
                f"السادة فريق مكافحة الاحتيال في {target_bank}،\n"
                f"تعرضت لمحاولة احتيال ({scam_label}) تنتحل صفة {brand_label} بدرجة خطورة {risk_score}/100. "
                f"يرجى تجميد البطاقات المرتبطة فوراً وإلغاء جلسات الدخول النشطة ومنع أي تحويلات إلى: {domains_str} / {wallets_str}."
            ),
        }

    wa_msg, wa_url = response_guard.build_whatsapp_share_url(
        verdict=verdict,
        scam_type=scam_type,
        risk_score=risk_score,
        language=language,
        extra_note=f"Ref {case_ref}" if actionable else "",
    )
    guardian_alert = {
        "ready": actionable,
        "severity": "critical" if risk_score >= 65 else ("warning" if risk_score >= 30 else "info"),
        "message_en": (
            f"Guardian Shield Alert ({case_ref}): Protected user intercepted a {verdict.upper()} attempt "
            f"({scam_label}, Risk {risk_score}/100) targeting {brand_label}."
            if actionable
            else f"Verification Complete: Message appears safe (Risk {risk_score}/100)."
        ),
        "message_ar": (
            f"تنبيه حماية العائلة ({case_ref}): تم رصد محاولة احتيال ({scam_label}) بدرجة خطورة {risk_score}/100."
            if actionable
            else f"اكتمل الفحص: الرسالة تبدو آمنة (الخطورة {risk_score}/100)."
        ),
        "whatsapp_text": wa_msg,
        "whatsapp_url": wa_url,
    }

    # New Feature 5: Domain Registrar Abuse / Phishing Takedown Request with full IOCs
    registrar_takedown = None
    if actionable and (entities.get("domains") or entities.get("urls")):
        primary_domain = (entities.get("domains") or ["unknown-domain"])[0]
        ioc_urls = "\n  - ".join(entities.get("urls", [])[:5]) or primary_domain
        registrar_takedown = {
            "target_domain": primary_domain,
            "recipient": f"abuse@registrar-whois ({primary_domain}) / aeCERT",
            "case_ref": case_ref,
            "notice_en": (
                f"Subject: URGENT PHISHING / BRAND ABUSE TAKEDOWN — {primary_domain} (Ref: {case_ref})\n\n"
                f"To Registrar Trust & Safety / Abuse Desk,\n"
                f"We request immediate suspension and DNS sinkholing of domain '{primary_domain}' actively impersonating "
                f"'{brand_label}' in a {scam_label} campaign (Risk Score: {risk_score}/100).\n"
                f"TECHNICAL IOCs:\n"
                f"  - Malicious URLs:\n  - {ioc_urls}\n"
                f"  - Associated Callback Numbers: {phones_str}\n"
                f"  - Associated Financial/Crypto Collectors: {wallets_str}\n"
                f"Escalated concurrently to Dubai Police eCrime (ecrime.ae) & UAE TDRA under Case {case_ref}."
            ),
            "notice_ar": (
                f"الموضوع: طلب عاجل لإغلاق نطاق احتيالي — {primary_domain} (مرجع: {case_ref})\n\n"
                f"السادة قسم إساءة الاستخدام في مسجّل النطاقات / aeCERT،\n"
                f"نطلب تعليق النطاق '{primary_domain}' فوراً لانتحاله صفة '{brand_label}' في حملة {scam_label} (درجة الخطورة: {risk_score}/100).\n"
                f"المؤشرات التقنية: {domains_str} | الهواتف: {phones_str}."
            ),
        }

    return {
        "cybercrime_takedown_report": takedown_report,
        "bank_freeze_advisory": bank_freeze_advisory,
        "registrar_takedown": registrar_takedown,
        "guardian_alert": guardian_alert,
    }
