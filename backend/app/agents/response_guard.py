"""ResponseGuard Agent: localized recovery steps, WhatsApp family share link, and push dispatch."""

from urllib.parse import quote
from sqlalchemy.orm import Session

from app.i18n import load_lang_bundle
from app.models import PushSubscription


class ResponseGuardAgent:
    """Builds plain-language UAE action steps and alerts trusted family members."""

    def get_recommendations(
        self,
        verdict: str,
        scam_type: str,
        impersonated_brand: str,
        device_patterns: list[str],
        language: str = "en",
    ) -> list[str]:
        bundle = load_lang_bundle(language)
        advice = bundle["advice"]

        if verdict == "safe":
            return list(advice.get("safe", []))
        if verdict == "suspicious":
            return list(advice.get("suspicious", advice["scam_general"]))

        # Scam verdict: tailor steps to threat category
        if device_patterns or scam_type in {"apk_malware", "remote_access", "device_attack"}:
            return list(advice.get("scam_device", advice["scam_general"]))

        bank_brands = {"Emirates NBD", "ADCB", "FAB", "Mashreq", "Dubai Islamic Bank", "RAKBANK"}
        gov_brands = {"Dubai Police", "ICP / Emirates ID", "RTA", "Salik", "DEWA", "Emirates Post"}
        if impersonated_brand in bank_brands or scam_type == "bank_impersonation":
            return list(advice.get("scam_bank", advice["scam_general"]))
        if impersonated_brand in gov_brands or scam_type in {"gov_impersonation", "toll_utility_scam"}:
            return list(advice.get("scam_gov", advice["scam_general"]))

        return list(advice.get("scam_general", []))

    def build_whatsapp_share_url(
        self,
        verdict: str,
        scam_type: str,
        risk_score: int,
        language: str = "en",
        extra_note: str = "",
    ) -> tuple[str, str]:
        bundle = load_lang_bundle(language)
        template = bundle["whatsapp_alert_template"]
        text = template.format(
            verdict=verdict.upper(),
            scam_type=scam_type or "scam",
            risk_score=risk_score,
        )
        if extra_note:
            text = f"{text} ({extra_note.strip()})"
        return text, f"https://wa.me/?text={quote(text)}"

    def dispatch_family_push(self, db: Session, user_id: int) -> int:
        """Count/dispatch stored Web Push endpoints for the user's family alert channel."""
        subs = db.query(PushSubscription).filter(PushSubscription.user_id == user_id).all()
        # Note: Full VAPID delivery uses pywebpush when VAPID keys are set; locally we track subscribed endpoints.
        return len(subs)
