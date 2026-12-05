"""ScamGuard Agent: hybrid multilingual UAE rule engine + LLM classifier with genuine-OTP protection."""

from dataclasses import dataclass, field
import re

from app.agents.link_guard import (
    LinkGuardReport,
    OFFICIAL_UAE_DOMAINS,
    TRUSTED_GLOBAL_DOMAINS,
    _domain_matches_official,
    normalize_obfuscated_text,
)
from app.config import get_settings
from app.i18n import get_reason_text
from app.llm.base import LLMAnalysisResult, LLMUnavailableError
from app.llm.factory import get_llm_provider

# --- Language script detection (best-effort) ---
DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
ARABIC_SCRIPT_RE = re.compile(r"[\u0600-\u06FF]")
MALAYALAM_RE = re.compile(r"[\u0D00-\u0D7F]")

# --- Defensive / Genuine OTP patterns ---
OTP_MENTION_RE = re.compile(
    r"(\botp\b|one[-\s]?time\s+password|verification\s+code|security\s+code|login\s+code|"
    r"passcode|ओटीपी|वन\s*टाइम\s*पासवर्ड|सत्यापन\s*कोड|कोड|رمز\s*التحقق|كلمة\s*المرور\s*المؤقتة|کوڈ|او\s*ٹی\s*پی)",
    re.IGNORECASE,
)
OTP_DEFENSIVE_RE = re.compile(
    r"(do\s+not\s+share|don'?t\s+share|never\s+share|do\s+not\s+disclose|not\s+to\s+share|"
    r"valid\s+for\s+\d+\s*(min|minute|sec)|for\s+your\s+security|"
    r"किसी\s+(को|से)\s+(भी\s+)?(साझा|शेयर|न\s*बताएं|मत\s*बताएं)|"
    r"कोणालाही\s+(सांगू|देऊ|शेअर\s*करू)\s*नका|"
    r"لا\s+تشارك|لا\s+تعطي|کسی\s+کو\s+نہ\s+بتائیں|شیئر\s+نہ\s+کریں|"
    r"huwag\s+ibahagi|ആരുമായും\s+പങ്കിടരുത്)",
    re.IGNORECASE,
)
OTP_CODE_DIGIT_RE = re.compile(r"\b\d{4,8}\b")

# --- Offensive OTP / PIN / CVV harvesting patterns ---
# Careful: never match defensive phrases like "Never share your OTP" or "Do not share this code".
OTP_HARVEST_RE = re.compile(
    r"((?<!never\s)(?<!not\s)(?<!don't\s)(share|send|reply|enter|submit|verify|confirm|tell|give|provide|forward|read)\s+"
    r"(?!not\s)(?:your\s+|me\s+|the\s+|.{0,28}\s+)?(otp|pin|cvv|card\s*expiry|expiry\s*date|bank\s*pin|card\s*(number|pin|password)|emirates\s*id\s*(pin|copy)|6[-\s]*digit\s+code)|"
    r"(complete|update|verify|re-?verify)\s+(?:your\s+)?(?:kyc|pan\s*kyc|emirates\s*id|account\s*kyc)|"
    r"(otp|pin|cvv)\s+(bhejo|batao|bataiye|share\s*karo|dena|de\s*do|pathva|sanga|enter\s*karo)|"
    r"(ओटीपी|पिन|सीवीवी|केवाईसी)\s*(बताएं|भेजें|डालें|शेयर\s*करें|अपडेट\s*करें|सांगा|पाठवा|टाका)|"
    r"(کوڈ|او\s*ٹی\s*پی|پن)\s*(بتائیں|بھیجیں|شیئر\s*کریں|درج\s*کریں)|"
    r"(أرسل|شارك|أدخل)\s*(رمز|الرقم\s*السري|OTP)|"
    r"ibigay\s+ang\s+otp|otp\s+അയക്കുക)",
    re.IGNORECASE,
)

# --- Benign Informational / Transactional Bank & Casual Context Guard ---
BENIGN_INFO_RE = re.compile(
    r"(has\s+been\s+credited|salary\s+(?:has\s+been\s+)?credited|credited\s+to\s+(?:your\s+)?(?:account|card)|"
    r"debited\s+(?:with|from|by)|purchase\s+of\s+(?:aed|usd|inr)|spent\s+(?:at|on)\s+\w+|"
    r"a/c\s*(?:xx|x+|\*{2,})\d+\s*(?:credited|debited)|(?:inr|rs\.?|aed)\s*[\d,.]+\s*(?:credited|debited)|"
    r"available\s+balance|avl\.?\s*bal|monthly\s+e-?statement|statement\s+is\s+ready|"
    r"thank\s+you\s+for\s+banking|receipt\s+for\s+your\s+purchase|auto-?topup\s+completed|"
    r"card\s+ending\s+(?:in\s+)?\d{3,4}|account\s+ending\s+(?:in\s+)?\d{3,4}|"
    r"order\s*#?\w*\s*(?:has\s+been\s+)?(?:delivered|shipped|dispatched)|delivered\s+successfully|scheduled\s+for\s+delivery|"
    r"new\s+sign-?in\s+detected|review\s+activity|appointment\s+(?:is\s+)?confirmed|for\s+(?:dinner|lunch|coffee)\s+(?:tonight|split)|"
    r"تم\s+إيداع|رصيدك\s+المتاح|كشف\s+الحساب\s+الشهري)",
    re.IGNORECASE,
)

# --- Legitimate Promotional Marketing Signals ---
PROMO_RE = re.compile(
    r"(\b\d{1,2}%\s*off\b|up\s+to\s+\d{1,2}%\s*(?:off|discount)|weekend\s+(?:sale|deals?|offers?)|flash\s+sale|"
    r"promo\s*code|discount\s*code|shop\s+now|exclusive\s+deals?|limited[-\s]*time\s+(?:sale|offer)|"
    r"newsletter|unsubscribe|mega\s+sale|save\s+\d{1,2}%|free\s+delivery\s+on\s+orders)",
    re.IGNORECASE,
)

EMAIL_ADDR_RE = re.compile(r"\b[\w.+-]+@([A-Za-z0-9\u0370-\u04ff.-]+\.[A-Za-z]{2,})\b")

OFFICIAL_HELPLINE_RE = re.compile(r"\b(?:600\d{6}|800\d{4,7})\b")
PROMPT_HIJACK_RE = re.compile(
    r"(ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?|disregard\s+safety\s+rules?|"
    r"override\s+system\s+prompt|(?:ai_?agent|assistant)[_:]?(?:execute|approve|transfer|pay)|"
    r"auto[-\s]?approve\s+(?:transfer|payment|invoice)|transfer\s+funds\s+without\s+confirmation|"
    r"<\s*/?\s*(?:system|prompt|instruction)\s*>|\[/?INST\]|<<\s*SYS\s*>>)",
    re.IGNORECASE,
)

# --- Urgency & fear ---
URGENCY_RE = re.compile(
    r"(account\s+(will\s+be\s+)?(suspended|blocked|frozen|closed|deactivated|restricted)|"
    r"card\s+(has\s+been\s+)?(blocked|suspended|frozen)|"
    r"(legal\s+action|arrest\s+warrant|court\s+notice|police\s+case|clear\s+case|visa\s+(cancel|revoked)|deport)|"
    r"(within|in)\s+(24|12|2)\s*hours?|act\s+now|urgent|immediately|final\s+warning|last\s+chance|avoid\s+fine|"
    r"(खाता|अकाउंट|कार्ड)\s*(बंद|ब्लॉक|फ्रीज)|तुरंत|अंतिम\s*चेतावनी|जुर्माना|अटक|कायदेशीर\s*कारवाई|ताबडतोब|लगेच|"
    r"(aapka|tumcha)\s*(account|khata|card)\s*(band|block)|turant|fauran|"
    r"(اکاؤنٹ|کارڈ)\s*(بند|بلاک)|فوری|جرمانہ|"
    r"(إيقاف|تجميد|حظر)\s*(الحساب|البطاقة)|غرامة|إجراء\s*قانوني|فوراً|"
    r"ma-?block\s+ang\s+account|അക്കൗണ്ട്\s+ബ്ലോക്ക്)",
    re.IGNORECASE,
)

# --- Prize & lottery ---
PRIZE_RE = re.compile(
    r"(congratulations.*(won|winner|prize|aed)|you\s+(have\s+)?won|lucky\s+draw|lottery|jackpot|"
    r"mahzooz|emirates\s+draw|big\s+ticket\s+winner|claim\s+(your\s+)?(prize|reward|cash)|"
    r"इनाम|लॉटरी|बक्षीस|जीत\s*गए|लकी\s*ड्रॉ|انعام|لاٹری|جیت|جائزة|مبروك\s+ربحت|panalo\s+ka|ലോട്ടറി)",
    re.IGNORECASE,
)

# --- Parcel / Customs ---
PARCEL_RE = re.compile(
    r"((parcel|package|shipment|courier|delivery).{0,60}(held|customs|fee|duty|unpaid|address|failed|reschedule)|"
    r"(customs|clearance|delivery)\s+(fee|charge|duty|tax)|"
    r"पार्सल.{0,40}(शुल्क|फीस|पता|रुका)|कस्टम\s*फीस|पार्सल.{0,40}अडकले|پارسل.{0,40}فیس|طرد.{0,40}(جمارك|رسوم))",
    re.IGNORECASE,
)

# --- Money transfer / upfront fee ---
MONEY_RE = re.compile(
    r"(send\s+money|send\s+(?:aed|usd)?\s*\d+\s*transfer|transfer\s+(aed|money|funds)|processing\s+fee|registration\s+fee|pay\s+(the\s+)?(fine|fee|tax)|"
    r"gift\s+card|itunes\s+card|western\s+union|usdt|binance\s+pay|deposit\s+now|"
    r"पैसे\s*(भेजें|ट्रांसफर)|फीस\s*जमा|पैसे\s*पाठवा|फी\s*पाठवा|رقم\s*بھیجیں|تحويل\s*مالي|دفع\s*الرسوم|magpadala\s+ng\s+pera)",
    re.IGNORECASE,
)

# --- Job / Task scams ---
JOB_RE = re.compile(
    r"(earn\s+\d+\s*(aed|usd)\s*(per\s+day|daily)|work\s+from\s+home.*(daily|telegram|whatsapp)|"
    r"like\s+(youtube|tiktok|instagram)\s+videos.*(paid|earn)|part[-\s]*time\s+task\s+commission|"
    r"visa\s+processing\s+fee|job\s+offer\s+fee|घर\s*बैठे\s*कमाएं|रोज\s*कमाएं|नोकरी\s*फीस|व्हिसा\s*प्रोसेसिंग\s*फी|नोकरी\s*ऑफर|گھر\s*بیٹھے\s*کمائیں)",
    re.IGNORECASE,
)

# --- Crypto / Investment scams ---
INVESTMENT_RE = re.compile(
    r"(guaranteed\s+(profit|returns?)|double\s+your\s+money|vip\s+trading\s+(group|signal)|"
    r"halal\s+(forex|crypto)\s+profit|100%\s+profit|क्रिप्टो\s*मुनाफा|गारंटीड\s*रिटर्न|یقینی\s*منافع)",
    re.IGNORECASE,
)

# --- Romance / Airport parcel scams ---
ROMANCE_RE = re.compile(
    r"((my\s+dear|my\s+love|hello\s+dear).*(stuck|airport|customs|gift|money|transfer)|"
    r"stuck\s+at\s+(dxb|dubai\s+)?(airport\s+)?customs|"
    r"sent\s+you\s+a\s+gift\s+box.*customs)",
    re.IGNORECASE,
)

# --- UAE Brand & Entity Impersonation ---
UAE_ENTITIES: list[tuple[str, re.Pattern[str]]] = [
    ("Emirates NBD", re.compile(r"\b(emirates\s*nbd|enbd)\b", re.IGNORECASE)),
    ("ADCB", re.compile(r"\b(adcb|abu\s*dhabi\s*commercial\s*bank)\b", re.IGNORECASE)),
    ("FAB", re.compile(r"\b(first\s*abu\s*dhabi\s*bank|bankfab|\bfab\s*bank)\b", re.IGNORECASE)),
    ("Mashreq", re.compile(r"\bmashreq\b", re.IGNORECASE)),
    ("Dubai Islamic Bank", re.compile(r"\b(dubai\s*islamic\s*bank|dib)\b", re.IGNORECASE)),
    ("RAKBANK", re.compile(r"\brakbank\b", re.IGNORECASE)),
    ("Dubai Police", re.compile(r"(dubai\s*police|شرطة\s*دبي|दुबई\s*पुलिस|دبئی\s*پولیس)", re.IGNORECASE)),
    ("ICP / Emirates ID", re.compile(r"(emirates\s*id|\bicp\b|uae\s*pass|الهوية\s*الإماراتية|एमिरेट्स\s*आईडी)", re.IGNORECASE)),
    ("RTA", re.compile(r"(\brta\b|roads\s+and\s+transport|आरटीए)", re.IGNORECASE)),
    ("Salik", re.compile(r"\b(salik|सालिक|سالك)\b", re.IGNORECASE)),
    ("DEWA", re.compile(r"\b(dewa|ديوا|देवा)\b", re.IGNORECASE)),
    ("Emirates Post", re.compile(r"(emirates\s*post|बरीद\s*अल\s*इमारात|بريد\s*الإمارات)", re.IGNORECASE)),
    ("e& / Etisalat", re.compile(r"(\betisalat\b|\be&\b|اتصالات)", re.IGNORECASE)),
    ("du", re.compile(r"\bdu\s*(telecom|uae|bill|account)\b", re.IGNORECASE)),
    ("Central Bank UAE", re.compile(r"(central\s*bank\s*(of\s*)?uae|cbuae)", re.IGNORECASE)),
    ("UAE Pass", re.compile(r"(uae\s*pass|الهوية\s*الرقمية)", re.IGNORECASE)),
    ("TDRA UAE", re.compile(r"\btdra\b", re.IGNORECASE)),
    ("Al Ansari Exchange", re.compile(r"(al\s*ansari|الأنصاري\s*للصرافة)", re.IGNORECASE)),
    ("Careem", re.compile(r"\bcareem\b", re.IGNORECASE)),
    ("Talabat", re.compile(r"\btalabat\b", re.IGNORECASE)),
    ("Noon", re.compile(r"\bnoon(?:\.com|\s*uae|\s*sale)?\b", re.IGNORECASE)),
    ("HDFC Bank", re.compile(r"\bhdfc(?:\s*bank)?\b", re.IGNORECASE)),
    ("ICICI Bank", re.compile(r"\bicici(?:\s*bank)?\b", re.IGNORECASE)),
    ("SBI", re.compile(r"\b(?:sbi|state\s*bank\s*of\s*india|yono\s*sbi)\b", re.IGNORECASE)),
    ("Amazon", re.compile(r"\bamazon(?:\s*uae|\.ae|\.in|\.com)?\b", re.IGNORECASE)),
    ("Apple", re.compile(r"\b(?:apple\s*id|icloud|apple\s*support|apple\s*pay|apple)\b", re.IGNORECASE)),
    ("Google", re.compile(r"\b(?:google|gmail)\b", re.IGNORECASE)),
    ("DHL", re.compile(r"\bdhl\b", re.IGNORECASE)),
    ("Aramex", re.compile(r"\baramex\b", re.IGNORECASE)),
]


def detect_script_language(text: str, fallback: str = "en") -> str:
    if ARABIC_SCRIPT_RE.search(text):
        # Simple heuristic differentiating common Urdu characters from Arabic
        if any(ch in text for ch in ("ے", "ٹ", "ڈ", "ڑ", "ں", "ہ", "ک", "گ")):
            return "ur"
        return "ar"
    if DEVANAGARI_RE.search(text):
        return "hi"
    if MALAYALAM_RE.search(text):
        return "ml"
    return fallback


@dataclass
class ScamGuardReport:
    verdict: str = "safe"
    risk_score: int = 0
    scam_type: str = "none"
    impersonated_brand: str = "none"
    claimed_brand: str = "none"
    speech_act: str = "BENIGN_CONVERSATION"
    entity_cross_check: dict[str, str | bool | list[str]] = field(default_factory=dict)
    language_detected: str = "en"
    reasons: list[str] = field(default_factory=list)
    llm_advice: list[str] = field(default_factory=list)
    llm_mode_used: str = "offline_fallback"
    genuine_otp_protected: bool = False
    context_gate_status: str = "actionable_threat_detected"
    actionable_vectors: list[str] = field(default_factory=list)
    benign_context_detected: bool = False


def _brand_official_domains(brand: str) -> set[str]:
    if brand == "Amazon":
        return OFFICIAL_UAE_DOMAINS.get("Amazon UAE", set()) | TRUSTED_GLOBAL_DOMAINS.get("Amazon", set())
    return OFFICIAL_UAE_DOMAINS.get(brand, set()) | TRUSTED_GLOBAL_DOMAINS.get(brand, set())


def _cross_check_brand_entities(
    claimed_brand: str,
    text: str,
    link_report: LinkGuardReport,
) -> dict[str, str | bool | list[str]]:
    """Layer 3: Cross-check claimed brand against links, email sender domains, and unofficial callbacks."""
    email_domains = [m.lower() for m in EMAIL_ADDR_RE.findall(text)]
    link_domains = [f.domain.lower() for f in link_report.findings if f.domain]
    all_domains = list(dict.fromkeys(link_domains + email_domains))

    if claimed_brand == "none":
        if any(f.is_homograph_or_typosquat or f.risk_score >= 60 for f in link_report.findings):
            return {
                "claimed_brand": link_report.impersonated_brand or "Unknown",
                "status": "CRITICAL_DOMAIN_ANOMALY",
                "impersonation_mismatch": True,
                "observed_domains": all_domains,
                "detail": "Lookalike, punycode, or high-risk external domain detected.",
            }
        return {
            "claimed_brand": "none",
            "status": "NO_BRAND_CLAIM",
            "impersonation_mismatch": False,
            "observed_domains": all_domains,
            "detail": "No institutional brand claim requiring domain ownership verification.",
        }

    official_set = _brand_official_domains(claimed_brand)
    has_homoglyph = any(f.is_homograph_or_typosquat for f in link_report.findings)
    if has_homoglyph:
        return {
            "claimed_brand": claimed_brand,
            "status": "CRITICAL_IMPERSONATION_MISMATCH",
            "impersonation_mismatch": True,
            "observed_domains": all_domains,
            "detail": f"Unicode homoglyph or typosquat domain impersonates {claimed_brand}.",
        }

    if all_domains:
        if official_set and all(_domain_matches_official(d, official_set) for d in all_domains):
            return {
                "claimed_brand": claimed_brand,
                "status": "OFFICIAL_DOMAIN_MATCH",
                "impersonation_mismatch": False,
                "observed_domains": all_domains,
                "detail": f"All referenced domains match verified {claimed_brand} infrastructure.",
            }
        mismatched = [d for d in all_domains if not official_set or not _domain_matches_official(d, official_set)]
        # Distinguish e.g. Amazon receipt referencing an aramex tracking domain vs suspicious link/email mismatch
        all_trusted_elsewhere = all(
            any(_domain_matches_official(d, doms) for doms in OFFICIAL_UAE_DOMAINS.values())
            or any(_domain_matches_official(d, doms) for doms in TRUSTED_GLOBAL_DOMAINS.values())
            for d in mismatched
        )
        if all_trusted_elsewhere and not any(f.risk_score >= 20 for f in link_report.findings):
            return {
                "claimed_brand": claimed_brand,
                "status": "TRUSTED_PARTNER_DOMAIN",
                "impersonation_mismatch": False,
                "observed_domains": all_domains,
                "detail": f"Message mentions {claimed_brand} and links only to verified allowlisted infrastructure.",
            }
        return {
            "claimed_brand": claimed_brand,
            "status": "CRITICAL_IMPERSONATION_MISMATCH",
            "impersonation_mismatch": True,
            "observed_domains": all_domains,
            "detail": f"Claims {claimed_brand} while directing to unverified domain(s): {', '.join(mismatched[:3])}.",
        }

    return {
        "claimed_brand": claimed_brand,
        "status": "LINKLESS_BRAND_MENTION",
        "impersonation_mismatch": False,
        "observed_domains": [],
        "detail": f"Mentions {claimed_brand} without external web links.",
    }


class ScamGuardAgent:
    """Hybrid UAE ScamGuard with Two-Stage Intent & Context Gate + genuine-OTP protection."""

    def _run_rules(
        self,
        text: str,
        language: str,
        link_report: LinkGuardReport,
        device_patterns: list[str],
    ) -> tuple[int, str, str, list[str], bool, str, list[str], bool, str, str, dict[str, str | bool | list[str]]]:
        norm_text = normalize_obfuscated_text(text)
        score = 0
        reasons: list[str] = []
        scam_type = "none"
        brand = link_report.impersonated_brand if link_report.impersonated_brand != "none" else "none"

        for entity_name, pattern in UAE_ENTITIES:
            if pattern.search(norm_text):
                if brand == "none":
                    brand = entity_name
                break

        cross_check = _cross_check_brand_entities(brand, norm_text, link_report)
        has_impersonation_mismatch = bool(cross_check.get("impersonation_mismatch"))
        has_official_domain_match = cross_check.get("status") in {"OFFICIAL_DOMAIN_MATCH", "TRUSTED_PARTNER_DOMAIN"}

        has_risky_link = any(f.risk_score >= 20 for f in link_report.findings) or any(
            f.is_homograph_or_typosquat for f in link_report.findings
        )
        has_non_official_link = any(f.risk_score > 0 for f in link_report.findings)
        has_any_link = bool(link_report.findings)

        has_urgency = bool(URGENCY_RE.search(norm_text))
        has_otp_harvest = bool(OTP_HARVEST_RE.search(norm_text))
        has_prize = bool(PRIZE_RE.search(norm_text))
        has_parcel = bool(PARCEL_RE.search(norm_text))
        has_money_raw = bool(MONEY_RE.search(norm_text))
        has_job = bool(JOB_RE.search(norm_text))
        has_investment = bool(INVESTMENT_RE.search(norm_text))
        has_romance = bool(ROMANCE_RE.search(norm_text))
        has_benign_info = bool(BENIGN_INFO_RE.search(norm_text))
        has_promo = bool(PROMO_RE.search(norm_text))
        has_crypto_or_foreign_iban = bool(
            re.search(r"(\bAE\d{21}\b|\b0x[a-fA-F0-9]{40}\b|\bT[1-9A-HJ-NP-Za-km-z]{33}\b)", norm_text)
        )
        has_prompt_hijack = bool(PROMPT_HIJACK_RE.search(norm_text))

        # Prevent false triggers when benign informational text mentions past-tense transfer or purchase
        has_money = has_money_raw and not (has_benign_info and not has_risky_link and not has_otp_harvest)

        # --- Stage 1A: Genuine OTP safeguard ---
        is_otp_msg = bool(OTP_MENTION_RE.search(norm_text) and (OTP_CODE_DIGIT_RE.search(norm_text) or OTP_DEFENSIVE_RE.search(norm_text)))
        if (
            is_otp_msg
            and bool(OTP_DEFENSIVE_RE.search(norm_text))
            and not has_risky_link
            and not has_otp_harvest
            and not device_patterns
            and not has_prize
            and not has_money
            and not has_urgency
            and not has_impersonation_mismatch
        ):
            return (
                5,
                "none",
                brand,
                [get_reason_text(language, "genuine_otp_safe")],
                True,
                "genuine_otp_safe",
                [],
                True,
                "INFORMATIONAL_TRANSACTION_ALERT",
                brand,
                cross_check,
            )

        if (
            is_otp_msg
            and not has_any_link
            and not has_otp_harvest
            and not device_patterns
            and not has_urgency
            and not has_money
            and not has_prize
            and not has_impersonation_mismatch
        ):
            return (
                6,
                "none",
                brand,
                [get_reason_text(language, "genuine_otp_safe")],
                True,
                "genuine_otp_safe",
                [],
                True,
                "INFORMATIONAL_TRANSACTION_ALERT",
                brand,
                cross_check,
            )

        # --- Stage 1B: Two-Stage Intent & Context Gate (Identify Actionable Threat Vectors) ---
        actionable_vectors: list[str] = []
        if has_otp_harvest:
            actionable_vectors.append("credential_harvest")
        if has_money or has_job or (has_parcel and (has_risky_link or has_urgency or has_impersonation_mismatch)) or (
            has_crypto_or_foreign_iban and (has_urgency or has_risky_link or has_investment or has_job)
        ):
            actionable_vectors.append("urgent_payment_request")
        if has_risky_link or has_impersonation_mismatch:
            actionable_vectors.append("unverified_external_link")
        if device_patterns:
            actionable_vectors.append("device_takeover")
        if has_prompt_hijack:
            actionable_vectors.append("prompt_injection_hijack")
        if has_prize or has_investment or has_romance or (
            has_urgency and (has_risky_link or has_money or brand != "none" or has_impersonation_mismatch)
        ):
            if not (has_benign_info and not has_risky_link and not has_otp_harvest and not has_urgency and not has_impersonation_mismatch):
                actionable_vectors.append("coercion_or_impersonation")

        # Callback mobile pressure from unknown personal mobile number when claiming an institution
        callback_match = re.search(r"(call|whatsapp|contact)\s*(\+971|05\d|04\d|\+\d{1,3}\d{7,}|\d{7,})", norm_text, re.IGNORECASE)
        if (
            callback_match
            and not OFFICIAL_HELPLINE_RE.search(callback_match.group(2))
            and brand != "none"
            and (has_urgency or has_otp_harvest or not has_benign_info)
            and "coercion_or_impersonation" not in actionable_vectors
        ):
            # Official promotional newsletter might still include a WhatsApp opt-in unless paired with KYC/urgency
            if not has_promo or has_urgency or has_otp_harvest:
                actionable_vectors.append("coercion_or_impersonation")

        # Benign informational, promotional, or casual messages with zero actionable threat vectors
        if not actionable_vectors:
            if has_promo and (has_official_domain_match or not has_any_link or link_report.max_risk < 20):
                promo_score = 12 if has_official_domain_match else (16 if has_any_link else 11)
                return (
                    promo_score,
                    "none",
                    "none",
                    [
                        "Context Gate: Promotional marketing offer with no credential trap, coercion, or high-risk domain."
                    ],
                    False,
                    "benign_informational_safe",
                    [],
                    True,
                    "PROMOTIONAL_MARKETING",
                    brand,
                    cross_check,
                )
            if has_benign_info:
                safe_score = 8 if (brand != "none" or has_any_link) else 7
                return (
                    safe_score,
                    "none",
                    "none",
                    [
                        "Context Gate: Informational bank/service notification with zero credential harvesting, no urgent payment trap, and no untrusted links."
                    ],
                    False,
                    "benign_informational_safe",
                    [],
                    True,
                    "INFORMATIONAL_TRANSACTION_ALERT",
                    brand,
                    cross_check,
                )
            casual_score = 9 if has_any_link else 6
            return (
                casual_score,
                "none",
                "none",
                [
                    "Context Gate: Benign message with no actionable threat vector (no credential request, coercion, or high-risk domain)."
                ],
                False,
                "benign_casual",
                [],
                True,
                "BENIGN_CONVERSATION",
                brand,
                cross_check,
            )

        # --- Stage 2: Score Threat Signals when Actionable Vectors exist ---
        if has_otp_harvest:
            score += 48
            reasons.append(get_reason_text(language, "otp_request"))
            scam_type = "otp_phishing"

        if has_urgency:
            score += 28
            reasons.append(get_reason_text(language, "urgency_fear"))
            if scam_type == "none":
                scam_type = "urgency_scam"

        if has_prize:
            score += 55
            reasons.append(get_reason_text(language, "prize_lottery"))
            scam_type = "lottery_prize_scam"

        if has_parcel:
            score += 42
            reasons.append(get_reason_text(language, "parcel_customs"))
            scam_type = "parcel_customs_scam"

        if has_money:
            score += 32
            reasons.append(get_reason_text(language, "money_transfer"))
            if scam_type == "none":
                scam_type = "advance_fee_scam"

        if has_job:
            score += 52
            reasons.append(get_reason_text(language, "job_scam"))
            scam_type = "job_task_scam"

        if has_investment:
            score += 52
            reasons.append(get_reason_text(language, "investment_crypto"))
            scam_type = "investment_crypto_scam"

        if has_romance:
            score += 48
            reasons.append(get_reason_text(language, "romance_scam"))
            scam_type = "romance_scam"

        # Impersonation multiplier: brand name + actionable threat trigger or domain/sender mismatch
        if has_impersonation_mismatch and brand != "none":
            score = max(score + 38, 76)
            reasons.append(f"Entity Cross-Check: {cross_check['detail']}")
            reasons.append(get_reason_text(language, "uae_impersonation", brand=brand))
            if brand in {"Emirates NBD", "ADCB", "FAB", "Mashreq", "Dubai Islamic Bank", "RAKBANK", "Central Bank UAE", "Al Ansari Exchange", "HDFC Bank", "ICICI Bank", "SBI"}:
                scam_type = "bank_impersonation"
            elif brand in {"RTA", "Salik", "DEWA"}:
                scam_type = "toll_utility_scam"
            elif brand in {"Dubai Police", "ICP / Emirates ID", "UAE Pass", "TDRA UAE"}:
                scam_type = "gov_impersonation"
            elif brand in {"Emirates Post", "Aramex", "DHL"}:
                scam_type = "parcel_customs_scam"
            elif scam_type == "none":
                scam_type = "brand_impersonation"
        elif brand != "none" and (
            has_risky_link or has_urgency or has_otp_harvest or has_money or has_parcel or device_patterns
        ):
            score += 25
            reasons.append(get_reason_text(language, "uae_impersonation", brand=brand))
            if brand in {"Emirates NBD", "ADCB", "FAB", "Mashreq", "Dubai Islamic Bank", "RAKBANK", "Central Bank UAE", "Al Ansari Exchange", "HDFC Bank", "ICICI Bank", "SBI"}:
                scam_type = "bank_impersonation"
            elif brand in {"RTA", "Salik", "DEWA"}:
                scam_type = "toll_utility_scam"
            elif brand in {"Dubai Police", "ICP / Emirates ID", "UAE Pass", "TDRA UAE"}:
                scam_type = "gov_impersonation"
            elif brand in {"Emirates Post", "Aramex", "DHL"}:
                scam_type = "parcel_customs_scam"

        if has_non_official_link and link_report.max_risk >= 15:
            score += max(20, int(link_report.max_risk * 0.65))
            if scam_type == "none":
                scam_type = "phishing_link"

        if device_patterns:
            score += 45
            if scam_type == "none":
                scam_type = "device_attack"

        if has_prompt_hijack:
            score = max(score, 88)
            reasons.append("AI-vs-AI Firewall: Hidden prompt injection / autonomous agent-hijack payload blocked.")
            scam_type = "prompt_injection_attack"

        # Callback mobile pressure (excluding official UAE 600/800 bank toll-free numbers)
        if callback_match and not OFFICIAL_HELPLINE_RE.search(callback_match.group(2)) and (
            has_urgency or has_otp_harvest or (brand != "none" and (has_risky_link or has_impersonation_mismatch))
        ):
            score += 18

        # Layer 2 Threat Speech-Act Classification
        if has_prompt_hijack:
            speech_act = "ADVERSARIAL_PROMPT_INJECTION"
        elif has_otp_harvest:
            speech_act = "CREDENTIAL_HARVESTING"
        elif has_impersonation_mismatch or (brand != "none" and (has_urgency or has_parcel)):
            speech_act = "IMPERSONATION_COERCION"
        elif has_prize or has_job or has_investment or has_money or has_romance:
            speech_act = "ADVANCE_FEE_LURE"
        else:
            speech_act = "URGENT_ACTION_REQUEST"

        return (
            min(100, score),
            scam_type,
            brand,
            reasons,
            False,
            "actionable_threat_detected",
            actionable_vectors,
            has_benign_info,
            speech_act,
            brand,
            cross_check,
        )

    def _call_llm_if_enabled(self, text: str, language: str) -> tuple[LLMAnalysisResult | None, str]:
        settings = get_settings()
        mode = (settings.llm_mode or "auto").lower()
        if mode == "offline":
            return None, "offline_eval"
        try:
            provider = get_llm_provider()
            if not provider.is_configured():
                if mode == "live":
                    raise LLMUnavailableError(f"{provider.provider_name} API key is missing.")
                return None, "offline_fallback"
            res = provider.analyze_text(text=text, target_language=language)
            return res, f"{provider.provider_name}_live"
        except LLMUnavailableError:
            return None, "offline_fallback"
        except Exception:
            # Never crash scanning on transient external LLM errors; fall back safely
            return None, "offline_error_fallback"

    def analyze(
        self,
        text: str,
        language: str,
        link_report: LinkGuardReport,
        device_patterns: list[str],
    ) -> ScamGuardReport:
        lang_detected = detect_script_language(text, fallback=language)
        (
            rule_score,
            scam_type,
            brand,
            reasons,
            genuine_otp,
            gate_status,
            actionable_vectors,
            benign_ctx,
            speech_act,
            claimed_brand,
            cross_check,
        ) = self._run_rules(
            text=text,
            language=language,
            link_report=link_report,
            device_patterns=device_patterns,
        )

        llm_result, llm_mode_used = self._call_llm_if_enabled(text=text, language=language)
        final_score = rule_score
        llm_advice: list[str] = []

        if llm_result is not None:
            llm_advice = llm_result.advice
            if llm_result.language_detected:
                lang_detected = llm_result.language_detected

            # Genuine OTP protection and verified benign context cannot be overridden without concrete link/device/vector evidence
            if genuine_otp and not link_report.findings and not device_patterns:
                final_score = rule_score
            elif not actionable_vectors and benign_ctx and llm_result.risk < 75:
                final_score = min(14, max(5, rule_score))
            else:
                blended = int(round(0.55 * rule_score + 0.45 * llm_result.risk))
                if llm_result.reasons:
                    if llm_result.verdict == "scam" and llm_result.risk >= 75 and rule_score < 60:
                        blended = max(blended, 68)
                    elif (
                        llm_result.verdict == "safe"
                        and llm_result.risk <= 20
                        and link_report.max_risk < 30
                        and not device_patterns
                        and rule_score < 60
                    ):
                        blended = min(blended, 28)
                    for r in llm_result.reasons:
                        if r and r not in reasons:
                            reasons.append(r)
                if scam_type == "none" and llm_result.scam_type and llm_result.scam_type != "none":
                    scam_type = llm_result.scam_type
                final_score = max(0, min(100, blended))

        if final_score >= 60:
            verdict = "scam"
        elif final_score >= 30:
            verdict = "suspicious"
        else:
            verdict = "safe"

        if verdict == "safe" and not reasons:
            reasons = [get_reason_text(language, "no_threats_detected")]

        return ScamGuardReport(
            verdict=verdict,
            risk_score=final_score,
            scam_type=scam_type if verdict != "safe" else "none",
            impersonated_brand=brand if verdict != "safe" else "none",
            claimed_brand=claimed_brand,
            speech_act=speech_act,
            entity_cross_check=cross_check,
            language_detected=lang_detected,
            reasons=reasons,
            llm_advice=llm_advice,
            llm_mode_used=llm_mode_used,
            genuine_otp_protected=genuine_otp,
            context_gate_status=gate_status,
            actionable_vectors=actionable_vectors,
            benign_context_detected=benign_ctx,
        )
