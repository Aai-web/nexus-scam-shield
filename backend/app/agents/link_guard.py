"""LinkGuard Agent: URL extraction, safe unshortening, TLD/age heuristics, Safe Browsing, and UAE brand typosquat detection."""

from dataclasses import dataclass, field
import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

import httpx

from app.config import get_settings
from app.i18n import get_reason_text
from app.schemas import LinkFinding

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u2060\u00ad]")
CONFUSABLE_CHAR_MAP = str.maketrans({
    # Cyrillic lowercase & uppercase lookalikes
    "а": "a", "А": "A",
    "е": "e", "Е": "E",
    "о": "o", "О": "O",
    "р": "p", "Р": "P",
    "с": "c", "С": "C",
    "х": "x", "Х": "X",
    "у": "y", "У": "Y",
    "і": "i", "І": "I",
    "ј": "j", "Ј": "J",
    "ѕ": "s", "Ѕ": "S",
    "һ": "h", "Һ": "H",
    "ԁ": "d", "Ԁ": "D",
    "ԝ": "w", "Ԝ": "W",
    "к": "k", "К": "K",
    "м": "m", "М": "M",
    "т": "t", "Т": "T",
    "в": "b", "В": "B",
    # Greek lookalikes
    "α": "a", "Α": "A",
    "ε": "e", "Ε": "E",
    "ο": "o", "Ο": "O",
    "ρ": "p", "Ρ": "P",
    "τ": "t", "Τ": "T",
    "κ": "k", "Κ": "K",
    "ν": "v", "Ν": "N",
    "ι": "i", "Ι": "I",
    # Latin IPA/extended lookalikes
    "ɡ": "g", "ɩ": "i", "ı": "i",
})

# Matches http(s) URLs, www.* URLs, or bare domains with known/suspicious TLDs (avoids matching AED 45.50).
URL_REGEX = re.compile(
    r"(?:https?://[^\s<>\"'()]+)|"
    r"(?:\bwww\.[a-zA-Z0-9\u0370-\u04ff-]+(?:\.[a-zA-Z0-9\u0370-\u04ff-]+)+(?:/[^\s<>\"'()]*)?)|"
    r"(?:\b[a-zA-Z0-9\u0370-\u04ff-]{2,}(?:\.[a-zA-Z0-9\u0370-\u04ff-]+)*\.(?:com|net|org|ae|gov\.ae|in|co\.in|sbi|xyz|top|click|icu|buzz|info|online|site|shop|vip|live|club|cfd|sbs|tk|ml|ga|cf|gq|ly|gl|co|io|me|link|app|apk)(?:/[^\s<>\"'()]*)?)",
    re.IGNORECASE,
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "shorturl.at",
    "ow.ly",
    "rebrand.ly",
    "tiny.cc",
    "goo.gl",
    "s.id",
    "v.gd",
    "clck.ru",
    "short.gy",
}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "icu",
    "buzz",
    "club",
    "online",
    "site",
    "shop",
    "vip",
    "live",
    "cfd",
    "sbs",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "info",
    "link",
}

OFFICIAL_UAE_DOMAINS: dict[str, set[str]] = {
    "Emirates NBD": {"emiratesnbd.com", "emiratesnbd.ae"},
    "ADCB": {"adcb.com"},
    "FAB": {"bankfab.com"},
    "Mashreq": {"mashreq.com", "mashreqbank.com"},
    "Dubai Islamic Bank": {"dib.ae"},
    "RAKBANK": {"rakbank.ae"},
    "Dubai Police": {"dubaipolice.gov.ae"},
    "ICP / Emirates ID": {"icp.gov.ae", "u.ae", "uaepass.ae"},
    "RTA": {"rta.ae"},
    "Salik": {"salik.ae"},
    "DEWA": {"dewa.gov.ae"},
    "Emirates Post": {"emiratespost.ae"},
    "e& / Etisalat": {"etisalat.ae", "eand.com"},
    "du": {"du.ae"},
    "Aramex": {"aramex.com"},
    "DHL": {"dhl.com"},
    "Emirates": {"emirates.com"},
    "Noon": {"noon.com"},
    "Amazon UAE": {"amazon.ae"},
}

TRUSTED_GLOBAL_DOMAINS: dict[str, set[str]] = {
    "Google": {"google.com", "accounts.google.com", "myaccount.google.com", "gmail.com"},
    "Apple": {"apple.com", "icloud.com"},
    "Microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com"},
    "Amazon": {"amazon.com"},
    "Meta / WhatsApp": {"whatsapp.com", "meta.com"},
    "GitHub": {"github.com"},
    "PayPal": {"paypal.com"},
    "Stripe": {"stripe.com"},
    "Visa": {"visa.com"},
    "Mastercard": {"mastercard.com"},
    "FedEx": {"fedex.com"},
    "UPS": {"ups.com"},
    "Dubai Chamber": {"dubaichamber.com", "dubaichamberdigital.com"},
    "Al Ansari Exchange": {"alansariexchange.com"},
    "Careem": {"careem.com"},
    "Talabat": {"talabat.com"},
    "HDFC Bank": {"hdfcbank.com"},
    "ICICI Bank": {"icicibank.com"},
    "SBI": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"},
}

BRAND_KEYWORDS: dict[str, list[str]] = {
    "Emirates NBD": ["emiratesnbd", "enbd", "emirates-nbd"],
    "ADCB": ["adcb"],
    "FAB": ["bankfab", "fabbank", "firstabudhabi"],
    "Mashreq": ["mashreq"],
    "Dubai Islamic Bank": ["dibbank", "dubaiislamic"],
    "RAKBANK": ["rakbank"],
    "Dubai Police": ["dubaipolice", "dubai-police", "moiuae"],
    "ICP / Emirates ID": ["emiratesid", "emirates-id", "icpuae", "icp-uae", "uaepass"],
    "RTA": ["rtadubai", "rta-dubai", "rtafine", "rta-ae"],
    "Salik": ["salik"],
    "DEWA": ["dewa"],
    "Emirates Post": ["emiratespost", "emirates-post", "epg"],
    "e& / Etisalat": ["etisalat", "eand"],
    "Aramex": ["aramex"],
    "DHL": ["dhl"],
    "HDFC Bank": ["hdfc", "hdfcbank"],
    "ICICI Bank": ["icici", "icicibank"],
    "SBI": ["onlinesbi", "sbibank", "sbiyono"],
    "Amazon": ["amazon", "amzn"],
    "Apple": ["appleid", "apple", "icloud"],
    "Google": ["google", "gmail"],
    "PayPal": ["paypal"],
    "Noon": ["nooncom", "noonshop"],
    "Careem": ["careem"],
    "Talabat": ["talabat"],
    "Al Ansari Exchange": ["alansari", "al-ansari"],
}

SUSPICIOUS_PATH_TOKENS = (
    "kyc",
    "verify",
    "otp",
    "login",
    "update",
    "fine",
    "customs",
    "fee",
    "claim",
    "prize",
    "reward",
    "unlock",
    "salik",
    "emirates",
    ".apk",
)


def normalize_obfuscated_text(text: str) -> str:
    """Layer 1 structural & linguistic normalization for obfuscated URLs, defanged dots, and zero-width chars."""
    if not text:
        return ""
    cleaned = ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    # Reconstruct spaced or defanged protocols: "h t t p s ://", "hxxps://", "http[:]//"
    cleaned = re.sub(
        r"\bh\s*[tx]\s*[tx]\s*p(\s*s)?\s*(?:\[\s*:\s*\]|:)\s*/\s*/",
        lambda m: f"http{'s' if m.group(1) else ''}://",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Reconstruct defanged domain dots like "enbd[.]support[.]com" or "apple(dot)com" without touching decimals like 45.50
    for _ in range(3):
        updated = re.sub(
            r"([A-Za-z0-9\u0370-\u04ff-]+)\s*(?:\[\s*\.\s*\]|\[\s*dot\s*\]|\(\s*\.\s*\)|\(\s*dot\s*\)|\{\s*\.\s*\})\s*([A-Za-z0-9\u0370-\u04ff-]{2,})",
            r"\1.\2",
            cleaned,
            flags=re.IGNORECASE,
        )
        if updated == cleaned:
            break
        cleaned = updated
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    return cleaned.strip()


def _fold_confusable_script(domain: str) -> tuple[str, bool]:
    """Return (ascii_folded_domain, had_confusable_non_ascii_chars)."""
    folded = domain.translate(CONFUSABLE_CHAR_MAP).lower().strip(".")
    had_confusable = folded != domain.lower().strip(".") or any(ord(ch) > 127 for ch in domain)
    return folded, had_confusable


def extract_urls(text: str) -> list[str]:
    """Extract unique URLs from message text in appearance order (after Layer 1 de-obfuscation)."""
    if not text:
        return []
    normalized_text = normalize_obfuscated_text(text)
    found: list[str] = []
    seen: set[str] = set()
    for match in URL_REGEX.findall(normalized_text):
        cleaned = match.rstrip(".,;:!?)\"'")
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            found.append(cleaned)
    return found


def _normalize_url(raw_url: str) -> str:
    raw = raw_url.strip()
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        return f"https://{raw}"
    return raw


def _domain_matches_official(domain: str, official_set: set[str]) -> bool:
    return any(domain == off or domain.endswith(f".{off}") for off in official_set)


def is_official_uae_domain(domain: str) -> str | None:
    """Return official UAE brand name if domain is genuinely official, else None."""
    d = domain.lower().strip(".")
    for brand, domains in OFFICIAL_UAE_DOMAINS.items():
        if _domain_matches_official(d, domains):
            return brand
    return None


def is_trusted_allowlisted_domain(domain: str) -> str | None:
    """Return verified brand if domain belongs to either official UAE or trusted global allowlists."""
    uae_match = is_official_uae_domain(domain)
    if uae_match:
        return uae_match
    d = domain.lower().strip(".")
    for brand, domains in TRUSTED_GLOBAL_DOMAINS.items():
        if _domain_matches_official(d, domains):
            return brand
    return None


def _deobfuscate_homoglyphs(label: str) -> str:
    return (
        label.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def detect_brand_typosquat(domain: str) -> str | None:
    """Detect if a non-official or homoglyph-spoofed domain impersonates/typosquats a UAE or global brand."""
    raw_d = domain.lower().strip(".")
    folded_d, has_confusable = _fold_confusable_script(raw_d)
    if not has_confusable and is_trusted_allowlisted_domain(raw_d):
        return None
    if has_confusable:
        spoofed_trusted = is_trusted_allowlisted_domain(folded_d)
        if spoofed_trusted:
            return spoofed_trusted
    norm = _deobfuscate_homoglyphs(folded_d)
    sld = norm.split(".")[0]
    for brand, tokens in BRAND_KEYWORDS.items():
        for tok in tokens:
            if tok in norm:
                return brand
            if len(tok) >= 5 and _levenshtein(sld, tok) <= 2:
                return brand
    return None


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_private_host(host: str) -> bool:
    """SSRF guard: prevent unshortener from connecting to localhost or private IP ranges."""
    lower = host.lower()
    if lower in {"localhost", "127.0.0.1", "::1"} or lower.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def unshorten_url(url: str, timeout: float = 2.5) -> str:
    """Follow redirects safely with SSRF checks; returns original URL if unreachable."""
    settings = get_settings()
    if not settings.enable_url_unshortening:
        return url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not host or _is_private_host(host):
        return url
    try:
        with httpx.Client(follow_redirects=True, timeout=timeout, max_redirects=3) as client:
            resp = client.head(url)
            return str(resp.url)
    except Exception:
        return url


def check_google_safe_browsing(urls: list[str]) -> set[str]:
    """Optional Google Safe Browsing v4 Lookup API check; returns flagged URLs."""
    api_key = get_settings().google_safe_browsing_api_key.strip()
    if not api_key or not urls:
        return set()
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    body = {
        "client": {"clientId": "nexus-scam-shield", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls[:10]],
        },
    }
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.post(endpoint, json=body)
            if resp.status_code != 200:
                return set()
            matches = resp.json().get("matches", [])
            return {m.get("threat", {}).get("url", "") for m in matches if m.get("threat")}
    except Exception:
        return set()


@dataclass
class LinkGuardReport:
    findings: list[LinkFinding] = field(default_factory=list)
    max_risk: int = 0
    impersonated_brand: str = "none"
    fired: bool = False


class LinkGuardAgent:
    """Analyses URLs inside messages or standalone link checks."""

    def analyze(self, text_or_url: str, language: str = "en", allow_network: bool = True) -> LinkGuardReport:
        urls = extract_urls(text_or_url)
        if not urls:
            return LinkGuardReport()

        report = LinkGuardReport(fired=True)
        normalized_list = [_normalize_url(u) for u in urls]
        gsb_hits = check_google_safe_browsing(normalized_list) if allow_network else set()

        for raw_url, norm_url in zip(urls, normalized_list):
            parsed = urlparse(norm_url)
            domain = (parsed.hostname or "").lower()
            is_shortened = domain in SHORTENER_DOMAINS
            resolved = unshorten_url(norm_url) if (allow_network and is_shortened) else norm_url
            resolved_parsed = urlparse(resolved)
            raw_domain = (resolved_parsed.hostname or domain).lower()
            folded_domain, has_confusable_homoglyph = _fold_confusable_script(raw_domain)
            resolved_domain = raw_domain

            official_brand = None if has_confusable_homoglyph else is_official_uae_domain(resolved_domain)
            trusted_brand = None if has_confusable_homoglyph else (official_brand or is_trusted_allowlisted_domain(resolved_domain))
            typosquat_brand = None if trusted_brand else detect_brand_typosquat(resolved_domain)
            tld = folded_domain.rsplit(".", 1)[-1] if "." in folded_domain else ""
            is_suspicious_tld = tld in SUSPICIOUS_TLDS and trusted_brand is None
            is_punycode = "xn--" in folded_domain or has_confusable_homoglyph
            is_ip = _is_ip_literal(folded_domain)
            gsb_flagged = norm_url in gsb_hits or resolved in gsb_hits

            score = 0
            reasons: list[str] = []

            if trusted_brand:
                score = 0
            else:
                if gsb_flagged:
                    score += 85
                    reasons.append(get_reason_text(language, "safe_browsing_hit", domain=resolved_domain))
                if typosquat_brand:
                    score += 65
                    reasons.append(
                        get_reason_text(
                            language, "typosquat_domain", domain=resolved_domain, brand=typosquat_brand
                        )
                    )
                    report.impersonated_brand = typosquat_brand
                if is_shortened:
                    score += 35
                    reasons.append(
                        get_reason_text(language, "shortened_or_suspicious_link", domain=domain)
                    )
                if is_suspicious_tld:
                    score += 30
                    if not typosquat_brand and not is_shortened:
                        reasons.append(
                            get_reason_text(language, "shortened_or_suspicious_link", domain=resolved_domain)
                        )
                if is_punycode or is_ip:
                    score += 55 if has_confusable_homoglyph else 45
                    reasons.append(
                        get_reason_text(language, "ip_or_punycode_url", domain=resolved_domain)
                    )
                    if has_confusable_homoglyph and typosquat_brand:
                        score = max(score, 85)
                path_lower = f"{resolved_parsed.path}?{resolved_parsed.query}".lower()
                if any(tok in path_lower for tok in SUSPICIOUS_PATH_TOKENS):
                    score += 20
                    if not reasons:
                        reasons.append(
                            get_reason_text(language, "shortened_or_suspicious_link", domain=resolved_domain)
                        )
                if path_lower.endswith(".apk") or ".apk" in path_lower or tld == "apk":
                    score = max(score, 85)
                    reasons.append(get_reason_text(language, "apk_install"))

                # Clean generic HTTPS domains without TLD/path anomalies stay low risk (avoid false positives)
                if score == 0:
                    score = 6

            score = min(100, score)
            report.max_risk = max(report.max_risk, score)
            report.findings.append(
                LinkFinding(
                    original_url=raw_url,
                    resolved_url=resolved,
                    domain=resolved_domain,
                    is_shortened=is_shortened,
                    is_suspicious_tld=is_suspicious_tld,
                    is_homograph_or_typosquat=bool(typosquat_brand or is_punycode),
                    impersonated_brand=typosquat_brand or trusted_brand,
                    safe_browsing_flagged=gsb_flagged,
                    risk_score=score,
                    reasons=reasons,
                )
            )

        return report
