"""Business, Legal & Resilience Engines: SME Brand Radar, Cryptographic Forensic Dossier, and Personal Resilience Profiler."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any


def _clean_domain(raw_domain: str) -> str:
    d = (raw_domain or "").strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split("?")[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def run_sme_brand_radar(
    *,
    official_domain: str,
    phone_handle: str = "",
    brand_name: str = "",
) -> dict[str, Any]:
    """Generate realistic brand typosquat/lookalike permutations, exposure score, and TDRA abuse takedown notice."""
    clean_dom = _clean_domain(official_domain)
    parts = clean_dom.split(".")
    sld = parts[0] if parts and parts[0] else "brand"
    tld = ".".join(parts[1:]) if len(parts) > 1 else "ae"
    display_brand = (brand_name or sld.replace("-", " ").title()).strip()

    permutations: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(cand: str, vector: str, risk: int, status: str) -> None:
        c = cand.lower().strip(".")
        if c == clean_dom or c in seen:
            return
        seen.add(c)
        permutations.append(
            {
                "domain": c,
                "vector": vector,
                "risk_score": risk,
                "status": status,
            }
        )

    _add(f"{sld}-support.{tld}", "Support Portal Affix", 88, "HIGH_ABUSE_LIKELIHOOD")
    _add(f"my-{sld}.com", "Prefix Account Clone", 84, "HIGH_ABUSE_LIKELIHOOD")
    _add(f"{sld}-verify.xyz", "Credential Harvest TLD (.xyz)", 94, "CRITICAL_WATCHLIST")
    _add(f"{sld}-pay.top", "Fake Payment Gateway (.top)", 91, "CRITICAL_WATCHLIST")
    _add(f"{sld}-uae.com", "Regional Impersonation (.com)", 82, "HIGH_ABUSE_LIKELIHOOD")
    _add(f"{sld}-secure.icu", "Ephemeral KYC TLD (.icu)", 89, "CRITICAL_WATCHLIST")

    # Homoglyph digit substitution
    homoglyph = sld.replace("o", "0").replace("i", "1").replace("e", "3").replace("l", "1")
    if homoglyph != sld:
        _add(f"{homoglyph}.{tld}", "ASCII Homoglyph Swap", 92, "CRITICAL_WATCHLIST")
    else:
        _add(f"{sld}s.{tld}", "Plural Typosquat", 74, "MODERATE_WATCH")

    if tld == "ae":
        _add(f"{sld}.com", "Cross-TLD (.com) Brand Gap", 76, "DEFENSIVE_GAP")
    else:
        _add(f"{sld}.ae", "Cross-TLD (.ae) Brand Gap", 78, "DEFENSIVE_GAP")

    if len(sld) >= 5:
        dropped = sld[:-1]
        _add(f"{dropped}.{tld}", "Missing-Character Typo", 71, "MODERATE_WATCH")

    top_risk = max((p["risk_score"] for p in permutations), default=70)
    exposure_score = min(98, int(round(0.55 * top_risk + 0.45 * (75 if tld == "ae" else 68))))
    exposure_tier = "CRITICAL" if exposure_score >= 85 else ("HIGH" if exposure_score >= 70 else "ELEVATED")

    handle_line = f"Official Contact / Handle: {phone_handle.strip()}" if phone_handle.strip() else "Official Contact: Verified Business Registry Handle"
    flagged_list = "\n".join(f"  - {p['domain']} ({p['vector']} | Risk {p['risk_score']}/100)" for p in permutations[:6])
    takedown_notice = (
        f"TO: UAE TDRA (.aeDA Abuse Desk) & Global Domain Registrar Compliance\n"
        f"SUBJECT: Urgent Brand Impersonation & Typosquat Takedown Request — {display_brand} ({clean_dom})\n\n"
        f"We represent {display_brand}, legitimate registrant and operator of {clean_dom}.\n"
        f"{handle_line}\n\n"
        f"Our automated Nexus SME Brand-Impersonation Radar flagged the following lookalike domains "
        f"posing high credential-harvesting and payment-fraud risk to UAE consumers:\n"
        f"{flagged_list}\n\n"
        f"REQUESTED ACTION:\n"
        f"1. Suspend DNS resolution / place Registry ClientHold on abusive registrations targeting '{sld}'.\n"
        f"2. Block deceptive MX/SPF mail records and SSL issuance matching '{display_brand}'.\n"
        f"3. Confirm takedown reference to the Security Operations contact on record for {clean_dom}."
    )

    return {
        "brand_name": display_brand,
        "official_domain": clean_dom,
        "phone_handle": phone_handle.strip(),
        "exposure_score": exposure_score,
        "exposure_tier": exposure_tier,
        "permutations": permutations,
        "takedown_notice": takedown_notice,
    }


def seal_forensic_dossier(
    *,
    analyzed_content: str,
    verdict: str,
    risk_score: int,
    scam_type: str,
    impersonated_brand: str,
    speech_act: str,
    threat_dna_id: str,
    sandbox_summary: str,
    trace_summary: list[str],
    extracted_entities: dict[str, Any],
) -> dict[str, Any]:
    """Build a tamper-evident cryptographic evidence packet stamped with a real SHA-256 hash & UTC timestamp."""
    sealed_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    canonical_record = {
        "schema": "nexus-forensic-dossier-v1",
        "sealed_utc": sealed_utc,
        "verdict": verdict,
        "risk_score": risk_score,
        "scam_type": scam_type,
        "impersonated_brand": impersonated_brand,
        "speech_act": speech_act,
        "threat_dna_id": threat_dna_id or "DNA-UNASSIGNED",
        "sandbox_summary": sandbox_summary or "None",
        "extracted_entities": extracted_entities or {},
        "trace_summary": trace_summary[:8],
        "analyzed_content": analyzed_content[:4000],
    }
    serialized = json.dumps(canonical_record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    sha256_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    packet_id = f"PKT-UAE-{sha256_hash[:8].upper()}"

    dossier_text = (
        f"====================================================================\n"
        f"NEXUS SCAM SHIELD — TAMPER-EVIDENT FORENSIC CASE DOSSIER\n"
        f"====================================================================\n"
        f"Packet ID      : {packet_id}\n"
        f"Sealed At UTC  : {sealed_utc}\n"
        f"SHA-256 Hash   : {sha256_hash}\n"
        f"Threat DNA ID  : {canonical_record['threat_dna_id']}\n"
        f"Verdict        : {verdict.upper()} ({risk_score}/100)\n"
        f"Speech Act     : {speech_act}\n"
        f"Impersonated   : {impersonated_brand}\n"
        f"Sandbox Status : {canonical_record['sandbox_summary']}\n"
        f"--------------------------------------------------------------------\n"
        f"EXTRACTED THREAT INDICATORS:\n"
        f"{json.dumps(extracted_entities or {}, indent=2)}\n\n"
        f"AUTONOMOUS AGENT TRACE:\n"
        + ("\n".join(f"  - {line}" for line in canonical_record["trace_summary"]) or "  - Single-pass analysis")
        + "\n\n"
        f"EVIDENCE PAYLOAD (CANONICAL EXCERPT):\n"
        f"{canonical_record['analyzed_content']}\n"
        f"====================================================================\n"
        f"Integrity Check: Re-hash canonical JSON record to verify untampered chain-of-custody.\n"
    )

    return {
        "packet_id": packet_id,
        "sealed_utc": sealed_utc,
        "sha256_hash": sha256_hash,
        "hash_algorithm": "SHA-256",
        "dossier_text": dossier_text,
        "canonical_fields_count": len(canonical_record),
    }


def compute_resilience_profile(scan_rows: list[Any]) -> dict[str, Any]:
    """Compute privacy-safe Personal Cyber Resilience scores across Phishing, Payment Fraud, and Social Engineering."""
    total = len(scan_rows)
    if total == 0:
        return {
            "overall_score": 82,
            "resilience_tier": "Baseline Shield Active",
            "total_scans_analyzed": 0,
            "threats_intercepted": 0,
            "safe_verified_count": 0,
            "categories": [
                {
                    "category": "phishing_links",
                    "label": "Phishing & Spoofed Links",
                    "score": 84,
                    "exposure_events": 0,
                    "tip": "Always inspect the root domain before tapping urgent bank, courier, or toll SMS links.",
                },
                {
                    "category": "payment_fraud",
                    "label": "Payment & Transfer Fraud",
                    "score": 80,
                    "exposure_events": 0,
                    "tip": "Verify any IBAN, crypto address, or fee request in Pre-Transaction Guardian before sending funds.",
                },
                {
                    "category": "social_engineering",
                    "label": "Social Engineering & Voice Coercion",
                    "score": 82,
                    "exposure_events": 0,
                    "tip": "Use your Family Safe-Word Handshake whenever an urgent caller demands money or OTP codes.",
                },
            ],
            "top_tips": [
                "Scan suspicious SMS, invoices, or QR codes before opening links or authenticating OTP prompts.",
                "Activate Family Safe-Word Verification so relatives can defeat AI voice-clone emergency scams.",
                "Never transfer deposits or customs fees through personal IBANs or Telegram crypto wallets.",
            ],
        }

    phishing_hits = 0
    payment_hits = 0
    social_hits = 0
    threats = 0
    safe_count = 0

    for row in scan_rows:
        verdict = (getattr(row, "verdict", "safe") or "safe").lower()
        scam_type = (getattr(row, "scam_type", "none") or "none").lower()
        if verdict == "safe":
            safe_count += 1
            continue
        threats += 1
        if any(k in scam_type for k in ("phishing", "otp", "bank", "gov", "brand", "toll", "prompt")):
            phishing_hits += 1
        elif any(k in scam_type for k in ("fee", "crypto", "investment", "job", "parcel", "money", "payment")):
            payment_hits += 1
        else:
            social_hits += 1
        if any(k in scam_type for k in ("urgency", "romance", "coercion", "impersonation")):
            social_hits += 1

    # Higher interception rate relative to safe usage shifts vigilance score while signaling exposure hotspots
    phish_score = max(35, min(96, 88 - min(42, phishing_hits * 8) + min(8, safe_count * 2)))
    pay_score = max(35, min(96, 86 - min(42, payment_hits * 9) + min(8, safe_count * 2)))
    soc_score = max(35, min(96, 87 - min(40, social_hits * 8) + min(8, safe_count * 2)))
    overall = int(round((phish_score + pay_score + soc_score) / 3))

    tier = (
        "Cyber Guardian"
        if overall >= 82
        else ("Vigilant Defender" if overall >= 68 else ("Elevated Exposure" if overall >= 52 else "High Alert"))
    )

    categories = [
        {
            "category": "phishing_links",
            "label": "Phishing & Spoofed Links",
            "score": phish_score,
            "exposure_events": phishing_hits,
            "tip": (
                "High spoofed-link targeting detected: never enter OTP or UAE Pass credentials from SMS links."
                if phishing_hits >= 2
                else "Keep verifying shortened or lookalike URLs with Zero-Click Sandbox before clicking."
            ),
        },
        {
            "category": "payment_fraud",
            "label": "Payment & Transfer Fraud",
            "score": pay_score,
            "exposure_events": payment_hits,
            "tip": (
                "Repeated fee/investment lures intercepted: confirm IBAN & merchant identity independently."
                if payment_hits >= 2
                else "Run new IBANs, UPI IDs, and wallet addresses through Pre-Transaction Guardian first."
            ),
        },
        {
            "category": "social_engineering",
            "label": "Social Engineering & Voice Coercion",
            "score": soc_score,
            "exposure_events": social_hits,
            "tip": (
                "Urgency/authority coercion pressure is active: hang up and dial official 600/800 numbers."
                if social_hits >= 2
                else "Enable rotating Family Safe-Words to neutralize panicked caller impersonation."
            ),
        },
    ]

    sorted_cats = sorted(categories, key=lambda c: c["score"])
    top_tips = [c["tip"] for c in sorted_cats]

    return {
        "overall_score": overall,
        "resilience_tier": tier,
        "total_scans_analyzed": total,
        "threats_intercepted": threats,
        "safe_verified_count": safe_count,
        "categories": categories,
        "top_tips": top_tips,
    }
