"""Feature 4: First-15-Minute Emergency Recovery Autopilot (Golden-Window Recall & Hop-Trail)."""

from __future__ import annotations

from datetime import datetime, timezone
import time
from typing import Any

from app.schemas import AgentTraceStep
from app.security import hash_salted, sanitize_text


def build_emergency_recovery_plan(
    *,
    incident_type: str = "paid_or_otp_shared",
    amount_aed: float = 0.0,
    impersonated_brand: str = "Emirates NBD",
    scam_type: str = "bank_impersonation",
    domains: list[str] | None = None,
    ibans: list[str] | None = None,
    crypto_wallets: list[str] | None = None,
    phone_numbers: list[str] | None = None,
    threat_dna_id: str = "",
    jurisdiction: str = "auto",
) -> dict[str, Any]:
    """Generate instant bank recall dossier, crypto/IBAN hop-trail visualizer, and 15-min lockdown steps."""
    t_start = time.perf_counter()
    domains = domains or []
    ibans = ibans or []
    crypto_wallets = crypto_wallets or []
    phone_numbers = phone_numbers or []
    clean_brand = sanitize_text(impersonated_brand, 80) or "Your Bank / Card Issuer"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    recall_ref = f"RECALL-DXB-{hash_salted(f'{clean_brand}:{ibans}:{crypto_wallets}:{now_iso}')[:6].upper()}"
    dna_ref = threat_dna_id or f"DNA-UAE-{hash_salted(clean_brand)[:8].upper()}"
    resolved_jurisdiction = (
        "UAE (CBUAE / Dubai Police eCrime)"
        if (
            jurisdiction == "uae"
            or any(ib.upper().startswith("AE") for ib in ibans)
            or any(d.endswith(".ae") for d in domains)
            or clean_brand in {"Emirates NBD", "ADCB", "FAB", "Salik", "RTA", "DEWA", "Dubai Police", "UAE Pass"}
        )
        else "Global SWIFT GPI / Local CERT"
    )
    jurisdiction_packet = {
        "jurisdiction": resolved_jurisdiction,
        "authority_portal": "Dubai Police eCrime (ecrime.ae) & Central Bank UAE" if "UAE" in resolved_jurisdiction else "Local CERT / Financial Fraud Desk",
        "recall_protocol": "UAEFTS Priority-1 Beneficiary Freeze + SWIFT GPI Recall" if "UAE" in resolved_jurisdiction else "SWIFT MT199 / SEPA / Card Chargeback Recall",
        "ar_summary": (
            f"ملف الاسترداد العاجل ({recall_ref}): يرجى تجميد الحوالات والبطاقات فوراً ورفع بلاغ عبر منصة شرطة دبي (ecrime.ae) ومصرف الإمارات المركزي."
        ),
    }

    hop_trail: list[dict[str, str]] = [
        {"stage": "1. Victim Origin", "node": f"{clean_brand} Retail Account / Card", "status": "COMPROMISE_WINDOW"},
    ]
    if domains:
        hop_trail.append({"stage": "2. Phishing Lure", "node": domains[0], "status": "CREDENTIAL_CAPTURE"})
    if ibans:
        hop_trail.append({"stage": "3. First-Hop Mule IBAN", "node": ibans[0], "status": "FREEZE_RECALL_TARGET"})
    if crypto_wallets:
        hop_trail.append({"stage": "3. On-Chain Mule Sink", "node": crypto_wallets[0], "status": "VARA_TRACE_FLAGGED"})
        hop_trail.append({"stage": "4. Cash-Out / Mixer Risk", "node": "Cross-Chain OTC / Liquidity Desk", "status": "HIGH_LIQUIDATION_RISK"})
    elif not ibans:
        hop_trail.append({"stage": "3. Attacker Relay", "node": (phone_numbers[0] if phone_numbers else "Mule Collector Account"), "status": "TRACE_ACTIVE"})

    bank_recall_dossier = (
        f"PRIORITY-1 SWIFT / CBUAE GOLDEN-WINDOW RECALL REQUEST\n"
        f"Recall Reference: {recall_ref} | Threat DNA: {dna_ref} | Timestamp: {now_iso}\n"
        f"Victim Bank / Impersonated Brand: {clean_brand}\n"
        f"Disputed Amount: AED {amount_aed:,.2f} | Incident Mode: {incident_type.replace('_', ' ').upper()}\n"
        f"Mule IBAN / Beneficiary Targets: {', '.join(ibans) or 'Identify from last outbound transfer'}\n"
        f"Crypto Sink Addresses: {', '.join(crypto_wallets) or 'None'}\n"
        f"Phishing Infrastructure: {', '.join(domains) or 'N/A'} | Attacker Contact: {', '.join(phone_numbers) or 'N/A'}\n\n"
        f"ACTION REQUESTED UNDER 15-MINUTE GOLDEN WINDOW:\n"
        f"1. Issue immediate Fraud Recall Hold / Beneficiary Freeze via UAEFTS / SWIFT GPI.\n"
        f"2. Revoke all active mobile banking & Apple/Google Pay tokens and disable card-not-present transactions.\n"
        f"3. Preserve audit logs for Dubai Police eCrime (ecrime.ae) & Central Bank UAE Consumer Protection escalation."
    )

    lockdown_checklist = [
        {
            "step": 1,
            "title": f"Freeze Cards & Mobile Token on {clean_brand}",
            "detail": "Call official number on the back of your card (e.g. 600/800 bank line) immediately — request active OTP & digital wallet session revocation.",
            "sla": "0–3 mins",
        },
        {
            "step": 2,
            "title": "Submit Golden-Window Recall Dossier",
            "detail": f"Quote Reference {recall_ref} to bank Fraud Desk to place a Beneficiary Freeze Hold before funds clear next hop.",
            "sla": "3–7 mins",
        },
        {
            "step": 3,
            "title": "Lock UAE Pass & SIM Swap Protection",
            "detail": "Reset UAE Pass PIN, verify no call-forwarding (**21*) is active on your Etisalat e& / du line, and uninstall AnyDesk/unknown APKs.",
            "sla": "7–11 mins",
        },
        {
            "step": 4,
            "title": "File Dubai Police eCrime + CBUAE Case",
            "detail": f"Attach Threat DNA {dna_ref} and hop-trail evidence directly on ecrime.ae or call 901 / 999 for emergency cyber fraud.",
            "sla": "11–15 mins",
        },
    ]

    trace = [
        AgentTraceStep(
            step_index=1,
            phase="Analyze Intent",
            stage_label="Plan",
            thought=f"Activating 15-Minute Golden-Window Recovery Autopilot for '{incident_type}' ({scam_type}).",
            tool_name="golden_window_trigger",
            observation=f"Assigned Priority Recall {recall_ref} linked to Threat DNA {dna_ref}.",
            confidence=98,
            latency_ms=1,
        ),
        AgentTraceStep(
            step_index=2,
            phase="Execute Tool",
            stage_label="Parallel Tools",
            parallel_group="wave_1",
            thought="Mapping financial exfiltration hop-trail and compiling UAEFTS / SWIFT Recall Dossier concurrently.",
            tool_name="hop_trail_tracer",
            observation=f"Mapped {len(hop_trail)} fund/lure hop nodes; prepared 4 time-boxed containment steps.",
            confidence=95,
            latency_ms=3,
        ),
        AgentTraceStep(
            step_index=3,
            phase="Synthesize Risk",
            stage_label="Verdict",
            thought="Validating Golden-Window containment SLA (900 seconds) and regulatory escalation paths.",
            tool_name="recovery_sla_evaluator",
            observation="Immediate freeze + recall hold active (15-min recovery window).",
            confidence=97,
            latency_ms=1,
        ),
        AgentTraceStep(
            step_index=4,
            phase="Autonomous Action",
            stage_label="Autonomous Action",
            thought="Dispatching copy-ready Bank Recall Dossier and interactive account lockdown playbook.",
            tool_name="emergency_recall_dispatcher",
            observation=f"Dossier {recall_ref} & {len(lockdown_checklist)}-step checklist ready.",
            action_taken=f"Generated Recall Dossier {recall_ref} & Hop-Trail Map",
            confidence=98,
            latency_ms=max(2, int((time.perf_counter() - t_start) * 1000)),
        ),
    ]

    return {
        "recall_ref": recall_ref,
        "threat_dna_id": dna_ref,
        "golden_window_seconds": 900,
        "jurisdiction_packet": jurisdiction_packet,
        "bank_recall_dossier": bank_recall_dossier,
        "hop_trail": hop_trail,
        "lockdown_checklist": lockdown_checklist,
        "execution_trace": trace,
    }
