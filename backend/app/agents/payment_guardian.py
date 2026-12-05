"""New Feature 2: Pre-Transaction Guardian (Payment, IBAN, Crypto Wallet & QR Intent Interceptor)."""

from __future__ import annotations

import re
import time
from typing import Any

from app.agents.agent_tools import domain_and_ssl_inspector, extract_entities, social_engineering_profiler
from app.agents.link_guard import LinkGuardAgent, is_official_uae_domain, is_trusted_allowlisted_domain
from app.agents.scam_guard import ScamGuardAgent
from app.agents.threat_mesh import mesh_lookup_indicators, validate_crypto_address, validate_iban_checksum
from app.schemas import AgentTraceStep
from app.security import sanitize_text

VERIFIED_MERCHANT_DOMAINS = {
    "emiratesnbd.com",
    "emiratesnbd.ae",
    "adcb.com",
    "bankfab.com",
    "salik.ae",
    "rta.ae",
    "dewa.gov.ae",
    "dubaipolice.gov.ae",
    "uaepass.ae",
    "amazon.ae",
    "noon.com",
    "careem.com",
    "talabat.com",
    "etisalat.ae",
    "eand.com",
    "du.ae",
}


def run_pre_transaction_check(
    *,
    payment_target: str,
    amount_aed: float,
    payment_rail: str = "Bank Transfer / IBAN",
    merchant_label: str = "",
    conversation_context: str = "",
) -> dict[str, Any]:
    """Cross-check payment destination, merchant legitimacy, and conversation urgency before transfer."""
    t_start = time.perf_counter()
    clean_target = sanitize_text(payment_target, 1000)
    clean_merchant = sanitize_text(merchant_label, 120)
    clean_ctx = sanitize_text(conversation_context, 3000)
    combined = "\n".join(p for p in [clean_target, clean_merchant, clean_ctx] if p)

    trace: list[AgentTraceStep] = []
    trace.append(
        AgentTraceStep(
            step_index=1,
            phase="Analyze Intent",
            thought=f"Intercepting pre-payment request for AED {amount_aed:,.2f} via '{payment_rail}'.",
            tool_name="payment_intent_interceptor",
            observation=f"Target='{clean_target[:80]}' | Claimed merchant='{clean_merchant or 'Unspecified'}'.",
            confidence=94,
            latency_ms=2,
        )
    )

    entities = extract_entities(combined)
    link_guard = LinkGuardAgent()
    link_rep = link_guard.analyze(combined, allow_network=False)
    inspections = domain_and_ssl_inspector(link_rep, allow_network=False) if link_rep.findings else []

    scam_guard = ScamGuardAgent()
    scam_rep = scam_guard.analyze(combined, language="en", link_report=link_rep, device_patterns=[])
    soc = social_engineering_profiler(combined, link_rep, [], scam_rep.impersonated_brand)

    trace.append(
        AgentTraceStep(
            step_index=2,
            phase="Execute Tool",
            thought="Validating payment rail coherence (official merchant domain vs crypto/mule IBAN mismatch) and conversation coercion.",
            tool_name="domain_and_ssl_inspector",
            observation=(
                f"Domains={entities['domains'] or ['none']} | IBANs={entities['ibans'] or ['none']} | "
                f"Wallets={entities['crypto_wallets'] or ['none']} | Peak link risk={link_rep.max_risk}/100."
            ),
            confidence=92,
            latency_ms=3,
        )
    )

    # Check Cross-Agent Threat Mesh (Honeypot-harvested mule IBANs, wallets, domains)
    mesh_candidates = [clean_target] + entities["domains"] + entities["ibans"] + entities["crypto_wallets"]
    mesh_hits = mesh_lookup_indicators(mesh_candidates)

    reasons: list[str] = []
    risk_score = max(scam_rep.risk_score, link_rep.max_risk)

    if mesh_hits:
        risk_score = max(risk_score, 96)
        hit = mesh_hits[0]
        reasons.append(
            f"CROSS-AGENT THREAT MESH HIT: '{hit['raw']}' flagged earlier by {hit['source']} ({hit.get('threat_dna_id') or 'Active Cluster'})."
        )

    # ISO-7064 IBAN checksum validation & Crypto address format audit
    for iban_val in entities["ibans"][:2]:
        iban_chk = validate_iban_checksum(iban_val)
        if not iban_chk["valid"]:
            risk_score = max(risk_score, 72)
            reasons.append(f"IBAN Validation Failed ({iban_val}): {iban_chk['reason']}.")

    for w_val in entities["crypto_wallets"][:2]:
        w_chk = validate_crypto_address(w_val)
        if not w_chk["valid"]:
            risk_score = max(risk_score, 62)

    # Check if payment_target is an official whitelisted UAE/trusted domain or clean IBAN with no coercion
    target_host = re.sub(r"^https?://", "", clean_target.strip(), flags=re.IGNORECASE).split("/")[0].lower()
    official_match = (
        is_official_uae_domain(target_host)
        or is_trusted_allowlisted_domain(target_host)
        or (target_host in VERIFIED_MERCHANT_DOMAINS)
    )
    clean_peer_iban = (
        bool(entities["ibans"])
        and all(validate_iban_checksum(ib)["valid"] for ib in entities["ibans"])
        and not mesh_hits
        and soc["overall_manipulation_index"] < 25
        and link_rep.max_risk < 20
    )

    # Critical Fraud Rule 1: Official gov/bank claimed, yet payment destination is crypto wallet or unverified personal IBAN
    gov_or_bank_claimed = bool(
        scam_rep.impersonated_brand != "none"
        or re.search(r"\b(dubai police|salik|rta|dewa|emirates nbd|adcb|fab|uae pass|visa|customs)\b", combined, re.IGNORECASE)
    )
    if gov_or_bank_claimed and entities["crypto_wallets"]:
        risk_score = max(risk_score, 94)
        reasons.append(
            "CRITICAL RAIL MISMATCH: Claimed bank/UAE authority never collects fines or fees via cryptocurrency wallets."
        )

    if gov_or_bank_claimed and entities["ibans"] and not official_match:
        risk_score = max(risk_score, 78)
        reasons.append(
            f"Unverified beneficiary IBAN ({entities['ibans'][0]}) attached to urgent authority/fee claim."
        )

    if entities["upi_ids"] and gov_or_bank_claimed:
        risk_score = max(risk_score, 85)
        reasons.append("Suspicious personal UPI handle paired with UAE entity claim.")

    if link_rep.findings:
        for lf in link_rep.findings:
            for r in lf.reasons:
                if r not in reasons:
                    reasons.append(r)

    if soc["overall_manipulation_index"] >= 50:
        risk_score = max(risk_score, int(round(0.65 * soc["overall_manipulation_index"] + 0.35 * risk_score)))
        reasons.append(
            f"High psychological manipulation detected in chat ({soc['overall_manipulation_index']}/100 — {', '.join(soc['active_triggers'])})."
        )

    if (official_match and not entities["crypto_wallets"] and soc["overall_manipulation_index"] < 35 and link_rep.max_risk == 0 and not mesh_hits) or (
        clean_peer_iban and not entities["crypto_wallets"] and not re.search(r"\b(dubai police|salik|rta|dewa|fine|urgent)\b", combined, re.IGNORECASE)
    ):
        risk_score = min(risk_score, 12)
        if official_match:
            reasons = [f"Verified official infrastructure ({official_match or target_host}) with zero coercion triggers."]
        else:
            reasons = [f"Verified ISO-7064 IBAN checksum ({entities['ibans'][0]}) with zero coercion or Threat Mesh hits."]

    risk_score = max(0, min(100, risk_score))

    if risk_score >= 60:
        gate_color = "RED"
        decision_label = "Blocked — High Fraud Probability"
        cool_off_seconds = 30 if soc["overall_manipulation_index"] >= 45 else 15
    elif risk_score >= 28:
        gate_color = "AMBER"
        decision_label = "Verify Manually Before Paying"
        cool_off_seconds = 15 if soc["overall_manipulation_index"] >= 30 else 0
    else:
        gate_color = "GREEN"
        decision_label = "Safe Merchant / Verified Rail"
        cool_off_seconds = 0

    for r in scam_rep.reasons:
        if r not in reasons and risk_score >= 28:
            reasons.append(r)
    if not reasons:
        reasons.append("No phishing domains, mule wallets, or urgency coercion indicators observed.")

    trace.append(
        AgentTraceStep(
            step_index=3,
            phase="Synthesize Risk",
            thought="Combining payment rail consistency, domain inspection, and chat manipulation index.",
            tool_name="pre_payment_gate_engine",
            observation=f"Decision: {gate_color} ({decision_label}) | Risk={risk_score}/100 | Cool-off={cool_off_seconds}s.",
            confidence=95 if gate_color != "AMBER" else 84,
            latency_ms=2,
        )
    )

    action_summary = (
        f"Blocked AED {amount_aed:,.2f} outflow + activated {cool_off_seconds}s Cool-Off Lock"
        if gate_color == "RED"
        else ("Flagged manual callback check before release" if gate_color == "AMBER" else "Cleared for standard payment flow")
    )
    trace.append(
        AgentTraceStep(
            step_index=4,
            phase="Autonomous Action",
            thought="Enforcing transaction guardrail and cool-off friction when high coercion is present.",
            tool_name="cool_off_enforcer",
            observation=action_summary,
            action_taken=action_summary,
            confidence=96,
            latency_ms=max(2, int((time.perf_counter() - t_start) * 1000)),
        )
    )

    return {
        "gate_color": gate_color,
        "decision_label": decision_label,
        "risk_score": risk_score,
        "amount_aed": round(amount_aed, 2),
        "amount_usd": round(amount_aed / 3.6725, 2),
        "cool_off_seconds": cool_off_seconds,
        "manipulation_index": soc["overall_manipulation_index"],
        "verified_merchant": official_match if isinstance(official_match, str) else (target_host if official_match else None),
        "reasons": reasons[:6],
        "extracted_entities": entities,
        "domain_inspections": inspections,
        "execution_trace": trace,
    }
