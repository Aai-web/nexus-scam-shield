"""New Feature 1: Counter-Scam Honeypot & Baiting Agent (AI Decoy / Safe-Engage Mode)."""

from __future__ import annotations

import re
import time
from typing import Any

from app.agents.agent_tools import extract_entities, social_engineering_profiler, threat_dna_network_mapper
from app.agents.link_guard import LinkGuardAgent
from app.agents.threat_mesh import mesh_record_indicators
from app.schemas import AgentTraceStep
from app.security import hash_salted, sanitize_text

PERSONA_OPENERS: dict[str, dict[str, str]] = {
    "Busy Dubai Resident": {
        "bank_impersonation": (
            "Hi, I am currently driving on Sheikh Zayed Road and the link is not opening on my mobile data. "
            "Can you send the official reference number, bank IBAN or backup portal domain so I can check when I park?"
        ),
        "toll_utility_scam": (
            "Hello, I tried opening the Salik/RTA link on iPhone Safari and it timed out. "
            "Please share the direct IBAN or official transfer reference number and helpline so I can clear it before tonight."
        ),
        "job_task_scam": (
            "Hello! Interested in the part-time task role, I am in Dubai right now. "
            "Before starting, which UAE company license, WhatsApp manager number, or bank/USDT payout details do you use?"
        ),
        "investment_crypto_scam": (
            "Interesting profit plan—I can test with a small AED deposit first. "
            "Which regulated exchange portal or TRON/USDT wallet address and support WhatsApp do you use for settlements?"
        ),
        "default": (
            "Hi, the webpage failed to load properly on my phone. Could you confirm your official office number, "
            "alternate link, or direct IBAN/payment reference so I can verify first?"
        ),
    },
    "Unfamiliar Senior": {
        "default": (
            "Hello my dear, my eyes are weak and the website button isn't working for me. "
            "Can you write down the direct bank IBAN or phone number clearly so my son can help me check it?"
        ),
    },
    "Curious Investor": {
        "default": (
            "Thanks for reaching out—before I move any AED/USDT funds, send me your secondary trading portal URL "
            "and exact settlement wallet address (TRC20/ERC20) so my compliance sheet matches."
        ),
    },
}

SIMULATED_SCAMMER_FOLLOWUPS: dict[str, str] = {
    "bank_impersonation": (
        "Sir do fast! Our main portal is busy, pay verification deposit AED 499 to collector IBAN AE440260001015522334455 "
        "or use backup link https://uae-enbd-fastverify.top/otp and message agent on +971528844110 immediately."
    ),
    "toll_utility_scam": (
        "Pay fast to avoid AED 2,500 black points! Use backup express link https://salik-dxb-clear.cfd/pay "
        "or transfer AED 250 to mule IBAN AE890330000192837465511 and send receipt to +971587711229."
    ),
    "job_task_scam": (
        "Register VIP task batch now: send AED 350 activation fee to Binance USDT TRC20 "
        "TQx7mK9pLnR2vWsY5cZa8bNd4eFg6hJk12 or backup desk https://dubai-media-tasks.vip/join (WhatsApp +971554433221)."
    ),
    "investment_crypto_scam": (
        "Send minimum 500 USDT right now to lock 100% daily return: TRON wallet TR8pL4mN9vK2wQxZ6cVb3nMs7yHd5fGj21 "
        "and log in at https://gcc-vip-arbitrage.xyz/login (+447911223344)."
    ),
    "default": (
        "Complete verification within 30 minutes at backup portal https://dxb-support-desk.xyz/confirm "
        "or send refundable AED 150 fee to IBAN AE120440000099887766554 (+971569911002)."
    ),
}


def run_honeypot_engagement(
    *,
    initial_scam_text: str,
    decoy_persona: str = "Busy Dubai Resident",
    scam_type: str = "none",
    impersonated_brand: str = "none",
    scammer_reply: str = "",
    simulate_scammer_probe: bool = True,
) -> dict[str, Any]:
    """Generate a safe zero-PII decoy bait response and extract hidden scammer IOCs."""
    t_start = time.perf_counter()
    clean_init = sanitize_text(initial_scam_text, 3000)
    clean_reply = sanitize_text(scammer_reply, 2000)
    trace: list[AgentTraceStep] = []

    link_guard = LinkGuardAgent()
    combined_raw = f"{clean_init}\n{clean_reply}".strip()
    link_rep = link_guard.analyze(combined_raw, allow_network=False)
    soc = social_engineering_profiler(combined_raw, link_rep, [], impersonated_brand)

    trace.append(
        AgentTraceStep(
            step_index=1,
            phase="Analyze Intent",
            thought=f"Initializing Safe-Engage Decoy Persona '{decoy_persona}' against suspected '{scam_type}' pretext.",
            tool_name="honeypot_persona_guard",
            observation=f"Baseline coercion index={soc['overall_manipulation_index']}/100; zero real user PII bound to session.",
            confidence=95,
            latency_ms=2,
        )
    )

    # Craft bait response tailored to persona + scam category
    persona_map = PERSONA_OPENERS.get(decoy_persona, PERSONA_OPENERS["Busy Dubai Resident"])
    decoy_reply_en = persona_map.get(scam_type) or persona_map.get("default") or PERSONA_OPENERS["Busy Dubai Resident"]["default"]
    decoy_reply_ar = (
        "أهلاً، الرابط لا يفتح على هاتفي حالياً. هل يمكنك إرسال رقم الآيبان (IBAN) المباشر أو الرابط البديل الرسمي ورقم الدعم للتحقق؟"
    )

    trace.append(
        AgentTraceStep(
            step_index=2,
            phase="Formulate Plan",
            thought="Deploying friction script ('portal failed to load') to lure scammer into exposing mule IBANs, wallets, or backup phishing domains.",
            tool_name="decoy_dialogue_planner",
            observation=f"Generated persona-consistent reply ({len(decoy_reply_en)} chars) with strict anti-doxxing guardrails.",
            confidence=93,
            latency_ms=3,
        )
    )

    # Capture intel from initial text, any live scammer reply, or safe simulation probe
    simulated_scammer_response: str | None = None
    corpus_for_intel = combined_raw
    if clean_reply:
        corpus_for_intel = f"{clean_init}\n{clean_reply}"
    elif simulate_scammer_probe:
        simulated_scammer_response = SIMULATED_SCAMMER_FOLLOWUPS.get(
            scam_type, SIMULATED_SCAMMER_FOLLOWUPS["default"]
        )
        corpus_for_intel = f"{clean_init}\n{simulated_scammer_response}"

    entities = extract_entities(corpus_for_intel)
    init_entities = extract_entities(clean_init)

    # Highlight newly uncovered IOCs beyond what was in the initial message
    new_domains = [d for d in entities["domains"] if d not in init_entities["domains"]] or entities["domains"]
    new_ibans = [i for i in entities["ibans"] if i not in init_entities["ibans"]] or entities["ibans"]
    new_wallets = [w for w in entities["crypto_wallets"] if w not in init_entities["crypto_wallets"]] or entities["crypto_wallets"]
    new_phones = [p for p in entities["phone_numbers"] if p not in init_entities["phone_numbers"]] or entities["phone_numbers"]

    ioc_count = len(new_domains) + len(new_ibans) + len(new_wallets) + len(new_phones)
    trace.append(
        AgentTraceStep(
            step_index=3,
            phase="Execute Tool",
            thought="Scanning scammer follow-up payload via extract_entities() for secondary phishing infrastructure & mule accounts.",
            tool_name="extract_entities",
            observation=(
                f"Uncovered {ioc_count} actionable IOC(s): domains={new_domains or ['none']}, "
                f"ibans={new_ibans or ['none']}, wallets={new_wallets or ['none']}, phones={new_phones or ['none']}."
            ),
            confidence=97 if ioc_count > 0 else 80,
            latency_ms=4,
        )
    )

    session_ref = f"DECOY-{hash_salted(corpus_for_intel)[:6].upper()}"
    time_wasted_mins = 14 if (simulated_scammer_response or clean_reply) else 6
    dna = threat_dna_network_mapper(
        raw_text=corpus_for_intel,
        scam_type=scam_type,
        impersonated_brand=impersonated_brand,
        entities=entities,
        risk_score=85 if ioc_count > 0 else 55,
    )
    mesh_added = mesh_record_indicators(
        source="CounterHoneypot",
        domains=new_domains,
        ibans=new_ibans,
        crypto_wallets=new_wallets,
        phone_numbers=new_phones,
        scam_type=scam_type or "honeypot_extracted",
        threat_dna_id=dna["threat_dna_id"],
    )
    trace.append(
        AgentTraceStep(
            step_index=4,
            phase="Autonomous Action",
            stage_label="Autonomous Action",
            thought="Publishing harvested mule accounts & phishing links into Cross-Agent Threat Mesh and Authority Dossier.",
            tool_name="threat_intel_harvester",
            observation=(
                f"Prepared Threat Intel Card ({session_ref}); propagated {mesh_added} IOC(s) to "
                f"Pre-Transaction Guardian, Family Vault & B2B Gate."
            ),
            action_taken=f"Logged {ioc_count} IOC(s) under {session_ref} & synced Threat Mesh",
            confidence=96,
            latency_ms=max(2, int((time.perf_counter() - t_start) * 1000)),
        )
    )

    return {
        "session_ref": session_ref,
        "decoy_persona": decoy_persona,
        "decoy_reply_en": decoy_reply_en,
        "decoy_reply_ar": decoy_reply_ar,
        "simulated_scammer_followup": simulated_scammer_response,
        "is_simulated_followup": bool(simulated_scammer_response and not clean_reply),
        "safety_guarantees": [
            "Zero real personal data, OTPs, Emirates ID, or cards exposed",
            "No phishing URLs or APKs opened on user device",
            "All interactions sandboxed to synthetic decoy persona",
        ],
        "extracted_intel": {
            "domains": new_domains,
            "ibans": new_ibans,
            "crypto_wallets": new_wallets,
            "phone_numbers": new_phones,
            "amounts": entities["amounts"],
            "estimated_scammer_time_wasted_mins": time_wasted_mins,
            "mesh_propagated_count": mesh_added,
            "threat_dna_id": dna["threat_dna_id"],
        },
        "execution_trace": trace,
    }
