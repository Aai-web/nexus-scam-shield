"""Unified Risk Engine: Ultra-Low Latency Parallel Plan -> Parallel Tools -> Verdict -> Autonomous Action loop."""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import json
import time
from typing import Any

from sqlalchemy.orm import Session

from app.agents.agent_tools import (
    acoustic_deepfake_detector,
    build_layer4_explanation,
    compute_calibrated_risk_score,
    domain_and_ssl_inspector,
    extract_entities,
    prompt_injection_firewall,
    query_neural_text_signal,
    social_engineering_profiler,
    threat_dna_network_mapper,
    threat_intel_lookup,
    ttl_cache_get,
    ttl_cache_set,
    zero_click_link_detonator,
)
from app.agents.autonomous_actions import build_autonomous_actions
from app.agents.device_guard import DeviceGuardAgent
from app.agents.link_guard import LinkGuardAgent, is_trusted_allowlisted_domain
from app.agents.network_guard import NetworkGuardAgent
from app.agents.response_guard import ResponseGuardAgent
from app.agents.scam_guard import ScamGuardAgent, detect_script_language
from app.agents.threat_mesh import mesh_lookup_indicators
from app.config import get_settings
from app.i18n import get_reason_text, load_lang_bundle
from app.llm.base import LLMUnavailableError
from app.llm.factory import get_llm_provider
from app.models import ScanHistory, User
from app.schemas import (
    AcousticDeepfakeReport,
    AgentTraceStep,
    AutonomousActionsPackage,
    ExtractedEntities,
    SignalCalibrationBreakdown,
    SocialEngineeringProfile,
    ThreatDNACard,
    UnifiedScanResult,
    ZeroClickSandboxReport,
)
from app.security import hash_salted, sanitize_text


class UnifiedRiskEngine:
    """Autonomous multi-agent orchestrator executing parallel micro-timeout verification & calibrated risk synthesis."""

    def __init__(self) -> None:
        self.link_guard = LinkGuardAgent()
        self.device_guard = DeviceGuardAgent()
        self.scam_guard = ScamGuardAgent()
        self.response_guard = ResponseGuardAgent()
        self.network_guard = NetworkGuardAgent()

    def _run_link_and_sandbox_bundle(
        self, clean_text: str, language: str, allow_network: bool
    ) -> tuple[Any, list[dict[str, Any]], list[dict[str, Any]], int]:
        t0 = time.perf_counter()
        link_report = self.link_guard.analyze(clean_text, language=language, allow_network=allow_network)
        domain_inspections = (
            domain_and_ssl_inspector(link_report, allow_network=allow_network) if link_report.findings else []
        )
        sandbox_reports = (
            zero_click_link_detonator(link_report, allow_network=allow_network) if link_report.findings else []
        )
        return link_report, domain_inspections, sandbox_reports, max(1, int((time.perf_counter() - t0) * 1000))

    def _run_device_tool(self, clean_text: str, language: str) -> tuple[Any, int]:
        t0 = time.perf_counter()
        finding = self.device_guard.analyze_text(clean_text, language=language)
        return finding, max(1, int((time.perf_counter() - t0) * 1000))

    def _finalize_scan(
        self,
        *,
        t_start: float,
        clean_text: str,
        language: str,
        scan_kind: str,
        allow_network: bool,
        detected_script: str,
        entities_dict: dict[str, list[str]],
        ent_ms: int,
        link_report: Any,
        domain_inspections: list[dict[str, Any]],
        sandbox_reports: list[dict[str, Any]],
        link_ms: int,
        device_finding: Any,
        dev_ms: int,
        neural_signal: dict[str, Any],
        acoustic_rep: dict[str, Any],
        prompt_fw: dict[str, Any],
        mesh_hits: list[dict[str, Any]],
        db: Session | None,
        user: User | None,
    ) -> UnifiedScanResult:
        trace: list[AgentTraceStep] = []

        # --- Stage 1: Analyze Intent & Plan ---
        planned_tools = [
            "context_gate_classifier",
            "prompt_injection_firewall",
            "neural_intent_hook",
            "social_engineering_profiler",
            "threat_dna_network_mapper",
        ]
        if link_report.findings:
            planned_tools.insert(0, "zero_click_link_detonator")
            planned_tools.insert(0, "domain_and_ssl_inspector")
        if scan_kind in {"voice", "audio"} or acoustic_rep["synthetic_voice_probability"] >= 35:
            planned_tools.append("acoustic_deepfake_detector")

        trace.append(
            AgentTraceStep(
                step_index=1,
                phase="Analyze Intent",
                stage_label="Plan",
                thought=f"Inspecting incoming {scan_kind} payload ({len(clean_text)} chars, script={detected_script}) via Two-Stage Context Gate.",
                tool_name="intent_context_gate",
                observation=f"Script='{detected_script}', channel='{scan_kind}'. Launching parallel verification wave.",
                confidence=94,
                latency_ms=max(1, int((time.perf_counter() - t_start) * 1000)),
            )
        )

        trace.append(
            AgentTraceStep(
                step_index=2,
                phase="Formulate Plan",
                stage_label="Plan",
                thought="Extracted entities; dispatching independent tools concurrently via async/thread pool with micro-timeouts.",
                tool_name="extract_entities",
                observation=(
                    f"Entities -> {len(entities_dict['urls'])} URL(s), {len(entities_dict['phone_numbers'])} phone(s), "
                    f"{len(entities_dict['ibans']) + len(entities_dict['crypto_wallets'])} wallet/IBAN(s), "
                    f"brands={entities_dict['brands'] or ['none']}. Plan={', '.join(planned_tools)}."
                ),
                confidence=95,
                latency_ms=ent_ms,
            )
        )

        # --- Stage 2: Parallel Wave 1 Tool Traces ---
        if link_report.findings:
            first_dom = domain_inspections[0] if domain_inspections else {}
            first_sb = sandbox_reports[0] if sandbox_reports else {}
            trace.append(
                AgentTraceStep(
                    step_index=len(trace) + 1,
                    phase="Execute Tool",
                    stage_label="Parallel Tools",
                    parallel_group="wave_1",
                    thought=f"Detonating {len(link_report.findings)} URL(s) inside SSRF-safe zero-click sandbox + auditing SSL & typosquats.",
                    tool_name="zero_click_link_detonator",
                    observation=(
                        f"Domain '{first_dom.get('domain')}' -> Sandbox: {first_sb.get('sandbox_verdict', 'CHECKED')} | "
                        f"Hops: {len(first_sb.get('redirect_hops', []))} | Forms: {len(first_sb.get('hidden_forms_detected', []))} | "
                        f"SSL: {first_dom.get('ssl_status')}."
                    ),
                    confidence=95 if link_report.max_risk >= 60 or link_report.max_risk == 0 else 86,
                    latency_ms=link_ms,
                )
            )

        if device_finding.detected_patterns:
            trace.append(
                AgentTraceStep(
                    step_index=len(trace) + 1,
                    phase="Execute Tool",
                    stage_label="Parallel Tools",
                    parallel_group="wave_1",
                    thought="Potential APK side-loading or remote-control app pattern detected; auditing mobile compromise surface.",
                    tool_name="device_surface_guard",
                    observation=f"Flagged mobile vectors: {', '.join(device_finding.detected_patterns)} (risk={device_finding.risk_score}/100).",
                    confidence=96,
                    latency_ms=dev_ms,
                )
            )

        t_scam = time.perf_counter()
        scam_report = self.scam_guard.analyze(
            text=clean_text,
            language=language,
            link_report=link_report,
            device_patterns=device_finding.detected_patterns,
        )
        soc_dict = social_engineering_profiler(
            clean_text,
            link_report=link_report,
            device_patterns=device_finding.detected_patterns,
            brand=scam_report.impersonated_brand,
        )
        scam_ms = max(1, int((time.perf_counter() - t_scam) * 1000))

        trace.append(
            AgentTraceStep(
                step_index=len(trace) + 1,
                phase="Execute Tool",
                stage_label="Parallel Tools",
                parallel_group="wave_1",
                thought="Scoring Two-Stage Context Gate + C++ ONNX semantic hook + psychological coercion profile concurrently.",
                tool_name="social_engineering_profiler",
                observation=(
                    f"Gate={scam_report.context_gate_status} | Manipulation={soc_dict['overall_manipulation_index']}/100 | "
                    f"Neural={neural_signal.get('neural_scam_probability')}% ({neural_signal.get('semantic_intent')})."
                ),
                confidence=93,
                latency_ms=max(scam_ms, int(neural_signal.get("latency_ms", 1))),
            )
        )

        if scan_kind in {"voice", "audio"} or acoustic_rep["synthetic_voice_probability"] >= 35:
            trace.append(
                AgentTraceStep(
                    step_index=len(trace) + 1,
                    phase="Execute Tool",
                    stage_label="Parallel Tools",
                    parallel_group="wave_1",
                    thought="Running Acoustic & Voice-Clone Deepfake Hook across transcript cadence and audio markers.",
                    tool_name="acoustic_deepfake_detector",
                    observation=(
                        f"Synthetic Voice Probability: {acoustic_rep['synthetic_voice_probability']}% "
                        f"({acoustic_rep['deepfake_risk_level']} risk, cadence={acoustic_rep['cadence_uniformity']})."
                    ),
                    confidence=92,
                    latency_ms=int(acoustic_rep.get("latency_ms", 1)),
                )
            )

        if prompt_fw.get("prompt_injection_detected"):
            trace.append(
                AgentTraceStep(
                    step_index=len(trace) + 1,
                    phase="Execute Tool",
                    stage_label="Parallel Tools",
                    parallel_group="wave_1",
                    thought="Scanning document/QR payload for adversarial LLM prompt-injection & auto-approval hijacks.",
                    tool_name="prompt_injection_firewall",
                    observation=f"BLOCKED adversarial instructions: {', '.join(prompt_fw.get('patterns', []))}.",
                    confidence=98,
                    latency_ms=1,
                )
            )

        if mesh_hits:
            trace.append(
                AgentTraceStep(
                    step_index=len(trace) + 1,
                    phase="Execute Tool",
                    stage_label="Parallel Tools",
                    parallel_group="wave_1",
                    thought="Querying Autonomous Cross-Agent Threat Mesh for Honeypot-harvested IBANs, wallets & phishing domains.",
                    tool_name="threat_mesh_sync",
                    observation=f"MESH HIT: Indicator '{mesh_hits[0]['raw']}' matched live intel from {mesh_hits[0]['source']}.",
                    confidence=99,
                    latency_ms=1,
                )
            )

        t_intel = time.perf_counter()
        intel = threat_intel_lookup(
            db=db,
            domains=entities_dict["domains"],
            raw_text=clean_text,
            scam_type=scam_report.scam_type,
            impersonated_brand=scam_report.impersonated_brand,
        )
        intel_ms = max(1, int((time.perf_counter() - t_intel) * 1000))
        trace.append(
            AgentTraceStep(
                step_index=len(trace) + 1,
                phase="Execute Tool",
                stage_label="Parallel Tools",
                parallel_group="wave_1",
                thought="Cross-referencing salted indicators against Nexus community threat feed and GCC scam signatures.",
                tool_name="threat_intel_lookup",
                observation=(
                    f"Status: {intel['threat_feed_status']} | Community Flags: {intel['community_report_count']} | "
                    f"Campaigns: {', '.join(intel['matched_signatures']) or 'None matched'}."
                ),
                confidence=90,
                latency_ms=intel_ms,
            )
        )

        # Merge evidence cleanly without duplicates
        evidence: list[str] = []
        for item in scam_report.reasons:
            if item not in evidence:
                evidence.append(item)
        if not scam_report.benign_context_detected or scam_report.actionable_vectors:
            for lf in link_report.findings:
                for item in lf.reasons:
                    if item not in evidence:
                        evidence.append(item)
            if device_finding.detected_patterns:
                for item in device_finding.recovery_steps[: len(device_finding.detected_patterns)]:
                    if item not in evidence:
                        evidence.append(item)
            if acoustic_rep["synthetic_voice_probability"] >= 60:
                for m in acoustic_rep["acoustic_markers"]:
                    if m not in evidence:
                        evidence.append(m)
        if mesh_hits:
            evidence.insert(
                0,
                f"Cross-Agent Threat Mesh Match: Indicator '{mesh_hits[0]['raw']}' was captured by {mesh_hits[0]['source']}.",
            )

        # --- Stage 3: Calibrated Multi-Signal Risk Synthesis ---
        sandbox_peak = max((sb.get("sandbox_risk_score", 0) for sb in sandbox_reports), default=link_report.max_risk)
        allowlisted_domain = bool(
            link_report.findings and all(is_trusted_allowlisted_domain(f.domain) for f in link_report.findings)
        )
        mesh_boost = 96 if mesh_hits else 0
        heuristic_peak = max(
            scam_report.risk_score,
            device_finding.risk_score,
            acoustic_rep["synthetic_voice_probability"] if acoustic_rep["synthetic_voice_probability"] >= 60 else 0,
            int(prompt_fw.get("risk_boost", 0)),
            mesh_boost,
        )
        semantic_score = max(
            soc_dict["overall_manipulation_index"],
            int(neural_signal.get("neural_scam_probability", 0)),
        )

        calib_dict = compute_calibrated_risk_score(
            heuristic_score=heuristic_peak,
            semantic_intent_score=semantic_score,
            domain_risk_score=max(link_report.max_risk, sandbox_peak, mesh_boost),
            neural_score=int(neural_signal.get("neural_scam_probability", 10)),
            allowlisted_domain=allowlisted_domain and not mesh_hits,
            benign_context_detected=scam_report.benign_context_detected and not mesh_hits,
            actionable_vectors=scam_report.actionable_vectors + (["threat_mesh_hit"] if mesh_hits else []),
            genuine_otp_protected=scam_report.genuine_otp_protected and not mesh_hits,
            speech_act=scam_report.speech_act,
        )
        combined_risk = int(calib_dict["calibrated_risk_score"])

        if combined_risk >= 60:
            verdict = "scam"
        elif combined_risk >= 30:
            verdict = "suspicious"
        else:
            verdict = "safe"

        # Generate Threat DNA & Scam Network Map
        threat_dna_dict = threat_dna_network_mapper(
            raw_text=clean_text,
            scam_type=scam_report.scam_type if verdict != "safe" else "none",
            impersonated_brand=scam_report.impersonated_brand,
            entities=entities_dict,
            risk_score=combined_risk,
        )

        agents_fired = ["ScamGuard", "ContextGate", "ResponseGuard"]
        if link_report.fired:
            agents_fired.extend(["LinkGuard", "ZeroClickSandbox"])
        if device_finding.detected_patterns:
            agents_fired.append("DeviceGuard")
        if acoustic_rep["synthetic_voice_probability"] >= 35 or scan_kind in {"voice", "audio"}:
            agents_fired.append("AcousticDeepfakeGuard")
        if prompt_fw.get("prompt_injection_detected"):
            agents_fired.append("PromptInjectionFirewall")
        if mesh_hits:
            agents_fired.append("AutonomousThreatMesh")
        if verdict != "safe":
            agents_fired.append("ThreatDNAMapper")

        recommendations = self.response_guard.get_recommendations(
            verdict=verdict,
            scam_type=scam_report.scam_type if verdict != "safe" else "none",
            impersonated_brand=scam_report.impersonated_brand,
            device_patterns=device_finding.detected_patterns,
            language=language,
        )
        for adv in scam_report.llm_advice:
            if adv and adv not in recommendations:
                recommendations.append(adv)

        bundle = load_lang_bundle(language)
        summary = bundle["summaries"].get(verdict, bundle["summaries"]["suspicious"])
        en_summary = load_lang_bundle("en")["summaries"].get(verdict, summary)
        ar_summary = load_lang_bundle("ar")["summaries"].get(verdict, summary)
        why_decided = build_layer4_explanation(
            verdict=verdict,
            risk_score=combined_risk,
            speech_act=scam_report.speech_act,
            claimed_brand=scam_report.claimed_brand,
            entity_cross_check=scam_report.entity_cross_check,
            entities=entities_dict,
            genuine_otp_protected=scam_report.genuine_otp_protected,
            prompt_injection_detected=bool(prompt_fw.get("prompt_injection_detected")),
        )

        trace.append(
            AgentTraceStep(
                step_index=len(trace) + 1,
                phase="Synthesize Risk",
                stage_label="Verdict",
                thought="Synthesizing weighted multi-signal calibration (Heuristic + Semantic + Domain Allowlist + ONNX) against Context Gate.",
                tool_name="calibrated_risk_synthesizer",
                observation=(
                    f"Verdict: {verdict.upper()} ({combined_risk}/100) | Gate: {calib_dict['context_gate']} | "
                    f"Threat DNA: {threat_dna_dict['threat_dna_id']} ({threat_dna_dict['campaign_cluster']})."
                ),
                confidence=int(calib_dict["confidence"]),
                latency_ms=1,
            )
        )

        # --- Stage 4: Autonomous Action ---
        t_act = time.perf_counter()
        actions_dict = build_autonomous_actions(
            verdict=verdict,
            risk_score=combined_risk,
            scam_type=scam_report.scam_type if verdict != "safe" else "none",
            impersonated_brand=scam_report.impersonated_brand,
            entities=entities_dict,
            social_profile=soc_dict,
            response_guard=self.response_guard,
            language=language,
            threat_dna=threat_dna_dict,
        )
        whatsapp_url = actions_dict["guardian_alert"]["whatsapp_url"]
        act_list: list[str] = []
        if actions_dict["cybercrime_takedown_report"]:
            act_list.append(
                f"Prepared UAE eCrime Report ({actions_dict['cybercrime_takedown_report']['case_ref']}, DNA {threat_dna_dict['threat_dna_id']})"
            )
        if actions_dict["bank_freeze_advisory"]:
            act_list.append(f"Drafted {actions_dict['bank_freeze_advisory']['bank_name']} Freeze Advisory")
        if not act_list:
            act_list.append(f"Verified benign traffic under Context Gate ({calib_dict['context_gate']})")
        else:
            act_list.append("Prepared Bilingual Family Guardian Alert")

        total_ms = max(2, int((time.perf_counter() - t_start) * 1000))
        trace.append(
            AgentTraceStep(
                step_index=len(trace) + 1,
                phase="Autonomous Action",
                stage_label="Autonomous Action",
                thought="Mapping Threat DNA cluster and preparing localized UAE eCrime / TDRA & Bank Takedown packages.",
                tool_name="threat_dna_network_mapper",
                observation="; ".join(act_list),
                action_taken=", ".join(act_list),
                confidence=96,
                latency_ms=max(1, int((time.perf_counter() - t_act) * 1000)),
            )
        )

        return UnifiedScanResult(
            scan_id=None,
            verdict=verdict,
            risk_score=combined_risk,
            scam_type=scam_report.scam_type if verdict != "safe" else "none",
            impersonated_brand=scam_report.impersonated_brand,
            language=language,
            language_detected=scam_report.language_detected,
            summary=summary,
            evidence=evidence,
            recommendations=recommendations,
            agents_fired=agents_fired,
            link_findings=link_report.findings,
            device_warnings=device_finding.detected_patterns,
            whatsapp_share_url=whatsapp_url,
            llm_mode_used=scam_report.llm_mode_used,
            execution_trace=trace,
            extracted_entities=ExtractedEntities(**entities_dict),
            domain_inspections=domain_inspections,
            social_profile=SocialEngineeringProfile(**soc_dict),
            autonomous_actions=AutonomousActionsPackage(**actions_dict),
            bilingual_summary={"en": en_summary, "ar": ar_summary},
            resolution_latency_ms=total_ms,
            cache_hit=False,
            two_stage_context_gate=str(calib_dict["context_gate"]),
            signal_breakdown=SignalCalibrationBreakdown(**calib_dict),
            sandbox_detonations=[ZeroClickSandboxReport(**sb) for sb in sandbox_reports],
            acoustic_report=AcousticDeepfakeReport(**acoustic_rep),
            threat_dna=ThreatDNACard(**threat_dna_dict),
            prompt_injection_detected=bool(prompt_fw.get("prompt_injection_detected")),
            prompt_injection_patterns=list(prompt_fw.get("patterns", [])),
            speech_act=scam_report.speech_act,
            entity_cross_check=scam_report.entity_cross_check,
            why_decided=why_decided,
        )

    def _persist_history(
        self,
        *,
        result: UnifiedScanResult,
        clean_text: str,
        language: str,
        scan_kind: str,
        db: Session | None,
        user: User | None,
    ) -> int | None:
        if db is None:
            return None
        if result.verdict in {"scam", "suspicious"}:
            indicator = result.link_findings[0].domain if result.link_findings else clean_text[:120]
            if self.network_guard.record_intelligence(
                db=db,
                target_indicator=indicator,
                verdict=result.verdict,
                scam_type=result.scam_type,
                impersonated_brand=result.impersonated_brand,
            ):
                if "NetworkGuard" not in result.agents_fired:
                    result.agents_fired.append("NetworkGuard")

        raw_snippet = clean_text[:500] if (user and user.store_raw_opt_in) else None
        history_row = ScanHistory(
            user_id=user.id if user else None,
            scan_kind=scan_kind,
            input_hash=hash_salted(clean_text),
            raw_snippet=raw_snippet,
            verdict=result.verdict,
            risk_score=result.risk_score,
            scam_type=result.scam_type,
            impersonated_brand=result.impersonated_brand,
            language=language,
            agents_fired_json=json.dumps(result.agents_fired),
            evidence_json=json.dumps(result.evidence),
            recommendations_json=json.dumps(result.recommendations),
        )
        db.add(history_row)
        db.commit()
        db.refresh(history_row)
        return history_row.id

    def scan_text(
        self,
        raw_text: str,
        language: str = "en",
        db: Session | None = None,
        user: User | None = None,
        scan_kind: str = "text",
        allow_network: bool = True,
    ) -> UnifiedScanResult:
        """Synchronous parallel entry point (used by tests & sync callers)."""
        t_start = time.perf_counter()
        clean_text = sanitize_text(raw_text)
        t_ent = time.perf_counter()
        entities_dict = extract_entities(clean_text)
        ent_ms = max(1, int((time.perf_counter() - t_ent) * 1000))
        mesh_hits = mesh_lookup_indicators(
            entities_dict["domains"] + entities_dict["ibans"] + entities_dict["crypto_wallets"] + entities_dict["phone_numbers"]
        )

        cache_key = "scan:" + hashlib.sha256(f"{language}|{scan_kind}|{allow_network}|{clean_text}".encode("utf-8", "ignore")).hexdigest()
        cached_res: UnifiedScanResult | None = ttl_cache_get(cache_key) if not mesh_hits else None
        if cached_res is not None:
            out = cached_res.model_copy(deep=True)
            out.cache_hit = True
            out.resolution_latency_ms = max(1, int((time.perf_counter() - t_start) * 1000))
            out.scan_id = self._persist_history(result=out, clean_text=clean_text, language=language, scan_kind=scan_kind, db=db, user=user)
            return out

        detected_script = detect_script_language(clean_text, fallback=language)

        # Execute independent tools concurrently via ThreadPoolExecutor with strict micro-timeouts
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            f_link = pool.submit(self._run_link_and_sandbox_bundle, clean_text, language, allow_network)
            f_dev = pool.submit(self._run_device_tool, clean_text, language)
            f_neural = pool.submit(query_neural_text_signal, clean_text, language)
            f_aud = pool.submit(acoustic_deepfake_detector, clean_text)
            f_fw = pool.submit(prompt_injection_firewall, clean_text)

            link_report, domain_inspections, sandbox_reports, link_ms = f_link.result(timeout=3.0)
            device_finding, dev_ms = f_dev.result(timeout=1.5)
            neural_signal = f_neural.result(timeout=1.0)
            acoustic_rep = f_aud.result(timeout=1.0)
            prompt_fw = f_fw.result(timeout=1.0)

        out = self._finalize_scan(
            t_start=t_start,
            clean_text=clean_text,
            language=language,
            scan_kind=scan_kind,
            allow_network=allow_network,
            detected_script=detected_script,
            entities_dict=entities_dict,
            ent_ms=ent_ms,
            link_report=link_report,
            domain_inspections=domain_inspections,
            sandbox_reports=sandbox_reports,
            link_ms=link_ms,
            device_finding=device_finding,
            dev_ms=dev_ms,
            neural_signal=neural_signal,
            acoustic_rep=acoustic_rep,
            prompt_fw=prompt_fw,
            mesh_hits=mesh_hits,
            db=db,
            user=user,
        )
        ttl_cache_set(cache_key, out.model_copy(deep=True), ttl_seconds=90.0)
        out.scan_id = self._persist_history(result=out, clean_text=clean_text, language=language, scan_kind=scan_kind, db=db, user=user)
        return out

    async def scan_text_async(
        self,
        raw_text: str,
        language: str = "en",
        db: Session | None = None,
        user: User | None = None,
        scan_kind: str = "text",
        allow_network: bool = True,
    ) -> UnifiedScanResult:
        """True async `asyncio.gather` parallel verification with strict micro-timeouts & TTL cache."""
        t_start = time.perf_counter()
        clean_text = sanitize_text(raw_text)
        t_ent = time.perf_counter()
        entities_dict = extract_entities(clean_text)
        ent_ms = max(1, int((time.perf_counter() - t_ent) * 1000))
        mesh_hits = mesh_lookup_indicators(
            entities_dict["domains"] + entities_dict["ibans"] + entities_dict["crypto_wallets"] + entities_dict["phone_numbers"]
        )

        cache_key = "scan:" + hashlib.sha256(f"{language}|{scan_kind}|{allow_network}|{clean_text}".encode("utf-8", "ignore")).hexdigest()
        cached_res: UnifiedScanResult | None = ttl_cache_get(cache_key) if not mesh_hits else None
        if cached_res is not None:
            out = cached_res.model_copy(deep=True)
            out.cache_hit = True
            out.resolution_latency_ms = max(1, int((time.perf_counter() - t_start) * 1000))
            out.scan_id = self._persist_history(result=out, clean_text=clean_text, language=language, scan_kind=scan_kind, db=db, user=user)
            return out

        detected_script = detect_script_language(clean_text, fallback=language)

        # Execute independent tools concurrently via asyncio.gather with strict micro-timeouts
        link_task = asyncio.wait_for(
            asyncio.to_thread(self._run_link_and_sandbox_bundle, clean_text, language, allow_network),
            timeout=2.5,
        )
        dev_task = asyncio.wait_for(
            asyncio.to_thread(self._run_device_tool, clean_text, language),
            timeout=1.0,
        )
        neural_task = asyncio.wait_for(
            asyncio.to_thread(query_neural_text_signal, clean_text, language),
            timeout=0.8,
        )
        aud_task = asyncio.wait_for(
            asyncio.to_thread(acoustic_deepfake_detector, clean_text),
            timeout=0.8,
        )
        fw_task = asyncio.wait_for(
            asyncio.to_thread(prompt_injection_firewall, clean_text),
            timeout=0.8,
        )

        gathered = await asyncio.gather(link_task, dev_task, neural_task, aud_task, fw_task, return_exceptions=True)

        if isinstance(gathered[0], BaseException):
            link_report, domain_inspections, sandbox_reports, link_ms = self._run_link_and_sandbox_bundle(clean_text, language, False)
        else:
            link_report, domain_inspections, sandbox_reports, link_ms = gathered[0]

        if isinstance(gathered[1], BaseException):
            device_finding, dev_ms = self._run_device_tool(clean_text, language)
        else:
            device_finding, dev_ms = gathered[1]

        if isinstance(gathered[2], BaseException):
            neural_signal = {"neural_scam_probability": 10, "semantic_intent": "timeout_fallback", "latency_ms": 1}
        else:
            neural_signal = gathered[2]

        if isinstance(gathered[3], BaseException):
            acoustic_rep = {"synthetic_voice_probability": 9, "deepfake_risk_level": "low", "cadence_uniformity": 0.22, "acoustic_markers": [], "engine": "timeout_fallback", "latency_ms": 1}
        else:
            acoustic_rep = gathered[3]

        if isinstance(gathered[4], BaseException):
            prompt_fw = prompt_injection_firewall(clean_text)
        else:
            prompt_fw = gathered[4]

        out = self._finalize_scan(
            t_start=t_start,
            clean_text=clean_text,
            language=language,
            scan_kind=scan_kind,
            allow_network=allow_network,
            detected_script=detected_script,
            entities_dict=entities_dict,
            ent_ms=ent_ms,
            link_report=link_report,
            domain_inspections=domain_inspections,
            sandbox_reports=sandbox_reports,
            link_ms=link_ms,
            device_finding=device_finding,
            dev_ms=dev_ms,
            neural_signal=neural_signal,
            acoustic_rep=acoustic_rep,
            prompt_fw=prompt_fw,
            mesh_hits=mesh_hits,
            db=db,
            user=user,
        )
        ttl_cache_set(cache_key, out.model_copy(deep=True), ttl_seconds=90.0)
        out.scan_id = self._persist_history(result=out, clean_text=clean_text, language=language, scan_kind=scan_kind, db=db, user=user)
        return out

    def scan_link(
        self,
        url: str,
        language: str = "en",
        db: Session | None = None,
        user: User | None = None,
        allow_network: bool = True,
    ) -> UnifiedScanResult:
        return self.scan_text(
            raw_text=url,
            language=language,
            db=db,
            user=user,
            scan_kind="link",
            allow_network=allow_network,
        )

    async def scan_link_async(
        self,
        url: str,
        language: str = "en",
        db: Session | None = None,
        user: User | None = None,
        allow_network: bool = True,
    ) -> UnifiedScanResult:
        return await self.scan_text_async(
            raw_text=url,
            language=language,
            db=db,
            user=user,
            scan_kind="link",
            allow_network=allow_network,
        )

    def scan_image(
        self,
        image_bytes: bytes,
        mime_type: str,
        caption_text: str = "",
        language: str = "en",
        db: Session | None = None,
        user: User | None = None,
    ) -> UnifiedScanResult:
        """Analyse a screenshot using LLM vision capability, then feed extracted text through Unified Risk Engine."""
        settings = get_settings()
        extracted_text = ""
        llm_mode_used = "offline_fallback"
        vision_reasons: list[str] = []
        vision_advice: list[str] = []
        vision_risk = 0
        vision_scam_type = "none"

        if (settings.llm_mode or "auto").lower() != "offline":
            try:
                provider = get_llm_provider()
                if provider.is_configured():
                    res = provider.analyze_image(
                        image_bytes=image_bytes, mime_type=mime_type, target_language=language
                    )
                    llm_mode_used = f"{provider.provider_name}_vision_live"
                    extracted_text = sanitize_text(res.extracted_text or "")
                    vision_reasons = res.reasons
                    vision_advice = res.advice
                    vision_risk = res.risk
                    vision_scam_type = res.scam_type
            except LLMUnavailableError:
                llm_mode_used = "offline_fallback"
            except Exception:
                llm_mode_used = "offline_error_fallback"

        combined_text = "\n".join(part for part in [extracted_text, sanitize_text(caption_text)] if part).strip()

        if combined_text:
            result = self.scan_text(
                raw_text=combined_text,
                language=language,
                db=db,
                user=user,
                scan_kind="image",
            )
            result.extracted_text = extracted_text or None
            if llm_mode_used.endswith("_live"):
                result.llm_mode_used = llm_mode_used
                result.risk_score = max(result.risk_score, vision_risk)
                if result.risk_score >= 60:
                    result.verdict = "scam"
                elif result.risk_score >= 30:
                    result.verdict = "suspicious"
                for r in vision_reasons:
                    if r and r not in result.evidence:
                        result.evidence.append(r)
                for a in vision_advice:
                    if a and a not in result.recommendations:
                        result.recommendations.append(a)
                if result.scam_type == "none" and vision_scam_type != "none":
                    result.scam_type = vision_scam_type
            return result

        bundle = load_lang_bundle(language)
        offline_notice = get_reason_text(language, "vision_offline_fallback")
        _, whatsapp_url = self.response_guard.build_whatsapp_share_url(
            verdict="suspicious", scam_type="screenshot_unverified", risk_score=30, language=language
        )
        return UnifiedScanResult(
            verdict="suspicious",
            risk_score=30,
            scam_type="screenshot_unverified",
            impersonated_brand="none",
            language=language,
            language_detected=language,
            summary=bundle["summaries"]["suspicious"],
            evidence=[offline_notice],
            recommendations=bundle["advice"]["suspicious"],
            agents_fired=["ScamGuard", "ResponseGuard"],
            whatsapp_share_url=whatsapp_url,
            llm_mode_used=llm_mode_used,
            extracted_text=None,
        )
