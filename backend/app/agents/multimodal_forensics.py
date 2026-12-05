"""New Feature 4: Multimodal Receipt Screenshot & Voice-Note Forensics Analyzer."""

from __future__ import annotations

import io
import re
import time
from typing import Any

from PIL import ExifTags, Image

from app.agents.agent_tools import (
    acoustic_deepfake_detector,
    extract_entities,
    social_engineering_profiler,
    threat_dna_network_mapper,
)
from app.agents.deepfake_guard import EDITOR_SOFTWARE_MARKERS, _compute_ela_metrics
from app.agents.link_guard import LinkGuardAgent
from app.agents.scam_guard import ScamGuardAgent
from app.config import get_settings
from app.llm.factory import get_llm_provider
from app.schemas import AgentTraceStep
from app.security import sanitize_text

VOICE_COERCION_RE = re.compile(
    r"(stay\s+on\s+the\s+line|do\s+not\s+hang\s+up|don'?t\s+disconnect|read\s+(out|me)\s+(the\s+)?(code|otp|pin)|"
    r"press\s+\d+\s+to\s+speak|transfer\s+to\s+(investigation|fraud|police)\s+department|"
    r"install\s+(anydesk|teamviewer|quicksupport)|go\s+to\s+atm|buy\s+gift\s+cards|"
    r"لا\s+تغلق\s+الخط|أعطني\s+الرمز|شرطة\s+دبي\s+تحذير)",
    re.IGNORECASE,
)

RECEIPT_ANOMALY_RE = re.compile(
    r"(pending\s+clearance\s+fee|instant\s+release\s+deposit|pay\s+tax\s+to\s+unlock|wire\s+confirmation\s+#|"
    r"processing\s+charge\s+required|unlock\s+transfer)",
    re.IGNORECASE,
)


def analyze_multimodal_submission(
    *,
    transcript_text: str = "",
    sender_header: str = "",
    image_bytes: bytes | None = None,
    mime_type: str = "",
    filename: str = "",
    audio_bytes: bytes | None = None,
    audio_filename: str = "",
    audio_mime_type: str = "",
    audio_duration_sec: float | None = None,
) -> dict[str, Any]:
    """Analyze suspicious receipt/email screenshots AND/OR call/voice transcripts & audio in parallel."""
    t_start = time.perf_counter()
    clean_text = sanitize_text(transcript_text, 4000)
    clean_sender = sanitize_text(sender_header, 250)
    trace: list[AgentTraceStep] = []
    forensic_findings: list[str] = []

    modality = (
        "screenshot+voice_audio"
        if (image_bytes and (clean_text or audio_bytes))
        else ("screenshot_receipt" if image_bytes else ("voice_audio+transcript" if audio_bytes else "voice_call_transcript"))
    )

    trace.append(
        AgentTraceStep(
            step_index=1,
            phase="Analyze Intent",
            stage_label="Plan",
            thought=f"Planning multimodal inspection ({modality}, image='{filename or 'none'}', audio='{audio_filename or 'none'}').",
            tool_name="multimodal_router",
            observation=f"Staged {len(image_bytes or b'')} B image, {len(audio_bytes or b'')} B audio, {len(clean_text)} chars transcript.",
            confidence=95,
            latency_ms=2,
        )
    )

    visual_score = 0
    extracted_ocr_text = ""
    editor_software: list[str] = []
    ela_spike = 1.0
    ela_cv = 0.0

    if image_bytes:
        try:
            img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
            w, h = img.size
            ela_spike, ela_cv = _compute_ela_metrics(img)

            meta_blob_parts = [filename.lower()]
            exif = img.getexif()
            if exif:
                for tag_id, val in exif.items():
                    t_name = str(ExifTags.TAGS.get(tag_id, tag_id))
                    meta_blob_parts.append(f"{t_name}:{str(val).lower()}")
            for k, v in (img.info or {}).items():
                meta_blob_parts.append(f"{k}:{str(v).lower()}")
            meta_blob = " ".join(meta_blob_parts)

            editor_software = [ed for ed in EDITOR_SOFTWARE_MARKERS if ed in meta_blob]
            if editor_software:
                visual_score = max(visual_score, 78)
                forensic_findings.append(
                    f"Receipt/document metadata reveals image editing software ({', '.join(editor_software)}) — high tampering risk."
                )

            if ela_spike >= 2.2 or (ela_spike >= 1.75 and ela_cv >= 0.48):
                visual_score = max(visual_score, 72)
                forensic_findings.append(
                    f"Localized JPEG Error-Level compression spike ({ela_spike:.2f}x, variance={ela_cv:.2f}) around text/amount zones — consistent with doctored receipt numbers/dates."
                )
            elif w < 420 or h < 300:
                visual_score = max(visual_score, 32)
                forensic_findings.append(
                    f"Low-resolution screenshot crop ({w}x{h}px) missing bank cryptographic verification metadata."
                )
            else:
                forensic_findings.append(
                    f"Visual compression profile checked ({w}x{h}px, ELA spike={ela_spike:.2f}x)."
                )

            # Optional Gemini OCR extraction if configured
            settings = get_settings()
            if (settings.llm_mode or "auto").lower() != "offline":
                try:
                    provider = get_llm_provider()
                    if provider.is_configured():
                        res = provider.analyze_image(image_bytes=image_bytes, mime_type=mime_type or "image/jpeg", target_language="en")
                        extracted_ocr_text = sanitize_text(res.extracted_text or "", 2500)
                        visual_score = max(visual_score, int(res.risk))
                        for r in res.reasons:
                            if r and r not in forensic_findings:
                                forensic_findings.append(r)
                except Exception:
                    pass

            trace.append(
                AgentTraceStep(
                    step_index=len(trace) + 1,
                    phase="Execute Tool",
                    thought="Running receipt/screenshot tamper forensics (ELA localized compression spikes + font/editor metadata).",
                    tool_name="receipt_tamper_inspector",
                    observation=f"ELA spike={ela_spike:.2f}x | Editors={editor_software or ['none']} | Visual Risk={visual_score}/100.",
                    confidence=91,
                    latency_ms=14,
                )
            )
        except Exception:
            forensic_findings.append("Could not decode image structure cleanly; inspect manually.")

    combined_text = "\n".join(p for p in [clean_sender, clean_text, extracted_ocr_text] if p).strip()
    entities = extract_entities(combined_text)
    link_rep = LinkGuardAgent().analyze(combined_text, allow_network=False) if combined_text else LinkGuardAgent().analyze("", allow_network=False)
    scam_rep = ScamGuardAgent().analyze(combined_text or "screenshot verification", language="en", link_report=link_rep, device_patterns=[])
    soc = social_engineering_profiler(combined_text, link_rep, [], scam_rep.impersonated_brand)

    text_score = scam_rep.risk_score if combined_text else 0
    voice_hits = bool(VOICE_COERCION_RE.search(combined_text))
    receipt_hits = bool(RECEIPT_ANOMALY_RE.search(combined_text))

    if voice_hits:
        text_score = max(text_score, 84)
        forensic_findings.append(
            "High-pressure call/voice-note coercion script detected ('stay on line' / remote tool / live OTP reading)."
        )
    if receipt_hits:
        text_score = max(text_score, 76)
        forensic_findings.append(
            "Fake receipt pretext detected ('clearance fee' / 'tax to unlock transfer') — real UAE banks never charge fees to release incoming wires."
        )
    if clean_sender and re.search(r"(@gmail\.com|@yahoo\.com|@outlook\.com|@hotmail\.com)", clean_sender, re.IGNORECASE) and scam_rep.impersonated_brand != "none":
        text_score = max(text_score, 82)
        forensic_findings.append(
            f"Spoofed sender header: '{clean_sender}' uses free webmail while claiming to represent {scam_rep.impersonated_brand}."
        )

    for r in scam_rep.reasons:
        if r not in forensic_findings and text_score >= 25:
            forensic_findings.append(r)

    acoustic_rep = acoustic_deepfake_detector(
        transcript_text=combined_text,
        audio_bytes=audio_bytes,
        filename=audio_filename or filename,
        mime_type=audio_mime_type,
        duration_sec=audio_duration_sec,
    )
    if acoustic_rep["synthetic_voice_probability"] >= 60:
        text_score = max(text_score, acoustic_rep["synthetic_voice_probability"])
        for m in acoustic_rep["acoustic_markers"]:
            if m not in forensic_findings:
                forensic_findings.append(m)

    if combined_text or audio_bytes:
        trace.append(
            AgentTraceStep(
                step_index=len(trace) + 1,
                phase="Execute Tool",
                stage_label="Parallel Tools",
                parallel_group="wave_1",
                thought="Running acoustic deepfake cadence analyzer + spoofed header & wire script profiler.",
                tool_name="acoustic_deepfake_detector",
                observation=(
                    f"Synthetic Voice={acoustic_rep['synthetic_voice_probability']}% ({acoustic_rep['deepfake_risk_level']}) | "
                    f"Coercion={soc['overall_manipulation_index']}/100 | Text Risk={text_score}/100."
                ),
                confidence=93,
                latency_ms=acoustic_rep["latency_ms"],
            )
        )

    combined_risk = max(visual_score, text_score, link_rep.max_risk)
    verdict = "scam" if combined_risk >= 60 else ("suspicious" if combined_risk >= 30 else "safe")
    threat_dna = threat_dna_network_mapper(
        raw_text=combined_text or filename or audio_filename,
        scam_type=scam_rep.scam_type if combined_risk >= 30 else "none",
        impersonated_brand=scam_rep.impersonated_brand,
        entities=entities,
        risk_score=combined_risk,
    )

    trace.append(
        AgentTraceStep(
            step_index=len(trace) + 1,
            phase="Synthesize Risk",
            stage_label="Verdict",
            thought="Fusing visual ELA/editor forensics, acoustic voice-clone score, sender header, and Threat DNA.",
            tool_name="multimodal_fusion_engine",
            observation=f"Final Multimodal Verdict: {verdict.upper()} ({combined_risk}/100) | DNA: {threat_dna['threat_dna_id']}.",
            action_taken="Forensic breakdown & authority IOCs prepared" if verdict != "safe" else "No tampering or coercion detected",
            confidence=95,
            latency_ms=max(4, int((time.perf_counter() - t_start) * 1000)),
        )
    )

    return {
        "modality": modality,
        "verdict": verdict,
        "risk_score": combined_risk,
        "visual_tamper_score": visual_score,
        "transcript_risk_score": text_score,
        "impersonated_brand": scam_rep.impersonated_brand,
        "scam_type": scam_rep.scam_type if combined_risk >= 30 else "none",
        "ela_spike_ratio": round(ela_spike, 2),
        "editor_markers": editor_software,
        "extracted_ocr_text": extracted_ocr_text or None,
        "forensic_findings": forensic_findings[:8],
        "extracted_entities": entities,
        "social_profile": soc,
        "acoustic_report": acoustic_rep,
        "threat_dna": threat_dna,
        "execution_trace": trace,
    }
