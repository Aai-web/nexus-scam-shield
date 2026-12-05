"""CloneShield: Phase 1 intrusion detector, website/folder tracker, and Phase 2 Clone diverter."""

from dataclasses import dataclass, field
import re
from typing import Any
from urllib.parse import unquote

import httpx

from app.agents.link_guard import LinkGuardAgent
from app.config import get_settings
from app.security import increment_security_metric

PROBE_PATH_PREFIXES = (
    "/.env",
    "/.git",
    "/wp-login",
    "/wp-admin",
    "/phpmyadmin",
    "/admin",
    "/actuator",
    "/server-status",
    "/config.json",
    "/backup.sql",
    "/db.sql",
    "/etc/passwd",
)

SERVER_EXPLOIT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|c:\\windows\\win\.ini)", re.IGNORECASE)),
    ("sql_injection", re.compile(r"(union\s+select\s+|'\s*or\s+1\s*=\s*1|'\s*or\s*'1'\s*=\s*'1|;\s*(drop|delete)\s+table|waitfor\s+delay|sleep\(\s*\d+\s*\))", re.IGNORECASE)),
    ("cmd_injection", re.compile(r"(;\s*(cat|ls|whoami|id|rm)\b|\|\s*(whoami|sh|bash)\b|\$\((curl|wget|whoami|id)\)|bash\s+-i\s+>&|powershell\s+-enc|cmd\.exe\s+/c)", re.IGNORECASE)),
    ("xss_or_jndi", re.compile(r"(<script\b|javascript:|onerror\s*=|\$\{jndi:|{{\s*7\s*\*\s*7\s*}})", re.IGNORECASE)),
    ("crlf_or_header_smuggle", re.compile(r"(%0d%0a|%0a|%0d|\r\n(?:set-cookie|location|x-admin))", re.IGNORECASE)),
]

MALICIOUS_FOLDER_FILE_RE = re.compile(
    r"(\.(apk|exe|bat|cmd|ps1|vbs|scr|hta|jar|sh|elf)\b|autorun\.inf|reverse[_-]?shell|keylogger|rat[_-]?payload|mimikatz|ransom)",
    re.IGNORECASE,
)


@dataclass
class AttackMatch:
    detected: bool = False
    attack_type: str = "none"
    severity: str = "low"
    reasons: list[str] = field(default_factory=list)


def detect_http_attack(path: str, raw_query_or_body: str) -> AttackMatch:
    """Detect server exploit payloads or honeypot probe paths without blocking normal user scans."""
    norm_path = unquote(path or "/").lower()
    for prefix in PROBE_PATH_PREFIXES:
        if norm_path == prefix or norm_path.startswith(f"{prefix}/"):
            return AttackMatch(
                detected=True,
                attack_type="honeypot_probe_path",
                severity="high",
                reasons=[f"Blocked reconnaissance probe on sensitive path '{norm_path}'."],
            )

    decoded_payload = unquote(raw_query_or_body or "")
    for attack_name, pattern in SERVER_EXPLOIT_PATTERNS:
        if pattern.search(norm_path) or pattern.search(decoded_payload):
            return AttackMatch(
                detected=True,
                attack_type=attack_name,
                severity="high",
                reasons=[f"Detected {attack_name.replace('_', ' ')} exploit signature; diverted to Phase 2 Clone."],
            )
    return AttackMatch()


def divert_to_clone(
    attack_type: str,
    severity: str,
    source_ip: str,
    target_path: str,
    surface_kind: str,
    payload: str,
) -> dict[str, Any]:
    """Forward suspicious traffic or malicious payload telemetry to the isolated Phase 2 Clone Backend."""
    increment_security_metric("intrusion_diverts")
    settings = get_settings()
    base = (settings.clone_backend_url or "").strip().rstrip("/")
    if not settings.enable_clone_diversion or not base:
        return {"captured": False, "phase": "single_container_cloud_shielded", "data_leaked": False}

    url = f"{base}/clone/capture"
    body = {
        "attack_type": attack_type[:80],
        "severity": severity if severity in {"low", "medium", "high"} else "high",
        "source_ip": source_ip[:80],
        "target_path": target_path[:255],
        "surface_kind": surface_kind[:32],
        "payload": payload[:1800],
        "diverted_from_phase1": True,
    }
    try:
        with httpx.Client(timeout=1.8) as client:
            resp = client.post(
                url,
                json=body,
                headers={
                    "X-Clone-Internal-Key": settings.clone_internal_key,
                    "X-Internal-Service-Token": settings.internal_service_token,
                },
            )
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    return {
        "captured": False,
        "phase": "phase2_clone_offline_shielded",
        "message": "Blocked on Phase 1 boundary; Phase 2 Clone offline.",
        "data_leaked": False,
    }


def fetch_clone_status() -> dict[str, Any]:
    """Fetch Phase 2 Clone health and recent sanitized attack logs using Admin ID credentials."""
    settings = get_settings()
    base = (settings.clone_backend_url or "").strip().rstrip("/")
    if not base:
        return {
            "phase1_status": "protected",
            "phase2_clone_online": False,
            "phase2_isolated": True,
            "captured_events_total": 0,
            "recent_events": [],
        }
    admin_headers = {
        "X-Admin-ID": settings.admin_id,
        "X-Admin-Key": settings.admin_api_key,
    }
    try:
        with httpx.Client(timeout=1.8) as client:
            health = client.get(f"{base}/clone/health", headers=admin_headers).json()
            events = client.get(f"{base}/clone/events?limit=15", headers=admin_headers).json()
            return {
                "phase1_status": "protected",
                "phase2_clone_online": True,
                "phase2_isolated": bool(health.get("isolated", True)),
                "captured_events_total": int(health.get("captured_events", len(events))),
                "recent_events": events,
            }
    except Exception:
        return {
            "phase1_status": "protected",
            "phase2_clone_online": False,
            "phase2_isolated": True,
            "captured_events_total": 0,
            "recent_events": [],
        }


def analyze_surface(
    surface_kind: str,
    target: str,
    notes: str = "",
    source_ip: str = "unknown",
) -> dict[str, Any]:
    """Track a website URL or downloaded folder/file list and divert malicious payloads to Phase 2 Clone."""
    combined = f"{target} {notes}".strip()
    exploit = detect_http_attack(target if surface_kind == "website" else "/", combined)
    findings: list[str] = list(exploit.reasons)
    risk_score = 92 if exploit.detected else 0
    attack_type = exploit.attack_type if exploit.detected else "none"

    if surface_kind == "website":
        lg = LinkGuardAgent().analyze(target, language="en", allow_network=False)
        risk_score = max(risk_score, lg.max_risk)
        for lf in lg.findings:
            for r in lf.reasons:
                if r not in findings:
                    findings.append(r)
        if lg.max_risk >= 60 and attack_type == "none":
            attack_type = "malicious_website"
    else:
        # Folder / installed file surface inspection
        matches = MALICIOUS_FOLDER_FILE_RE.findall(combined)
        if matches:
            risk_score = max(risk_score, 88)
            attack_type = "malicious_folder_payload" if attack_type == "none" else attack_type
            findings.append(
                "Detected risky executable, script, or APK payload inside folder; isolated from main server."
            )

    should_divert = exploit.detected or risk_score >= 60
    routed_to = "phase1_clean"
    clone_result: dict[str, Any] | None = None

    if should_divert:
        routed_to = "phase2_clone"
        clone_result = divert_to_clone(
            attack_type=attack_type,
            severity="high" if risk_score >= 70 else "medium",
            source_ip=source_ip,
            target_path=target[:255],
            surface_kind=surface_kind,
            payload=combined,
        )

    verdict = "scam" if risk_score >= 60 else ("suspicious" if risk_score >= 30 else "safe")
    if not findings:
        findings = ["No attacker payloads, suspicious executables, or phishing indicators found."]

    return {
        "surface_kind": surface_kind,
        "target": target[:255],
        "verdict": verdict,
        "risk_score": risk_score,
        "routed_to": routed_to,
        "data_leaked": False,
        "findings": findings,
        "clone_capture": clone_result,
    }
