"""Autonomous Cross-Agent Threat Mesh & Financial Checksum Validators (ISO-7064 IBAN + Crypto)."""

from __future__ import annotations

import re
import threading
import time
from typing import Any

# In-memory Thread-Safe Autonomous Threat Mesh (bridges Honeypot -> Pre-Payment -> B2B -> Family Vault)
_MESH_LOCK = threading.Lock()
_MESH_TTL_SECONDS = 3600.0
_MESH_INDICATORS: dict[str, dict[str, Any]] = {}


def _normalize_indicator(val: str) -> str:
    return re.sub(r"\s+", "", (val or "").strip()).lower()


def mesh_record_indicators(
    *,
    source: str,
    domains: list[str] | None = None,
    ibans: list[str] | None = None,
    crypto_wallets: list[str] | None = None,
    phone_numbers: list[str] | None = None,
    scam_type: str = "honeypot_extracted",
    threat_dna_id: str = "",
) -> int:
    """Publish extracted IOCs from any agent into the live Cross-Agent Threat Mesh."""
    now = time.monotonic()
    added = 0
    buckets = [
        ("domain", domains or []),
        ("iban", ibans or []),
        ("crypto_wallet", crypto_wallets or []),
        ("phone", phone_numbers or []),
    ]
    with _MESH_LOCK:
        # Prune expired entries first
        expired = [k for k, v in _MESH_INDICATORS.items() if v.get("expires_at", 0) <= now]
        for k in expired:
            _MESH_INDICATORS.pop(k, None)

        for kind, items in buckets:
            for raw in items:
                norm = _normalize_indicator(raw)
                if len(norm) < 4:
                    continue
                _MESH_INDICATORS[norm] = {
                    "kind": kind,
                    "raw": raw.strip(),
                    "source": source,
                    "scam_type": scam_type,
                    "threat_dna_id": threat_dna_id,
                    "expires_at": now + _MESH_TTL_SECONDS,
                }
                added += 1
    return added


def mesh_lookup_indicators(candidates: list[str]) -> list[dict[str, Any]]:
    """Query the Cross-Agent Threat Mesh for any known malicious domain, IBAN, wallet, or phone."""
    now = time.monotonic()
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    with _MESH_LOCK:
        for cand in candidates:
            norm = _normalize_indicator(cand)
            if not norm or norm in seen:
                continue
            entry = _MESH_INDICATORS.get(norm)
            if entry and entry.get("expires_at", 0) > now:
                seen.add(norm)
                hits.append({k: v for k, v in entry.items() if k != "expires_at"})
    return hits


def mesh_clear() -> None:
    """Reset in-memory Threat Mesh (intended for test isolation)."""
    with _MESH_LOCK:
        _MESH_INDICATORS.clear()


def mesh_stats() -> dict[str, Any]:
    now = time.monotonic()
    with _MESH_LOCK:
        active = [v for v in _MESH_INDICATORS.values() if v.get("expires_at", 0) > now]
    return {
        "active_indicators": len(active),
        "sources": sorted({v["source"] for v in active}),
    }


def validate_iban_checksum(iban_raw: str) -> dict[str, Any]:
    """Validate ISO-7064 MOD-97-10 IBAN checksum + UAE 23-character (`AE` + 21 digits) compliance."""
    iban = re.sub(r"\s+", "", (iban_raw or "").upper())
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$", iban):
        return {"valid": False, "is_uae": iban.startswith("AE"), "reason": "Malformed IBAN structure"}

    is_uae = iban.startswith("AE")
    if is_uae and (len(iban) != 23 or not iban[2:].isdigit()):
        return {"valid": False, "is_uae": True, "reason": "UAE IBAN must be exact 23 chars (AE + 21 digits)"}

    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        mod_ok = int(numeric) % 97 == 1
    except ValueError:
        mod_ok = False

    return {
        "valid": mod_ok,
        "is_uae": is_uae,
        "reason": "ISO-7064 MOD-97 Checksum Valid" if mod_ok else "Failed ISO-7064 MOD-97 IBAN checksum",
    }


def validate_crypto_address(addr_raw: str) -> dict[str, Any]:
    """Validate standard TRON (TRC20), EVM (0x), and Bitcoin format structures."""
    addr = (addr_raw or "").strip()
    if re.match(r"^T[1-9A-HJ-NP-Za-km-z]{33}$", addr):
        return {"valid": True, "network": "TRON / TRC20"}
    if re.match(r"^0x[a-fA-F0-9]{40}$", addr):
        return {"valid": True, "network": "Ethereum / EVM"}
    if re.match(r"^(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$", addr):
        return {"valid": True, "network": "Bitcoin"}
    return {"valid": False, "network": "Unknown"}
