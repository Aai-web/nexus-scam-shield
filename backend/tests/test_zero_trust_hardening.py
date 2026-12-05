"""Tests for Zero-Trust Self-Defense & Security Hardening Layer."""

import base64
import io
import json
import pytest
from PIL import Image

from app.config import Settings
from app.security import decode_access_token, sanitize_image_for_inference


def test_security_headers_csp_cors_and_posture_endpoint(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in resp.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]

    # Wildcard CORS is stripped cleanly
    s = Settings(cors_origins="*,http://localhost:5173")
    assert "*" not in s.cors_origin_list
    assert s.jwt_expire_minutes == 60

    posture = client.get("/api/security/posture")
    assert posture.status_code == 200
    pdata = posture.json()
    assert pdata["zero_trust_active"] is True
    assert pdata["csp_enforced"] is True
    assert pdata["cors_strict_allowlist"] is True
    assert pdata["magic_byte_upload_guard"] is True
    assert pdata["exif_payload_stripping"] is True
    assert pdata["jwt_ttl_minutes"] == 60


def test_auto_honeypot_diversion_and_malformed_jwt_and_magic_bytes(client):
    # SQLi & XSS & CRLF automatically shadow-routed to Phase 2 Clone
    for payload in [
        {"text": "admin' OR 1=1 --"},
        {"text": "<script>alert(document.cookie)</script>"},
        {"text": "hello%0d%0aSet-Cookie: session=evil"},
    ]:
        res = client.post("/api/scan/text", json=payload)
        assert res.status_code == 200
        assert res.json()["routed_to"] == "phase2_clone"
        assert res.json()["data_leaked"] is False

    # Reject alg=none forged JWT
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    bdy = base64.urlsafe_b64encode(json.dumps({"sub": "1", "iss": "nexus-scam-shield", "aud": "nexus-clients"}).encode()).decode().rstrip("=")
    forged = f"{hdr}.{bdy}."
    with pytest.raises(Exception):
        decode_access_token(forged)

    # EXIF payload stripping before C++ ONNX forwarding
    img = Image.new("RGB", (64, 64), color=(100, 120, 140))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=b"Exif\x00\x00Software: <script>evil</script>\x00")
    raw_bytes = buf.getvalue()
    assert b"evil" in raw_bytes
    stripped = sanitize_image_for_inference(raw_bytes, "image/jpeg")
    assert b"evil" not in stripped

    # Reject disguised non-audio/non-video uploads by magic bytes
    demo = client.post("/api/auth/demo", json={})
    headers = {"Authorization": f"Bearer {demo.json()['access_token']}"}
    bad_aud = client.post(
        "/api/agents/multimodal-analyze",
        headers=headers,
        files={"audio_file": ("evil.mp3", b"MZ\x90\x00fake-executable", "audio/mpeg")},
        data={"transcript_text": "Audio test payload"},
    )
    assert bad_aud.status_code == 400

    bad_vid = client.post(
        "/api/agents/video-deepfake-analyze",
        headers=headers,
        files={"video_file": ("evil.mp4", b"#!/bin/sh\nrm -rf /", "video/mp4")},
        data={"call_transcript": "Video test payload"},
    )
    assert bad_vid.status_code == 400
