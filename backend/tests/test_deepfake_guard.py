"""Tests for AI-Generated & Deepfake Image Detector (human vs AI separation, ELA, noise, HF blending)."""

import io
import random
from PIL import Image, ImageDraw, PngImagePlugin

from app.agents import deepfake_guard as dg_mod
from app.agents.deepfake_guard import DeepfakeGuardAgent


def _make_png_with_metadata(
    size=(1024, 1024),
    software: str | None = None,
    noisy: bool = False,
) -> bytes:
    img = Image.new("RGB", size, color=(140, 150, 165))
    if noisy:
        rng = random.Random(42)
        px = img.load()
        for y in range(0, size[1], 2):
            for x in range(0, size[0], 2):
                px[x, y] = (rng.randint(30, 220), rng.randint(30, 220), rng.randint(30, 220))
    buf = io.BytesIO()
    if software:
        info = PngImagePlugin.PngInfo()
        info.add_text("Software", software)
        info.add_text("parameters", "portrait photo, Steps: 30, Sampler: Euler a, CFG scale: 7")
        img.save(buf, format="PNG", pnginfo=info)
    else:
        img.save(buf, format="PNG")
    return buf.getvalue()


def _make_camera_jpeg() -> bytes:
    img = Image.new("RGB", (640, 480), color=(90, 120, 150))
    rng = random.Random(7)
    px = img.load()
    for y in range(0, 480, 2):
        for x in range(0, 640, 2):
            px[x, y] = (rng.randint(20, 230), rng.randint(20, 230), rng.randint(20, 230))
    exif = Image.Exif()
    exif[0x010F] = "Apple"        # Make
    exif[0x0110] = "iPhone 15 Pro"  # Model
    exif[0x0131] = "17.5"         # Software
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())
    return buf.getvalue()


def _make_stripped_social_human_jpeg(size=(1024, 1024)) -> bytes:
    """Simulate a real human portrait downloaded from WhatsApp/Instagram (EXIF stripped, camera grain kept)."""
    rng = random.Random(99)
    img = Image.new("RGB", size, color=(125, 110, 100))
    px = img.load()
    for y in range(size[1]):
        for x in range(size[0]):
            # Subtle per-channel optical Bayer sensor micro-grain around natural mid-tones
            px[x, y] = (
                128 + rng.randint(-8, 8),
                112 + rng.randint(-7, 7),
                98 + rng.randint(-9, 9),
            )
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=88)
    return buf.getvalue()


def _make_stripped_ai_synthetic_jpeg(size=(1024, 1024)) -> bytes:
    """Simulate a stripped-EXIF AI portrait: sharp focal eyes/hair detail over smooth noise-free skin/backdrop."""
    img = Image.new("RGB", size, color=(196, 165, 148))
    draw = ImageDraw.Draw(img)
    cx, cy = size[0] // 2, size[1] // 2
    # Crisp outer contour & top/bottom features leaving smooth interior skin center
    draw.rectangle([cx - 115, cy - 115, cx + 115, cy + 115], outline=(25, 25, 32), width=6)
    draw.line([(cx - 105, cy - 88), (cx + 105, cy - 88)], fill=(20, 20, 28), width=5)
    draw.line([(cx - 105, cy + 88), (cx + 105, cy + 88)], fill=(20, 20, 28), width=5)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


def test_detects_ai_metadata_and_canonical_resolution():
    agent = DeepfakeGuardAgent()
    ai_bytes = _make_png_with_metadata(size=(1024, 1024), software="Stable Diffusion AUTOMATIC1111")
    res = agent.analyze_image(image_bytes=ai_bytes, mime_type="image/png")
    assert res.verdict == "AI-Generated (High Risk)"
    assert res.ai_probability >= 90
    assert "stable diffusion" in res.metadata.ai_metadata_hits


def test_camera_exif_and_natural_noise_scores_likely_real():
    agent = DeepfakeGuardAgent()
    cam_bytes = _make_camera_jpeg()
    res = agent.analyze_image(image_bytes=cam_bytes, mime_type="image/jpeg")
    assert res.verdict == "Likely Real"
    assert res.ai_probability < 35
    assert res.metadata.has_exif is True
    assert res.metadata.camera_make == "Apple"


def test_human_whatsapp_photo_vs_stripped_ai_separation():
    agent = DeepfakeGuardAgent()
    human_res = agent.analyze_image(
        image_bytes=_make_stripped_social_human_jpeg((1024, 1024)),
        mime_type="image/jpeg",
        filename="IMG_20261129_WA0014.jpg",
    )
    ai_res = agent.analyze_image(
        image_bytes=_make_stripped_ai_synthetic_jpeg((1024, 1024)),
        mime_type="image/jpeg",
        filename="photo.jpg",
    )
    assert human_res.verdict == "Likely Real"
    assert human_res.ai_probability < 35
    assert ai_res.ai_probability >= 65
    assert ai_res.verdict == "AI-Generated (High Risk)"
    assert ai_res.ai_probability - human_res.ai_probability >= 35
    assert ai_res.forensic_metrics is not None


def test_huggingface_live_response_blending(monkeypatch):
    monkeypatch.setattr(dg_mod, "_call_huggingface_detector", lambda _b, _m: (94.0, "huggingface_live:umm-maybe/AI-image-detector"))
    agent = DeepfakeGuardAgent()
    raw = _make_png_with_metadata(size=(800, 600), noisy=True)
    res = agent.analyze_image(image_bytes=raw, mime_type="image/png")
    assert res.detector_mode == "huggingface_live+advanced_forensics"
    assert res.verdict == "AI-Generated (High Risk)"
    assert res.ai_probability >= 65
    assert res.forensic_metrics is not None
    assert res.forensic_metrics.neural_confidence == 94.0


def test_gemini_5point_specialist_and_dual_neural_fusion(monkeypatch):
    parsed = dg_mod._parse_gemini_forensic_json(
        """{
          "verdict": "AI-GENERATED",
          "confidence_score": 91,
          "key_forensic_indicators": [
            "Waxy plastic skin without natural pores",
            "Asymmetric pupil highlights in left eye",
            "Garbled unreadable sign lettering in background"
          ],
          "summary": "This portrait exhibits smooth diffusion skin texture and Impossible eye reflections. Do not trust it as identity verification."
        }"""
    )
    assert parsed is not None
    assert parsed["specialist_verdict"] == "AI-GENERATED"
    assert parsed["ai_probability"] == 91.0

    monkeypatch.setattr(dg_mod, "_call_gemini_vision_forensics", lambda _b, _m: parsed)
    monkeypatch.setattr(dg_mod, "_call_huggingface_detector", lambda _b, _m: (88.0, "huggingface_live:umm-maybe/AI-image-detector"))

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_ai_synthetic_jpeg((1024, 1024)),
        mime_type="image/jpeg",
    )
    assert res.detector_mode == "gemini_5point+hf_vit+advanced_forensics"
    assert res.specialist_verdict == "AI-GENERATED"
    assert res.verdict == "AI-Generated (High Risk)"
    assert res.confidence_score >= 80
    assert "Waxy plastic skin without natural pores" in res.forensic_breakdown
    assert "diffusion skin texture" in res.forensic_summary


def test_modern_smartphone_computational_denoising_stays_real():
    """Real phone cameras (e.g. OPPO / MediaTek HDR) with optical EXIF must not be misflagged for denoised skin."""
    img = Image.new("RGB", (640, 640), color=(190, 165, 145))
    draw = ImageDraw.Draw(img)
    draw.rectangle([160, 160, 480, 480], outline=(35, 35, 40), width=5)

    exif = Image.Exif()
    exif[0x010F] = "OPPO"
    exif[0x0110] = "OPPO A78 5G"
    exif[0x0131] = "MediaTek Camera Application"
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes(), quality=90)

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(image_bytes=buf.getvalue(), mime_type="image/jpeg", scan_mode="standard")
    assert res.verdict == "Likely Real"
    assert res.specialist_verdict == "REAL IMAGE"
    assert res.ai_probability < 25


def test_local_onnx_vit_blending(monkeypatch):
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector",
        lambda _b, _m: (92.5, "local_onnx:AI-vs-Deepfake-vs-Real-ONNX"),
    )
    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_social_human_jpeg((800, 600)),
        mime_type="image/jpeg",
    )
    assert res.detector_mode == "local_onnx_vit+advanced_forensics"
    assert res.verdict == "AI-Generated (High Risk)"
    assert res.ai_probability >= 70
    assert res.forensic_metrics is not None
    assert res.forensic_metrics.neural_confidence == 92.5


def test_siglip_ai_vs_human_ensemble(monkeypatch):
    monkeypatch.setattr(dg_mod, "_call_local_siglip_ai_vs_human", lambda _img: 98.4)
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector",
        lambda _b, _m: (86.0, "local_onnx:AI-vs-Deepfake-vs-Real-ONNX+SMOGY"),
    )
    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_ai_synthetic_jpeg((1024, 1024)),
        mime_type="image/jpeg",
    )
    assert res.detector_mode == "siglip_ai_vs_human+onnx_ensemble+forensics"
    assert res.specialist_verdict == "AI-GENERATED"
    assert res.ai_probability >= 90

    # Real human photo classified as human by SigLIP + ONNX stays low risk
    monkeypatch.setattr(dg_mod, "_call_local_siglip_ai_vs_human", lambda _img: 1.5)
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector",
        lambda _b, _m: (9.0, "local_onnx:AI-vs-Deepfake-vs-Real-ONNX+SMOGY"),
    )
    human_res = agent.analyze_image(
        image_bytes=_make_camera_jpeg(),
        mime_type="image/jpeg",
    )
    assert human_res.specialist_verdict == "REAL IMAGE"
    assert human_res.verdict == "Likely Real"
    assert human_res.ai_probability < 15


def test_face_skin_partial_ai_retouch_classified_as_likely_edited(monkeypatch):
    """Real photo with localized beauty smoothing / face AI retouching should score 35-64% LIKELY AI-EDITED."""
    fake_face_crop = Image.new("RGB", (128, 128), color=(190, 150, 130))
    monkeypatch.setattr(
        dg_mod,
        "_analyze_face_and_skin",
        lambda _img: (
            {
                "faces_detected": 1,
                "skin_texture_score": 68,
                "skin_to_bg_noise_ratio": 0.42,
                "face_vs_bg_ela_ratio": 1.92,
                "partial_edit_detected": True,
                "assessment": "1 face(s) detected — facial skin smoothed (0.42x vs background grain)",
            },
            fake_face_crop,
        ),
    )

    # Full scene scores real (~18% AI), while zoomed face crop scores edited (~68% AI)
    def dual_crop_siglip(img):
        return 68.0 if img.size == (128, 128) else 18.0

    monkeypatch.setattr(dg_mod, "_call_local_siglip_ai_vs_human", dual_crop_siglip)
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector",
        lambda _b, _m: (34.0, "local_onnx:AI-vs-Deepfake-vs-Real-ONNX+SMOGY"),
    )

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_social_human_jpeg((800, 800)),
        mime_type="image/jpeg",
    )
    assert res.specialist_verdict == "LIKELY AI-EDITED"
    assert res.verdict == "Suspicious / Edited"
    assert 38 <= res.ai_probability <= 62
    assert res.face_analysis is not None
    assert res.face_analysis.faces_detected == 1
    assert res.face_analysis.partial_edit_detected is True
    assert res.face_analysis.face_ai_probability == 68.0


def test_blurry_real_camera_face_not_misflagged_as_ai(monkeypatch):
    """Real blurry/out-of-focus camera portrait should remain REAL IMAGE (<= 28%) instead of false AI alarm."""
    blurry_face_crop = Image.new("RGB", (128, 128), color=(185, 145, 125))
    monkeypatch.setattr(
        dg_mod,
        "_analyze_face_and_skin",
        lambda _img: (
            {
                "faces_detected": 1,
                "landmarks_mapped": 5,
                "blur_status": "Camera Defocus / Motion Blur",
                "camera_blur_detected": True,
                "landmark_sharpness": 3.8,
                "skin_texture_score": 16,
                "skin_to_bg_noise_ratio": 0.92,
                "face_vs_bg_ela_ratio": 1.05,
                "partial_edit_detected": False,
                "assessment": "1 face(s) & 5 landmark(s) mapped — optical focus/motion blur detected",
            },
            blurry_face_crop,
        ),
    )
    # Blur often pushes neural ViTs into uncertain 45-48% territory
    monkeypatch.setattr(dg_mod, "_call_local_siglip_ai_vs_human", lambda _img: 45.0)
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector",
        lambda _b, _m: (48.0, "local_onnx:AI-vs-Deepfake-vs-Real-ONNX+SMOGY"),
    )

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_social_human_jpeg((800, 800)),
        mime_type="image/jpeg",
    )
    assert res.specialist_verdict == "REAL IMAGE"
    assert res.verdict == "Likely Real"
    assert res.ai_probability <= 28
    assert res.face_analysis is not None
    assert res.face_analysis.camera_blur_detected is True
    assert res.face_analysis.landmarks_mapped == 5
    assert res.face_analysis.blur_status == "Camera Defocus / Motion Blur"


def test_proportional_50_percent_partial_ai_edit(monkeypatch):
    """A photo with a real background (~18% AI) and ~82% AI-retouched face should score proportionally (~50% LIKELY AI-EDITED)."""
    retouched_crop = Image.new("RGB", (128, 128), color=(200, 160, 140))
    monkeypatch.setattr(
        dg_mod,
        "_analyze_face_and_skin",
        lambda _img: (
            {
                "faces_detected": 1,
                "landmarks_mapped": 5,
                "blur_status": "Selective Skin Smoothing",
                "camera_blur_detected": False,
                "landmark_sharpness": 11.4,
                "skin_texture_score": 66,
                "skin_to_bg_noise_ratio": 0.39,
                "face_vs_bg_ela_ratio": 1.85,
                "partial_edit_detected": True,
                "assessment": "1 face(s) & 5 landmark(s) mapped — sharp eyes/landmarks paired with smoothed skin pores",
            },
            retouched_crop,
        ),
    )
    monkeypatch.setattr(
        dg_mod,
        "_call_local_siglip_ai_vs_human",
        lambda img: 82.0 if img.size == (128, 128) else 18.0,
    )
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector",
        lambda _b, _m: (40.0, "local_onnx:AI-vs-Deepfake-vs-Real-ONNX+SMOGY"),
    )

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_social_human_jpeg((800, 800)),
        mime_type="image/jpeg",
    )
    assert res.specialist_verdict == "LIKELY AI-EDITED"
    assert res.verdict == "Suspicious / Edited"
    assert 45 <= res.ai_probability <= 55
    assert res.face_analysis is not None
    assert res.face_analysis.blur_status == "Selective Skin Smoothing"
    assert res.face_analysis.landmarks_mapped == 5


def test_external_cpp_deblur_reveals_blurry_ai_image(monkeypatch):
    """Blurry AI-generated image masked by blur should score AI-GENERATED when C++ Deblur-TTA uncovers artifacts."""
    monkeypatch.setattr(dg_mod, "_call_local_siglip_ai_vs_human", lambda _img: 76.0)
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector_detailed",
        lambda _b, _m: (
            74.0,
            "local_onnx:AI-vs-Deepfake-vs-Real-ONNX+SMOGY",
            {
                "raw_ai_probability": 44.0,
                "deblurred_ai_probability": 86.0,
                "attention_crop_ai_probability": 78.0,
                "blur_forensics": {
                    "is_blurry": True,
                    "blur_intensity": 64,
                    "blur_classification": "Synthetic Blur / Masked AI",
                    "motion_blur_detected": False,
                    "motion_anisotropy": 0.06,
                    "chroma_residual_std": 0.24,
                    "deblur_artifact_gain": 1.24,
                    "optical_blur_likelihood": 28,
                    "synthetic_blur_likelihood": 78,
                    "assessment": "C++ libvips DSP: Synthetic Blur / Masked AI",
                },
            },
        ),
    )

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_ai_synthetic_jpeg((1024, 1024)),
        mime_type="image/jpeg",
    )
    assert res.specialist_verdict == "AI-GENERATED"
    assert res.verdict == "AI-Generated (High Risk)"
    assert res.ai_probability >= 75


def test_external_cpp_optical_blur_protects_real_blurry_nonface_photo(monkeypatch):
    """Real blurry non-face camera photo with directional shake/optical PSF should remain REAL IMAGE (<= 28%)."""
    monkeypatch.setattr(dg_mod, "_call_local_siglip_ai_vs_human", lambda _img: 49.0)
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector_detailed",
        lambda _b, _m: (
            32.0,
            "local_onnx:AI-vs-Deepfake-vs-Real-ONNX+SMOGY",
            {
                "raw_ai_probability": 52.0,
                "deblurred_ai_probability": 22.0,
                "attention_crop_ai_probability": 26.0,
                "blur_forensics": {
                    "is_blurry": True,
                    "blur_intensity": 71,
                    "blur_classification": "Camera Motion Blur / Shake",
                    "motion_blur_detected": True,
                    "motion_anisotropy": 0.34,
                    "chroma_residual_std": 1.05,
                    "deblur_artifact_gain": 0.98,
                    "optical_blur_likelihood": 86,
                    "synthetic_blur_likelihood": 18,
                    "assessment": "C++ libvips DSP: Camera Motion Blur / Shake",
                },
            },
        ),
    )

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_social_human_jpeg((900, 900)),
        mime_type="image/jpeg",
    )
    assert res.specialist_verdict == "REAL IMAGE"
    assert res.verdict == "Likely Real"
    assert res.ai_probability <= 28
    assert res.face_analysis is not None
    assert res.face_analysis.blur_status == "Camera Motion Blur / Shake"


def test_trained_blur_model_catches_blurry_ai_image(monkeypatch):
    """Trained BlurResilientFusionNet catches blurry AI image even when raw ViTs drop below threshold."""
    monkeypatch.setattr(dg_mod, "_call_local_siglip_ai_vs_human", lambda _img: 54.0)
    monkeypatch.setattr(
        dg_mod,
        "_call_local_blur_trained_model",
        lambda _img: {
            "blur_trained_ai_prob": 92.5,
            "siglip_raw_prob": 54.0,
            "blur_intensity": 68,
            "val_blur_acc": 100.0,
        },
    )
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector_detailed",
        lambda _b, _m: (52.0, "local_onnx:AI-vs-Deepfake-vs-Real-ONNX", {"deblurred_ai_probability": 66.0}),
    )

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_ai_synthetic_jpeg((1024, 1024)),
        mime_type="image/jpeg",
    )
    assert res.specialist_verdict == "AI-GENERATED"
    assert res.verdict == "AI-Generated (High Risk)"
    assert res.ai_probability >= 75


def test_trained_blur_model_protects_real_blurry_photo(monkeypatch):
    """Trained BlurResilientFusionNet protects real blurry photo from uncertain neural/noise false alarms."""
    monkeypatch.setattr(dg_mod, "_call_local_siglip_ai_vs_human", lambda _img: 58.0)
    monkeypatch.setattr(
        dg_mod,
        "_call_local_blur_trained_model",
        lambda _img: {
            "blur_trained_ai_prob": 9.4,
            "siglip_raw_prob": 58.0,
            "blur_intensity": 62,
            "val_blur_acc": 100.0,
        },
    )
    monkeypatch.setattr(
        dg_mod,
        "_call_local_onnx_detector_detailed",
        lambda _b, _m: (48.0, "local_onnx:AI-vs-Deepfake-vs-Real-ONNX", {"deblurred_ai_probability": 28.0}),
    )

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=_make_stripped_social_human_jpeg((900, 900)),
        mime_type="image/jpeg",
    )
    assert res.specialist_verdict == "REAL IMAGE"
    assert res.verdict == "Likely Real"
    assert res.ai_probability <= 26


def test_deepfake_endpoint_auth_and_validation(client):
    raw = _make_camera_jpeg()
    assert (
        client.post(
            "/api/scan/deepfake",
            files={"file": ("photo.jpg", raw, "image/jpeg")},
        ).status_code
        == 401
    )

    reg = client.post(
        "/api/auth/register",
        json={
            "identifier": "deepfake.tester@example.com",
            "password": "StrongPassword123!",
            "display_name": "Forensic Tester",
            "consent_accepted": True,
        },
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    bad = client.post(
        "/api/scan/deepfake",
        headers=headers,
        files={"file": ("bad.png", b"\x89PNG\r\n\x1a\nCORRUPT", "image/png")},
    )
    assert bad.status_code == 400

    ok = client.post(
        "/api/scan/deepfake",
        headers=headers,
        files={"file": ("cam.jpg", raw, "image/jpeg")},
        data={"mode": "advanced"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["verdict"] in {"Likely Real", "Suspicious / Edited", "AI-Generated (High Risk)"}
    assert body["metadata"]["camera_make"] == "Apple"
    assert body["scan_mode"] == "advanced"
    assert body["forensic_metrics"] is not None
    assert body["scan_id"] is not None


def test_whatsapp_compressed_real_group_photo_stays_real():
    """WhatsApp/social-compressed real photo (~Q72 JPEG, no EXIF, multi-texture scene) must score <= 22% REAL IMAGE."""
    import numpy as np

    rng = np.random.default_rng(123)
    h, w = 960, 1280
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    # Natural multi-tone textured indoor/group photo gradient + clothing/background variation + camera shot noise
    base_r = 95 + 55 * np.sin(xx / 95.0) + 25 * np.cos(yy / 70.0)
    base_g = 88 + 45 * np.cos(xx / 110.0) + 30 * np.sin(yy / 85.0)
    base_b = 80 + 40 * np.sin((xx + yy) / 120.0)
    noise = rng.normal(0.0, 5.5, size=(h, w, 3)).astype(np.float32)
    arr = np.clip(np.stack([base_r, base_g, base_b], axis=-1) + noise, 0, 255).astype(np.uint8)
    img = Image.fromarray(arr, mode="RGB")
    draw = ImageDraw.Draw(img)
    # Realistic object edges (tables, clothes, frames) compressed with 4:2:0 Q72 (WhatsApp style, zero EXIF)
    draw.rectangle([200, 180, 520, 760], outline=(35, 32, 30), width=4)
    draw.rectangle([680, 220, 1020, 740], outline=(210, 195, 170), width=4)

    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=72, subsampling=2)

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(
        image_bytes=buf.getvalue(),
        mime_type="image/jpeg",
        filename="WhatsApp Image 2026-12-06 at 09.10.22.jpeg",
    )
    assert res.verdict == "Likely Real"
    assert res.specialist_verdict == "REAL IMAGE"
    assert 5 <= res.ai_probability <= 22
    assert res.forensic_metrics is not None
    assert res.forensic_metrics.texture_entropy is not None
    assert res.forensic_metrics.texture_entropy >= 3.0


def test_edited_filtered_photo_scores_30_to_55_percent():
    """Edited/filtered real photo (e.g. Adobe Photoshop tag without AI generator tags) scores 30-55% LIKELY EDITED."""
    import numpy as np

    rng = np.random.default_rng(77)
    h, w = 640, 800
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    base = 110 + 40 * np.sin(xx / 60.0) + 25 * np.cos(yy / 55.0)
    noise = rng.normal(0.0, 4.5, size=(h, w, 3)).astype(np.float32)
    arr = np.clip(np.stack([base, base * 0.95, base * 0.9], axis=-1) + noise, 0, 255).astype(np.uint8)
    img = Image.fromarray(arr, mode="RGB")

    exif = Image.Exif()
    exif[0x0131] = "Adobe Photoshop 25.4"
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes(), quality=88)

    agent = DeepfakeGuardAgent()
    res = agent.analyze_image(image_bytes=buf.getvalue(), mime_type="image/jpeg")
    assert res.verdict == "Suspicious / Edited"
    assert res.specialist_verdict == "LIKELY AI-EDITED"
    assert 30 <= res.ai_probability <= 55
