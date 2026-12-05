"""Trained Blur-Resilient Real-vs-AI Neural + Optical DSP Classifier."""

from __future__ import annotations

import os
import pathlib
import threading
import numpy as np
from PIL import Image

_ASSETS_DIR = pathlib.Path(__file__).resolve().parents[1] / "assets"
BLUR_HEAD_PATH = _ASSETS_DIR / "blur_ai_vs_real_head.pt"

_BLUR_MODEL_LOCK = threading.Lock()
_BLUR_MODEL_CACHE: dict[str, object] = {}


def extract_blur_dsp_features(pil_img: Image.Image) -> tuple[np.ndarray, Image.Image, dict]:
    """Compute 10-dim optical blur/FFT/chrominance feature vector + optically restored image."""
    import cv2

    rgb = np.array(pil_img.convert("RGB"))
    h0, w0 = rgb.shape[:2]
    max_dim = max(h0, w0)
    scale = min(1.0, 448.0 / max(1, max_dim))
    if scale < 1.0:
        w = max(64, int(round(w0 * scale)))
        h = max(64, int(round(h0 * scale)))
        rgb_s = cv2.resize(rgb, (w, h), interpolation=cv2.INTER_AREA)
    else:
        w, h = w0, h0
        rgb_s = rgb

    # Optical unsharp + gentle CLAHE luminance deconvolution image for dual-pass SigLIP delta
    gauss = cv2.GaussianBlur(rgb, (0, 0), sigmaX=1.6)
    unsharp = cv2.addWeighted(rgb, 1.85, gauss, -0.85, 0)
    lab = cv2.cvtColor(unsharp, cv2.COLOR_RGB2LAB)
    l_ch, a_ch, b_ch = cv2.split(lab)
    l_eq = cv2.createCLAHE(clipLimit=1.6, tileGridSize=(8, 8)).apply(l_ch)
    deblurred_rgb = cv2.cvtColor(cv2.merge([l_eq, a_ch, b_ch]), cv2.COLOR_LAB2RGB)
    deblurred_pil = Image.fromarray(deblurred_rgb)

    gray = cv2.cvtColor(rgb_s, cv2.COLOR_RGB2GRAY).astype(np.float32)
    lap = np.abs(cv2.Laplacian(gray, cv2.CV_32F))
    lap_mean = float(np.mean(lap))
    lap_std = float(np.std(lap))
    lap_kurtosis = lap_std / max(0.35, lap_mean)

    # Edge width proxy via 1px vs 2px finite-difference spread
    gx = np.abs(gray[:, 2:] - gray[:, :-2]) * 0.5
    gy = np.abs(gray[2:, :] - gray[:-2, :]) * 0.5
    strong = gx[:, 1:-1] > 10.0
    if int(strong.sum()) >= 25 and w > 8:
        span2 = np.abs(gray[:, 4:] - gray[:, :-4]) * 0.5
        widths = np.clip((span2[strong] + 1e-3) / (gx[:, 1:-1][strong] + 1e-3) * 2.0, 1.0, 6.5)
        edge_width = float(np.mean(widths))
    else:
        edge_width = 3.2

    # 4-angle directional PSF anisotropy
    gx_m = float(np.mean(gx))
    gy_m = float(np.mean(gy))
    d45 = np.abs(gray[2:, 2:] - gray[:-2, :-2]) * 0.5
    d135 = np.abs(gray[2:, :-2] - gray[:-2, 2:]) * 0.5
    d45_m = float(np.mean(d45))
    d135_m = float(np.mean(d135))
    motion_aniso = max(
        abs(gx_m - gy_m) / max(0.35, gx_m + gy_m),
        abs(d45_m - d135_m) / max(0.35, d45_m + d135_m),
    )

    # Chrominance high-pass residual dispersion + cross-channel lock on mid-tones
    rgb_f = rgb_s.astype(np.float32)
    rg = rgb_f[:, :, 0] - rgb_f[:, :, 1]
    bg = rgb_f[:, :, 2] - rgb_f[:, :, 1]
    rg_hp = cv2.Laplacian(rg, cv2.CV_32F)
    bg_hp = cv2.Laplacian(bg, cv2.CV_32F)
    mid_mask = (gray >= 24.0) & (gray <= 232.0)
    if int(mid_mask.sum()) >= 120:
        rg_vals = rg_hp[mid_mask]
        bg_vals = bg_hp[mid_mask]
        chroma_hp_std = 0.5 * (float(np.std(rg_vals)) + float(np.std(bg_vals)))
        if float(np.std(rg_vals)) > 1e-3 and float(np.std(bg_vals)) > 1e-3:
            rgb_cross_corr = abs(float(np.corrcoef(rg_vals, bg_vals)[0, 1]))
            if not np.isfinite(rgb_cross_corr):
                rgb_cross_corr = 0.0
        else:
            rgb_cross_corr = 1.0
    else:
        chroma_hp_std = 0.5
        rgb_cross_corr = 0.5

    # Local high-pass residual on mid-tones (blur-scaled smoothing indicator)
    mid_hp = float(np.mean(lap[mid_mask])) if int(mid_mask.sum()) >= 120 else lap_mean

    # 2D FFT radial spectrum bands (robust spectral slope surviving Gaussian/motion blur)
    small = cv2.resize(gray, (256, 256), interpolation=cv2.INTER_AREA)
    small = small - float(np.mean(small))
    win = np.outer(np.hanning(256), np.hanning(256)).astype(np.float32)
    mag = np.log1p(np.abs(np.fft.fftshift(np.fft.fft2(small * win))))
    yy, xx = np.ogrid[:256, :256]
    rr = np.sqrt((xx - 128) ** 2 + (yy - 128) ** 2) / 128.0
    low_e = float(np.mean(mag[(rr >= 0.05) & (rr < 0.18)]))
    mid_e = float(np.mean(mag[(rr >= 0.18) & (rr < 0.45)]))
    high_e = float(np.mean(mag[(rr >= 0.45) & (rr <= 0.92)]))
    radial_hf_ratio = high_e / max(0.2, mid_e)
    radial_slope_mid = mid_e / max(0.2, low_e)

    # Periodic 8x8 artifact amplification after deblurring
    deb_s = cv2.resize(deblurred_rgb, (w, h), interpolation=cv2.INTER_AREA)
    deb_gray = cv2.cvtColor(deb_s, cv2.COLOR_RGB2GRAY).astype(np.float32)
    deb_lap = np.abs(cv2.Laplacian(deb_gray, cv2.CV_32F))
    grid_mask = np.zeros((h, w), dtype=bool)
    grid_mask[::8, :] = True
    grid_mask[:, ::8] = True
    raw_per = float(np.mean(lap[grid_mask])) / max(0.35, lap_mean)
    deb_per = float(np.mean(deb_lap[grid_mask])) / max(0.35, float(np.mean(deb_lap)))
    deblur_periodic_gain = deb_per / max(0.4, raw_per)

    # 4x4 spatial DoF tile sharpness variance
    th, tw = max(8, h // 4), max(8, w // 4)
    tile_vals = [
        float(np.mean(lap[r * th : (r + 1) * th, c * tw : (c + 1) * tw]))
        for r in range(4)
        for c in range(4)
    ]
    tile_mean = float(np.mean(tile_vals))
    dof_tile_cv = float(np.std(tile_vals)) / max(0.35, tile_mean)

    blur_intensity = int(
        round(
            max(
                0.0,
                min(
                    100.0,
                    0.65 * max(0.0, min(100.0, (10.5 - lap_mean) / 9.5 * 100.0))
                    + 0.35 * max(0.0, min(100.0, (edge_width - 2.3) / 2.2 * 100.0)),
                ),
            )
        )
    )

    vec = np.array(
        [
            np.log1p(max(0.0, lap_mean)),
            np.log1p(max(0.0, edge_width)),
            float(motion_aniso),
            np.log1p(max(0.0, chroma_hp_std)),
            float(min(8.0, lap_kurtosis)),
            float(radial_hf_ratio),
            float(radial_slope_mid),
            float(min(3.0, deblur_periodic_gain)),
            float(rgb_cross_corr),
            float(min(3.0, dof_tile_cv)),
        ],
        dtype=np.float32,
    )
    info = {
        "blur_intensity": blur_intensity,
        "lap_mean": round(lap_mean, 2),
        "edge_width": round(edge_width, 2),
        "motion_aniso": round(float(motion_aniso), 2),
        "chroma_hp_std": round(chroma_hp_std, 2),
        "radial_hf_ratio": round(radial_hf_ratio, 3),
        "dof_tile_cv": round(dof_tile_cv, 2),
    }
    return vec, deblurred_pil, info


def build_blur_fusion_net(embed_dim: int = 768, dsp_dim: int = 11):
    """Dual-branch PyTorch MLP fusing SigLIP vision embeddings with optical PSF/FFT/chrominance DSP."""
    import torch
    import torch.nn as nn

    class BlurResilientFusionNet(nn.Module):
        def __init__(self, emb_dim: int, meta_dim: int):
            super().__init__()
            self.blur_proj = nn.Sequential(
                nn.Linear(emb_dim, 128),
                nn.LayerNorm(128),
                nn.GELU(),
                nn.Dropout(0.35),
            )
            self.dsp_proj = nn.Sequential(
                nn.Linear(meta_dim, 48),
                nn.LayerNorm(48),
                nn.GELU(),
            )
            self.head = nn.Sequential(
                nn.Linear(128 + 48, 64),
                nn.GELU(),
                nn.Dropout(0.30),
                nn.Linear(64, 1),
            )

        def forward(self, emb_blur, dsp_plus_prob):
            b = self.blur_proj(emb_blur)
            m = self.dsp_proj(dsp_plus_prob)
            return self.head(torch.cat([b, m], dim=-1)).squeeze(-1)

    return BlurResilientFusionNet(embed_dim, dsp_dim)


def _load_blur_head():
    if os.getenv("PYTEST_CURRENT_TEST"):
        return None
    if _BLUR_MODEL_CACHE.get("ready"):
        return _BLUR_MODEL_CACHE["bundle"]
    if not BLUR_HEAD_PATH.exists():
        return None

    with _BLUR_MODEL_LOCK:
        if _BLUR_MODEL_CACHE.get("ready"):
            return _BLUR_MODEL_CACHE["bundle"]
        try:
            import torch

            ckpt = torch.load(BLUR_HEAD_PATH, map_location="cpu", weights_only=False)
            net = build_blur_fusion_net(
                embed_dim=int(ckpt["embed_dim"]),
                dsp_dim=int(ckpt["dsp_dim"]),
            )
            net.load_state_dict(ckpt["state_dict"])
            net.eval()
            bundle = {
                "net": net,
                "dsp_mean": np.array(ckpt["dsp_mean"], dtype=np.float32),
                "dsp_std": np.array(ckpt["dsp_std"], dtype=np.float32),
                "val_blur_acc": float(ckpt.get("val_blur_acc", 0.0)),
            }
            _BLUR_MODEL_CACHE["bundle"] = bundle
            _BLUR_MODEL_CACHE["ready"] = True
            return bundle
        except Exception:
            return None


def predict_blur_trained_classifier(pil_img: Image.Image, siglip_proc, siglip_model) -> dict | None:
    """Run trained BlurResilientFusionNet using single-pass SigLIP vision features + optical DSP."""
    bundle = _load_blur_head()
    if bundle is None or siglip_proc is None or siglip_model is None:
        return None

    try:
        import torch

        dsp_vec, _deblurred_pil, info = extract_blur_dsp_features(pil_img)
        rgb = pil_img.convert("RGB")
        inputs = siglip_proc(images=rgb, return_tensors="pt")
        with torch.inference_mode():
            vis_out = siglip_model.vision_model(pixel_values=inputs["pixel_values"])
            seq_mean = torch.mean(vis_out.last_hidden_state, dim=1)
            logits = siglip_model.classifier(seq_mean)
            probs = torch.softmax(logits, dim=-1).tolist()
            embs = seq_mean / seq_mean.norm(dim=-1, keepdim=True).clamp(min=1e-6)

        id2label = getattr(siglip_model.config, "id2label", {0: "ai", 1: "hum"}) or {0: "ai", 1: "hum"}
        ai_idx = 0
        for idx, lbl in id2label.items():
            name = str(lbl).lower()
            if name in {"ai", "artificial", "fake", "synthetic", "generated"} or "ai" in name or "fake" in name:
                ai_idx = int(idx)
                break

        raw_p = float(probs[0][ai_idx])
        dsp_norm = (dsp_vec - bundle["dsp_mean"]) / np.maximum(1e-4, bundle["dsp_std"])
        meta_vec = np.concatenate([dsp_norm, np.array([raw_p], dtype=np.float32)])

        with torch.inference_mode():
            meta_t = torch.from_numpy(meta_vec).unsqueeze(0).float()
            logit = bundle["net"](embs, meta_t)
            trained_ai_prob = float(torch.sigmoid(logit).item()) * 100.0

        return {
            "blur_trained_ai_prob": round(max(0.0, min(100.0, trained_ai_prob)), 2),
            "siglip_raw_prob": round(raw_p * 100.0, 2),
            "blur_intensity": info["blur_intensity"],
            "dsp_info": info,
            "val_blur_acc": bundle["val_blur_acc"],
        }
    except Exception:
        return None
