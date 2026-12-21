"""Mandatory AI-encoded-payload detection probes (reviewed-plan Principle 7).

Core runs classically; every applicable image/audio/tensor/video carrier gets
an explicit coverage record (`attempted | positive | negative | n/a |
unavailable`, `partial` flag).  For images the battery is a residual /
statistical anomaly probe plus an optional learned probe (`--ai-probe-model`).
"""
from __future__ import annotations

import math
from typing import Optional

import numpy as np

from .. import model as M
from .. import utils


def _residual_features(rgb: np.ndarray) -> dict:
    """Compute residual-domain features used by the image AI probe."""
    try:
        from scipy import ndimage, stats as sps
        arr = np.asarray(rgb, dtype=np.float64)
        if arr.ndim == 3:
            luma = 0.299 * arr[:, :, 0] + 0.587 * arr[:, :, 1] + 0.114 * arr[:, :, 2]
        else:
            luma = arr
        h, w = luma.shape
        if h < 16 or w < 16:
            return {"available": False}
        # cap analysis area for speed
        if luma.size > 1_000_000:
            step = int(math.ceil(math.sqrt(luma.size / 1_000_000)))
            luma = luma[::step, ::step]
            h, w = luma.shape
        med = ndimage.median_filter(luma, size=3)
        res = luma - med
        res_std = float(res.std())
        # residual entropy (binned to integers in [-128,127])
        ri = np.clip(np.round(res) + 128, 0, 255).astype(np.uint8)
        counts = np.bincount(ri.ravel(), minlength=256).astype(np.float64)
        p = counts[counts > 0] / counts.sum()
        res_entropy = float(-(p * np.log2(p)).sum())
        luma_counts = np.bincount(np.clip(np.round(luma), 0, 255).astype(np.uint8).ravel(), minlength=256).astype(np.float64)
        lp = luma_counts[luma_counts > 0] / luma_counts.sum()
        luma_entropy = float(-(lp * np.log2(lp)).sum())
        rflat = res.ravel()
        kurt = float(sps.kurtosis(rflat, fisher=True)) if rflat.size > 10 else 0.0
        r1 = rflat[:-1] - rflat[:-1].mean()
        r2 = rflat[1:] - rflat[1:].mean()
        denom = float(np.sqrt((r1 * r1).sum() * (r2 * r2).sum()))
        lag1 = float((r1 * r2).sum() / denom) if denom > 0 else 0.0
        # high-frequency energy ratio (Laplacian)
        lap = ndimage.laplace(luma)
        hf_ratio = float(lap.var() / (luma.var() + 1e-9))
        # block-wise residual variance consistency (8x8 blocks)
        h8, w8 = (h // 8) * 8, (w // 8) * 8
        if h8 >= 16 and w8 >= 16:
            blocks = res[:h8, :w8].reshape(h8 // 8, 8, w8 // 8, 8).transpose(0, 2, 1, 3)
            bvar = blocks.reshape(blocks.shape[0] * blocks.shape[1], 64).var(axis=1)
            bmean = float(bvar.mean())
            bstd = float(bvar.std())
            block_cv = float(bstd / (bmean + 1e-9))
        else:
            block_cv = 0.0
        # lag-8 autocorrelation (block periodicity / watermark grid)
        lag8 = 0.0
        if w > 16:
            a = res[:, :-8] - res.mean()
            b = res[:, 8:] - res.mean()
            d = float(np.sqrt((a * a).sum() * (b * b).sum()))
            lag8 = float((a * b).sum() / d) if d > 0 else 0.0
        clipped = float(np.mean((luma <= 0.5) | (luma >= 254.5)))
        return {
            "available": True, "width": int(w), "height": int(h),
            "residual_std": round(res_std, 4),
            "residual_entropy": round(res_entropy, 4),
            "luma_entropy": round(luma_entropy, 4),
            "residual_kurtosis": round(kurt, 4),
            "residual_lag1": round(lag1, 4),
            "residual_lag8": round(lag8, 4),
            "high_freq_ratio": round(hf_ratio, 6),
            "block_noise_cv": round(block_cv, 4),
            "clipped_fraction": round(clipped, 4),
        }
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}


def _feature_vector(f: dict) -> np.ndarray:
    keys = ["residual_std", "residual_entropy", "luma_entropy", "residual_kurtosis",
            "residual_lag1", "residual_lag8", "high_freq_ratio", "block_noise_cv",
            "clipped_fraction"]
    return np.array([float(f.get(k, 0.0)) for k in keys], dtype=np.float64)


def _load_learned_probe(path: Optional[str]) -> Optional[dict]:
    if not path:
        return None
    try:
        z = np.load(path)
        w = np.asarray(z["w"], dtype=np.float64).ravel()
        b = float(np.asarray(z["b"]).ravel()[0])
        return {"w": w, "b": b}
    except Exception:
        return None


def run_image_probe(ctx, rgb: Optional[np.ndarray], *, alpha=None) -> dict:
    """Mandatory AI-encoding attempt for images. Records coverage and findings."""
    carrier = "image"
    if rgb is None:
        ctx.record_ai_coverage(carrier, "unavailable", partial=True,
                               reason="image pixels could not be decoded; residual battery did not run")
        return {"available": False}
    f = _residual_features(rgb)
    if not f.get("available"):
        ctx.record_ai_coverage(carrier, "unavailable", partial=True,
                               reason=f.get("error", "image too small or undecodable for residual battery"))
        return f
    flags = []
    sev = "LOW"
    if f["residual_entropy"] > 7.5 and f["luma_entropy"] < 7.2:
        flags.append("residuals near-maximal entropy against a low-entropy image (synthetic/encoded noise?)")
    if f["residual_kurtosis"] < 0.8 and f["residual_std"] > 2.0:
        flags.append("residuals unusually flat/Gaussian (low kurtosis) — learned encoder noise layer possible")
    if f["high_freq_ratio"] < 1e-4 and f["luma_entropy"] > 4.0:
        flags.append("suspiciously smooth image (very low high-frequency energy) — generative upsampling possible")
    if f["block_noise_cv"] > 0.0 and f["block_noise_cv"] < 0.08:
        flags.append("near-uniform residual variance across 8x8 blocks — synthetic noise field possible")
    if abs(f["residual_lag8"]) > 0.35:
        flags.append("strong lag-8 residual autocorrelation (block-grid/watermark structure)")

    learned = _load_learned_probe(ctx.options.ai_probe_model)
    learned_score = None
    learned_positive = None
    if learned is not None:
        vec = _feature_vector(f)
        if vec.size == learned["w"].size:
            z = float(np.dot(learned["w"], vec) + learned["b"])
            learned_score = 1.0 / (1.0 + math.exp(-max(-50, min(50, z))))
            learned_positive = learned_score > 0.5
        else:
            f["learned_probe_note"] = f"model expects {learned['w'].size} features, battery provides {vec.size}"
    partial = learned_positive is None
    positive = bool(flags) or bool(learned_positive)
    status = "positive" if positive else "negative"
    if learned_positive is True:
        flags.append(f"learned probe positive (score {learned_score:.3f})")
        sev = "MEDIUM"
    ctx.record_ai_coverage(carrier, status, partial=partial,
                           reason=("residual/statistical battery only; no learned probe installed"
                                   if partial else "residual battery + supplied learned probe"),
                           details={"flags": flags, "features": f,
                                    "learned_probe_score": learned_score})
    if positive:
        ctx.finding("AI-IMG-001", sev,
                    "AI-encoded image stego probe positive: " + (flags[0] if flags else "learned probe"),
                    confidence="LOW", category="stego", carrier=carrier,
                    evidence={"flags": flags, "features": f,
                              "learned_probe_score": learned_score},
                    method_attribution={
                        "scheme": "learned neural image stego (HiDDeN-class) — residual-statistics probe",
                        "confidence": "LOW",
                        "note": "DETECTION-ONLY, partial coverage: fingerprint/statistical battery"
                                + ("" if not partial else "; no learned discriminator installed"),
                    })
    return {"available": True, "positive": positive, "flags": flags, "features": f,
            "partial": partial}
