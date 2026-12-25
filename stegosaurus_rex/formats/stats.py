"""Statistical steganalysis layer (reviewed-plan §8).

Detectors: Westfeld-Pfitzmann chi-square, Fridrich RS analysis, Dumitrescu SPA,
primary sets, pair-of-values; StegExpose-style fusion with one tunable
threshold; message-length estimate.  QIM lattice, spectral-tail and random
matrix (Marchenko-Pastur / Tracy-Widom) detectors for DCT/tensor domains.
All statistical results are DETECTION-ONLY.
"""
from __future__ import annotations

import math
from typing import Optional

import numpy as np
from scipy import stats as _sps

_MAX_SAMPLES = 400_000


def _subsample(chan: np.ndarray) -> np.ndarray:
    a = np.asarray(chan, dtype=np.uint8).ravel()
    if a.size > _MAX_SAMPLES:
        # deterministic stride subsample
        step = int(math.ceil(a.size / _MAX_SAMPLES))
        a = a[::step]
    return a


def chi_square_channel(chan: np.ndarray, block_size: int = 1024) -> dict:
    """Westfeld-Pfitzmann chi-square attack on LSB replacement.

    Follows the StegExpose practice: the p-value is computed per block of
    `block_size` channel samples and averaged; the whole-channel p is reported
    for evidence.  p -> 1 means pair frequencies match the equalised
    expectation (embedding suspected); p -> 0 means natural pairs differ.
    """
    a = _subsample(chan)
    counts = np.bincount(a, minlength=256).astype(np.float64)
    ev = counts[0::2]
    od = counts[1::2]
    tot = ev + od
    mask = tot > 0
    if not mask.any():
        return {"chi2": 0.0, "df": 0, "p": 0.0, "p_block_mean": 0.0, "score": 0.0}
    exp = tot[mask] / 2.0
    # Westfeld-Pfitzmann statistic: both members of each pair contribute,
    # ((ev-exp)^2 + (od-exp)^2) / exp.  Since ev + od = 2*exp the two terms
    # are equal, but summing both (rather than one) is what calibrates the
    # chi-square survival function correctly.
    stat = float((((ev[mask] - exp) ** 2) / exp
                  + ((od[mask] - exp) ** 2) / exp).sum())
    df = int(mask.sum())
    p_full = float(_sps.chi2.sf(stat, df)) if df > 0 else 0.0

    # Block-wise p-values (block 1024 samples, up to 512 blocks).
    n = a.size
    nb = min(max(1, n // block_size), 512)
    if n >= block_size * 2:
        step = max(block_size, n // nb)
        ps = []
        for off in range(0, n - step + 1, step):
            blk = a[off:off + step]
            c = np.bincount(blk, minlength=256).astype(np.float64)
            e = c[0::2] + c[1::2]
            m = e > 0
            if m.sum() < 2:
                continue
            ex = e[m] / 2.0
            st = float((((c[0::2][m] - ex) ** 2) / ex
                        + ((c[1::2][m] - ex) ** 2) / ex).sum())
            ps.append(float(_sps.chi2.sf(st, int(m.sum()))))
        p_block_mean = float(np.mean(ps)) if ps else p_full
    else:
        p_block_mean = p_full
    # StegExpose fuses the mean block p-value directly as the chi-square score.
    score = float(min(1.0, max(0.0, p_block_mean)))
    return {"chi2": round(stat, 3), "df": df, "p": round(p_full, 6),
            "p_block_mean": round(p_block_mean, 6), "score": round(score, 4)}


def pair_of_values_channel(chan: np.ndarray) -> dict:
    a = _subsample(chan)
    counts = np.bincount(a, minlength=256).astype(np.float64)
    ev, od = counts[0::2], counts[1::2]
    tot = ev + od
    mask = tot > 0
    if not mask.any():
        return {"mean_abs_pair_diff": 0.0, "equalised_fraction": 0.0}
    frac = np.abs(ev[mask] - od[mask]) / tot[mask]
    equalised = float(np.mean(frac < 0.1))
    return {"mean_abs_pair_diff": round(float(frac.mean()), 4),
            "equalised_fraction": round(equalised, 4)}


# ---------------------------------------------------------------------------
# RS analysis (Fridrich et al. 2001)
# ---------------------------------------------------------------------------

def _rs_variation(g: np.ndarray) -> np.ndarray:
    """Fridrich group variation: |x0-x1| + |x1-x3| + |x3-x2| + |x2-x0|."""
    g = g.astype(np.int32)
    return (np.abs(g[:, 0] - g[:, 1]) + np.abs(g[:, 1] - g[:, 3]) +
            np.abs(g[:, 3] - g[:, 2]) + np.abs(g[:, 2] - g[:, 0]))


def _rs_flip(g: np.ndarray, mask: np.ndarray, negative: bool) -> np.ndarray:
    gp = g.astype(np.int32).copy()
    sel = gp[:, mask]
    if negative:
        # F_{-1}: even -> x-1 (0 -> -1), odd -> x+1 (255 -> 256)
        flipped = np.where((sel & 1) == 0, sel - 1, sel + 1)
    else:
        # F_1: even -> x+1, odd -> x-1 (0 <-> 1, 2 <-> 3 ...)
        flipped = np.where((sel & 1) == 0, sel + 1, sel - 1)
    gp[:, mask] = flipped
    return gp


def _rs_counts(groups: np.ndarray, masks: np.ndarray, negative: bool) -> tuple:
    """Return (regular, singular, unusable) counts for groups (n,4)."""
    base = _rs_variation(groups)
    gp = _rs_flip(groups, masks.astype(bool), negative)
    var = _rs_variation(gp)
    regular = int((var > base).sum())
    singular = int((var < base).sum())
    unusable = int((var == base).sum())
    return regular, singular, unusable


def _solve_quadratic(a: float, b: float, c: float) -> float:
    if a == 0:
        return c / b if b != 0 else 0.0
    disc = b * b - 4 * a * c
    if disc >= 0:
        rp = (-b + math.sqrt(disc)) / (2 * a)
        rn = (-b - math.sqrt(disc)) / (2 * a)
        return rp if abs(rp) <= abs(rn) else rn
    return c / b if b != 0 else 0.0


def rs_analysis_channel(chan: np.ndarray) -> dict:
    """Fridrich RS analysis. Returns counts and estimated message length."""
    a = _subsample(chan)
    n = (a.size // 4) * 4
    if n < 64:
        return {"available": False}
    groups = a[:n].reshape(-1, 4).astype(np.int32)
    mask = np.array([1, 0, 0, 1], dtype=bool)
    dual = ~mask
    r, s, u = _rs_counts(groups, mask, negative=False)
    rm, sm, _ = _rs_counts(groups, mask, negative=True)
    r1, s1, _ = _rs_counts(groups, dual, negative=False)
    rm1, sm1, _ = _rs_counts(groups, dual, negative=True)
    d0, d_0, d1, d_1 = r - s, rm - sm, r1 - s1, rm1 - sm1
    aa = 2 * (d1 + d0)
    bb = d_0 - d_1 - d1 - 3 * d0
    cc = d0 - d_0
    x = _solve_quadratic(aa, bb, cc)
    if x == 0:
        denom_r = (r1 - r + rm - rm1)
        denom_s = (s1 - s + sm - sm1)
        cr = (rm - r) / denom_r if denom_r else 0.0
        cs = (sm - s) / denom_s if denom_s else 0.0
        x = (cr + cs) / 2.0
    if not math.isfinite(x):
        x = 0.5
    total = max(r + s + u, 1)
    # StegExpose/Fridrich message-length estimate: ml = |x / (x - 0.5)| (clipped)
    if x == 0.5:
        ml = 0.0
    else:
        ml = abs(x / (x - 0.5))
    ml = float(min(1.0, max(0.0, ml))) if math.isfinite(ml) else 0.0
    return {
        "available": True,
        "regular": r, "singular": s, "unusable": u,
        "regular_neg": rm, "singular_neg": sm,
        "regular_dual": r1, "singular_dual": s1,
        "regular_dual_neg": rm1, "singular_dual_neg": sm1,
        "regular_frac": round(r / total, 4), "singular_frac": round(s / total, 4),
        "x": round(float(x), 5), "raw_ml": round(float(abs(x / (x - 0.5))) if x != 0.5 else 0.0, 4),
        "score": round(ml, 4),
    }


# ---------------------------------------------------------------------------
# SPA (Dumitrescu et al. 2003) and Primary Sets (Dumitrescu 2002)
# ---------------------------------------------------------------------------

def _pair_sets(chan: np.ndarray, vertical: bool = True):
    """Collect pixel pairs (horizontal step-2, vertical step-2) and partition sets."""
    chan = np.asarray(chan)
    if chan.ndim == 1:
        # 1-D sample stream (e.g. audio PCM bytes): horizontal pairs only
        n = (chan.size // 2) * 2
        u = chan[0:n:2].ravel().astype(np.int16)
        v = chan[1:n:2].ravel().astype(np.int16)
        if u.size == 0:
            return None
        return u, v
    h, w = chan.shape
    us = []
    vs = []
    # horizontal pairs (x, x+1) with x even
    if w >= 2:
        u = chan[:, 0:w - (w % 2):2].ravel()
        v = chan[:, 1:w - (w % 2):2].ravel()
        us.append(u)
        vs.append(v)
    if vertical and h >= 2:
        u = chan[0:h - (h % 2):2, :].ravel()
        v = chan[1:h - (h % 2):2, :].ravel()
        us.append(u)
        vs.append(v)
    if not us:
        return None
    return np.concatenate(us).astype(np.int16), np.concatenate(vs).astype(np.int16)


def spa_channel(chan: np.ndarray) -> dict:
    """Sample Pair Analysis estimator (pairs at distance 1)."""
    pairs = _pair_sets(chan)
    if pairs is None:
        return {"available": False}
    u, v = pairs
    if u.size > _MAX_SAMPLES:
        step = int(math.ceil(u.size / _MAX_SAMPLES))
        u, v = u[::step], v[::step]
    u = u[: (u.size // 1000) * 1000 + (u.size % 1000)] if u.size > 1000 else u
    P = float(u.size)
    if P == 0:
        return {"available": False}
    v_even = (v & 1) == 0
    v_odd = ~v_even
    u_even = (u & 1) == 0
    W = float((((u >> 1) == (v >> 1)) & ((u & 1) != (v & 1))).sum())
    Z = float((u == v).sum())
    X = float((((v_even) & (u < v)) | ((v_odd) & (u > v))).sum())
    Y = float((((v_even) & (u > v)) | ((v_odd) & (u < v))).sum())
    a = 0.5 * (W + Z)
    b = 2.0 * X - P
    c = Y - X
    x = _solve_quadratic(a, b, c)
    if not math.isfinite(x):
        x = 0.0
    rate = float(min(1.0, abs(x)))
    return {"available": True, "pairs": int(P), "W": int(W), "Z": int(Z),
            "X": int(X), "Y": int(Y), "estimate": round(rate, 5),
            "raw_estimate": round(float(x), 5),
            "score": round(rate, 4)}


def primary_sets_channel(chan: np.ndarray) -> dict:
    """Primary Sets estimator (Dumitrescu et al. 2002; via StegExpose)."""
    pairs = _pair_sets(chan, vertical=False)
    if pairs is None:
        return {"available": False}
    u, v = pairs
    if u.size > _MAX_SAMPLES:
        step = int(math.ceil(u.size / _MAX_SAMPLES))
        u, v = u[::step], v[::step]
    P = float(u.size)
    if P == 0:
        return {"available": False}
    v_even = (v & 1) == 0
    v_odd = ~v_even
    u_even = (u & 1) == 0
    u_odd = ~u_even
    X = ((v_even & (u < v)) | (v_odd & (u > v)))
    Y = ((v_even & (u > v)) | (v_odd & (u < v)))
    Z = (u == v)
    Y_not_Z = Y & ~Z
    parity_diff = ((u_even & ((v & 1) == 1)) | (u_odd & v_even))
    W = float((Y_not_Z & parity_diff).sum())
    V = float((Y_not_Z & ~parity_diff).sum())
    y = float(Y_not_Z.sum())
    z = float(Z.sum())
    Xc = float(X.sum())
    a = 0.5 * (W + z)
    b = 2.0 * Xc - P
    c = y - Xc
    x = _solve_quadratic(a, b, c)
    if not math.isfinite(x):
        x = 0.0
    rate = float(min(1.0, abs(x)))
    return {"available": True, "pairs": int(P), "W": int(W), "V": int(V),
            "Z": int(z), "X": int(Xc), "Y": int(y),
            "estimate": round(rate, 5), "raw_estimate": round(float(x), 5),
            "score": round(rate, 4)}


def analyze_channel(chan: np.ndarray) -> dict:
    """Per-channel LSB statistics + calibrated fusion score.

    Fusion composition (calibrated 2026-12 on the 134-image labelled corpus in
    test-corpus/calibration_dataset.csv): the fusion score is the mean of the
    available *rate-estimator* detectors — SPA and primary sets (separate AUCs
    0.76 / 0.77 stego-vs-benign there).  Chi-square and pair-of-values are
    still computed (evidence, attribution, coverage) but deliberately excluded
    from the mean:

    - the block-mean chi-square p-value sits at ~0.95 for BOTH benign and stego
      natural images (AUC 0.50): 1024-sample blocks give the chi-square test no
      statistical power, so it acted as a ~0.24 constant offset that saturated
      the 0.2 threshold and flagged 100% of the corpus;
    - PoV equalised-fraction is anti-correlated on natural images (AUC 0.45 —
      smooth waveforms/histograms equalise pairs on their own);
    - RS stays out of the mean too (AUC 0.63) but is kept for message-length
      estimation and attribution: its benign-image tail reached 0.64 on the
      corpus, which would inject false positives.

    The whole-image chi-square p (``chi_square["p"]``) remains meaningful for
    high-rate LSB replacement (pairs equalise → p → 1) and is used for method
    attribution.
    """
    chi = chi_square_channel(chan)
    rs = rs_analysis_channel(chan)
    spa = spa_channel(chan)
    ps = primary_sets_channel(chan)
    pov = pair_of_values_channel(chan)
    members = [(name, d.get("score", 0.0)) for name, d in
               (("spa", spa), ("primary_sets", ps)) if d.get("available")]
    fusion = float(sum(s for _, s in members) / len(members)) if members else 0.0
    rates = [d.get("estimate", d.get("score", 0.0)) for d in (rs, spa, ps) if d.get("available")]
    est_rate = float(sum(rates) / len(rates)) if rates else 0.0
    return {"chi_square": chi, "rs": rs, "spa": spa, "primary_sets": ps,
            "pair_of_values": pov, "fusion_score": round(fusion, 4),
            "fusion_members": [name for name, _ in members],
            "estimated_rate": round(est_rate, 4)}


def analyze_channels(channels: dict, threshold: float = 0.10) -> dict:
    """Run per-channel detectors and fuse.

    channels: {"R": 2d array, ...} (or "Y","Cb","Cr").
    Returns {"channels": {...}, "best": {...}, "positive": bool, "fusion_score": ...,
             "threshold": threshold, "method_attribution": {... or None}}

    Default threshold 0.10 is calibrated on the labelled test corpus: benign
    fusion peaked at 0.024 there (~4x margin) while every stat-visible stego
    file (high-rate LSB embedders, fusion 0.11-0.82) was caught.  Lower
    thresholds (~0.05) trade margin for recall; higher (~0.25) for precision.
    """
    per = {}
    best_name, best = None, None
    for name, chan in channels.items():
        if chan is None or getattr(chan, "size", 0) < 256:
            continue
        r = analyze_channel(np.asarray(chan, dtype=np.uint8))
        per[name] = r
        if best is None or r["fusion_score"] > best["fusion_score"]:
            best_name, best = name, r
    if best is None:
        return {"channels": {}, "best": None, "positive": False, "fusion_score": 0.0,
                "threshold": threshold, "method_attribution": None, "estimated_rate": 0.0}
    positive = best["fusion_score"] >= threshold
    # Method attribution (heuristic from detector agreement; reviewed-plan §8).
    # Uses the whole-image chi-square p (pairs equalised => p -> 1): the
    # block-mean score is ~1 for everything and carries no attribution signal.
    method = None
    if positive:
        chi = best["chi_square"]["p"]
        spa_est = best["spa"].get("estimate", 0.0) if best["spa"].get("available") else 0.0
        ps_est = best["primary_sets"].get("estimate", 0.0) if best["primary_sets"].get("available") else 0.0
        if chi >= 0.5 and spa_est >= 0.05 and abs(spa_est - ps_est) < 0.1:
            scheme = "LSBR (LSB replacement)"
        elif spa_est >= 0.15 and chi < 0.5:
            scheme = "LSBM (LSB matching)"
        else:
            scheme = "LSB-class embedding (LSBR/LSBM)"
        method = {"scheme": scheme, "confidence": "LOW",
                  "note": "statistical attribution only (detection-only, not proof)"}
    return {
        "channels": per,
        "best_channel": best_name,
        "best": best,
        "positive": bool(positive),
        "fusion_score": best["fusion_score"],
        "estimated_rate": best["estimated_rate"],
        "threshold": threshold,
        "method_attribution": method,
        "detectors_used": ["chi-square (Westfeld-Pfitzmann)", "RS (Fridrich)",
                           "SPA (Dumitrescu 2003)", "primary sets (Dumitrescu 2002)"],
        "citations": ["Westfeld & Pfitzmann 1999", "Fridrich et al. 2001",
                      "Dumitrescu et al. 2003", "Dumitrescu et al. 2002",
                      "StegExpose (b3dk7) fusion design"],
    }


# ---------------------------------------------------------------------------
# QIM lattice histogram (DCT coefficients / tensor values)
# ---------------------------------------------------------------------------

def qim_lattice_score(values: np.ndarray, max_vals: int = 200_000) -> dict:
    """Detect QIM lattice spikes in (float) tensor values (experimental).

    Searches relative steps (absolute step = step * 99.5th-percentile |x|) and
    measures how often values fall within 0.15 step of a lattice point.  A
    smooth continuous distribution gives ~0.30; a QIM grid gives ~1.0.
    """
    x = np.asarray(values, dtype=np.float64).ravel()
    x = x[np.isfinite(x)]
    if x.size < 256:
        return {"available": False}
    if x.size > max_vals:
        x = x[:: int(math.ceil(x.size / max_vals))]
    x = x[np.abs(x) > 1e-12]
    if x.size < 128:
        return {"available": False}
    scale = float(np.percentile(np.abs(x), 99.5))
    if scale <= 0:
        return {"available": False}
    xn = x / scale
    steps = list(np.geomspace(0.5, 1e-3, 80)) + [2.0 ** (-j) for j in range(1, 16)]
    best = {"score": 0.0, "step_relative": None, "frac": 0.0}
    for step in steps:
        r = np.abs(xn / step - np.round(xn / step)) * step
        frac = float(np.mean(r < 0.15 * step))
        sc = (frac - 0.30) / 0.70
        if sc > best["score"]:
            best = {"score": round(float(sc), 4), "step_relative": float(step), "frac": round(frac, 4)}
    return {"available": True, "resultant_length": best["score"],
            "step_relative": best["step_relative"], "lattice_fraction": best["frac"],
            "samples": int(x.size), "score": best["score"],
            "note": "experimental; relative step search on float values"}


def integer_lattice_alignment(values: np.ndarray, min_abs: float = 1.0,
                              max_step: int = 32) -> dict:
    """Alignment of (near-)integer DCT coefficients to a lattice of step 2..32."""
    x = np.asarray(values, dtype=np.float64).ravel()
    x = x[np.isfinite(x)]
    x = x[np.abs(x) > min_abs]
    if x.size < 128:
        return {"available": False}
    if x.size > 200_000:
        x = x[:: int(math.ceil(x.size / 200_000))]
    span = float(x.max() - x.min())
    best = {"score": 0.0, "step": None, "fraction": 0.0}
    for s in range(2, max_step + 1):
        if s > span / 4:
            break
        r = np.abs(x / s - np.round(x / s)) * s
        frac = float(np.mean(r < 0.25))
        exp = min(1.0, 0.5 / s)
        sc = (frac - exp) / max(1.0 - exp, 1e-9)
        if sc > best["score"]:
            best = {"score": round(float(sc), 4), "step": s, "fraction": round(frac, 4)}
    if best["step"] is None:
        return {"available": False}
    best["available"] = True
    best["samples"] = int(x.size)
    return best


def qim_dct_blocks(luma: np.ndarray, max_blocks: int = 4096) -> dict:
    """QIM lattice test on mid-frequency 8x8 block-DCT coefficients of luma."""
    try:
        from scipy.fft import dctn
        h, w = luma.shape
        h8, w8 = (h // 8) * 8, (w // 8) * 8
        if h8 < 16 or w8 < 16:
            return {"available": False}
        blocks = luma[:h8, :w8].astype(np.float64).reshape(h8 // 8, 8, w8 // 8, 8)
        blocks = blocks.transpose(0, 2, 1, 3).reshape(-1, 8, 8)
        if blocks.shape[0] > max_blocks:
            idx = np.linspace(0, blocks.shape[0] - 1, max_blocks).astype(int)
            blocks = blocks[idx]
        blocks = blocks - 128.0
        coeffs = dctn(blocks, axes=(1, 2), norm="ortho")
        # mid-frequency band (zig-zag indices 10..30 approximated by coefficient positions)
        zz = [(0, 0), (0, 1), (1, 0), (2, 0), (1, 1), (0, 2), (0, 3), (1, 2),
              (2, 1), (3, 0), (4, 0), (3, 1), (2, 2), (1, 3), (0, 4), (0, 5),
              (1, 4), (2, 3), (3, 2), (4, 1), (5, 0), (6, 0), (5, 1), (4, 2),
              (3, 3), (2, 4), (1, 5), (0, 6), (0, 7), (1, 6), (2, 5), (3, 4),
              (4, 3), (5, 2), (6, 1), (7, 0)]
        mid = zz[10:31]
        vals = np.stack([coeffs[:, i, j] for i, j in mid], axis=1).ravel()
        mid_energy = float(np.mean(vals ** 2))
        q = integer_lattice_alignment(vals)
        return {"available": q.get("available", False),
                "mid_band_energy": round(mid_energy, 4),
                "lattice_alignment": q.get("score", 0.0),
                "lattice_step": q.get("step"),
                "lattice_fraction": q.get("fraction"),
                "step_relative": q.get("step"),
                "score": q.get("score", 0.0), "blocks": int(blocks.shape[0]),
                "coeffs": vals}
    except Exception:
        return {"available": False}


# ---------------------------------------------------------------------------
# Tensor-domain detectors: spectral tail + RMT bulk fit
# ---------------------------------------------------------------------------

def spectral_tail(matrix: np.ndarray) -> dict:
    """Spectral-tail concentration detector (STMS signature, detection-only)."""
    m = np.asarray(matrix, dtype=np.float64)
    if m.ndim != 2:
        m = m.reshape(m.shape[0], -1) if m.ndim > 1 else m.reshape(1, -1)
    if m.size < 256 or min(m.shape) < 4:
        return {"available": False}
    # bound the SVD cost
    if m.shape[0] > 512:
        m = m[:512]
    if m.shape[1] > 1024:
        m = m[:, :1024]
    m = m - m.mean()
    try:
        s = np.linalg.svd(m, compute_uv=False)
    except Exception:
        return {"available": False}
    e = s ** 2
    tot = float(e.sum())
    if tot <= 0:
        return {"available": False}
    k = max(1, len(s) // 2)
    tail_ratio = float(e[k:].sum() / tot)
    top10 = float(e[: min(10, len(e))].sum() / tot)
    # power-law fit on the leading half, extrapolate expected tail energy
    idx = np.arange(1, k + 1, dtype=np.float64)
    try:
        slope, intercept = np.polyfit(np.log(idx), np.log(e[:k] + 1e-30), 1)
        pred_tail = float(np.exp(intercept) * (idx ** slope).sum())
        # crude extrapolation across the tail range
        idx_t = np.arange(k + 1, len(s) + 1, dtype=np.float64)
        pred_tail_full = float(np.exp(intercept) * (idx_t ** slope).sum())
        excess = float((e[k:].sum() + 1e-30) / (pred_tail_full + 1e-30))
    except Exception:
        excess, slope = None, None
    # Random-matrix reference (MP bulk) tail fraction for a square-ish matrix
    beta = m.shape[1] / float(m.shape[0])
    mp_plus_factor = (1.0 + math.sqrt(beta)) ** 2
    return {
        "available": True,
        "shape": [int(m.shape[0]), int(m.shape[1])],
        "singular_values": int(len(s)),
        "tail_energy_ratio": round(tail_ratio, 4),
        "top10_energy_ratio": round(top10, 4),
        "leading_slope": round(float(slope), 4) if slope is not None else None,
        "tail_excess_vs_powerlaw": round(excess, 3) if excess is not None else None,
        "mp_edge_factor": round(mp_plus_factor, 4),
    }


def rmt_bulk_fit(matrix: np.ndarray) -> dict:
    """Marchenko-Pastur bulk-fit / Tracy-Widom edge deviation test."""
    m = np.asarray(matrix, dtype=np.float64)
    if m.ndim != 2:
        m = m.reshape(m.shape[0], -1) if m.ndim > 1 else m.reshape(1, -1)
    n, d = m.shape
    if n < 16 or d < 4:
        return {"available": False}
    if n > 1024:
        m = m[:1024]
        n = m.shape[0]
    if d > 512:
        m = m[:, :512]
        d = m.shape[1]
    m = m - m.mean(axis=0, keepdims=True)
    try:
        cov = (m.T @ m) / float(n)
        eigs = np.linalg.eigvalsh(cov)[::-1]
    except Exception:
        return {"available": False}
    sigma_sq = float(np.median(eigs))
    if sigma_sq <= 1e-30:
        return {"available": False}
    beta = d / float(n)
    mp_plus = sigma_sq * (1.0 + math.sqrt(beta)) ** 2
    tw_scale = sigma_sq * (n ** (-2.0 / 3.0)) * (beta ** (-1.0 / 6.0)) * (
        (1.0 + math.sqrt(beta)) ** (4.0 / 3.0))
    tw_score = float((eigs[0] - mp_plus) / max(tw_scale, 1e-12))
    # KS-like bulk comparison: fraction of eigenvalues above MP edge
    above = float(np.mean(eigs > mp_plus * 1.05))
    return {
        "available": True,
        "n": int(n), "d": int(d), "beta": round(beta, 4),
        "mp_plus": round(mp_plus, 6),
        "largest_eigenvalue": round(float(eigs[0]), 6),
        "tracy_widom_score": round(tw_score, 3),
        "fraction_above_mp_edge": round(above, 4),
        "score": round(min(1.0, max(0.0, tw_score / 10.0)), 4),
    }


# ---------------------------------------------------------------------------
# Reed-Solomon syndrome probing (RS(255,223), GF(256), primitive 0x11d)
# ---------------------------------------------------------------------------

_GF_EXP = None
_GF_LOG = None


def _gf_tables():
    global _GF_EXP, _GF_LOG
    if _GF_EXP is not None:
        return
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    _GF_EXP, _GF_LOG = exp, log


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def rs_syndrome_valid(codeword: bytes, nroots: int = 32) -> bool:
    """True when all syndromes S_i = c(alpha^i) are zero (RS(255, <=255-nroots))."""
    if len(codeword) > 255 or len(codeword) < 16:
        return False
    _gf_tables()
    for i in range(nroots):
        s = 0
        root = _GF_EXP[i]
        for b in codeword:
            s = _gf_mul(s, root) ^ b
        if s != 0:
            return False
    return True


def rs_syndrome_probe(byte_blocks: list, nroots: int = 32, max_blocks: int = 8) -> dict:
    """Probe candidate layouts (sequences of bytes) for valid RS syndromes."""
    for idx, cw in enumerate(byte_blocks[:max_blocks]):
        if cw is None:
            continue
        cw = bytes(cw[:255])
        if len(cw) < 255:
            continue
        if rs_syndrome_valid(cw, nroots=nroots):
            return {"valid": True, "layout": idx, "nroots": nroots, "length": len(cw)}
    return {"valid": False, "layouts_probed": min(len(byte_blocks), max_blocks)}
