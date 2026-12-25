"""Audio module: WAV/FLAC/MP3/OGG/AIFF/AU structural checks, PCM LSB statistics
and decode attempts, DTMF (Goertzel), optional multimon-ng, spectral checks,
generative/neural audio fingerprint battery (HIFI-Stego / BirdsSong class),
cover differential, mandatory AI probe.
"""
from __future__ import annotations

import math
import os
import re
import struct
import zlib
from typing import Optional

import numpy as np
from scipy import signal as _signal
from scipy.fft import dct as _dct

from .. import utils
from . import ai_probe, bitplane, stats

try:
    from .images import _emit_stat_coverage
except Exception:  # pragma: no cover
    def _emit_stat_coverage(ctx, res, prefix=""):
        pass


# ---------------------------------------------------------------------------
# PCM reading / WAV parsing
# ---------------------------------------------------------------------------

def _decode_pcm_bytes(raw: bytes, bits: int, fmt_tag: int, channels: int,
                      *, endian: str = "<", signed8: bool = False):
    """Return (float_mono, float_stereo_or_None, low_byte_channels, native_int_rails)."""
    if bits == 8 and fmt_tag == 1:
        if signed8:
            a = np.frombuffer(raw, dtype=np.int8).astype(np.int32)
        else:
            a = np.frombuffer(raw, dtype=np.uint8).astype(np.int32) - 128
        ints = a
        scale = 128.0
        int16_like = None
    elif bits == 16 and fmt_tag == 1:
        ints = np.frombuffer(raw[: len(raw) // 2 * 2], dtype=endian + "i2").astype(np.int32)
        scale = 32768.0
        int16_like = ints
    elif bits == 24 and fmt_tag == 1:
        b = np.frombuffer(raw[: len(raw) // 3 * 3], dtype=np.uint8).reshape(-1, 3).astype(np.int32)
        if endian == ">":
            ints = (b[:, 0] << 16) | (b[:, 1] << 8) | b[:, 2]
        else:
            ints = b[:, 0] | (b[:, 1] << 8) | (b[:, 2] << 16)
        ints = np.where(ints & 0x800000, ints - 0x1000000, ints)
        scale = 8388608.0
        int16_like = None
    elif bits == 32 and fmt_tag == 1:
        ints = np.frombuffer(raw[: len(raw) // 4 * 4], dtype=endian + "i4").astype(np.int64)
        scale = 2147483648.0
        int16_like = None
    elif bits == 32 and fmt_tag == 3:
        f = np.frombuffer(raw[: len(raw) // 4 * 4], dtype=endian + "f4").astype(np.float64)
        ints = None
        scale = 1.0
        int16_like = None
        if channels > 0:
            frames = len(f) // channels
            f = f[: frames * channels]
            stereo = f.reshape(-1, channels)[:, :2] if channels >= 2 else None
            mono = f.reshape(-1, channels).mean(axis=1)
            low_ch = {}
            fb = f.reshape(-1, channels)
            for ci in range(min(channels, 2)):
                low_ch[f"ch{ci}"] = np.clip(np.round(fb[:, ci] * 127.0) + 128, 0, 255).astype(np.uint8)
            return mono, stereo, low_ch, {"n_pos": 0, "n_neg": 0, "n": len(f)}
    elif bits == 64 and fmt_tag == 3:
        f = np.frombuffer(raw[: len(raw) // 8 * 8], dtype=endian + "f8").astype(np.float64)
        frames = len(f) // max(channels, 1)
        f = f[: frames * max(channels, 1)]
        stereo = f.reshape(-1, channels)[:, :2] if channels >= 2 else None
        mono = f.reshape(-1, max(channels, 1)).mean(axis=1)
        low_ch = {}
        fb = f.reshape(-1, max(channels, 1))
        for ci in range(min(channels, 2)):
            low_ch[f"ch{ci}"] = (np.round((fb[:, ci] + 1.0) * 127.5).astype(np.int64) & 0xFF).astype(np.uint8)
        return mono, stereo, low_ch, {"n_pos": 0, "n_neg": 0, "n": len(f)}
    else:
        return None, None, {}, {"n_pos": 0, "n_neg": 0, "n": 0}

    frames = len(ints) // max(channels, 1)
    ints = ints[: frames * max(channels, 1)]
    x = ints.astype(np.float64) / scale
    mat = x.reshape(-1, max(channels, 1))
    mono = mat.mean(axis=1)
    stereo = mat[:, :2] if channels >= 2 else None
    low_ch = {}
    ints_mat = ints.reshape(-1, max(channels, 1))
    for ci in range(min(channels, 2)):
        low_ch[f"ch{ci}"] = (ints_mat[:, ci] & 0xFF).astype(np.uint8)
    rails = {"n_pos": 0, "n_neg": 0, "n": int(len(ints))}
    if int16_like is not None:
        rails["n_pos"] = int((int16_like == 32767).sum())
        rails["n_neg"] = int((int16_like == -32768).sum())
    return mono, stereo, low_ch, rails


def _parse_wav(data: bytes):
    """Parse RIFF/WAVE. Returns dict with fmt/data/chunks/trailing info, or None."""
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return None
    riff_size = struct.unpack_from("<I", data, 4)[0]
    off = 12
    n = len(data)
    chunks = []
    fmt = None
    data_chunks = []
    fmt_tag = channels = sr = bits = None
    while off + 8 <= n:
        cid = bytes(data[off:off + 4])
        sz = struct.unpack_from("<I", data, off + 4)[0]
        body = off + 8
        end = body + sz
        truncated = end > n
        payload = bytes(data[body:min(end, n)])
        chunks.append({"id": cid.decode("latin-1", "replace"), "offset": off, "size": sz,
                       "truncated": truncated, "body_offset": body})
        if cid == b"fmt " and len(payload) >= 16:
            fmt_tag, channels, sr, _br, _align, bits = struct.unpack_from("<HHIIHH", payload, 0)
            if fmt_tag == 0xFFFE and len(payload) >= 26:
                fmt_tag = struct.unpack_from("<H", payload, 24)[0]
            fmt = {"format_tag": fmt_tag, "channels": channels, "sample_rate": sr, "bits": bits}
        elif cid == b"data":
            data_chunks.append(payload)
        off = body + sz + (sz & 1)
        if truncated:
            break
    return {"riff_size": riff_size, "chunks": chunks, "fmt": fmt,
            "pcm": b"".join(data_chunks), "parsed_end": off,
            "declared_end": 8 + riff_size + (riff_size & 1)}


def _wav_info_from_file(path: str) -> Optional[dict]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(min(os.path.getsize(path), 256 << 20))
        w = _parse_wav(raw)
        if not w:
            return None
        return w
    except OSError:
        return None


def analyze_wav(ctx, data: bytes) -> Optional[dict]:
    with ctx.check("AUD-WAV-STRUCT", "wav") as ck:
        w = _parse_wav(data)
        if w is None:
            ck.unavailable("not a valid RIFF/WAVE stream")
            return None
        fmt = w.get("fmt") or {}
        ck.details = {"riff_size": w["riff_size"], "chunks": w["chunks"],
                      "fmt": fmt, "data_bytes": len(w["pcm"])}
        if fmt.get("format_tag") not in (1, 3):
            ctx.finding("AUD-WAV-001", "LOW",
                        f"WAV uses non-PCM format tag {fmt.get('format_tag')} (not analysed as PCM)",
                        confidence="MEDIUM", category="structure", carrier="wav",
                        evidence={"offsets": [0]})
        # chunk size vs file
        if w["declared_end"] < len(data) and w["declared_end"] > 0:
            trail = data[w["declared_end"]:]
            if any(trail):
                ctx.finding("AUD-WAV-002", "LOW",
                            f"{len(trail)} byte(s) after declared RIFF size",
                            confidence="MEDIUM", category="structure", carrier="wav",
                            evidence={"offsets": [w["declared_end"], len(data)],
                                      "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact(f"wav_after_riff_{w['declared_end']}.bin", trail,
                                        "overlay", "Data after WAV RIFF size",
                                        source_offset=w["declared_end"])
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="overlay:wav",
                                source_offset=w["declared_end"])
        if w["declared_end"] > len(data):
            ctx.finding("AUD-WAV-002", "LOW",
                        f"WAV RIFF size declares {w['declared_end']} bytes but file is {len(data)} (truncated)",
                        confidence="MEDIUM", category="structure", carrier="wav",
                        evidence={"offsets": [4]})
        for c in w["chunks"]:
            if c["id"] not in ("fmt ", "data", "fact", "LIST", "JUNK", "PAD ", "cue ", "smpl",
                               "bext", "iXML", "ID3 ", "_PMX", "DISP", "PEAK", "inst", "midi",
                               "plst", "labl", "note", "ltxt", "axml", "afsp", "FLLR"):
                ctx.finding("AUD-WAV-003", "LOW",
                            f"Unknown WAV chunk '{c['id']}' ({c['size']} bytes) at offset {c['offset']}",
                            confidence="LOW", category="structure", carrier="wav",
                            evidence={"offsets": [c["offset"]], "type": c["id"], "size": c["size"]})
            if c["id"] in ("LIST", "JUNK", "bext", "iXML", "ID3 ", "axml", "FLLR") and c["size"] >= 16:
                body = bytes(data[c["body_offset"]:min(len(data), c["body_offset"] + c["size"])])
                _scan_audio_blob(ctx, body, f"wav-{c['id'].strip().lower()}-{c['offset']}",
                                 c["offset"], "wav", "AUD-WAV-003")
            if c["id"] == "JUNK" and c["size"] >= 1024:
                body = bytes(data[c["body_offset"]:min(len(data), c["body_offset"] + c["size"])])
                if body and body.count(0) / len(body) < 0.95:
                    ctx.finding("AUD-WAV-003", "LOW",
                                f"Non-zero JUNK chunk ({c['size']} bytes) in WAV",
                                confidence="MEDIUM", category="structure", carrier="wav",
                                evidence={"offsets": [c["offset"]], "size": c["size"],
                                          "entropy": round(utils.shannon_entropy(body[: 1 << 20]), 3)})
        # decode PCM
        if fmt.get("format_tag") in (1, 3) and fmt.get("channels") and w["pcm"]:
            return {"fmt": fmt, "pcm": w["pcm"], "parse": w}
    return None


# ---------------------------------------------------------------------------
# Common sample-domain analysis
# ---------------------------------------------------------------------------

def _frame_rms_db(x: np.ndarray, sr: int, win_s: float = 0.05) -> np.ndarray:
    n = max(1, int(win_s * sr))
    frames = x[: len(x) // n * n].reshape(-1, n)
    if frames.size == 0:
        return np.array([-120.0])
    rms = np.sqrt((frames ** 2).mean(axis=1) + 1e-12)
    return 20 * np.log10(rms + 1e-12)


def _logmel_spec(x: np.ndarray, sr: int, n_fft: int = 2048, hop: int = 512,
                 n_mels: int = 40, fmin: float = 50, fmax: Optional[float] = None):
    if len(x) < 64 or sr <= 0:
        return None
    nperseg = min(n_fft, len(x))
    hop_eff = max(1, min(hop, nperseg // 4))
    fmax = fmax or sr / 2.0
    f, _t, Z = _signal.stft(x, fs=sr, nperseg=nperseg, noverlap=nperseg - hop_eff,
                            boundary=None, padded=False)
    P = np.abs(Z) ** 2
    freqs = np.fft.rfftfreq(nperseg, 1.0 / sr)

    def hz2mel(v):
        return 2595.0 * np.log10(1.0 + v / 700.0)

    def mel2hz(v):
        return 700.0 * (10.0 ** (v / 2595.0) - 1.0)

    m_lo, m_hi = hz2mel(fmin), hz2mel(min(fmax, sr / 2.0))
    edges = np.linspace(m_lo, m_hi, n_mels + 2)
    mel_pts = mel2hz(edges)
    fb = np.zeros((n_mels, len(freqs)))
    for i in range(n_mels):
        lo, c, hi = mel_pts[i], mel_pts[i + 1], mel_pts[i + 2]
        left = (freqs >= lo) & (freqs <= c)
        right = (freqs > c) & (freqs <= hi)
        fb[i, left] = (freqs[left] - lo) / max(c - lo, 1e-9)
        fb[i, right] = (hi - freqs[right]) / max(hi - c, 1e-9)
    mel_e = fb @ P
    log_mel = np.log1p(mel_e / 1e-6)
    return log_mel, freqs, P


def _mel_centers(sr: int, n_mels: int = 40, fmin: float = 50,
                 fmax: Optional[float] = None) -> np.ndarray:
    fmax = fmax or sr / 2.0
    def hz2mel(v):
        return 2595.0 * np.log10(1.0 + v / 700.0)
    def mel2hz(v):
        return 700.0 * (10.0 ** (v / 2595.0) - 1.0)
    edges = np.linspace(hz2mel(fmin), hz2mel(min(fmax, sr / 2.0)), n_mels + 2)
    return mel2hz(edges[1:-1])


def _mfcc(log_mel: np.ndarray, n_ceps: int = 13) -> np.ndarray:
    return _dct(log_mel, type=2, axis=0, norm="ortho")[:n_ceps]


def _js_divergence(p, q) -> float:
    p, q = np.asarray(p, float), np.asarray(q, float)
    m = 0.5 * (p + q)
    def kl(a, b):
        mask = (a > 0) & (b > 0)
        return float(np.sum(a[mask] * np.log2(a[mask] / b[mask])))
    return 0.5 * kl(p, m) + 0.5 * kl(q, m)


def _histogram(x, bins: int = 64) -> np.ndarray:
    lo, hi = np.percentile(x, 1), np.percentile(x, 99)
    h, _ = np.histogram(x, bins=bins, range=(lo, hi))
    h = h.astype(float) + 1.0
    return h / h.sum()


def _onset_intervals(onset_env: np.ndarray, sr: int, hop: int, threshold_frac: float = 0.5):
    flux = np.maximum(0, np.diff(onset_env, prepend=0))
    thr = flux.mean() + threshold_frac * flux.std()
    min_gap = max(1, int(0.05 * sr / hop))
    peaks = []
    last = -min_gap
    for i in range(1, len(flux)):
        if flux[i] > thr and i - last >= min_gap:
            peaks.append(i)
            last = i
    if len(peaks) < 4:
        return None
    return np.diff(peaks) * hop / sr


def _dtmf_scan(x: np.ndarray, sr: int, max_seconds: float = 60.0) -> list:
    """Goertzel-based DTMF digit sequence detection (bounded)."""
    try:
        if sr <= 0:
            return []
        x = x[: int(min(len(x), sr * max_seconds))]
        if len(x) < int(0.2 * sr):
            return []
        # decimate to ~8 kHz for speed/stability
        target = 8000
        if sr > target * 2:
            q = int(sr // target)
            x = _signal.decimate(x, q, ftype="fir")
            sr = sr / q
        win = int(0.05 * sr)
        hop = max(1, win // 2)
        rows = [697.0, 770.0, 852.0, 941.0]
        cols = [1209.0, 1336.0, 1477.0, 1633.0]
        keys = [["1", "2", "3", "A"], ["4", "5", "6", "B"], ["7", "8", "9", "C"],
                ["*", "0", "#", "D"]]

        def goertzel(frame: np.ndarray, freq: float) -> float:
            n = len(frame)
            w = 2 * math.pi * freq / sr
            coeff = 2 * math.cos(w)
            s0 = s1 = s2 = 0.0
            for v in frame:
                s0 = v + coeff * s1 - s2
                s2 = s1
                s1 = s0
            return s1 * s1 + s2 * s2 - coeff * s1 * s2

        digits = []  # (frame_index, digit)
        for fi, start in enumerate(range(0, len(x) - win + 1, hop)):
            frame = x[start:start + win]
            energy = float(np.dot(frame, frame))
            if energy < 1e-6:
                continue
            re = [goertzel(frame, f) for f in rows]
            ce = [goertzel(frame, f) for f in cols]
            ri = int(np.argmax(re))
            ci = int(np.argmax(ce))
            rmax, cmax = re[ri], ce[ci]
            if rmax <= 0 or cmax <= 0:
                continue
            # valid DTMF: the two tones dominate the frame
            if rmax < 0.15 * energy * len(frame) / 10 or cmax < 0.15 * energy * len(frame) / 10:
                continue
            rsorted = sorted(re, reverse=True)
            csorted = sorted(ce, reverse=True)
            if len(rsorted) > 1 and rsorted[1] > 0 and rsorted[0] < 1.8 * rsorted[1]:
                continue
            if len(csorted) > 1 and csorted[1] > 0 and csorted[0] < 1.8 * csorted[1]:
                continue
            digits.append((fi, keys[ri][ci]))
        # group consecutive frames with the same digit, require >= 2 frames
        seq = []  # (start_frame, end_frame, digit)
        cur_digit, cur_count, cur_start, cur_last = None, 0, -1, -1
        for fi, d in digits:
            if d == cur_digit:
                cur_count += 1
                cur_last = fi
            else:
                if cur_digit is not None and cur_count >= 2:
                    seq.append((cur_start, cur_last, cur_digit))
                cur_digit, cur_count, cur_start, cur_last = d, 1, fi, fi
        if cur_digit is not None and cur_count >= 2:
            seq.append((cur_start, cur_last, cur_digit))
        # merge runs separated by at most ~4 frame hops (brief gap)
        merged = []
        for st, en, d in seq:
            if merged and (st - merged[-1][1]) <= 4:
                merged[-1][2].append(d)
                merged[-1][1] = en
            else:
                merged.append([st, en, [d]])
        return ["".join(m[2]) for m in merged if len(m[2]) >= 4]
    except Exception:
        return []


def _spectral_checks(ctx, x: np.ndarray, sr: int, stereo, rails: dict) -> list:
    """Findings + generative fingerprint flags (list of strings)."""
    flags = []
    n = len(x)
    if n < 256 or sr <= 0:
        return flags
    dur = n / float(sr)
    dc = float(np.mean(x)) if n else 0.0
    if abs(dc) > 0.01:
        ctx.finding("AUD-SPECTRAL-001", "LOW", f"Large DC offset ({dc:.3f}) in audio samples",
                    confidence="MEDIUM", category="structure", carrier="audio",
                    evidence={"dc_offset": round(dc, 5)})
    clipped = float(np.mean(np.abs(x) >= 0.999))
    if clipped > 0.001:
        flags.append(f"{clipped:.2%} samples clipped at ±full scale")
    rail_count = rails.get("n_pos", 0) + rails.get("n_neg", 0)
    total = max(rails.get("n", 1), 1)
    frac = rail_count / total
    if rail_count >= 32 and frac > 0.001:
        flags.append(f"{rails['n_pos'] + rails['n_neg']:,} samples sit exactly at the int rails ({frac:.3%})")
        ctx.finding("AUD-GEN-001", "MEDIUM",
                    f"{rails['n_pos'] + rails['n_neg']:,} samples sit exactly at the int16 rails "
                    f"(HIFI-Stego fingerprint; heavy limiting can also produce this)",
                    confidence="LOW", category="stego", carrier="audio",
                    evidence={"rail_fraction": round(frac, 5), "at_pos": rails["n_pos"],
                              "at_neg": rails["n_neg"]},
                    method_attribution={"scheme": "HIFI-Stego-class generative audio fingerprint",
                                        "confidence": "LOW"})
    rms_db = _frame_rms_db(x, sr)
    p01, p50 = np.percentile(rms_db, [1, 50])
    exact_zero = float(np.mean(x == 0.0))
    if exact_zero > 0.05:
        flags.append(f"{exact_zero:.2%} of samples are exact digital zero")
        ctx.finding("AUD-GEN-002", "MEDIUM",
                    f"{exact_zero:.2%} of samples are exact digital zero (synthetic renders; real recordings rarely have digital silence)",
                    confidence="LOW", category="stego", carrier="audio",
                    evidence={"digital_zero_fraction": round(exact_zero, 5)})
    # bandwidth edge
    try:
        f, Pxx = _signal.welch(x, fs=sr, nperseg=min(4096, max(256, n // 4)))
        db = 10 * np.log10(Pxx + 1e-20)
        peak = float(db.max())
        above = np.where(db > peak - 60)[0]
        bw_hz = float(f[above[-1]]) if len(above) else 0.0
        for edge in (8000, 11025, 16000, 20000, 22050, 24000):
            if bw_hz < 0.98 * (sr / 2.0) and abs(bw_hz - edge) < max(200, edge * 0.02):
                flags.append(f"hard spectral edge at ~{edge} Hz (bandwidth {bw_hz:.0f} Hz)")
                ctx.finding("AUD-GEN-003", "MEDIUM",
                            f"Hard spectral edge at ~{edge} Hz (sample-rate signature; possible synthesis/resample)",
                            confidence="LOW", category="stego", carrier="audio",
                            evidence={"bandwidth_edge_hz": round(bw_hz, 1), "matched_edge": edge})
                break
    except Exception:
        bw_hz = 0.0
    # dual-mono
    if stereo is not None and stereo.shape[1] == 2 and stereo.shape[0] > 16:
        L, R = stereo[:, 0], stereo[:, 1]
        if L.std() > 1e-6 and R.std() > 1e-6:
            corr = float(np.corrcoef(L, R)[0, 1])
            maxdiff = float(np.max(np.abs(L - R)))
            if maxdiff < 1e-6 and corr > 0.999999:
                flags.append("stereo channels bit-identical (dual-mono)")
                ctx.finding("AUD-GEN-004", "MEDIUM",
                            "Stereo channels are bit-identical (dual-mono) — typical of synthesized/upscaled audio",
                            confidence="LOW", category="stego", carrier="audio",
                            evidence={"lr_correlation": round(corr, 7), "max_abs_diff": maxdiff})
            elif abs(corr) > 0.999999:
                ctx.finding("AUD-GEN-004", "LOW", f"Stereo channels nearly identical (corr={corr:.6f})",
                            confidence="LOW", category="structure", carrier="audio",
                            evidence={"lr_correlation": round(corr, 7)})
            elif corr < -0.999999:
                ctx.finding("AUD-GEN-004", "INFO",
                            f"Stereo channels are anti-phase (corr={corr:.6f})",
                            confidence="LOW", category="structure", carrier="audio",
                            evidence={"lr_correlation": round(corr, 7)})
    # onset regularity (BirdsSong fingerprint)
    try:
        mel = _logmel_spec(x, sr)
        log_mel = mel[0] if mel is not None else None
        ioi = _onset_intervals(log_mel.mean(axis=0), sr, 512) if log_mel is not None else None
        if ioi is not None and len(ioi) >= 8:
            cv = float(ioi.std() / (ioi.mean() + 1e-9))
            if cv < 0.15:
                flags.append(f"highly regular event timing (inter-onset CV={cv:.3f})")
                ctx.finding("AUD-GEN-005", "MEDIUM",
                            f"Highly regular event timing (inter-onset CV={cv:.3f}) — learned encoders emit near-periodic chirps",
                            confidence="LOW", category="stego", carrier="audio",
                            evidence={"onset_cv": round(cv, 4), "onsets": int(len(ioi))})
    except Exception:
        log_mel = None
    ctx.add_coverage("AUD-SPECTRAL", "audio", "ran", details={
        "duration_s": round(dur, 3), "sample_rate": sr, "dc_offset": round(dc, 5),
        "clipped_fraction": round(clipped, 5), "exact_zero_fraction": round(exact_zero, 5),
        "rail_samples": rails.get("n_pos", 0) + rails.get("n_neg", 0),
        "bandwidth_edge_hz": round(bw_hz, 1) if 'bw_hz' in locals() else None,
        "noise_floor_p01_db": round(float(p01), 2),
        "generative_flags": flags,
    })
    return flags


def _lsb_audio_analysis(ctx, low_ch: dict, threshold: float,
                        partial_reason: Optional[str] = None):
    """LSB statistics + bias + decode attempts on PCM low bytes."""
    with ctx.check("AUD-LSB-STATS", "audio") as ck:
        if not low_ch:
            ck.skip("no PCM low-byte channels available")
            return
        if partial_reason:
            ck.partial = True
            ck.reason = partial_reason
        res = stats.analyze_channels(low_ch, threshold=threshold)
        _emit_stat_coverage(ctx, res)
        # LSB bias (informational)
        bias = {}
        for name, arr in low_ch.items():
            bits = (arr & 1).astype(np.float64)
            bias[name] = round(float(bits.mean()), 5)
        ck.details = {"fusion_score": res.get("fusion_score"), "positive": res.get("positive"),
                      "threshold": threshold, "lsb_one_bias": bias,
                      "best_channel": res.get("best_channel"),
                      "estimated_rate": res.get("estimated_rate"),
                      "note": "DETECTION-ONLY statistical evidence"}
        # Audio LSB statistics are calibration-pending: smooth natural waveforms
        # already equalise PoV pairs, so require a higher fused score than images
        # before emitting a finding (scores always stay visible in coverage).
        audio_stat_threshold = max(threshold, 0.5)
        ck.details["audio_effective_threshold"] = audio_stat_threshold
        if res.get("positive") and res.get("fusion_score", 0.0) >= audio_stat_threshold:
            ctx.finding("AUD-STAT-001", "MEDIUM",
                        f"Audio PCM LSB statistical anomaly consistent with LSB embedding "
                        f"(fusion {res['fusion_score']:.3f} ≥ threshold {audio_stat_threshold}; channel {res.get('best_channel')})",
                        confidence="LOW", category="stego", carrier="audio",
                        evidence={"fusion_score": res.get("fusion_score"),
                                  "threshold": threshold,
                                  "best_channel": res.get("best_channel"),
                                  "estimated_rate": res.get("estimated_rate"),
                                  "lsb_one_bias": bias},
                        method_attribution=res.get("method_attribution") or
                        {"scheme": "LSB-class audio embedding", "confidence": "LOW"})
    with ctx.check("AUD-LSB-DECODE", "audio") as ck:
        if partial_reason:
            ck.partial = True
            ck.reason = partial_reason
        found = False
        for name, arr in low_ch.items():
            bits_all = (arr & 1).astype(np.uint8)
            nbytes = min(len(bits_all) // 8, 256 * 1024)
            packed = np.packbits(bits_all[: nbytes * 8]).tobytes()
            for off in (0, 4):
                if packed[off:off + 4] == b"STEG":
                    ctx.finding("AUD-LSB-001", "HIGH",
                                f"Audio LSB stream ({name}) matches the steganografi-araci 'STEG' packet sentinel",
                                confidence="HIGH", category="known-tool", carrier="audio",
                                evidence={"channel": name, "sentinel_offset": off,
                                          "hex": utils.hexdump(packed, 32)},
                                registry_candidates=[{"field": "tag", "value": "STEG_PACKET"}])
                    found = True
                    break
            if found:
                break
            for off in range(0, min(64, max(0, len(packed) - 8))):
                try:
                    from .images import strong_lsb_magic
                    magic = strong_lsb_magic(packed[off:off + 4096])
                except Exception:
                    magic = None
                if magic:
                    ctx.finding("AUD-LSB-002", "HIGH",
                                f"Audio LSB stream ({name}) contains a {magic} file signature at byte offset {off}",
                                confidence="MEDIUM", category="decoded", carrier="audio",
                                evidence={"channel": name, "payload_offset": off, "magic": magic})
                    art = ctx.save_artifact(f"audio_lsb_stream_{name}.bin", packed[off:],
                                            "lsb-stream", "Audio LSB-extracted bytes")
                    if art:
                        ctx.recurse(packed[off:], label=os.path.basename(art),
                                    edge=f"audio-lsb:{name}", source_offset=off)
                    found = True
                    break
            if found:
                break
            # printable text at the head of the LSB stream
            try:
                pfx = utils.printable_prefix(packed[:64])
                if len(pfx) >= 12:
                    decoy = ctx.analyzer.registry.decoy_match(pfx)
                    if not decoy:
                        ctx.finding("AUD-LSB-003", "MEDIUM",
                                    f"Audio LSB stream ({name}) begins with printable text: {pfx[:60]!r}",
                                    confidence="MEDIUM", category="decoded", carrier="audio",
                                    evidence={"channel": name, "text_preview": pfx[:200],
                                              "hex": utils.hexdump(packed, 32)})
                        ctx.scan_user_markers(pfx, origin="audio:lsb-stream")
                        found = True
                        break
                    else:
                        ctx.scan_user_markers(pfx, origin="audio:lsb-stream")
            except Exception:
                pass
        ck.details = {"attempted": "low-byte LSB streams, channels " + ",".join(low_ch.keys())}


def _cover_audio_diff(ctx, x: np.ndarray, sr: int, rails: dict, native_count: int):
    cover = ctx.options.cover
    with ctx.check("AUD-COVER-DIFF", "audio") as ck:
        if not cover:
            ck.na("no --cover supplied")
            return
        if not os.path.isfile(cover):
            ck.skip(f"cover file not found: {cover}")
            return
        y = _load_audio_any(cover, max_seconds=min(300.0, len(x) / float(sr) if sr else 300.0))
        if y is None or y[0] is None:
            ck.skip("cover audio could not be decoded")
            return
        yx, ysr = y[0], y[1]
        if ysr != sr:
            # resample cover to suspect sr for spectrum comparison
            try:
                yx = _signal.resample_poly(yx, sr, ysr)
                ysr = sr
            except Exception:
                ck.skip("cover sample rate differs and resampling failed")
                return
        n = min(len(x), len(yx))
        if n < 256:
            ck.skip("cover too short")
            return
        fr, px = _signal.welch(x[:n], sr, nperseg=min(4096, n))
        _, py = _signal.welch(yx[:n], ysr, nperseg=min(4096, n))
        bands = [(50, 1000), (1000, 2000), (2000, 4000), (4000, 8000)]
        gains = {}
        for lo, hi in bands:
            if hi >= sr / 2:
                hi = sr / 2 - 1
            m = (fr >= lo) & (fr < hi)
            if m.any():
                gains[f"{lo}-{hi}Hz"] = round(float(10 * np.log10((px[m].mean() + 1e-12) / (py[m].mean() + 1e-12))), 3)
        corr = float(np.corrcoef(x[:n], yx[:n])[0, 1]) if x[:n].std() > 0 and yx[:n].std() > 0 else 0.0
        ck.details = {"band_gain_db": gains, "sample_correlation": round(corr, 5)}
        low_gain = gains.get("50-1000Hz")
        if low_gain is not None and low_gain > 0.4:
            ctx.finding("AUD-COVER-001", "MEDIUM",
                        f"50-1000 Hz band is {low_gain:+.2f} dB hotter than the cover — matches the HIFI-Stego low-frequency embedding boost",
                        confidence="MEDIUM", category="stego", carrier="audio",
                        evidence={"band_gain_db": gains, "sample_correlation": round(corr, 5)},
                        method_attribution={"scheme": "HIFI-Stego-class cover-based neural audio stego",
                                            "confidence": "MEDIUM"})
        elif low_gain is not None and low_gain < -0.4:
            ctx.finding("AUD-COVER-001", "LOW",
                        f"Low band is {low_gain:+.2f} dB cooler than the cover — unusual direction for the HIFI-Stego signature",
                        confidence="LOW", category="structure", carrier="audio",
                        evidence={"band_gain_db": gains})
        if abs(corr) > 0.9:
            ctx.finding("AUD-COVER-002", "INFO",
                        f"Suspect audio is sample-correlated with the cover (r={corr:+.3f})",
                        confidence="MEDIUM", category="structure", carrier="audio",
                        evidence={"sample_correlation": round(corr, 5)})


def _reference_audio_matching(ctx, x: np.ndarray, sr: int, log_mel, flags: list):
    """MFCC / spectral comparison against --reference-corpus audio files (bounded)."""
    corpus = ctx.options.reference_corpus
    ref_paths = []
    if corpus and os.path.isdir(corpus):
        for root, _dirs, files in os.walk(corpus):
            for fn in sorted(files):
                if fn.lower().endswith((".wav", ".flac", ".mp3", ".ogg", ".aiff", ".aif", ".au")):
                    ref_paths.append(os.path.join(root, fn))
                if len(ref_paths) >= 8:
                    break
            if len(ref_paths) >= 8:
                break
    if not ref_paths or log_mel is None:
        return None
    sus_mfcc = _mfcc(log_mel)
    worst = None
    for rp in ref_paths:
        y = _load_audio_any(rp, max_seconds=min(30.0, len(x) / float(sr)))
        if y is None or y[0] is None:
            continue
        yx, ysr = y[0], y[1]
        try:
            mel = _logmel_spec(yx, ysr, fmax=sr / 2.0)
            if mel is None:
                continue
            ref_mel, _f, _P = mel
        except Exception:
            continue
        ref_mfcc = _mfcc(ref_mel)
        n_c = min(sus_mfcc.shape[0], ref_mfcc.shape[0], sus_mfcc.shape[1], ref_mfcc.shape[1])
        if n_c < 2:
            continue
        divs = []
        for i in range(sus_mfcc.shape[0]):
            s_std = sus_mfcc[i].std() + 1e-9
            r_std = ref_mfcc[i].std() + 1e-9
            divs.append(abs(sus_mfcc[i].mean() - ref_mfcc[i].mean()) / r_std)
        mean_div = float(np.mean(divs))
        cs = _mel_centers(sr, log_mel.shape[0])
        cr = _mel_centers(ysr, ref_mel.shape[0], fmax=sr / 2.0)
        ws = np.expm1(log_mel)
        wr = np.expm1(ref_mel)
        centroid_s = (ws * cs[:, None]).sum(0) / (ws.sum(0) + 1e-9)
        centroid_r = (wr * cr[:, None]).sum(0) / (wr.sum(0) + 1e-9)
        js = _js_divergence(_histogram(centroid_s), _histogram(centroid_r))
        # nearest-neighbour frame matching (bounded)
        a = sus_mfcc.T
        b = ref_mfcc.T
        mu, sd = b.mean(0), b.std(0) + 1e-9
        a_n = (a - mu) / sd
        b_n = (b - mu) / sd
        a_n = a_n / (np.linalg.norm(a_n, axis=1, keepdims=True) + 1e-9)
        b_n = b_n / (np.linalg.norm(b_n, axis=1, keepdims=True) + 1e-9)
        if a_n.shape[0] > 2000:
            a_n = a_n[np.linspace(0, a_n.shape[0] - 1, 2000).astype(int)]
        if b_n.shape[0] > 2000:
            b_n = b_n[np.linspace(0, b_n.shape[0] - 1, 2000).astype(int)]
        sims = a_n @ b_n.T
        frac_99 = float(np.mean(sims.max(axis=1) > 0.99))
        frac_95 = float(np.mean(sims.max(axis=1) > 0.95))
        cand = {"reference": os.path.basename(rp), "mfcc_mean_shift_sigma": round(mean_div, 3),
                "js_divergence": round(js, 4), "frames_near_duplicate_099": round(frac_99, 4),
                "frames_close_095": round(frac_95, 4)}
        if worst is None or cand["frames_near_duplicate_099"] > worst["frames_near_duplicate_099"]:
            worst = cand
        if frac_99 > 0.05:
            ctx.finding("AUD-GEN-006", "HIGH",
                        f"{frac_99:.1%} of audio frames have a near-identical counterpart in reference '{os.path.basename(rp)}' — style-conditioned synthesis evidence",
                        confidence="MEDIUM", category="stego", carrier="audio",
                        evidence=cand,
                        method_attribution={"scheme": "BirdsSong-class style-conditioned neural audio synthesis",
                                            "confidence": "MEDIUM"})
            flags.append("style-leakage frame match vs reference")
            break
        if frac_95 > 0.25:
            ctx.finding("AUD-GEN-006", "LOW",
                        f"{frac_95:.1%} of audio frames closely resemble reference '{os.path.basename(rp)}'",
                        confidence="LOW", category="structure", carrier="audio",
                        evidence=cand)
        if mean_div > 1.0:
            ctx.finding("AUD-GEN-007", "MEDIUM",
                        f"MFCC distribution deviates strongly from reference '{os.path.basename(rp)}' ({mean_div:.2f}σ)",
                        confidence="LOW", category="stego", carrier="audio",
                        evidence=cand)
            flags.append("MFCC distribution shift vs reference")
        if js > 0.1:
            ctx.finding("AUD-GEN-007", "MEDIUM",
                        f"Spectral-centroid distribution differs from reference '{os.path.basename(rp)}' (JS={js:.3f})",
                        confidence="LOW", category="stego", carrier="audio",
                        evidence=cand)
            flags.append("spectral JS divergence vs reference")
    return worst


def analyze_decoded_samples(ctx, x: np.ndarray, sr: int, stereo=None, low_ch=None,
                            rails=None, native_count: int = 0, container: bool = False):
    """Run the common audio battery on decoded samples (mono float32)."""
    rails = rails or {"n_pos": 0, "n_neg": 0, "n": len(x)}
    derived_low = low_ch is None
    if low_ch is None:
        # derive approximate low bytes for compressed audio (not true native LSB)
        low_ch = {}
        xc = np.clip(np.round(x * 32768.0), -32768, 32767).astype(np.int32)
        low_ch["mono"] = (xc & 0xFF).astype(np.uint8)
    if len(x) >= int(0.25 * sr):
        _lsb_audio_analysis(
            ctx, low_ch, ctx.options.stat_threshold,
            partial_reason=("low-byte channels derived from lossy/decoded audio; "
                            "not native PCM LSB bytes" if derived_low else None))
    else:
        ctx.skip_check("AUD-LSB-STATS", "audio", "audio shorter than 0.25 s")
        ctx.skip_check("AUD-LSB-DECODE", "audio", "audio shorter than 0.25 s")

    # DTMF
    with ctx.check("AUD-DTMF", "audio") as ck:
        seqs = _dtmf_scan(x, sr)
        ck.details = {"sequences": seqs[:8]}
        for s in seqs:
            sev = "MEDIUM" if len(s) >= 6 else "LOW"
            ctx.finding("AUD-DTMF-001", sev,
                        f"DTMF tone sequence detected: {s}",
                        confidence="MEDIUM", category="structure", carrier="audio",
                        evidence={"digits": s, "length": len(s)},
                        method_attribution={"scheme": "DTMF in-band signalling channel", "confidence": "MEDIUM"})

    # multimon-ng adapter
    with ctx.check("AUD-MULTIMON", "audio") as ck:
        mm = ctx.tool("multimon-ng")
        if not mm:
            ck.skip("multimon-ng not installed")
        else:
            raw_path = os.path.join(ctx.workdir, "multimon.raw")
            try:
                y16 = np.clip(np.round(x * 32768.0), -32768, 32767).astype("<i2")
                # resample to 22050 Hz expected by multimon-ng
                if sr != 22050:
                    y16 = _signal.resample_poly(y16.astype(np.float64), 22050, sr)
                    y16 = np.clip(np.round(y16), -32768, 32767).astype("<i2")
                utils.write_private(raw_path, y16.tobytes())
                res = ctx.run_tool([mm, "-q", "-t", "raw", "-a", "DTMF", "-a", "MORSE_CW",
                                    raw_path], timeout=30)
                text = res.text()
                all_lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                data_lines = [ln for ln in all_lines
                              if not ln.startswith(("multimon-ng", "  (C)",
                                                    "Available demodulators",
                                                    "Enabled demodulators"))]
                # multimon-ng interleaves progress characters with decoded lines:
                # accept labelled decodes and non-trivial Morse-only lines.
                decoded = []
                dtmf_digits = []
                for ln in data_lines:
                    for m in re.finditer(r"DTMF:\s*([0-9A-D*#]+)", ln):
                        dtmf_digits.append(m.group(1))
                    if re.search(r"\b(?:AFSK\d*|POCSAG\d*|FLEX\w*|UFSK\d*|FSK\d*|HAPN\d*|X10|ZVEI\d*|EAS|CLIPFSK|FMSFSK):\s*\S", ln):
                        decoded.append(ln)
                    elif re.fullmatch(r"[A-Za-z0-9 .,!?/\-]{4,}", ln) and not re.search(r"(?i)DTMF|MORSE_CW", ln):
                        # Morse decoder emits bare text; ignore 1-3 char progress noise
                        decoded.append("Morse: " + ln)
                if "".join(dtmf_digits).__len__() >= 4:
                    decoded.insert(0, "DTMF: " + " ".join(dtmf_digits))
                ck.details = {"lines": decoded[:20], "raw_lines": data_lines[:20]}
                if decoded:
                    ctx.finding("AUD-MULTIMON-001", "LOW",
                                f"multimon-ng decoded digital signalling: {decoded[0][:120]}",
                                confidence="MEDIUM", category="structure", carrier="audio",
                                evidence={"lines": decoded[:8]})
            except Exception as exc:  # noqa: BLE001
                ck.skip(f"multimon-ng failed: {type(exc).__name__}: {exc}")

    # generative fingerprint battery
    with ctx.check("AUD-GENERATIVE", "audio") as ck:
        flags = _spectral_checks(ctx, x, sr, stereo, rails)
        log_mel = None
        if len(x) >= 1024:
            try:
                mel = _logmel_spec(x, sr)
                if mel is not None:
                    log_mel = mel[0]
            except Exception:
                log_mel = None
            if log_mel is None:
                ck.partial = True
                ck.reason = "log-mel feature unavailable for this input"
        ref_info = None
        if len(x) >= int(0.5 * sr):
            ref_info = _reference_audio_matching(ctx, x, sr, log_mel, flags)
        # cover differential also feeds the fingerprint battery
        if ctx.options.cover:
            _cover_audio_diff(ctx, x, sr, rails, native_count)
        ck.details = {"generative_flags": flags, "reference_match": ref_info,
                      "partial": True, "note": "fingerprint/statistical battery"}
        ctx.record_ai_coverage("audio", "positive" if flags else "negative", partial=True,
                               reason=("generative fingerprint battery only; no learned audio discriminator installed"
                                       + ("; reference corpus comparison used" if ref_info else "")),
                               details={"generative_flags": flags, "reference_match": ref_info})
        if flags and not any(getattr(f, "rule_id", "").startswith("AUD-GEN") for f in ctx.findings):
            ctx.finding("AUD-GEN-008", "LOW",
                        "Generative-audio fingerprint battery positive: " + flags[0],
                        confidence="LOW", category="stego", carrier="audio",
                        evidence={"flags": flags},
                        method_attribution={"scheme": "HIFI-Stego / BirdsSong-class generative audio",
                                            "confidence": "LOW"})


def _analyze_wav_lsb_plane(ctx, parsed: dict):
    """AUD-LSB-PLANE — WAV PCM sample LSB plane carve (GAP-002
    countermeasure; MODEL-BITPLANE analogue — red family wav-lsb-01).

    The low bit of every PCM sample (file/interleave order) is
    re-concatenated into a virtual plane and run through the bitplane
    T1/T2/T3 battery.  Audio LSB statistics (AUD-LSB-*) are blind to this
    class by construction (plan §3.2 / GAP-002): natural audio noise
    masks single-bit changes.
    """
    with ctx.check("AUD-LSB-PLANE", "audio") as ck:
        fmt = parsed.get("fmt") or {}
        pcm = parsed.get("pcm") or b""
        tag = fmt.get("format_tag")
        bits = int(fmt.get("bits") or 0)
        if tag not in (1, 3):
            ck.skip(f"non-PCM format tag {tag}: sample LSB plane not defined")
        elif bits not in (8, 16, 24, 32) or not pcm:
            ck.skip(f"{bits}-bit PCM: sample LSB plane not supported")
        else:
            plane = bitplane.carve_wav_lsb_plane(pcm, bits // 8)
            if not plane:
                ck.na("data chunk holds no complete samples")
            else:
                label = "WAV PCM sample LSB plane (low bit of each sample, file order)"
                n_find, n_rec = bitplane.scan_carved_stream(
                    ctx, "AUD-LSB-PLANE", plane, "audio", label)
                ck.details = {"samples": len(pcm) // (bits // 8),
                              "sample_bits": bits,
                              "plane_bytes": len(plane),
                              "findings": n_find, "recursed": n_rec,
                              "tiers": ["verified-container(sha256)",
                                        "strong-magic+context",
                                        "printable-runs->user-markers"]}
        if getattr(ctx, "truncated", False):
            ck.partial = True
            ck.reason = ((ck.reason + "; " if ck.reason else "")
                         + "file truncated to --max-bytes; plane carved from "
                           "the visible samples only")


def _analyze_pcm_payload(ctx, parsed: dict, carrier: str):
    fmt = parsed["fmt"]
    tag = fmt.get("format_tag")
    ch = int(fmt.get("channels") or 0)
    bits = int(fmt.get("bits") or 0)
    sr = int(fmt.get("sample_rate") or 0)
    mono, stereo, low_ch, rails = _decode_pcm_bytes(parsed["pcm"], bits, tag, ch)
    if mono is None:
        ctx.skip_check("AUD-LSB-STATS", carrier, f"unsupported PCM format (tag {tag}, {bits}-bit)")
        ctx.skip_check("AUD-LSB-DECODE", carrier, f"unsupported PCM format (tag {tag}, {bits}-bit)")
        return
    native_count = len(mono)
    analyze_decoded_samples(ctx, mono, sr, stereo=stereo, low_ch=low_ch, rails=rails,
                            native_count=native_count)


def _load_audio_any(path: str, max_seconds: float = 300.0):
    """Decode an audio file to (mono float array, sr) using WAV parser or ffmpeg."""
    try:
        if path.lower().endswith(".wav"):
            w = _wav_info_from_file(path)
            if w and w.get("fmt") and w["fmt"].get("format_tag") in (1, 3):
                fmt = w["fmt"]
                mono, _st, _low, _rails = _decode_pcm_bytes(
                    w["pcm"], int(fmt.get("bits") or 0), int(fmt.get("format_tag") or 1),
                    int(fmt.get("channels") or 1))
                if mono is not None:
                    sr = int(fmt.get("sample_rate") or 0)
                    return mono[: int(max_seconds * sr)] if sr else mono, sr
        ffmpeg = utils.tool_path("ffmpeg")
        if not ffmpeg:
            return None
        res = utils.run_cmd([ffmpeg, "-v", "error", "-i", path, "-t", str(max_seconds),
                             "-ac", "1", "-ar", "44100", "-f", "f32le", "-"], timeout=120)
        if not res.ok or not res.stdout:
            return None
        x = np.frombuffer(res.stdout, dtype="<f4").astype(np.float64)
        return x, 44100
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Format-specific structural modules
# ---------------------------------------------------------------------------

def _scan_audio_blob(ctx, blob: bytes, label: str, offset: int, carrier: str, rule_id: str):
    try:
        for off, s, enc in utils.extract_strings(blob, min_len=12, max_strings=200, utf16=True):
            ctx.scan_user_markers(s, origin=f"{carrier}:{label}", offset=offset + off)
            for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", s):
                for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                    if d["magic"]:
                        ctx.finding(rule_id, "LOW",
                                    f"{carrier.upper()} metadata blob '{label}' contains a base64 payload decoding to {d['magic']}",
                                    confidence="MEDIUM", category="decoded", carrier=carrier,
                                    evidence={"offsets": [offset], "chain": d["chain"],
                                              "magic": d["magic"], "decoded_size": len(d["data"])})
                        art = ctx.save_artifact(f"{label}_decoded.{d['magic']}", d["data"],
                                                "decoded-blob", f"Decoded {carrier} metadata")
                        if art:
                            ctx.recurse(d["data"], label=os.path.basename(art),
                                        edge=f"{carrier}:{label}:b64", source_offset=offset)
                        return
    except Exception:
        pass


def analyze_flac(ctx, data: bytes):
    with ctx.check("AUD-FLAC-STRUCT", "flac") as ck:
        n = len(data)
        off = 4
        blocks = []
        streaminfo = {}
        while off + 4 <= n and len(blocks) < 256:
            hdr = data[off]
            last = bool(hdr & 0x80)
            btype = hdr & 0x7F
            ln = int.from_bytes(data[off + 1:off + 4], "big")
            body_off = off + 4
            if body_off + ln > n:
                ck.details = {"blocks": blocks, "truncated_at": off}
                ctx.finding("AUD-FLAC-001", "LOW", "FLAC metadata block extends beyond end of file",
                            confidence="MEDIUM", category="structure", carrier="flac",
                            evidence={"offsets": [off]})
                blocks.append({"type": btype, "offset": off, "length": ln, "last": last})
                break
            blocks.append({"type": btype, "offset": off, "length": ln, "last": last})
            body = bytes(data[body_off:body_off + ln])
            if btype == 0 and ln >= 34:
                # STREAMINFO bit-packed
                try:
                    bits = int.from_bytes(body[:18], "big")
                    sr = (bits >> (64 - 20)) & 0xFFFFF
                    ch = ((bits >> (64 - 23)) & 0x7) + 1
                    bps = ((bits >> (64 - 28)) & 0x1F) + 1
                    total = bits & ((1 << 36) - 1)
                    streaminfo = {"sample_rate": sr, "channels": ch, "bits_per_sample": bps,
                                  "total_samples": total,
                                  "duration_s": round(total / sr, 3) if sr else None}
                except Exception:
                    pass
            elif btype == 4:  # VORBIS_COMMENT
                try:
                    _vendor_len = struct.unpack_from("<I", body, 0)[0]
                    p = 4 + _vendor_len
                    count = struct.unpack_from("<I", body, p)[0]
                    p += 4
                    for _ in range(min(count, 256)):
                        ln2 = struct.unpack_from("<I", body, p)[0]
                        p += 4
                        s = body[p:p + ln2].decode("utf-8", "replace")
                        p += ln2
                        ctx.scan_user_markers(s, origin="flac:vorbis-comment")
                        _scan_audio_blob(ctx, s.encode(), f"flac-vc-{p}", off, "flac", "AUD-FLAC-002")
                except Exception:
                    pass
            elif btype == 2:  # APPLICATION
                ctx.finding("AUD-FLAC-002", "LOW",
                            f"FLAC APPLICATION block present ({ln} bytes, id {body[:4]!r})",
                            confidence="LOW", category="structure", carrier="flac",
                            evidence={"offsets": [off], "size": ln, "app_id": body[:4].hex()})
                _scan_audio_blob(ctx, body, f"flac-app-{off}", off, "flac", "AUD-FLAC-002")
            elif btype == 1 and ln > 100_000:  # PADDING
                ctx.finding("AUD-FLAC-002", "LOW", f"Large FLAC PADDING block ({ln} bytes) — possible covert storage",
                            confidence="LOW", category="structure", carrier="flac",
                            evidence={"offsets": [off], "size": ln})
                nonzero = body.count(0) / max(len(body), 1) < 0.99
                if nonzero:
                    ctx.finding("AUD-FLAC-002", "MEDIUM",
                                f"FLAC PADDING block contains non-zero bytes ({ln} bytes, entropy {utils.shannon_entropy(body[: 1 << 20]):.2f})",
                                confidence="MEDIUM", category="structure", carrier="flac",
                                evidence={"offsets": [off], "size": ln})
                    art = ctx.save_artifact(f"flac_padding_{off}.bin", body, "metadata-payload",
                                            "Non-zero FLAC padding block", source_offset=off)
                    if art:
                        ctx.recurse(body, label=os.path.basename(art), edge="flac:padding",
                                    source_offset=off)
            off = body_off + ln
            if last:
                break
        ck.details = {"blocks": blocks, "streaminfo": streaminfo}
        if blocks and blocks[0]["type"] != 0:
            ctx.finding("AUD-FLAC-001", "LOW", "FLAC does not start with STREAMINFO",
                        confidence="MEDIUM", category="structure", carrier="flac",
                        evidence={"offsets": [4]})
    _decode_and_common(ctx, data, "flac")


def analyze_mp3(ctx, data: bytes):
    with ctx.check("AUD-MP3-STRUCT", "mp3") as ck:
        n = len(data)
        off = 0
        id3 = None
        if data[:3] == b"ID3" and n >= 10:
            size = ((data[6] & 0x7F) << 21) | ((data[7] & 0x7F) << 14) | ((data[8] & 0x7F) << 7) | (data[9] & 0x7F)
            id3 = {"offset": 0, "size": size, "version": (data[3], data[4])}
            # scan frames
            p = 10
            frames = []
            while p + 10 <= min(10 + size, n) and len(frames) < 128:
                fid = data[p:p + 4]
                if not re.fullmatch(rb"[A-Z0-9]{4}", fid):
                    break
                fsz = int.from_bytes(data[p + 4:p + 8], "big")
                if fsz < 0 or p + 10 + fsz > n:
                    break
                if fid[0:1] == b"T" and fsz > 1:
                    enc = data[p + 10]
                    raw = data[p + 11:p + 10 + fsz]
                    try:
                        txt = raw.decode("utf-16" if enc in (1, 2) else "latin-1", "replace").strip("\x00")
                    except Exception:
                        txt = ""
                    frames.append({"id": fid.decode(), "text": txt[:200]})
                    ctx.scan_user_markers(txt, origin=f"mp3:ID3:{fid.decode()}")
                    _scan_audio_blob(ctx, raw, f"mp3-id3-{fid.decode()}-{p}", p, "mp3", "AUD-MP3-002")
                p += 10 + fsz
            id3["frames"] = frames[:16]
            off = 10 + size
        # frame header census
        frames = 0
        first = None
        last_end = off
        p = off
        scan_limit = min(n, off + (8 << 20))
        while p + 4 <= scan_limit and frames < 200000:
            if data[p] == 0xFF and (data[p + 1] & 0xE0) == 0xE0:
                b1, b2, b3 = data[p + 1], data[p + 2], data[p + 3]
                ver = (b1 >> 3) & 3
                layer = (b1 >> 1) & 3
                br_i = (b2 >> 4) & 0xF
                sr_i = (b2 >> 2) & 3
                if ver != 1 and layer != 0 and br_i not in (0, 15) and sr_i != 3:
                    bitrate_tables = {
                        (3, 3): [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
                        (3, 2): [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
                        (3, 1): [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
                        (2, 3): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
                        (2, 2): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
                        (2, 1): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
                        (0, 3): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
                        (0, 2): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
                        (0, 1): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
                    }
                    srs = {3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000]}
                    bitrate = bitrate_tables[(ver, layer)][br_i] * 1000
                    sr = srs.get(ver, srs[3])[sr_i]
                    pad = (b2 >> 1) & 1
                    if layer == 3:
                        flen = (12 * bitrate // sr + pad) * 4
                    elif layer == 2:
                        flen = 144 * bitrate // sr + pad
                    else:
                        flen = (144 if ver == 3 else 72) * bitrate // sr + pad
                    if 4 <= flen <= n - p:
                        if first is None:
                            first = {"offset": p, "bitrate": bitrate, "sample_rate": sr}
                        frames += 1
                        last_end = p + flen
                        p += flen
                        continue
            p += 1
        # trailing after last frame
        if frames and last_end < n - 16:
            trail = data[last_end:last_end + (1 << 20)]
            if any(trail) and data[last_end:last_end + 3] != b"TAG":
                ctx.finding("AUD-MP3-003", "LOW",
                            f"{n - last_end} byte(s) after last MPEG audio frame",
                            confidence="MEDIUM", category="structure", carrier="mp3",
                            evidence={"offsets": [last_end, n], "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact(f"mp3_trailing_{last_end}.bin", trail, "trailing-data",
                                        "Data after last MP3 frame", source_offset=last_end)
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="trailing:mp3",
                                source_offset=last_end)
        has_id3v1 = data[-128:-125] == b"TAG" if n > 128 else False
        ck.details = {"id3v2": id3, "id3v1": has_id3v1, "mpeg_frames": frames,
                      "first_frame": first, "last_frame_end": last_end}
        if frames == 0:
            ctx.finding("AUD-MP3-001", "LOW", "No valid MPEG audio frames found after tag scan",
                        confidence="MEDIUM", category="structure", carrier="mp3",
                        evidence={"offsets": [off]})
    _decode_and_common(ctx, data, "mp3")


def analyze_ogg(ctx, data: bytes):
    with ctx.check("AUD-OGG-STRUCT", "ogg") as ck:
        n = len(data)
        off = 0
        pages = 0
        serials = set()
        comments = []
        last_end = 0
        while off + 27 <= n and pages < 100000:
            if data[off:off + 4] != b"OggS":
                break
            nsegs = data[off + 26]
            seg_table = data[off + 27:off + 27 + nsegs]
            if len(seg_table) < nsegs:
                break
            body_len = sum(seg_table)
            end = off + 27 + nsegs + body_len
            if end > n:
                break
            serials.add(struct.unpack_from("<I", data, off + 14)[0])
            body = bytes(data[off + 27 + nsegs:end])
            # first pages carry identification/comment headers
            if pages < 3 and (b"vorbis" in body[:16] or b"OpusHead" in body[:16] or b"OpusTags" in body[:16]):
                for off_s, s, enc in utils.extract_strings(body, min_len=4, max_strings=100):
                    ctx.scan_user_markers(s, origin="ogg:comment")
                    if len(s) >= 24:
                        comments.append(s[:160])
                        _scan_audio_blob(ctx, s.encode(), f"ogg-comment-{pages}-{off_s}",
                                         off, "ogg", "AUD-OGG-002")
            pages += 1
            last_end = end
            off = end
        ck.details = {"pages": pages, "serials": len(serials), "last_page_end": last_end,
                      "comments": comments[:8]}
        if pages == 0:
            ctx.finding("AUD-OGG-001", "LOW", "No valid Ogg pages parsed", confidence="MEDIUM",
                        category="structure", carrier="ogg", evidence={"offsets": [0]})
        if pages and last_end < n - 1:
            trail = data[last_end:last_end + (1 << 20)]
            if any(trail):
                ctx.finding("AUD-OGG-003", "LOW", f"{n - last_end} byte(s) after last Ogg page",
                            confidence="MEDIUM", category="structure", carrier="ogg",
                            evidence={"offsets": [last_end, n], "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact(f"ogg_trailing_{last_end}.bin", trail, "trailing-data",
                                        "Data after last Ogg page", source_offset=last_end)
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="trailing:ogg",
                                source_offset=last_end)
    _decode_and_common(ctx, data, "ogg")


def analyze_aiff(ctx, data: bytes):
    with ctx.check("AUD-AIFF-STRUCT", "aiff") as ck:
        n = len(data)
        if n < 12 or data[:4] not in (b"FORM",) or data[8:12] not in (b"AIFF", b"AIFC"):
            ck.unavailable("not an AIFF/AIFC stream")
            return
        size = struct.unpack_from(">I", data, 4)[0]
        off = 12
        chunks = []
        fmt = {}
        ssnd = None
        while off + 8 <= n:
            cid = bytes(data[off:off + 4])
            ln = struct.unpack_from(">I", data, off + 4)[0]
            body_off = off + 8
            end = body_off + ln + (ln & 1)
            chunks.append({"id": cid.decode("latin-1", "replace"), "offset": off, "size": ln})
            if cid == b"COMM":
                if ln < 18 or body_off + 18 > n:
                    ck.unavailable("AIFF COMM chunk truncated")
                else:
                    try:
                        ch = struct.unpack_from(">h", data, body_off)[0]
                        frames = struct.unpack_from(">I", data, body_off + 2)[0]
                        bits = struct.unpack_from(">h", data, body_off + 6)[0]
                        sr80 = data[body_off + 8:body_off + 18]
                        exp = struct.unpack_from(">H", sr80, 0)[0] & 0x7FFF
                        mant = struct.unpack_from(">Q", sr80, 2)[0]
                        sr = int(mant * (2.0 ** (exp - 16383 - 63))) if mant else 0
                        fmt = {"channels": ch, "frames": frames, "bits": bits, "sample_rate": sr}
                    except Exception:
                        ck.unavailable("AIFF COMM chunk malformed")
            elif cid == b"SSND" and ln >= 8:
                ssnd = bytes(data[body_off + 8:min(n, body_off + ln)])
            elif cid in (b"NAME", b"AUTH", b"ANNO", b"COMT"):
                _scan_audio_blob(ctx, bytes(data[body_off:min(n, body_off + ln)]),
                                 f"aiff-{cid.decode().lower()}-{off}", off, "aiff", "AUD-AIFF-002")
            off = end
        ck.details = {"chunks": chunks[:32], "fmt": fmt, "declared_end": 8 + size}
        if 8 + size < n:
            trail = data[8 + size:]
            if any(trail):
                ctx.finding("AUD-AIFF-002", "LOW", f"{len(trail)} byte(s) after declared AIFF size",
                            confidence="MEDIUM", category="structure", carrier="aiff",
                            evidence={"offsets": [8 + size, n]})
                art = ctx.save_artifact(f"aiff_trailing_{8 + size}.bin", trail, "trailing-data",
                                        "Data after AIFF FORM size", source_offset=8 + size)
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="overlay:aiff",
                                source_offset=8 + size)
        if fmt.get("bits") in (8, 16, 24, 32) and ssnd and fmt.get("channels"):
            mono, stereo, low_ch, rails = _decode_pcm_bytes(
                ssnd, fmt["bits"], 1, fmt["channels"],
                endian=">", signed8=(fmt["bits"] == 8))
            if mono is not None:
                analyze_decoded_samples(ctx, mono, int(fmt.get("sample_rate") or 44100),
                                        stereo=stereo, low_ch=low_ch, rails=rails,
                                        native_count=len(mono))
                return
    _decode_and_common(ctx, data, "aiff")


def analyze_au(ctx, data: bytes):
    with ctx.check("AUD-AIFF-STRUCT", "au") as ck:
        if len(data) < 24 or data[:4] != b".snd":
            ck.unavailable("not an AU stream")
            return
        off = struct.unpack_from(">I", data, 4)[0]
        size = struct.unpack_from(">I", data, 8)[0]
        enc = struct.unpack_from(">I", data, 12)[0]
        sr = struct.unpack_from(">I", data, 16)[0]
        ch = struct.unpack_from(">I", data, 20)[0]
        ck.details = {"data_offset": off, "declared_size": size, "encoding": enc,
                      "sample_rate": sr, "channels": ch}
        if off < 24 or off > len(data):
            ck.unavailable("AU data offset out of range")
            return
        if size != 0xFFFFFFFF and off + size < len(data):
            trail = data[off + size:]
            if any(trail):
                ctx.finding("AUD-AIFF-003", "LOW", f"{len(trail)} byte(s) after declared AU data size",
                            confidence="MEDIUM", category="structure", carrier="au",
                            evidence={"offsets": [off + size, len(data)]})
                art = ctx.save_artifact(f"au_trailing_{off + size}.bin", trail, "trailing-data",
                                        "Data after AU data size", source_offset=off + size)
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="overlay:au",
                                source_offset=off + size)
        pcm_end = off + size if size != 0xFFFFFFFF else len(data)
        pcm = bytes(data[off:min(len(data), pcm_end)])
        # AU encoding: 2=PCM8(signed), 3=PCM16BE, 4=PCM24BE, 5=PCM32BE,
        # 6=float32BE, 7=float64BE.
        au_map = {2: (1, 8, True), 3: (1, 16, False), 4: (1, 24, False),
                  5: (1, 32, False), 6: (3, 32, False), 7: (3, 64, False)}
        tag, bits, signed8 = au_map.get(enc, (None, None, False))
        mu_law = enc == 1
        if mu_law:
            # decode G.711 mu-law to 16-bit linear
            raw = np.frombuffer(pcm, dtype=np.uint8)
            u = ~raw
            sign = (u & 0x80) != 0
            exp = (u >> 4) & 0x7
            mant = u & 0xF
            mag = ((mant << 3) + 0x84) << exp
            val = np.where(sign, -mag, mag).astype(np.int32) - 0x84
            pcm = val.astype("<i2").tobytes()
            tag, bits = 1, 16
        if tag and bits and ch:
            mono, stereo, low_ch, rails = _decode_pcm_bytes(
                pcm, bits, tag, ch, endian=">" if enc in au_map else "<", signed8=signed8)
            if mono is not None:
                analyze_decoded_samples(ctx, mono, sr, stereo=stereo, low_ch=low_ch, rails=rails,
                                        native_count=len(mono))
                return
    _decode_and_common(ctx, data, "au")


# ---------------------------------------------------------------------------
# Decode-and-common fallback for compressed formats
# ---------------------------------------------------------------------------

def _decode_and_common(ctx, data: bytes, carrier: str):
    """Decode via ffmpeg (bounded) and run the common battery.

    When ffmpeg is unavailable, coverage records the gap explicitly.
    """
    ffmpeg = ctx.tool("ffmpeg")
    if not ffmpeg:
        ctx.skip_check("AUD-GENERATIVE", "audio", "ffmpeg not installed — cannot decode compressed audio")
        ctx.record_ai_coverage("audio", "unavailable", partial=True,
                               reason="compressed audio decode unavailable (ffmpeg missing); generative battery did not run")
        return
    out_wav = os.path.join(ctx.workdir, f"decoded_{carrier}.wav")
    workfile = getattr(ctx.analyzer, "workfile_path", None)
    if not workfile:
        ctx.skip_check("AUD-GENERATIVE", "audio", "no workfile for ffmpeg decode")
        return
    res = ctx.run_tool([ffmpeg] + (["-hwaccel", "auto"] if ctx.options.gpu else []) + ["-v", "error", "-y", "-i", workfile, "-t", "300",
                        "-ac", "2", "-ar", "44100", "-c:a", "pcm_s16le", out_wav], timeout=120)
    if not res.ok or not os.path.isfile(out_wav):
        ctx.skip_check("AUD-GENERATIVE", "audio", f"ffmpeg decode failed: {res.error or res.stderr[:120]}")
        ctx.record_ai_coverage("audio", "unavailable", partial=True,
                               reason="audio decode failed; generative battery did not run")
        return
    try:
        with open(out_wav, "rb") as fh:
            raw = fh.read()
        w = _parse_wav(raw)
        if not w or not w.get("fmt") or not w["pcm"]:
            raise ValueError("decoded WAV unreadable")
        fmt = w["fmt"]
        mono, stereo, low_ch, rails = _decode_pcm_bytes(
            w["pcm"], int(fmt.get("bits") or 16), int(fmt.get("format_tag") or 1),
            int(fmt.get("channels") or 1))
        if mono is None:
            raise ValueError("decoded PCM unsupported")
        analyze_decoded_samples(ctx, mono, int(fmt.get("sample_rate") or 44100), stereo=stereo,
                                low_ch=None, rails=rails, native_count=len(mono), container=True)
    except Exception as exc:  # noqa: BLE001
        ctx.skip_check("AUD-GENERATIVE", "audio", f"decoded audio analysis failed: {exc}")


def analyze_decoded_wav(ctx, wav_path: str, container: bool = True):
    """Public helper used by the MP4 module: analyse an extracted PCM WAV."""
    try:
        with open(wav_path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        ctx.unavailable_check("AUD-GENERATIVE", "audio", f"decoded WAV unreadable: {exc}")
        return
    w = _parse_wav(raw)
    if not w or not w.get("fmt") or not w["pcm"]:
        ctx.unavailable_check("AUD-GENERATIVE", "audio", "decoded WAV has no PCM data")
        ctx.record_ai_coverage("audio", "unavailable", partial=True,
                               reason="decoded container audio unreadable")
        return
    fmt = w["fmt"]
    mono, stereo, low_ch, rails = _decode_pcm_bytes(
        w["pcm"], int(fmt.get("bits") or 16), int(fmt.get("format_tag") or 1),
        int(fmt.get("channels") or 1))
    if mono is None:
        ctx.unavailable_check("AUD-GENERATIVE", "audio", "decoded WAV PCM format unsupported")
        ctx.record_ai_coverage("audio", "unavailable", partial=True,
                               reason="decoded container audio format unsupported")
        return
    analyze_decoded_samples(ctx, mono, int(fmt.get("sample_rate") or 44100), stereo=stereo,
                            low_ch=None, rails=rails, native_count=len(mono), container=container)


def _audio_steghide_adapter(ctx):
    """AUD-STEGHIDE — steghide/stegseek adapter for WAV (the tool's primary
    carrier).  Mirrors the images adapter: stegseek --seed first (the
    CVE-2021-27211 seed path), steghide info as fallback.  Registered but
    never emitted before 2026-12-22 — WAV coverage was silently missing
    while the tools happened to be absent; both are now installed and the
    coverage record is mandatory honesty (P-AI-2)."""
    with ctx.check("AUD-STEGHIDE", "audio") as ck:
        workfile = getattr(ctx.analyzer, "workfile_path", None)
        stegseek = ctx.tool("stegseek")
        steghide = ctx.tool("steghide")
        if not stegseek and not steghide:
            ck.skip("steghide/stegseek not installed — statistical silence is NOT "
                    "evidence of cleanliness vs steghide (CVE-2021-27211 seed path "
                    "unavailable)")
            return
        if not workfile:
            ck.skip("no workfile for steghide adapter")
            return
        if stegseek:
            out_payload = os.path.join(ctx.workdir, "stegseek_out")
            res = ctx.run_tool([stegseek, "--seed", workfile, out_payload], timeout=90)
            text = res.text() + (res.stderr or "")
            found = (res.ok and ("found" in text.lower() or "seed" in text.lower())
                     and "not" not in text.lower()[:80])
            ck.details = {"tool": "stegseek --seed", "returncode": res.returncode,
                          "stdout": text[:400]}
            if found:
                ctx.finding("AUD-STEGHIDE-001", "HIGH",
                            "stegseek --seed found embedded steghide content without "
                            "a password",
                            confidence="HIGH", category="known-tool", carrier="audio",
                            evidence={"tool_output": text[:300]},
                            registry_candidates=[{"field": "tag",
                                                  "value": "STEGHIDE_SEED_MATCH"}],
                            method_attribution={"scheme": "steghide (CVE-2021-27211 "
                                                          "seed weakness)",
                                                "confidence": "HIGH"})
                if os.path.isfile(out_payload):
                    try:
                        with open(out_payload, "rb") as fh:
                            blob = fh.read(min(os.path.getsize(out_payload),
                                               ctx.options.max_carved_bytes))
                        art = ctx.save_artifact("stegseek_payload.bin", blob,
                                                "stegseek-payload",
                                                "Payload recovered by stegseek --seed")
                        if art:
                            ctx.recurse(blob, label="stegseek-payload",
                                        edge="steghide:seed",
                                        declared_name="stegseek_payload.bin")
                    except OSError:
                        pass
        else:
            res = ctx.run_tool([steghide, "info", workfile, "-p", ""], timeout=60)
            text = res.text() + (res.stderr or "")
            ck.details = {"tool": "steghide info", "returncode": res.returncode,
                          "stdout": text[:400]}
            if res.ok and "embedded" in text.lower() \
                    and "no" not in text.lower()[:100]:
                ctx.finding("AUD-STEGHIDE-001", "MEDIUM",
                            "steghide reports embedded data in the carrier",
                            confidence="MEDIUM", category="known-tool",
                            carrier="audio",
                            evidence={"tool_output": text[:300]},
                            method_attribution={"scheme": "steghide",
                                                "confidence": "MEDIUM"})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]
    if "wav" in ident_ids:
        parsed = analyze_wav(ctx, data)
        if parsed:
            with ctx.check("AUD-FFPROBE", "wav") as ck:
                _ffprobe_audio(ctx, ck)
            _analyze_pcm_payload(ctx, parsed, "wav")
            _analyze_wav_lsb_plane(ctx, parsed)
            _audio_steghide_adapter(ctx)
        else:
            if "audio" not in ctx._ai_recorded:
                ctx.record_ai_coverage("audio", "negative" if False else "unavailable",
                                       partial=True, reason="WAV PCM could not be decoded")
    if "flac" in ident_ids:
        analyze_flac(ctx, data)
    if "mp3" in ident_ids:
        analyze_mp3(ctx, data)
    if "ogg" in ident_ids:
        analyze_ogg(ctx, data)
    if "aiff" in ident_ids:
        analyze_aiff(ctx, data)
    if "au" in ident_ids:
        analyze_au(ctx, data)


def _cover_audio_diff_if_pcm(ctx, parsed):
    """Cover diff for native PCM WAV (already decoded in _analyze_pcm_payload for stereo)."""
    if not ctx.options.cover:
        return
    # _analyze_pcm_payload doesn't call cover diff itself; decode here for the diff.
    try:
        fmt = parsed["fmt"]
        mono, stereo, low_ch, rails = _decode_pcm_bytes(
            parsed["pcm"], int(fmt.get("bits") or 0), int(fmt.get("format_tag") or 1),
            int(fmt.get("channels") or 0))
        if mono is not None:
            _cover_audio_diff(ctx, mono, int(fmt.get("sample_rate") or 44100), rails, len(mono))
    except Exception:
        pass


def _ffprobe_audio(ctx, ck):
    ffprobe = ctx.tool("ffprobe")
    workfile = getattr(ctx.analyzer, "workfile_path", None)
    if not ffprobe or not workfile:
        ck.skip("ffprobe not installed" if not ffprobe else "no workfile")
        return
    res = ctx.run_tool([ffprobe, "-v", "error", "-show_format", "-show_streams", "-of", "json",
                        workfile], timeout=30)
    if not res.ok:
        ck.skip(f"ffprobe failed: {res.error or res.stderr[:100]}")
        return
    try:
        import json
        probe = json.loads(res.text())
        tags = {}
        for k, v in (probe.get("format", {}).get("tags") or {}).items():
            tags[str(k)] = str(v)[:300]
        for st in probe.get("streams", []):
            for k, v in (st.get("tags") or {}).items():
                tags[f"stream{st.get('index')}.{k}"] = str(v)[:300]
        ck.details = {"tags": tags}
        for k, v in tags.items():
            ctx.scan_user_markers(v, origin=f"audio:tag:{k}")
            _scan_audio_blob(ctx, v.encode(), f"ffprobe-tag-{k}", 0, "audio", "AUD-FFPROBE")
    except Exception as exc:  # noqa: BLE001
        ck.skip(f"ffprobe JSON parse failed: {exc}")
