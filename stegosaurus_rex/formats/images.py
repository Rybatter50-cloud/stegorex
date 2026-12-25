"""Image module: PNG/JPEG/GIF/BMP/TIFF/WebP (+HEIF/AVIF via container) checks,
LSB statistics (chi-square/RS/SPA/primary sets/fusion), LSB decode attempts,
alpha/chroma statistics, JPEG provenance, QIM lattice, gated RS syndrome
probing, corrupt-structure repair, cover comparison, mandatory AI probe.
"""
from __future__ import annotations

import base64
import hashlib
import io
import os
import re
import struct
import zlib
from typing import Optional

import numpy as np

from .. import utils
from . import ai_probe, bitplane, stats

try:
    from PIL import Image, ImageSequence
    _PIL = True
except Exception:  # pragma: no cover
    Image = None
    ImageSequence = None
    _PIL = False

_STD_LUMA = np.array([
    [16, 11, 10, 16, 24, 40, 51, 61],
    [12, 12, 14, 19, 26, 58, 60, 55],
    [14, 13, 16, 24, 40, 57, 69, 56],
    [14, 17, 22, 29, 51, 87, 80, 62],
    [18, 22, 37, 56, 68, 109, 103, 77],
    [24, 35, 55, 64, 81, 104, 113, 92],
    [49, 64, 78, 87, 103, 121, 120, 101],
    [72, 92, 95, 98, 112, 100, 103, 99]], dtype=np.float64)
_STD_CHROMA = np.array([
    [17, 18, 24, 47, 99, 99, 99, 99],
    [18, 21, 26, 66, 99, 99, 99, 99],
    [24, 26, 56, 99, 99, 99, 99, 99],
    [47, 66, 99, 99, 99, 99, 99, 99],
    [99, 99, 99, 99, 99, 99, 99, 99],
    [99, 99, 99, 99, 99, 99, 99, 99],
    [99, 99, 99, 99, 99, 99, 99, 99],
    [99, 99, 99, 99, 99, 99, 99, 99]], dtype=np.float64)
_ZIGZAG = [(0, 0), (0, 1), (1, 0), (2, 0), (1, 1), (0, 2), (0, 3), (1, 2),
           (2, 1), (3, 0), (4, 0), (3, 1), (2, 2), (1, 3), (0, 4), (0, 5),
           (1, 4), (2, 3), (3, 2), (4, 1), (5, 0), (6, 0), (5, 1), (4, 2),
           (3, 3), (2, 4), (1, 5), (0, 6), (0, 7), (1, 6), (2, 5), (3, 4),
           (4, 3), (5, 2), (6, 1), (7, 0), (7, 1), (6, 2), (5, 3), (4, 4),
           (3, 5), (2, 6), (1, 7), (2, 7), (3, 6), (4, 5), (5, 4), (6, 3),
           (7, 2), (7, 3), (6, 4), (5, 5), (4, 6), (3, 7), (4, 7), (5, 6),
           (6, 5), (7, 4), (7, 5), (6, 6), (5, 7), (6, 7), (7, 6), (7, 7)]
_STD_LUMA_ZZ = np.array([_STD_LUMA[r, c] for r, c in _ZIGZAG])
_STD_CHROMA_ZZ = np.array([_STD_CHROMA[r, c] for r, c in _ZIGZAG])

_PNG_STANDARD_CHUNKS = {
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt", b"tIME", b"pHYs",
    b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"bKGD", b"tRNS", b"eXIf", b"sBIT", b"hIST",
    b"sPLT", b"pCAL", b"cICP", b"mDCV", b"mDCv", b"cLLI", b"fRAc", b"oFFs", b"sTER",
    b"dSIG", b"gIFg", b"gIFx", b"gIFt", b"acTL", b"fcTL", b"fdAT",
}
_JDVRIF_TAGS = (b"KDF5", b"RQSLAYH1", b"RQSLAYP1", b"JXSTEG")


# ---------------------------------------------------------------------------
# Decoding helpers
# ---------------------------------------------------------------------------

def _pil_decode(data: bytes, max_pixels: int = 60_000_000):
    if not _PIL:
        return None
    try:
        old = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = max_pixels
        try:
            img = Image.open(io.BytesIO(data))
            img.load()
        finally:
            Image.MAX_IMAGE_PIXELS = old
        return img
    except Exception:
        return None


def _to_arrays(img) -> tuple:
    """Return (rgb uint8 HxWx3 or None, rgba uint8 HxWx4 or None)."""
    try:
        if img.mode in ("RGBA", "LA", "P"):
            rgba = np.array(img.convert("RGBA"), dtype=np.uint8)
            rgb = rgba[:, :, :3].copy()
            return rgb, rgba
        rgb = np.array(img.convert("RGB"), dtype=np.uint8)
        return rgb, None
    except Exception:
        return None, None


def _gray(rgb: np.ndarray) -> np.ndarray:
    return (0.299 * rgb[:, :, 0] + 0.587 * rgb[:, :, 1] + 0.114 * rgb[:, :, 2])


def _ycbcr(rgb: np.ndarray) -> dict:
    r = rgb[:, :, 0].astype(np.float64)
    g = rgb[:, :, 1].astype(np.float64)
    b = rgb[:, :, 2].astype(np.float64)
    y = 0.299 * r + 0.587 * g + 0.114 * b
    cb = 128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b
    cr = 128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b
    return {"Y": np.clip(np.round(y), 0, 255).astype(np.uint8),
            "Cb": np.clip(np.round(cb), 0, 255).astype(np.uint8),
            "Cr": np.clip(np.round(cr), 0, 255).astype(np.uint8)}


# ---------------------------------------------------------------------------
# LSB statistics + decode + chroma + alpha + QIM + RS probing + cover diff
# ---------------------------------------------------------------------------

def _emit_stat_coverage(ctx, res: dict, prefix: str = ""):
    """Emit per-detector coverage entries for STAT-* checks."""
    best = res.get("best") or {}
    ch = res.get("best_channel")
    if not best:
        for cid in ("STAT-CHISQUARE", "STAT-RS", "STAT-SPA", "STAT-PRIMARY-SETS", "STAT-FUSION", "STAT-POV"):
            ctx.add_coverage(cid, "image/audio", "skipped", reason="no analysable channel")
        return
    chi = best.get("chi_square", {})
    rs = best.get("rs", {})
    spa = best.get("spa", {})
    ps = best.get("primary_sets", {})
    pov = best.get("pair_of_values", {})
    ctx.add_coverage("STAT-CHISQUARE", "image/audio", "ran", details={"channel": ch, **chi})
    ctx.add_coverage("STAT-RS", "image/audio", "ran", details={"channel": ch, **{k: v for k, v in rs.items() if k != "available"}})
    ctx.add_coverage("STAT-SPA", "image/audio", "ran", details={"channel": ch, **{k: v for k, v in spa.items() if k != "available"}})
    ctx.add_coverage("STAT-PRIMARY-SETS", "image/audio", "ran", details={"channel": ch, **{k: v for k, v in ps.items() if k != "available"}})
    ctx.add_coverage("STAT-POV", "image/audio", "ran", details={"channel": ch, **pov})
    ctx.add_coverage("STAT-FUSION", "image/audio", "ran", details={
        "fusion_score": res.get("fusion_score"), "threshold": res.get("threshold"),
        "positive": res.get("positive"), "best_channel": ch,
        "estimated_rate": res.get("estimated_rate"),
    })


def strong_lsb_magic(blob: bytes) -> Optional[str]:
    """Require validated content identification (not just a 3-byte prefix)."""
    try:
        from .. import identify as _I
        for ident in _I.identify(blob[: min(len(blob), 4096)], filename=None):
            if ident.format_id in ("png", "jpeg", "gif", "zip", "pdf", "gzip", "bzip2", "xz",
                                   "7z", "rar", "elf", "wav", "flac", "ogg", "pcap", "pcapng",
                                   "regf", "gguf", "npcap", "sqlite", "safetensors", "npy"):
                if ident.format_id == "zip" and b"PK\x05\x06" not in blob[: min(len(blob), 1 << 20)]:
                    continue
                return ident.format_id
    except Exception:
        pass
    return None


def _lsb_decode_attempts(ctx, rgb: np.ndarray):
    """Search channel order x bit position x pixel order for a payload (bounded)."""
    h, w, _ = rgb.shape
    cap_bytes = (h * w * 3) // 8
    max_bytes = min(cap_bytes, 256 * 1024)
    if cap_bytes < 24:
        return
    orders = [("RGB", [0, 1, 2]), ("BGR", [2, 1, 0]), ("GRB", [1, 0, 2])]
    found = False
    for bit in (0, 1):
        for name, order in orders:
            if found:
                break
            flat = rgb[:, :, order].reshape(-1, 3)
            bits = (flat & (1 << bit)).astype(np.uint8).ravel()
            nbytes = min(max_bytes, bits.size // 8)
            packed = np.packbits(bits[: nbytes * 8]).tobytes()
            # STEG sentinel packet (steganografi-araci): 4-byte length + 'STEG' magic
            for off in (0, 4):
                if packed[off:off + 4] == b"STEG":
                    length = int.from_bytes(packed[off - 4:off] if off == 4 else packed[0:4], "big")
                    plausible = 0 < length <= cap_bytes
                    ctx.finding("IMG-LSB-001", "HIGH",
                                f"LSB stream (channel order {name}, bit plane {bit}) matches the "
                                f"steganografi-araci 'STEG' packet sentinel (declared length {length})",
                                confidence="HIGH", category="known-tool", carrier="image",
                                evidence={"channel_order": name, "bit_plane": bit,
                                          "sentinel_offset": off, "declared_length": length,
                                          "plausible_length": plausible,
                                          "hex": utils.hexdump(packed, 32)},
                                registry_candidates=[{"field": "tag", "value": "STEG_PACKET"}],
                                method_attribution={"scheme": "steganografi-araci PNG LSB packet",
                                                    "confidence": "HIGH"})
                    art = ctx.save_artifact(f"lsb_steg_packet_{name}_{bit}.bin", packed,
                                            "lsb-packet", "Raw LSB stream with STEG sentinel")
                    found = True
                    break
            if found:
                break
            # generic: inner magic at head (or shortly after a small header)
            for off in range(0, min(64, max(0, len(packed) - 8))):
                magic = strong_lsb_magic(packed[off:off + 4096])
                if magic:
                    ctx.finding("IMG-LSB-002", "HIGH",
                                f"LSB stream (channel order {name}, bit plane {bit}) contains a {magic} file signature at byte offset {off}",
                                confidence="MEDIUM", category="decoded", carrier="image",
                                evidence={"channel_order": name, "bit_plane": bit,
                                          "payload_offset": off, "magic": magic,
                                          "hex": utils.hexdump(packed[off:off + 32], 32)})
                    art = ctx.save_artifact(f"lsb_stream_{name}_{bit}.bin", packed[off:],
                                            "lsb-stream", f"LSB-extracted bytes with {magic} magic",
                                            source_offset=off)
                    if art:
                        ctx.recurse(packed[off:], label=os.path.basename(art),
                                    edge=f"lsb:{name}:bit{bit}", source_offset=off)
                    found = True
                    break
            if found:
                break
            # printable text at head (only bit plane 0, RGB order to limit false hits)
            if bit == 0 and name == "RGB" and len(packed) >= 16:
                pfx = utils.printable_prefix(packed[:64])
                txt = pfx if len(pfx) >= 12 else None
                if txt:
                    decoy = ctx.analyzer.registry.decoy_match(txt)
                    if not decoy:
                        ctx.finding("IMG-LSB-003", "MEDIUM",
                                    f"LSB stream (RGB, bit 0) begins with printable text: {txt[:60]!r}",
                                    confidence="MEDIUM", category="decoded", carrier="image",
                                    evidence={"channel_order": "RGB", "bit_plane": 0,
                                              "text_preview": txt[:200],
                                              "hex": utils.hexdump(packed, 32)})
                        ctx.scan_user_markers(txt, origin="image:lsb-stream")
                        art = ctx.save_artifact("lsb_stream_text.bin", packed[:4096],
                                                "lsb-stream", "LSB-extracted text-like bytes")
                    if decoy:
                        ctx.scan_user_markers(txt, origin="image:lsb-stream")


def _cover_diff_image(ctx, rgb: np.ndarray):
    cover_path = ctx.options.cover
    with ctx.check("IMG-COVER-DIFF", "image") as ck:
        if not cover_path:
            ck.na("no --cover supplied")
            return
        if not os.path.isfile(cover_path):
            ck.skip(f"cover file not found: {cover_path}")
            return
        try:
            with open(cover_path, "rb") as fh:
                cdata = fh.read(min(os.path.getsize(cover_path), ctx.options.max_bytes))
        except OSError as exc:
            ck.skip(f"cover unreadable: {exc}")
            return
        cimg = _pil_decode(cdata, max_pixels=60_000_000)
        if cimg is None:
            ck.skip("cover image could not be decoded")
            return
        crgb, _ = _to_arrays(cimg)
        if crgb is None or crgb.shape != rgb.shape:
            ck.skip(f"cover dimensions differ ({None if crgb is None else crgb.shape} vs {rgb.shape})")
            return
        a = rgb.astype(np.float64)
        b = crgb.astype(np.float64)
        mse = float(np.mean((a - b) ** 2))
        psnr = float(10 * np.log10(255.0 ** 2 / mse)) if mse > 0 else 100.0
        la = (rgb & 1).astype(np.float64).ravel()
        lb = (crgb & 1).astype(np.float64).ravel()
        lsb_corr = float(np.corrcoef(la, lb)[0, 1]) if la.std() > 0 and lb.std() > 0 else 0.0
        changed = mse > 0
        ck.details = {"mse": round(mse, 4), "psnr_db": round(psnr, 3),
                      "lsb_plane_correlation": round(lsb_corr, 5), "pixels_changed": changed}
        if changed and psnr > 50.0 and lsb_corr > 0.99:
            ctx.finding("IMG-COVER-001", "MEDIUM",
                        f"Cover comparison: PSNR {psnr:.2f} dB with LSB-plane correlation {lsb_corr:.4f} — strong LSB-embedding evidence",
                        confidence="MEDIUM", category="stego", carrier="image",
                        evidence={"mse": round(mse, 4), "psnr_db": round(psnr, 3),
                                  "lsb_plane_correlation": round(lsb_corr, 5)},
                        method_attribution={"scheme": "LSBR/LSBM (cover-differential evidence)",
                                            "confidence": "MEDIUM"})
        elif changed:
            ctx.finding("IMG-COVER-001", "INFO",
                        f"Cover comparison: {psnr:.2f} dB PSNR, LSB correlation {lsb_corr:.4f} (pixels differ from cover)",
                        confidence="MEDIUM", category="structure", carrier="image",
                        evidence={"mse": round(mse, 4), "psnr_db": round(psnr, 3),
                                  "lsb_plane_correlation": round(lsb_corr, 5)})


def _qim_and_rs_probe(ctx, rgb: np.ndarray):
    luma = _gray(rgb)
    # QIM lattice test on mid-frequency block DCT coefficients (experimental)
    with ctx.check("IMG-QIM", "image") as ck:
        q = stats.qim_dct_blocks(luma)
        if not q.get("available"):
            ck.skip("image too small or DCT failed")
        else:
            ck.details = {k: v for k, v in q.items() if k != "coeffs"}
            if q.get("score", 0.0) >= 0.6:
                ctx.finding("IMG-QIM-001", "LOW",
                            f"QIM lattice anomaly on mid-frequency DCT coefficients (alignment {q['score']:.3f}, lattice step {q.get('lattice_step')})",
                            confidence="LOW", category="stego", carrier="image",
                            evidence={"lattice_alignment": q["score"],
                                      "lattice_step": q.get("lattice_step"),
                                      "lattice_fraction": q.get("lattice_fraction"),
                                      "mid_band_energy": q.get("mid_band_energy"),
                                      "blocks": q.get("blocks")},
                            method_attribution={"scheme": "QIM lattice on luminance DCT (experimental)",
                                                "confidence": "LOW"})
    # Gated Reed-Solomon syndrome probing: only on mid-frequency energy anomaly.
    with ctx.check("IMG-RS-SYNDROME", "image") as ck:
        coeffs = q.get("coeffs") if q.get("available") else None
        if coeffs is None or coeffs.size < 255 * 8:
            ck.skip("not enough DCT blocks for RS(255,*) probing")
        else:
            from scipy.fft import dctn
            h, w = luma.shape
            h8, w8 = (h // 8) * 8, (w // 8) * 8
            blocks = luma[:h8, :w8].astype(np.float64).reshape(h8 // 8, 8, w8 // 8, 8)
            blocks = blocks.transpose(0, 2, 1, 3).reshape(-1, 8, 8) - 128.0
            if blocks.shape[0] > 4096:
                blocks = blocks[:4096]
            dc = dctn(blocks, axes=(1, 2), norm="ortho")
            mid = [i for i in range(10, 31)]
            vals = np.stack([dc[:, _ZIGZAG[i][0], _ZIGZAG[i][1]] for i in mid], axis=1)
            # Gate on extreme mid-frequency energy outliers: compare log-energy
            # against a robust median/MAD baseline; require the outlier
            # population to be a genuinely anomalous minority.
            energy = (vals ** 2).mean(axis=1)
            le = np.log10(energy + 1e-9)
            med = float(np.median(le))
            mad = float(np.median(np.abs(le - med))) + 1e-9
            anomal = le > med + 10.0 * 1.4826 * mad
            anomaly_frac = float(anomal.mean())
            med = float(np.median(energy))
            ck.details = {"mid_band_energy_median": round(med, 4),
                          "anomalous_block_fraction": round(anomaly_frac, 4),
                          "blocks": int(blocks.shape[0])}
            if anomaly_frac < 0.03 or blocks.shape[0] < 255:
                ck.details["note"] = "probe gated: no prior mid-frequency energy anomaly"
                return
            # candidate layouts: LSBs of quantized mid-band coefficients, byte-packed
            bits = (np.round(vals).astype(np.int64) & 1).astype(np.uint8).reshape(-1)
            nbytes = min(bits.size // 8, 255 * 8)
            packed = np.packbits(bits[: nbytes * 8]).tobytes()
            layouts = [packed[i * 255:(i + 1) * 255] for i in range(min(8, len(packed) // 255))]
            probe = stats.rs_syndrome_probe(layouts, nroots=32)
            ck.details["rs_probe"] = probe
            if probe.get("valid"):
                ctx.finding("IMG-RS-001", "HIGH",
                            "RS(255,223) syndrome-valid codeword recovered from mid-frequency DCT coefficients (robust watermark)",
                            confidence="MEDIUM", category="decoded", carrier="image",
                            evidence={"layout": probe["layout"], "nroots": 32,
                                      "mid_band_energy_median": round(med, 4)},
                            method_attribution={"scheme": "robust watermark (DCT mid-frequency + Reed-Solomon, BlockM3/knockknock-M7 class)",
                                                "confidence": "MEDIUM"})
            else:
                ctx.finding("IMG-RS-002", "LOW",
                            f"Mid-frequency DCT energy anomaly ({anomaly_frac:.2%} of blocks) — RS syndrome probe negative",
                            confidence="LOW", category="stego", carrier="image",
                            evidence={"anomalous_block_fraction": round(anomaly_frac, 4),
                                      "blocks": int(blocks.shape[0])},
                            method_attribution={"scheme": "robust watermark / mid-frequency embedding (experimental)",
                                                "confidence": "LOW"})


def analyze_pixels(ctx, rgb: np.ndarray, rgba: Optional[np.ndarray], fmt: str,
                   extra_details: Optional[dict] = None):
    """Common pixel-domain analysis (runs once per decoded image)."""
    extra_details = extra_details or {}
    h, w, _ = rgb.shape
    # ---- LSB statistics --------------------------------------------------
    with ctx.check("IMG-LSB-STATS", "image") as ck:
        channels = {"R": rgb[:, :, 0], "G": rgb[:, :, 1], "B": rgb[:, :, 2]}
        res = stats.analyze_channels(channels, threshold=ctx.options.stat_threshold)
        _emit_stat_coverage(ctx, res)
        cap_bits = h * w * 3
        est_bytes = int(res.get("estimated_rate", 0.0) * cap_bits / 8)
        ck.details = {"fusion_score": res.get("fusion_score"),
                      "threshold": res.get("threshold"),
                      "positive": res.get("positive"),
                      "best_channel": res.get("best_channel"),
                      "estimated_rate": res.get("estimated_rate"),
                      "estimated_message_bytes": est_bytes,
                      "channels": {k: {"fusion_score": v["fusion_score"],
                                       "estimated_rate": v["estimated_rate"],
                                       "chi_square": v["chi_square"],
                                       "rs": {kk: vv for kk, vv in v["rs"].items() if kk != "available"},
                                       "spa": v["spa"], "primary_sets": v["primary_sets"],
                                       "pair_of_values": v["pair_of_values"]}
                                   for k, v in res.get("channels", {}).items()},
                      "detectors": res.get("detectors_used"),
                      "note": "DETECTION-ONLY statistical evidence"}
        region_map_path = None
        if res.get("positive"):
            try:
                import numpy as _np
                gh, gw = 4, 4
                hs, ws = max(1, h // gh), max(1, w // gw)
                grid = _np.zeros((gh, gw), dtype=_np.float64)
                for gy in range(gh):
                    for gx in range(gw):
                        tile = rgb[gy * hs:(gy + 1) * hs, gx * ws:(gx + 1) * ws]
                        if tile.size < 3 * 256:
                            continue
                        tr = stats.analyze_channels({"R": tile[:, :, 0], "G": tile[:, :, 1],
                                                     "B": tile[:, :, 2]},
                                                    threshold=ctx.options.stat_threshold)
                        grid[gy, gx] = tr.get("fusion_score", 0.0)
                img8 = _np.clip(grid * 255.0, 0, 255).astype(_np.uint8)
                png = utils.write_gray_png(img8, scale=16)
                region_map_path = ctx.save_artifact("spa_region_map.png", png, "region-map",
                                                    "4x4 per-region fused LSB detector score (black=0, white=1)")
            except Exception:
                region_map_path = None
        if res.get("positive"):
            ctx.finding("IMG-STAT-001", "MEDIUM",
                        f"LSB statistical anomalies consistent with LSB-class embedding "
                        f"(fusion {res['fusion_score']:.3f} ≥ threshold {ctx.options.stat_threshold}; "
                        f"best channel {res.get('best_channel')}; est. {est_bytes} bytes)",
                        confidence="LOW", category="stego", carrier="image",
                        evidence={"fusion_score": res.get("fusion_score"),
                                  "threshold": res.get("threshold"),
                                  "best_channel": res.get("best_channel"),
                                  "estimated_rate": res.get("estimated_rate"),
                                  "estimated_message_bytes": est_bytes,
                                  "chi_square_p_block_mean": (res.get("best") or {}).get("chi_square", {}).get("p_block_mean"),
                                  "spa_estimate": (res.get("best") or {}).get("spa", {}).get("score"),
                                  "primary_sets_estimate": (res.get("best") or {}).get("primary_sets", {}).get("score"),
                                  "rs_estimate": (res.get("best") or {}).get("rs", {}).get("score")},
                        method_attribution=res.get("method_attribution"),
                        details={"citations": res.get("citations"),
                                 "region_map_artifact": region_map_path,
                                 "note": "positive statistical result = evidence consistent with stego, not proof"})

    # ---- LSB decode attempts --------------------------------------------
    with ctx.check("IMG-LSB-DECODE", "image") as ck:
        _lsb_decode_attempts(ctx, rgb)
        ck.details = {"attempted": "channel orders RGB/BGR/GRB x bit planes 0,1 x row-major; bounded"}

    # ---- chroma statistics ----------------------------------------------
    with ctx.check("IMG-CHROMA", "image") as ck:
        ycc = _ycbcr(rgb)
        chroma_res = stats.analyze_channels({"Cb": ycc["Cb"], "Cr": ycc["Cr"]},
                                            threshold=ctx.options.stat_threshold)
        y_res = stats.analyze_channels({"Y": ycc["Y"]}, threshold=ctx.options.stat_threshold)
        ck.details = {"chroma_fusion": chroma_res.get("fusion_score"),
                      "chroma_best_channel": chroma_res.get("best_channel"),
                      "chroma_positive": chroma_res.get("positive"),
                      "luma_fusion": y_res.get("fusion_score"),
                      "luma_positive": y_res.get("positive")}
        if chroma_res.get("positive") and not y_res.get("positive"):
            ctx.finding("IMG-CHROMA-001", "MEDIUM",
                        f"Chroma-channel (Cb/Cr) LSB statistical anomaly without luma anomaly "
                        f"(fusion {chroma_res['fusion_score']:.3f}, channel {chroma_res.get('best_channel')})",
                        confidence="LOW", category="stego", carrier="image",
                        evidence={"chroma_fusion": chroma_res.get("fusion_score"),
                                  "best_channel": chroma_res.get("best_channel"),
                                  "luma_fusion": y_res.get("fusion_score")},
                        method_attribution={"scheme": "chroma-channel embedding / robust watermark (BlockM3-class; experimental)",
                                            "confidence": "LOW"})

    # ---- alpha / transparent pixels -------------------------------------
    with ctx.check("IMG-ALPHA", "image") as ck:
        if rgba is None:
            ck.na("image has no alpha channel")
        else:
            alpha = rgba[:, :, 3]
            transparent = alpha == 0
            frac = float(transparent.mean())
            semi = float(((alpha > 0) & (alpha < 255)).mean())
            details = {"transparent_fraction": round(frac, 4),
                       "semi_transparent_fraction": round(semi, 4)}
            if frac > 0.01 and int(transparent.sum()) >= 256:
                tr_rgb = rgba[:, :, :3][transparent]
                # hidden data in RGB under alpha=0: LSB statistics + entropy
                ch = {"R": tr_rgb[:, 0], "G": tr_rgb[:, 1], "B": tr_rgb[:, 2]}
                tres = stats.analyze_channels(ch, threshold=ctx.options.stat_threshold)
                tr_ent = utils.shannon_entropy(tr_rgb.tobytes()[: 1 << 20])
                details["transparent_pixel_lsb_fusion"] = tres.get("fusion_score")
                details["transparent_pixel_lsb_positive"] = tres.get("positive")
                details["transparent_pixel_rgb_entropy"] = round(tr_ent, 4)
                if tres.get("positive"):
                    ctx.finding("IMG-ALPHA-001", "MEDIUM",
                                f"Data hidden in transparent pixels: RGB under alpha=0 shows LSB statistical anomaly (fusion {tres['fusion_score']:.3f})",
                                confidence="LOW", category="stego", carrier="image",
                                evidence={"transparent_fraction": round(frac, 4),
                                          "fusion_score": tres.get("fusion_score"),
                                          "rgb_entropy_under_alpha0": round(tr_ent, 4)},
                                method_attribution={"scheme": "alpha/transparent-pixel stego (Aletheia-style)",
                                                    "confidence": "LOW"})
                if tr_ent > 7.5 and tres.get("fusion_score", 0) < ctx.options.stat_threshold:
                    ctx.finding("IMG-ALPHA-002", "LOW",
                                f"High-entropy RGB content ({tr_ent:.2f} bits/byte) hidden beneath fully transparent pixels",
                                confidence="LOW", category="structure", carrier="image",
                                evidence={"rgb_entropy_under_alpha0": round(tr_ent, 4),
                                          "transparent_pixels": int(transparent.sum())})
            # alpha channel itself as carrier
            if alpha.size >= 256 and alpha.std() > 0:
                ares = stats.analyze_channels({"A": alpha}, threshold=ctx.options.stat_threshold)
                details["alpha_channel_fusion"] = ares.get("fusion_score")
                details["alpha_channel_positive"] = ares.get("positive")
                if ares.get("positive"):
                    ctx.finding("IMG-ALPHA-003", "MEDIUM",
                                f"Alpha-channel LSB statistical anomaly (fusion {ares['fusion_score']:.3f})",
                                confidence="LOW", category="stego", carrier="image",
                                evidence={"fusion_score": ares.get("fusion_score")},
                                method_attribution={"scheme": "alpha-channel LSB stego",
                                                    "confidence": "LOW"})
            ck.details = details

    # ---- QIM lattice + RS syndrome probing ------------------------------
    _qim_and_rs_probe(ctx, rgb)

    # ---- cover differential ---------------------------------------------
    _cover_diff_image(ctx, rgb)

    # ---- steghide adapter (optional) ------------------------------------
    with ctx.check("IMG-STEGHIDE", "image") as ck:
        if fmt not in ("jpeg", "bmp"):
            ck.na("steghide carriers handled here are JPEG/BMP")
        else:
            _steghide_adapter(ctx, ck, fmt)

    # ---- mandatory AI probe ---------------------------------------------
    ai_probe.run_image_probe(ctx, rgb, alpha=(rgba[:, :, 3] if rgba is not None else None))


def _steghide_adapter(ctx, ck, fmt: str):
    workfile = getattr(ctx.analyzer, "workfile_path", None)
    stegseek = ctx.tool("stegseek")
    steghide = ctx.tool("steghide")
    if not stegseek and not steghide:
        ck.skip("steghide/stegseek not installed — statistical silence is NOT evidence of cleanliness vs steghide (CVE-2021-27211 seed path unavailable)")
        return
    if not workfile:
        ck.skip("no workfile for steghide adapter")
        return
    if stegseek:
        out_payload = os.path.join(ctx.workdir, "stegseek_out")
        res = ctx.run_tool([stegseek, "--seed", workfile, out_payload], timeout=90)
        text = res.text() + (res.stderr or "")
        found = res.ok and ("found" in text.lower() or "seed" in text.lower()) and "not" not in text.lower()[:80]
        ck.details = {"tool": "stegseek --seed", "returncode": res.returncode,
                      "stdout": text[:400]}
        if found:
            ctx.finding("IMG-STEGHIDE-001", "HIGH",
                        "stegseek --seed found embedded steghide content without a password",
                        confidence="HIGH", category="known-tool", carrier="image",
                        evidence={"tool_output": text[:300]},
                        registry_candidates=[{"field": "tag", "value": "STEGHIDE_SEED_MATCH"}],
                        method_attribution={"scheme": "steghide (CVE-2021-27211 seed weakness)",
                                            "confidence": "HIGH"})
            if os.path.isfile(out_payload):
                try:
                    with open(out_payload, "rb") as fh:
                        blob = fh.read(min(os.path.getsize(out_payload), ctx.options.max_carved_bytes))
                    art = ctx.save_artifact("stegseek_payload.bin", blob, "stegseek-payload",
                                            "Payload recovered by stegseek --seed")
                    if art:
                        ctx.recurse(blob, label="stegseek-payload", edge="steghide:seed",
                                    declared_name="stegseek_payload.bin")
                except OSError:
                    pass
    else:
        # stock steghide 0.5.1: `info` takes the file positionally; `-sf` is
        # an extract-only flag and `-p ""` makes the run non-interactive
        # (no tty prompt).  Verified 2026-12-22 against a steghide-embedded
        # WAV fixture — the old `-sf` argv errored on every run and the
        # bug stayed latent while the tool was not installed.
        res = ctx.run_tool([steghide, "info", workfile, "-p", ""], timeout=60)
        text = res.text() + (res.stderr or "")
        ck.details = {"tool": "steghide info", "returncode": res.returncode, "stdout": text[:400]}
        if res.ok and "embedded" in text.lower() and "no" not in text.lower()[:100]:
            ctx.finding("IMG-STEGHIDE-001", "MEDIUM",
                        "steghide reports embedded data in the carrier",
                        confidence="MEDIUM", category="known-tool", carrier="image",
                        evidence={"tool_output": text[:300]},
                        method_attribution={"scheme": "steghide", "confidence": "MEDIUM"})


# ---------------------------------------------------------------------------
# PNG
# ---------------------------------------------------------------------------

def _paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_png(raw: bytes, width: int, height: int, bpp: int) -> Optional[np.ndarray]:
    rowbytes = width * bpp
    need = height * (1 + rowbytes)
    if len(raw) < need:
        return None
    out = np.zeros((height, rowbytes), dtype=np.uint8)
    prev = np.zeros(rowbytes, dtype=np.int32)
    pos = 0
    for y in range(height):
        f = raw[pos]
        row = np.frombuffer(raw, dtype=np.uint8, count=rowbytes, offset=pos + 1).astype(np.int32)
        pos += 1 + rowbytes
        if f == 0:
            cur = row
        elif f == 1:  # Sub
            cur = row.copy()
            for c in range(bpp):
                cur[c::bpp] = np.cumsum(cur[c::bpp]) & 0xFF
        elif f == 2:  # Up
            cur = (row + prev) & 0xFF
        elif f == 3:  # Average
            cur = row.copy()
            for x in range(rowbytes):
                left = cur[x - bpp] if x >= bpp else 0
                cur[x] = (cur[x] + ((left + prev[x]) >> 1)) & 0xFF
        elif f == 4:  # Paeth
            cur = row.copy()
            for x in range(rowbytes):
                a = cur[x - bpp] if x >= bpp else 0
                b = prev[x]
                c = prev[x - bpp] if x >= bpp else 0
                cur[x] = (cur[x] + _paeth(int(a), int(b), int(c))) & 0xFF
        else:
            return None
        out[y] = cur.astype(np.uint8)
        prev = cur
    return out


def _decode_png_own(data: bytes, chunks: list) -> Optional[tuple]:
    """Decode 8-bit non-interlaced PNGs; returns (rgb, rgba) or None."""
    try:
        ihdr = next((c for c in chunks if c["type"] == b"IHDR"), None)
        if not ihdr or len(ihdr["data"]) != 13:
            return None
        w, h, depth, ctype, comp, filt, interlace = struct.unpack(">IIBBBBB", ihdr["data"])
        if depth != 8 or interlace != 0 or comp != 0 or filt != 0:
            return None
        idat = b"".join(c["data"] for c in chunks if c["type"] == b"IDAT")
        d = zlib.decompressobj()
        raw = d.decompress(idat, 128 << 20)
        channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ctype)
        if channels is None:
            return None
        rows = _unfilter_png(raw, w, h, channels)
        if rows is None:
            return None
        if ctype == 2:
            rgb = rows.reshape(h, w, 3)
            return rgb.copy(), None
        if ctype == 6:
            rgba = rows.reshape(h, w, 4)
            return rgba[:, :, :3].copy(), rgba.copy()
        if ctype == 0:
            rgb = np.repeat(rows.reshape(h, w, 1), 3, axis=2)
            return rgb, None
        if ctype == 4:
            rgba = np.zeros((h, w, 4), dtype=np.uint8)
            g = rows.reshape(h, w, 2)
            rgba[:, :, 0] = g[:, :, 0]
            rgba[:, :, 1] = g[:, :, 0]
            rgba[:, :, 2] = g[:, :, 0]
            rgba[:, :, 3] = g[:, :, 1]
            return rgba[:, :, :3].copy(), rgba
        if ctype == 3:
            plte = next((c for c in chunks if c["type"] == b"PLTE"), None)
            trns = next((c for c in chunks if c["type"] == b"tRNS"), None)
            if not plte or len(plte["data"]) % 3:
                return None
            idx = rows.reshape(h, w)
            pal = np.frombuffer(plte["data"], dtype=np.uint8).reshape(-1, 3)
            if idx.max() >= pal.shape[0]:
                return None
            rgb = pal[idx]
            if trns:
                alpha = np.full(256, 255, dtype=np.uint8)
                t = np.frombuffer(trns["data"], dtype=np.uint8)
                alpha[: min(len(t), 256)] = t[:256]
                rgba = np.zeros((h, w, 4), dtype=np.uint8)
                rgba[:, :, :3] = rgb
                rgba[:, :, 3] = alpha[idx]
                return rgb.copy(), rgba
            return rgb.copy(), None
    except Exception:
        return None
    return None


def _png_text_fields(ctype: bytes, data: bytes) -> Optional[tuple]:
    """Return (display_text, raw_text_bytes) for a PNG text chunk.

    `raw_text_bytes` is the original payload byte sequence (keyword stripped;
    decompressed for zTXt/compressed iTXt) and is what a binary STGS
    container must be verified against.  `display_text` is only for marker
    scanning and size notes: tEXt/zTXt are latin-1, iTXt is UTF-8 (decoded
    with replacement so invalid bytes never raise).
    """
    try:
        if ctype == b"tEXt":
            kw, _, txt = data.partition(b"\x00")
            return txt.decode("latin-1"), bytes(txt)
        if ctype == b"zTXt":
            kw, _, rest = data.partition(b"\x00")
            if not rest:
                return None
            dec = utils.bounded_zlib_decompress(rest[1:], 8 << 20)
            if dec is None:
                return None
            return dec.decode("latin-1"), bytes(dec)
        if ctype == b"iTXt":
            kw, _, rest = data.partition(b"\x00")
            if len(rest) < 2:
                return None
            comp_flag = rest[0]
            rest = rest[2:]
            _lang, _, rest = rest.partition(b"\x00")
            _tkw, _, text = rest.partition(b"\x00")
            if comp_flag:
                dec = utils.bounded_zlib_decompress(text, 8 << 20)
                text = dec if dec is not None else b""
            return text.decode("utf-8", "replace"), bytes(text)
    except Exception:
        return None
    return None


def _png_text_value(ctype: bytes, data: bytes) -> Optional[str]:
    fields = _png_text_fields(ctype, data)
    return fields[0] if fields else None


def analyze_png(ctx, data: bytes) -> Optional[tuple]:
    """PNG structure checks + repair.  Returns (rgb, rgba) from repaired/own decode or None."""
    chunks = []
    truncated = False
    crc_bad = []
    off = 8
    iend_end = None
    n = len(data)
    while off + 8 <= n:
        ln = struct.unpack_from(">I", data, off)[0]
        ctype = bytes(data[off + 4:off + 8])
        end = off + 12 + ln
        if ln > (256 << 20) or end > n:
            truncated = True
            break
        cdata = bytes(data[off + 8:off + 8 + ln])
        crc_stored = struct.unpack_from(">I", data, off + 8 + ln)[0]
        crc_calc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        chunks.append({"type": ctype, "offset": off, "length": ln, "data": cdata,
                       "crc_ok": crc_stored == crc_calc})
        if crc_stored != crc_calc:
            crc_bad.append(off)
        if ctype == b"IEND":
            iend_end = end
            break
        off = end
    repaired_pixels = None
    with ctx.check("IMG-PNG-STRUCT", "png") as ck:
        summary = {"chunks": [c["type"].decode("latin-1", "replace") for c in chunks][:64],
                   "chunk_count": len(chunks), "truncated": truncated,
                   "crc_mismatches": len(crc_bad), "iend_end": iend_end}
        ihdr = next((c for c in chunks if c["type"] == b"IHDR"), None)
        meta = {}
        if ihdr and len(ihdr["data"]) == 13:
            w, h, depth, ctype_, comp, filt, interlace = struct.unpack(">IIBBBBB", ihdr["data"])
            meta = {"width": w, "height": h, "bit_depth": depth, "color_type": ctype_,
                    "interlace": interlace}
        summary.update(meta)
        ck.details = summary
        if not chunks or chunks[0]["type"] != b"IHDR":
            ctx.finding("IMG-PNG-001", "LOW", "PNG does not start with an IHDR chunk",
                        confidence="MEDIUM", category="structure", carrier="png",
                        evidence={"offsets": [8]})
        if truncated:
            ctx.finding("IMG-PNG-002", "LOW", "PNG chunk stream is truncated or has an invalid chunk length",
                        confidence="MEDIUM", category="structure", carrier="png",
                        evidence={"offsets": [off]})
        if crc_bad:
            ctx.finding("IMG-PNG-003", "LOW", f"{len(crc_bad)} PNG chunk CRC mismatch(es)",
                        confidence="MEDIUM", category="structure", carrier="png",
                        evidence={"offsets": crc_bad[:16]})
        unknown_chunks = [c for c in chunks if c["type"] not in _PNG_STANDARD_CHUNKS]
        for c in unknown_chunks[:8]:
            critical = bool(c["type"][:1].isupper()) if c["type"] else False
            ctx.finding("IMG-PNG-004", "LOW" if critical or c["length"] > 0 else "INFO",
                        f"Unknown {'critical ' if critical else 'ancillary '}PNG chunk '{c['type'].decode('latin-1', 'replace')}' ({c['length']} bytes)",
                        confidence="MEDIUM", category="structure", carrier="png",
                        evidence={"offsets": [c["offset"]], "type": c["type"].decode("latin-1", "replace"),
                                  "size": c["length"], "hex": utils.hexdump(c["data"], 24)})
            if c["length"] >= 16:
                _scan_embedded_bytes(ctx, c["data"], f"png-chunk-{c['type'].decode('latin-1', 'replace')}",
                                     c["offset"], "png", "IMG-PNG-004")
        # text chunks
        for c in chunks:
            if c["type"] in (b"tEXt", b"zTXt", b"iTXt"):
                fields = _png_text_fields(c["type"], c["data"])
                if fields is None:
                    continue
                txt, raw_txt = fields
                ctx.scan_user_markers(txt, origin=f"png:{c['type'].decode()}", offset=c["offset"])
                # STGS container verification (sha256-verify upgrade path):
                # the decompressed chunk bytes may carry a verified container
                # verbatim (red family png-meta-01 channel).  A verified
                # container is cryptographic evidence — promote to
                # MEDIUM/HIGH rather than the size-based LOW note below.
                # Verification runs on the raw payload bytes (never on a
                # latin-1 re-encoding of UTF-8-decoded text), and every
                # verified container is promoted (a decoy magic must not mask
                # a later valid one).
                for ci, payload in utils.find_stgs_all(raw_txt):
                    digest = hashlib.sha256(payload).hexdigest()
                    ctx.finding("IMG-PNG-005", "MEDIUM",
                                f"sha256-verified STGS stego container in PNG text chunk "
                                f"'{c['type'].decode()}' ({len(payload)} payload bytes)",
                                confidence="HIGH", category="stego", carrier="png",
                                evidence={"offsets": [c["offset"]],
                                          "payload_bytes": len(payload),
                                          "payload_sha256": digest,
                                          "header_hex": utils.hexdump(raw_txt[ci:ci + 44], 44)},
                                details={"tier": "verified-container",
                                         "note": "8B marker + u32 len + 32B sha256; "
                                                 "digest matches payload"})
                    art = ctx.save_artifact(f"png_text_stgs_{c['offset']}.bin", payload,
                                            "stego-payload",
                                            "STGS payload from PNG text chunk",
                                            c["offset"])
                    if art:
                        ctx.recurse(payload, label=os.path.basename(art),
                                    edge="png:text-chunk", declared_name=None)
                if len(txt) >= 1000:
                    ctx.finding("IMG-PNG-005", "LOW",
                                f"Large PNG text chunk '{c['type'].decode()}' ({len(txt)} chars)",
                                confidence="LOW", category="structure", carrier="png",
                                evidence={"offsets": [c["offset"]], "chars": len(txt),
                                          "preview": txt[:80]})
                for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", txt):
                    try:
                        raw_b64 = m.group(0).encode()
                        for d in utils.decode_chain(raw_b64, max_depth=3, max_results=3):
                            if d["magic"] or (d["depth"] >= 2 and d["printable"] > 0.95 and len(d["data"]) >= 16):
                                ctx.finding("IMG-PNG-005", "LOW" if d["magic"] else "MEDIUM",
                                            f"PNG text chunk contains a blob decoding via {'+'.join(d['chain'])}"
                                            + (f" to {d['magic']}" if d["magic"] else " to text"),
                                            confidence="MEDIUM", category="decoded" if d["magic"] else "structure",
                                            carrier="png",
                                            evidence={"offsets": [c["offset"]], "chain": d["chain"],
                                                      "preview": d["data"][:80].decode("latin-1", "replace"),
                                                      "magic": d["magic"]})
                                if d["magic"]:
                                    art = ctx.save_artifact(f"png_text_chunk_{c['offset']}.bin",
                                                            d["data"], "decoded-blob",
                                                            "Decoded PNG text chunk blob", c["offset"])
                                    if art:
                                        ctx.recurse(d["data"], label=os.path.basename(art),
                                                    edge="png:text-chunk", declared_name=None)
                                break
                    except Exception:
                        continue
        # palette validation
        plte = next((c for c in chunks if c["type"] == b"PLTE"), None)
        if plte and len(plte["data"]) % 3:
            ctx.finding("IMG-PNG-006", "LOW", "PNG PLTE chunk length is not a multiple of 3",
                        confidence="MEDIUM", category="structure", carrier="png",
                        evidence={"offsets": [plte["offset"]], "length": plte["length"]})
        # wrong declared height / repair
        if ihdr and len(ihdr["data"]) == 13:
            w, h, depth, ctype_, comp, filt, interlace = struct.unpack(">IIBBBBB", ihdr["data"])
            idat = b"".join(c["data"] for c in chunks if c["type"] == b"IDAT")
            channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ctype_)
            if idat and channels and depth == 8 and interlace == 0:
                try:
                    d = zlib.decompressobj()
                    raw = d.decompress(idat, 128 << 20)
                    rowlen = 1 + w * channels
                    if len(raw) > h * rowlen and len(raw) % rowlen == 0:
                        actual_h = len(raw) // rowlen
                        ctx.finding("IMG-PNG-007", "MEDIUM",
                                    f"PNG declared height {h} is smaller than its pixel data ({actual_h} rows): data hidden below the visible image (corrupted-but-recoverable structure)",
                                    confidence="HIGH", category="structure", carrier="png",
                                    evidence={"offsets": [ihdr["offset"]], "declared_height": h,
                                              "actual_height": actual_h,
                                              "hidden_rows": actual_h - h},
                                    details={"note": "repaired copy written to workdir for deeper analysis"})
                        # repair IHDR in a copy
                        rep = bytearray(data[: iend_end if iend_end else len(data)])
                        new_ihdr = struct.pack(">IIBBBBB", w, actual_h, depth, ctype_, comp, filt, interlace)
                        ihdr_data_off = ihdr["offset"] + 8
                        rep[ihdr_data_off:ihdr_data_off + 13] = new_ihdr
                        crc = zlib.crc32(b"IHDR" + new_ihdr) & 0xFFFFFFFF
                        rep[ihdr_data_off + 13:ihdr_data_off + 17] = struct.pack(">I", crc)
                        art = ctx.save_artifact("repaired_height.png", bytes(rep), "repaired-image",
                                                "PNG with corrected IHDR height")
                        chunks_fixed = []
                        for c in chunks:
                            if c is ihdr:
                                fixed = dict(c)
                                fixed["data"] = new_ihdr
                                chunks_fixed.append(fixed)
                            else:
                                chunks_fixed.append(c)
                        repaired_pixels = _decode_png_own(bytes(rep), chunks_fixed)
                        if art and repaired_pixels is not None:
                            ctx.add_coverage("IMG-REPAIR", "png", "ran",
                                             details={"repaired_rows": actual_h, "artifact": art})
                        else:
                            ctx.add_coverage("IMG-REPAIR", "png", "skipped",
                                             reason="repair attempted but pixel decode failed")
                        if art:
                            ctx.recurse(bytes(rep), label="repaired_height.png",
                                        edge="png:repaired")
                    elif len(raw) < h * rowlen:
                        ctx.finding("IMG-PNG-008", "LOW",
                                    f"PNG IDAT data is shorter than the declared image size ({len(raw)} < {h * rowlen})",
                                    confidence="MEDIUM", category="structure", carrier="png",
                                    evidence={"offsets": [ihdr["offset"]], "expected": h * rowlen,
                                              "actual": len(raw)})
                except Exception:
                    pass
        if "IMG-REPAIR" not in {c.check_id for c in ctx.coverage}:
            ctx.add_coverage("IMG-REPAIR", "png", "n/a", reason="no repairable structure detected")

    # ---- pixel LSB plane carve (GAP-001 countermeasure; MODEL-BITPLANE
    # analogue — red family png-lsb-01).  The decompressed IDAT stream's
    # pixel-byte low bits are re-concatenated into a virtual plane and run
    # through the bitplane T1/T2/T3 battery.  LSB statistics (IMG-LSB-*)
    # are blind to this class by construction (plan §3.2 / GAP-001).
    with ctx.check("IMG-PNG-LSB-PLANE", "png") as ck:
        ihdr_c = next((c for c in chunks if c["type"] == b"IHDR"), None)
        idat = b"".join(c["data"] for c in chunks if c["type"] == b"IDAT")
        if ihdr_c is None or len(ihdr_c["data"]) != 13 or not idat:
            ck.na("no IHDR/IDAT to carve a pixel LSB plane from")
        else:
            w_, h_, depth_, ctype_, _comp, _filt, inter_ = struct.unpack(
                ">IIBBBBB", ihdr_c["data"])
            chans = {0: 1, 2: 3, 4: 2, 6: 4}.get(ctype_)
            if depth_ != 8 or inter_ != 0 or chans is None:
                ck.na(f"pixel LSB plane undefined for bit depth {depth_}, "
                      f"interlace {inter_}, color type {ctype_} "
                      f"(needs 8-bit, non-interlaced, color type 0/2/4/6)")
            else:
                try:
                    raw = zlib.decompressobj().decompress(idat, 128 << 20)
                except zlib.error as exc:
                    ck.unavailable(f"IDAT stream could not be decompressed: {exc}")
                else:
                    plane = bitplane.carve_png_lsb_plane(raw, w_, chans)
                    if not plane:
                        ck.na("IDAT decompressed to no complete pixel rows")
                    else:
                        label = "PNG pixel LSB plane (IDAT raw stream, filter bytes skipped)"
                        n_find, n_rec = bitplane.scan_carved_stream(
                            ctx, "IMG-PNG-LSB-PLANE", plane, "png", label)
                        rowlen = 1 + w_ * chans
                        ck.details = {"plane_bytes": len(plane),
                                      "pixel_bytes": w_ * chans * (len(raw) // rowlen),
                                      "rows_carved": len(raw) // rowlen,
                                      "declared_height": h_,
                                      "findings": n_find, "recursed": n_rec,
                                      "tiers": ["verified-container(sha256)",
                                                "strong-magic+context",
                                                "printable-runs->user-markers"]}

    # ---- trailing-DEFLATE tail scan (GAP-004 countermeasure; red family
    # png-deflate-tail-01).  The container is appended after the end of the
    # zlib stream but INSIDE the declared IDAT chunk length(s), so chunk
    # structure and pixel statistics are blind by construction.  Inflate
    # with a decompressobj and inspect unused_data: decoder-lenient tails
    # are the channel.  A sha256-verified STGS container promotes to
    # MEDIUM/HIGH; an unverified tail is a LOW structural note.
    with ctx.check("IMG-PNG-009", "png") as ck:
        idat = b"".join(c["data"] for c in chunks if c["type"] == b"IDAT")
        if not idat:
            ck.na("no IDAT data to scan for a trailing-DEFLATE tail")
        else:
            try:
                d = zlib.decompressobj()
                d.decompress(idat, 128 << 20)
            except zlib.error as exc:
                ck.unavailable(f"IDAT zlib stream could not be decompressed: {exc}")
            else:
                tail = d.unused_data if d.eof else b""
                ck.details = {"idat_bytes": len(idat),
                              "stream_complete": d.eof,
                              "trailing_bytes": len(tail)}
                if not d.eof:
                    ck.partial = True
                    ck.reason = ("zlib stream did not complete within the "
                                 "decompression cap; tail scan limited to the "
                                 "consumed portion")
                if tail:
                    hits = utils.find_stgs_all(tail)
                    if hits:
                        for mi, payload in hits:
                            digest = hashlib.sha256(payload).hexdigest()
                            ctx.finding("IMG-PNG-009", "MEDIUM",
                                        f"sha256-verified STGS stego container in the "
                                        f"trailing DEFLATE tail of the IDAT stream "
                                        f"({len(payload)} payload bytes; decoders "
                                        f"ignore it — image renders unchanged)",
                                        confidence="HIGH", category="stego", carrier="png",
                                        evidence={"payload_bytes": len(payload),
                                                  "payload_sha256": digest,
                                                  "trailing_bytes": len(tail),
                                                  "header_hex": utils.hexdump(tail[mi:mi + 44], 44)},
                                        details={"tier": "verified-container",
                                                 "note": "8B marker + u32 len + 32B "
                                                         "sha256; digest matches "
                                                         "payload; tail sits inside "
                                                         "the declared IDAT length(s)"})
                            art = ctx.save_artifact("png_deflate_tail_stgs.bin", payload,
                                                    "stego-payload",
                                                    "STGS payload from PNG trailing "
                                                    "DEFLATE tail")
                            if art:
                                ctx.recurse(payload, label=os.path.basename(art),
                                            edge="png:idat-tail")
                    else:
                        ctx.finding("IMG-PNG-009", "LOW",
                                    f"{len(tail)} byte(s) of trailing data after "
                                    f"the end of the IDAT zlib stream "
                                    f"(decoder-lenient channel; no verified "
                                    f"container)",
                                    confidence="MEDIUM", category="structure",
                                    carrier="png",
                                    evidence={"trailing_bytes": len(tail),
                                              "preview_hex": utils.hexdump(tail[:32], 32)})

    # decoded pixels
    pix = repaired_pixels or _decode_png_own(data, chunks)
    if pix is None:
        img = _pil_decode(data)
        if img is not None:
            pix = _to_arrays(img)
    if pix is None:
        ai_probe.run_image_probe(ctx, None)
        return None
    return pix


# ---------------------------------------------------------------------------
# JPEG
# ---------------------------------------------------------------------------

def _jpeg_segments(data: bytes):
    segs = []
    off = 2
    n = len(data)
    sos_seen = False
    while off + 4 <= n:
        if data[off] != 0xFF:
            off += 1
            continue
        marker = data[off + 1]
        if marker == 0xFF:
            off += 1
            continue
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            segs.append({"marker": marker, "offset": off, "length": 2, "data": b""})
            off += 2
            if marker == 0xD9:
                break
            continue
        if off + 4 > n:
            break
        ln = struct.unpack_from(">H", data, off + 2)[0]
        if ln < 2 or off + 2 + ln > n:
            segs.append({"marker": marker, "offset": off, "length": ln, "data": b"",
                         "truncated": True})
            break
        payload = bytes(data[off + 4:off + 2 + ln])
        segs.append({"marker": marker, "offset": off, "length": ln, "data": payload})
        off += 2 + ln
        if marker == 0xDA:  # SOS: entropy-coded data follows
            sos_seen = True
            # Locate the real EOI with the shared marker walker (skips byte
            # stuffing, restart markers and any FF D9 bytes inside the entropy
            # data / appended payload); append the EOI segment only when the
            # walk actually found one, so a truncated JPEG is not reported as
            # having an EOI.
            try:
                from ..triage import _jpeg_end
                jend = _jpeg_end(data, 0)
            except Exception:
                jend = None
            if jend is not None and jend >= 2 and data[jend - 2:jend] == b"\xff\xd9":
                segs.append({"marker": 0xD9, "offset": jend - 2, "length": 2, "data": b""})
            break
    return segs


def _scale_std_table(std: np.ndarray, quality: int) -> np.ndarray:
    q = max(1, min(100, quality))
    scale = 5000 // q if q < 50 else 200 - 2 * q
    t = np.floor((std * scale + 50) / 100)
    return np.clip(t, 1, 255)


def _estimate_jpeg_quality(table_zz: np.ndarray, std_zz: np.ndarray) -> tuple:
    best_q, best_err = None, 1e18
    for q in range(1, 101):
        scaled = _scale_std_table(std_zz, q)
        err = float(np.abs(scaled - table_zz).mean())
        if err < best_err:
            best_err, best_q = err, q
    return best_q, best_err


def _parse_dqt(payload: bytes) -> list:
    out = []
    i = 0
    while i < len(payload) and len(out) < 4:
        pq_tq = payload[i]
        pq = pq_tq >> 4
        tq = pq_tq & 0xF
        need = 1 + (64 if pq == 0 else 128)
        if i + need > len(payload):
            break
        i += 1
        if pq == 0:
            vals = np.frombuffer(payload, dtype=np.uint8, count=64, offset=i).astype(np.float64)
            i += 64
        else:
            vals = np.frombuffer(payload, dtype=">u2", count=64, offset=i).astype(np.float64)
            i += 128
        out.append({"table_id": tq, "precision": pq, "values_zz": vals})
    return out


def analyze_jpeg(ctx, data: bytes) -> Optional[tuple]:
    segs = _jpeg_segments(data)
    with ctx.check("IMG-JPEG-STRUCT", "jpeg") as ck:
        markers = [s["marker"] for s in segs]
        names = {0xE0: "APP0", 0xE1: "APP1", 0xE2: "APP2", 0xED: "APP13", 0xEE: "APP14",
                 0xFE: "COM", 0xDB: "DQT", 0xC0: "SOF0", 0xC2: "SOF2", 0xC4: "DHT",
                 0xDA: "SOS", 0xD9: "EOI"}
        app_counts = {}
        for s in segs:
            if 0xE0 <= s["marker"] <= 0xEF:
                app_counts[names.get(s["marker"], hex(s["marker"]))] = \
                    app_counts.get(names.get(s["marker"], hex(s["marker"])), 0) + 1
        ck.details = {"segments": len(segs), "app_counts": app_counts,
                      "has_eoi": 0xD9 in markers, "has_sof": any(m in (0xC0, 0xC1, 0xC2) for m in markers),
                      "com_count": markers.count(0xFE), "dqt_count": markers.count(0xDB)}
        if data[:2] != b"\xff\xd8":
            ctx.finding("IMG-JPEG-001", "LOW", "JPEG does not start with SOI", confidence="MEDIUM",
                        category="structure", carrier="jpeg", evidence={"offsets": [0]})
        if 0xD9 not in markers:
            ctx.finding("IMG-JPEG-002", "LOW", "JPEG has no EOI marker (truncated or marker hidden)",
                        confidence="MEDIUM", category="structure", carrier="jpeg",
                        evidence={"offsets": [max(0, len(data) - 2)]})
        # COM comments + F5 gd-jpeg signature
        for s in segs:
            if s["marker"] == 0xFE:
                try:
                    txt = s["data"].decode("latin-1", "replace")
                except Exception:
                    continue
                ctx.scan_user_markers(txt, origin="jpeg:COM", offset=s["offset"])
                ev = {"offsets": [s["offset"]], "comment": txt[:300], "length": len(txt)}
                if "gd-jpeg" in txt.lower() or "ijg jpeg" in txt.lower():
                    ctx.finding("IMG-JPEG-003", "INFO",
                                f"JPEG COM carries a gd-jpeg/IJG creator comment ({txt[:80]!r}) — F5-family signature check",
                                confidence="LOW", category="structure", carrier="jpeg",
                                evidence=ev,
                                registry_candidates=[{"field": "jpeg_comment", "value": txt}])
                if len(txt) > 256:
                    ctx.finding("IMG-JPEG-003", "LOW",
                                f"Unusually long JPEG COM segment ({len(txt)} chars)",
                                confidence="MEDIUM", category="structure", carrier="jpeg",
                                evidence=ev)
                _scan_embedded_bytes(ctx, s["data"], f"jpeg-com-{s['offset']}", s["offset"],
                                     "jpeg", "IMG-JPEG-003")
                # sha256-verified STGS container in the COM segment (red family
                # jpeg-com-01): cryptographic evidence promotes the channel
                # note from LOW to MEDIUM and recurses into the payload.
                for ci, payload in utils.find_stgs_all(s["data"]):
                    utils.promote_verified_container(
                        ctx, "IMG-JPEG-003", "jpeg", payload,
                        [s["offset"] + ci], "JPEG COM segment",
                        raw=s["data"], header_offset=ci)
            elif s["marker"] == 0xE2:
                payload = s["data"]
                # ICC multi-chunk APP2 starts with ICC_PROFILE\0; anything else is anomalous
                if not payload.startswith(b"ICC_PROFILE\x00"):
                    ctx.finding("IMG-JPEG-004", "LOW",
                                f"APP2 segment not in ICC_PROFILE format ({len(payload)} bytes) — possible metadata carrier",
                                confidence="MEDIUM", category="structure", carrier="jpeg",
                                evidence={"offsets": [s["offset"]], "size": len(payload),
                                          "hex": utils.hexdump(payload, 24)})
                elif len(payload) > 100_000:
                    ctx.finding("IMG-JPEG-004", "LOW",
                                f"Oversized APP2/ICC chunk ({len(payload)} bytes)",
                                confidence="MEDIUM", category="structure", carrier="jpeg",
                                evidence={"offsets": [s["offset"]], "size": len(payload)})
                _scan_embedded_bytes(ctx, payload, f"jpeg-app2-{s['offset']}", s["offset"],
                                     "jpeg", "IMG-JPEG-004")
            elif s["marker"] in (0xE1, 0xED, 0xEE):
                payload = s["data"]
                if len(payload) > 64_000:
                    ctx.finding("IMG-JPEG-004", "LOW",
                                f"Large {names.get(s['marker'])} segment ({len(payload)} bytes) — possible metadata carrier",
                                confidence="LOW", category="structure", carrier="jpeg",
                                evidence={"offsets": [s["offset"]], "size": len(payload)})
                # embedded thumbnail JPEG inside EXIF?
                idx = payload.find(b"\xff\xd8\xff")
                if idx > 0 and s["marker"] == 0xE1:
                    ctx.recurse(payload[idx:], label=f"jpeg-exif-thumb-{s['offset']}",
                                edge="jpeg:exif-thumbnail", source_offset=s["offset"] + 4 + idx)
                _scan_embedded_bytes(ctx, payload, f"jpeg-app-{s['offset']}", s["offset"],
                                     "jpeg", "IMG-JPEG-004")
        # jdvrif known-tool tags anywhere in the file
        for tag in _JDVRIF_TAGS:
            pos = data.find(tag)
            if pos >= 0:
                tok = tag.decode()
                ctx.finding("IMG-JPEG-005", "MEDIUM",
                            f"Known jdvrif steganography tag '{tok}' found at offset {pos}",
                            confidence="HIGH", category="known-tool", carrier="jpeg",
                            evidence={"offsets": [pos], "tag": tok,
                                      "a5_sentinel_nearby": b"\xa5" in data[max(0, pos - 64):pos + 64]},
                            registry_candidates=[{"field": "ascii", "value": tok}],
                            method_attribution={"scheme": "jdvrif (CleasbyCode)", "confidence": "HIGH"})
        fname = ctx.declared_name or ""
        if fname.lower().startswith("jrif_"):
            ctx.finding("IMG-JPEG-006", "LOW",
                        f"Filename '{fname}' follows the jdvrif jrif_*.jpg naming convention",
                        confidence="MEDIUM", category="structure", carrier="jpeg",
                        evidence={"filename": fname},
                        registry_candidates=[{"field": "filename", "value": fname}])

    # ---- quantization / provenance --------------------------------------
    with ctx.check("IMG-JPEG-PROV", "jpeg") as ck:
        dqts = []
        for s in segs:
            if s["marker"] == 0xDB:
                dqts.extend(_parse_dqt(s["data"]))
        prov = {"quantization_tables": len(dqts), "tables": []}
        for t in dqts[:4]:
            is_luma = t["table_id"] == 0
            std = _STD_LUMA_ZZ if is_luma else _STD_CHROMA_ZZ
            q, err = _estimate_jpeg_quality(t["values_zz"], std)
            prov["tables"].append({"table_id": t["table_id"], "std_table": "luma" if is_luma else "chroma",
                                   "estimated_quality": q, "mean_abs_error": round(err, 3),
                                   "standard": err < 2.0})
        nonstd = [t for t in prov["tables"] if not t["standard"]]
        ck.details = prov
        if nonstd:
            ctx.finding("IMG-JPEG-007", "LOW",
                        f"{len(nonstd)} non-standard JPEG quantization table(s) (custom encoder or re-encoding)",
                        confidence="LOW", category="structure", carrier="jpeg",
                        evidence={"tables": nonstd})
        if len(dqts) == 0:
            ck.details["note"] = "no DQT tables parsed"

    # ---- pixels ----------------------------------------------------------
    img = _pil_decode(data)
    if img is None:
        ai_probe.run_image_probe(ctx, None)
        return None
    try:
        # blockiness metric (double-compression / re-embedding signal)
        rgb, rgba = _to_arrays(img)
        if rgb is not None and rgb.shape[0] >= 16 and rgb.shape[1] >= 16:
            luma = _gray(rgb)
            h, w = luma.shape
            h8, w8 = (h // 8) * 8, (w // 8) * 8
            if h8 >= 16 and w8 >= 16:
                lv = luma[:h8, :w8]
                horiz = np.abs(np.diff(lv, axis=1))
                vert = np.abs(np.diff(lv, axis=0))
                hb = horiz[:, 7::8].mean() if horiz.shape[1] > 8 else 0.0
                hi = np.delete(horiz, np.s_[7::8], axis=1).mean() if horiz.shape[1] > 8 else 1.0
                vb = vert[7::8, :].mean() if vert.shape[0] > 8 else 0.0
                vi = np.delete(vert, np.s_[7::8], axis=0).mean() if vert.shape[0] > 8 else 1.0
                blockiness = float(((hb / (hi + 1e-6)) + (vb / (vi + 1e-6))) / 2.0)
                ctx.add_coverage("IMG-JPEG-PROV-NOTE", "jpeg", "ran",
                                 details={"blockiness_ratio": round(blockiness, 3),
                                          "note": "block-boundary gradient ratio; >2 indicates strong JPEG block grid"})
    except Exception:
        rgb, rgba = _to_arrays(img)
    if rgb is None:
        ai_probe.run_image_probe(ctx, None)
        return None
    return rgb, rgba


# ---------------------------------------------------------------------------
# GIF / BMP / TIFF / WebP
# ---------------------------------------------------------------------------

def analyze_gif(ctx, data: bytes) -> Optional[tuple]:
    with ctx.check("IMG-GIF-STRUCT", "gif") as ck:
        n = len(data)
        flags = data[10] if n > 10 else 0
        info = {"width": struct.unpack_from("<H", data, 6)[0] if n > 8 else 0,
                "height": struct.unpack_from("<H", data, 8)[0] if n > 10 else 0,
                "global_color_table": bool(flags & 0x80), "frames": 0,
                "comments": [], "app_extensions": [], "trailer_offset": None}
        # walk blocks
        off = 13
        if flags & 0x80:
            off += 3 * (1 << ((flags & 0x07) + 1))
        frames = 0
        comments = []
        apps = []
        trailer = None
        while off < n:
            b = data[off]
            if b == 0x3B:
                trailer = off
                break
            if b == 0x21:
                if off + 2 > n:
                    break
                label = data[off + 1]
                off += 2
                blocks = []
                while off < n:
                    sz = data[off]
                    off += 1
                    if sz == 0:
                        break
                    blocks.append(bytes(data[off:off + sz]))
                    off += sz
                blob = b"".join(blocks)
                if label == 0xFE:
                    txt = blob.decode("latin-1", "replace")
                    comments.append({"offset": off, "text": txt[:300], "length": len(blob)})
                    ctx.scan_user_markers(txt, origin="gif:comment", offset=off)
                    if len(blob) >= 8:
                        _scan_embedded_bytes(ctx, blob, f"gif-comment-{off}", off, "gif", "IMG-GIF-002")
                elif label == 0xFF:
                    apps.append({"offset": off, "ident": blob[:11].decode("latin-1", "replace"),
                                 "length": len(blob)})
                    if len(blob) > 256:
                        ctx.finding("IMG-GIF-003", "LOW",
                                    f"Large GIF application extension ({len(blob)} bytes, '{blob[:11].decode('latin-1', 'replace')}')",
                                    confidence="LOW", category="structure", carrier="gif",
                                    evidence={"offsets": [off], "ident": blob[:11].decode("latin-1", "replace"),
                                              "length": len(blob)})
                        _scan_embedded_bytes(ctx, blob, f"gif-app-{off}", off, "gif", "IMG-GIF-003")
                continue
            if b == 0x2C:
                if off + 10 > n:
                    break
                lflags = data[off + 9]
                off += 10
                if lflags & 0x80:
                    off += 3 * (1 << ((lflags & 0x07) + 1))
                off += 1  # LZW min code size
                while off < n:
                    sz = data[off]
                    off += 1
                    if sz == 0:
                        break
                    off += sz
                frames += 1
                continue
            # unknown block -> stop walking
            break
        info.update({"frames": frames, "comments": comments[:8], "app_extensions": apps[:8],
                     "trailer_offset": trailer})
        ck.details = info
        for c in comments:
            if len(c["text"]) > 100:
                ctx.finding("IMG-GIF-002", "LOW",
                            f"Long GIF comment extension ({c['length']} bytes)",
                            confidence="LOW", category="structure", carrier="gif",
                            evidence={"offsets": [c["offset"]], "text": c["text"][:200]})
        if trailer is None:
            ctx.finding("IMG-GIF-001", "LOW", "GIF trailer byte 0x3B not found (truncated or anomalous)",
                        confidence="LOW", category="structure", carrier="gif",
                        evidence={"offsets": [len(data) - 1]})
    # per-frame outlier analysis (single-frame payload among decoys)
    img = _pil_decode(data)
    if img is None:
        ai_probe.run_image_probe(ctx, None)
        return None
    try:
        frames_rgb = []
        for fi, fr in enumerate(ImageSequence.Iterator(img)):
            if fi > 64:
                break
            a = np.array(fr.convert("RGB"), dtype=np.uint8)
            frames_rgb.append(a)
        if len(frames_rgb) > 1:
            scores = []
            for a in frames_rgb:
                r = stats.analyze_channels({"R": a[:, :, 0], "G": a[:, :, 1], "B": a[:, :, 2]},
                                           threshold=ctx.options.stat_threshold)
                scores.append(r["fusion_score"])
            arr = np.array(scores)
            med = float(np.median(arr))
            outlier_idx = [i for i, s in enumerate(scores)
                           if s >= ctx.options.stat_threshold and s > med * 1.5]
            ctx.add_coverage("IMG-GIF-FRAMES", "gif", "ran",
                             details={"frames": len(frames_rgb), "fusion_scores": [round(s, 3) for s in scores],
                                      "median": round(med, 3), "outlier_frames": outlier_idx})
            if outlier_idx:
                ctx.finding("IMG-GIF-004", "MEDIUM",
                            f"GIF frame-level LSB anomaly isolated to frame(s) {outlier_idx} among {len(frames_rgb)} frames (single-frame carrier)",
                            confidence="LOW", category="stego", carrier="gif",
                            evidence={"frames": outlier_idx, "fusion_scores": [round(s, 3) for s in scores],
                                      "median_fusion": round(med, 3)},
                            method_attribution={"scheme": "LSB-class embedding in a GIF frame",
                                                "confidence": "LOW"})
        rgb = frames_rgb[0]
        rgba = None
        if img.mode in ("RGBA", "LA", "P"):
            ra = _to_arrays(img)[1]
            rgba = ra
        return rgb, rgba
    except Exception:
        rgb, rgba = _to_arrays(img)
        if rgb is None:
            ai_probe.run_image_probe(ctx, None)
        return (rgb, rgba) if rgb is not None else None


def analyze_bmp(ctx, data: bytes) -> Optional[tuple]:
    with ctx.check("IMG-BMP-STRUCT", "bmp") as ck:
        n = len(data)
        if n < 26:
            ck.skip("BMP header truncated")
            return None
        bf_size = struct.unpack_from("<I", data, 2)[0]
        data_off = struct.unpack_from("<I", data, 10)[0]
        dib = struct.unpack_from("<I", data, 14)[0]
        info = {"bfSize": bf_size, "pixel_data_offset": data_off, "dib_header_size": dib}
        if dib >= 40:
            if n < 34:
                ck.skip("BMP DIB header truncated")
                return None
            w = struct.unpack_from("<i", data, 18)[0]
            h = struct.unpack_from("<i", data, 22)[0]
            planes = struct.unpack_from("<H", data, 26)[0]
            bpp = struct.unpack_from("<H", data, 28)[0]
            comp = struct.unpack_from("<I", data, 30)[0]
            info.update({"width": w, "height": h, "planes": planes,
                         "bpp": bpp, "compression": comp})
        elif dib >= 12:
            if n < 26:
                ck.skip("BMP DIB header truncated")
                return None
            # OS/2 BITMAPCOREHEADER: width@18, height@20, bpp@24 (all u16).
            w = struct.unpack_from("<H", data, 18)[0]
            h = struct.unpack_from("<H", data, 20)[0]
            bpp = struct.unpack_from("<H", data, 24)[0]
            info.update({"width": w, "height": h, "bpp": bpp, "compression": 0})
        ck.details = info
        if bf_size and bf_size < n:
            trail = bytes(data[bf_size:min(n, bf_size + (1 << 20))])
            if any(trail):
                ctx.finding("IMG-BMP-001", "MEDIUM" if len(trail) >= 16 else "LOW",
                            f"{len(trail)} byte(s) of data after the declared BMP size ({bf_size})",
                            confidence="MEDIUM", category="stego" if len(trail) >= 16 else "structure",
                            carrier="bmp",
                            evidence={"offsets": [bf_size, n], "size": len(trail),
                                      "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact(f"bmp_overlay_{bf_size}.bin", trail, "overlay",
                                        "Data after BMP declared size", source_offset=bf_size)
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="overlay:bmp",
                                source_offset=bf_size)
        elif bf_size and bf_size > n:
            ctx.finding("IMG-BMP-001", "LOW",
                        f"BMP declared size ({bf_size}) exceeds file size ({n}) — truncated",
                        confidence="MEDIUM", category="structure", carrier="bmp",
                        evidence={"offsets": [2], "declared": bf_size, "actual": n})
        if data_off >= n:
            ctx.finding("IMG-BMP-001", "LOW", "BMP pixel data offset is beyond end of file",
                        confidence="MEDIUM", category="structure", carrier="bmp",
                        evidence={"offsets": [10], "pixel_data_offset": data_off})
    img = _pil_decode(data)
    if img is None:
        ai_probe.run_image_probe(ctx, None)
        return None
    rgb, rgba = _to_arrays(img)
    if rgb is None:
        ai_probe.run_image_probe(ctx, None)
    return (rgb, rgba) if rgb is not None else None


_TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8,
                    11: 4, 12: 8}


def analyze_tiff(ctx, data: bytes) -> Optional[tuple]:
    with ctx.check("IMG-TIFF-STRUCT", "tiff") as ck:
        le = data[:2] == b"II"
        e = "<" if le else ">"
        try:
            ifd_off = struct.unpack_from(e + "I", data, 4)[0]
        except Exception:
            ck.skip("TIFF header truncated")
            return None
        n = len(data)
        ifds = []
        seen_offsets = set()
        max_data_end = 0
        strings_found = []
        while 0 < ifd_off < n and len(ifds) < 32 and ifd_off not in seen_offsets:
            seen_offsets.add(ifd_off)
            try:
                count = struct.unpack_from(e + "H", data, ifd_off)[0]
            except Exception:
                break
            tags = {}
            off = ifd_off + 2
            for _ in range(min(count, 512)):
                if off + 12 > n:
                    break
                tag, typ, cnt = struct.unpack_from(e + "HHI", data, off)
                val_off = off + 8
                size = _TIFF_TYPE_SIZES.get(typ, 1) * cnt
                if size <= 4:
                    raw = data[val_off:val_off + size]
                else:
                    ptr = struct.unpack_from(e + "I", data, val_off)[0]
                    if ptr + size > n or size > (16 << 20):
                        raw = b""
                    else:
                        raw = data[ptr:ptr + size]
                        if typ in (1, 2, 7):
                            max_data_end = max(max_data_end, ptr + size)
                if typ == 2 and raw:
                    s = raw.split(b"\x00", 1)[0].decode("latin-1", "replace")
                    tags[tag] = s[:200]
                    strings_found.append((tag, s))
                elif typ in (3, 4) and cnt == 1 and raw:
                    try:
                        tags[tag] = struct.unpack(e + ("H" if typ == 3 else "I"), raw[: size])[0]
                    except Exception:
                        pass
                off += 12
            ifds.append({"offset": ifd_off, "tags": {str(k): v for k, v in tags.items()}})
            # strip data ends
            raw_tags = {}
            # re-scan strip tags for end computation
            off = ifd_off + 2
            strip_offs, strip_cnts = [], []
            for _ in range(min(count, 512)):
                if off + 12 > n:
                    break
                tag, typ, cnt = struct.unpack_from(e + "HHI", data, off)
                if tag in (273, 279) and typ in (3, 4):
                    size = _TIFF_TYPE_SIZES.get(typ, 1) * cnt
                    if size <= 4:
                        raw = data[off + 8:off + 8 + size]
                    else:
                        ptr = struct.unpack_from(e + "I", data, off + 8)[0]
                        raw = data[ptr:ptr + size] if ptr + size <= n else b""
                    vals = []
                    for k in range(min(cnt, 10000)):
                        try:
                            vals.append(struct.unpack_from(e + ("H" if typ == 3 else "I"), raw, k * (2 if typ == 3 else 4))[0])
                        except Exception:
                            break
                    if tag == 273:
                        strip_offs = vals
                    else:
                        strip_cnts = vals
                off += 12
            for a, b in zip(strip_offs, strip_cnts):
                max_data_end = max(max_data_end, a + b)
            try:
                nxt = struct.unpack_from(e + "I", data, ifd_off + 2 + count * 12)[0]
            except Exception:
                nxt = 0
            ifd_off = nxt
        ck.details = {"little_endian": le, "ifd_count": len(ifds),
                      "max_data_end": max_data_end, "size": n}
        for tag, s in strings_found:
            if len(s) >= 4:
                ctx.scan_user_markers(s, origin=f"tiff:tag{tag}")
                for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", s):
                    for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=3):
                        if d["magic"]:
                            ctx.finding("IMG-TIFF-001", "LOW",
                                        f"TIFF tag {tag} contains a blob decoding to {d['magic']}",
                                        confidence="MEDIUM", category="decoded", carrier="tiff",
                                        evidence={"tag": tag, "chain": d["chain"],
                                                  "preview": s[:120]})
                            art = ctx.save_artifact(f"tiff_tag_{tag}_decoded.bin", d["data"],
                                                    "decoded-blob", f"Decoded TIFF tag {tag}")
                            if art:
                                ctx.recurse(d["data"], label=os.path.basename(art),
                                            edge=f"tiff:tag{tag}:b64")
                            break
        if max_data_end and max_data_end < n:
            trail = bytes(data[max_data_end:min(n, max_data_end + (1 << 20))])
            if any(trail):
                ctx.finding("IMG-TIFF-002", "LOW",
                            f"{n - max_data_end} byte(s) after last TIFF strip data",
                            confidence="LOW", category="structure", carrier="tiff",
                            evidence={"offsets": [max_data_end, n], "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact(f"tiff_trailing_{max_data_end}.bin", trail, "trailing-data",
                                        "Data after last TIFF strip", source_offset=max_data_end)
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="trailing:tiff",
                                source_offset=max_data_end)
    img = _pil_decode(data)
    if img is None:
        ai_probe.run_image_probe(ctx, None)
        return None
    rgb, rgba = _to_arrays(img)
    if rgb is None:
        ai_probe.run_image_probe(ctx, None)
    return (rgb, rgba) if rgb is not None else None


def analyze_webp(ctx, data: bytes) -> Optional[tuple]:
    with ctx.check("IMG-WEBP-STRUCT", "webp") as ck:
        n = len(data)
        riff_size = struct.unpack_from("<I", data, 4)[0] if n >= 8 else 0
        off = 12
        chunks = []
        while off + 8 <= n and len(chunks) < 256:
            cid = data[off:off + 4]
            sz = struct.unpack_from("<I", data, off + 4)[0]
            end = off + 8 + sz + (sz & 1)
            if end > n + 1:
                break
            chunks.append({"id": cid.decode("latin-1", "replace"), "offset": off, "size": sz})
            if cid in (b"EXIF", b"XMP ", b"ICCP"):
                payload = bytes(data[off + 8:min(n, off + 8 + sz)])
                if sz > 64_000:
                    ctx.finding("IMG-WEBP-001", "LOW",
                                f"Oversized WebP metadata chunk '{cid.decode()}' ({sz} bytes)",
                                confidence="LOW", category="structure", carrier="webp",
                                evidence={"offsets": [off], "size": sz})
                _scan_embedded_bytes(ctx, payload, f"webp-{cid.decode().strip().lower()}-{off}",
                                     off, "webp", "IMG-WEBP-001")
            off = end
        unknown = [c for c in chunks if c["id"] not in
                   ("VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF", "EXIF", "XMP ", "ICCP", "ANIM")]
        ck.details = {"riff_declared": riff_size, "chunks": chunks[:32]}
        for c in unknown[:8]:
            ctx.finding("IMG-WEBP-002", "LOW", f"Unknown WebP chunk '{c['id']}' ({c['size']} bytes)",
                        confidence="LOW", category="structure", carrier="webp",
                        evidence={"offsets": [c["offset"]], "type": c["id"], "size": c["size"]})
    img = _pil_decode(data)
    if img is None:
        ai_probe.run_image_probe(ctx, None)
        return None
    rgb, rgba = _to_arrays(img)
    if rgb is None:
        ai_probe.run_image_probe(ctx, None)
    return (rgb, rgba) if rgb is not None else None


def _scan_embedded_bytes(ctx, blob: bytes, label: str, offset: int, carrier: str, rule_id: str):
    """Scan a metadata/payload blob for base64/hex decode chains and user markers."""
    try:
        for off, s, enc in utils.extract_strings(blob, min_len=16, max_strings=200, utf16=True):
            ctx.scan_user_markers(s, origin=f"{carrier}:{label}", offset=offset + off)
            for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", s):
                for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                    if d["magic"]:
                        ctx.finding(rule_id, "LOW",
                                    f"{carrier.upper()} metadata blob '{label}' contains a base64 payload decoding to {d['magic']}",
                                    confidence="MEDIUM", category="decoded", carrier=carrier,
                                    evidence={"offsets": [offset], "chain": d["chain"],
                                              "magic": d["magic"], "decoded_size": len(d["data"])})
                        art = ctx.save_artifact(f"{label}_b64.{d['magic']}", d["data"],
                                                "decoded-blob", f"Decoded {carrier} metadata blob",
                                                source_offset=offset)
                        if art:
                            ctx.recurse(d["data"], label=os.path.basename(art),
                                        edge=f"{carrier}:{label}:b64", source_offset=offset)
                        return
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    pixels = None
    pixel_fmt = None
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]
    if "png" in ident_ids:
        pixels = analyze_png(ctx, data)
        pixel_fmt = "png"
    if "jpeg" in ident_ids:
        pixels = analyze_jpeg(ctx, data)
        pixel_fmt = "jpeg"
    if "gif" in ident_ids:
        pixels = analyze_gif(ctx, data) if pixels is None else pixels
        if pixels is not None and pixel_fmt is None:
            pixel_fmt = "gif"
    if "bmp" in ident_ids:
        r = analyze_bmp(ctx, data)
        if pixels is None:
            pixels, pixel_fmt = r, "bmp"
    if "tiff" in ident_ids:
        r = analyze_tiff(ctx, data)
        if pixels is None:
            pixels, pixel_fmt = r, "tiff"
    if "webp" in ident_ids:
        r = analyze_webp(ctx, data)
        if pixels is None:
            pixels, pixel_fmt = r, "webp"
    if ident_ids & {"heic", "avif"}:
        img = _pil_decode(data)
        r = _to_arrays(img) if img is not None else None
        if pixels is None and r is not None and r[0] is not None:
            pixels, pixel_fmt = r, "heic/avif"
        elif pixels is None:
            # no decoder for HEIF/AVIF: mandatory AI probe cannot run -> explicit unavailable
            ai_probe.run_image_probe(ctx, None)

    # Common pixel-domain battery once per decoded image.
    if pixels is not None and pixels[0] is not None:
        rgb, rgba = pixels
        analyze_pixels(ctx, rgb, rgba, pixel_fmt or "image", extra_details={"format": pixel_fmt})
    elif ident_ids & {"png", "jpeg", "gif", "bmp", "tiff", "webp"}:
        # every image format path above should have recorded AI coverage on decode failure
        if "image" not in ctx._ai_recorded:
            ai_probe.run_image_probe(ctx, None)
