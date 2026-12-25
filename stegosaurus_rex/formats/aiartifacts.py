"""AI model artifacts & latent-vector channels (reviewed-plan §7/§8, P4.5).

safetensors (full structure + tensor-domain detectors), GGUF, ONNX, NPY, and
the neuralese `.npcap` v1 capture format.  Tensor detectors (spectral-tail
concentration, QIM lattice, random-matrix bulk/edge) are EXPERIMENTAL and
severity-capped at MEDIUM until locally calibrated against a baseline.
"""
from __future__ import annotations

import ast
import hashlib
import json
import math
import mmap
import os
import re
import struct
import zlib
from typing import Optional

import numpy as np

from .. import utils
from . import bitplane
from . import stats

_DTYPE_INFO = {
    "F64": ("<f8", 8), "F32": ("<f4", 4), "F16": ("<f2", 2),
    "I64": ("<i8", 8), "I32": ("<i4", 4), "I16": ("<i2", 2), "I8": ("<i1", 1),
    "U64": ("<u8", 8), "U32": ("<u4", 4), "U16": ("<u2", 2), "U8": ("<u1", 1),
    "BOOL": ("<u1", 1),
}


def _tensor_sample(data: bytes, dtype: str, abs_start: int, abs_end: int,
                   shape: Optional[list] = None, max_values: int = 262144):
    """Read a bounded float sample from tensor bytes; returns flat np.ndarray or None."""
    if abs_start < 0 or abs_end > len(data) or abs_end <= abs_start:
        return None
    raw = data[abs_start:abs_end]
    try:
        if dtype == "BF16":
            u = np.frombuffer(raw[: len(raw) // 2 * 2], dtype="<u2").astype(np.uint32)
            f = (u << 16).view(np.float32).astype(np.float64)
        elif dtype == "F8_E4M3" or dtype == "F8_E5M2":
            return None
        elif dtype in _DTYPE_INFO:
            dt, _size = _DTYPE_INFO[dtype]
            arr = np.frombuffer(raw[: (len(raw) // _size) * _size], dtype=dt)
            f = arr.astype(np.float64)
        else:
            return None
    except Exception:
        return None
    if f.size > max_values:
        step = int(math.ceil(f.size / max_values))
        f = f[::step]
    return f


def _matrix_from_values(vals: np.ndarray, shape: Optional[list] = None) -> Optional[np.ndarray]:
    """Reshape sampled values into a 2-D matrix for SVD/RMT tests (bounded)."""
    if vals is None or vals.size < 256:
        return None
    v = vals[np.isfinite(vals)]
    if v.size < 256:
        return None
    if shape and len(shape) >= 2 and shape[0] > 0 and shape[1] > 0:
        cols = int(min(shape[-1], 512))
        rows = int(min(v.size // cols, 512))
        if rows >= 4 and cols >= 4 and rows * cols <= v.size:
            return v[: rows * cols].reshape(rows, cols)
    cols = int(min(256, max(8, int(math.sqrt(v.size)))))
    rows = int(min(512, v.size // cols))
    if rows < 4 or cols < 4:
        return None
    return v[: rows * cols].reshape(rows, cols)


def _tensor_battery(ctx, label: str, values: np.ndarray, shape: Optional[list] = None,
                    carrier: str = "tensor") -> dict:
    """Run the three experimental tensor detectors; emit capped findings."""
    matrix = _matrix_from_values(values, shape)
    if matrix is None:
        return {"available": False}
    tail = stats.spectral_tail(matrix)
    rmt = stats.rmt_bulk_fit(matrix)
    qim = stats.qim_lattice_score(values)
    indicators = []
    tail_pos = bool(tail.get("available") and (
        (tail.get("tail_excess_vs_powerlaw") or 0) > 2.0 or
        (tail.get("tail_energy_ratio") or 0) > 0.55))
    rmt_pos = bool(rmt.get("available") and (rmt.get("tracy_widom_score") or 0) > 6.0)
    qim_pos = bool(qim.get("available") and (qim.get("score") or 0) >= 0.30)
    if tail_pos:
        indicators.append("spectral-tail")
    if rmt_pos:
        indicators.append("rmt-bulk")
    if qim_pos:
        indicators.append("qim-lattice")
    available = any(bool(d.get("available")) for d in (tail, rmt, qim))
    sev = "MEDIUM" if len(indicators) >= 2 else "LOW"
    details = {"tensor": label, "spectral_tail": tail, "rmt_bulk": rmt, "qim_lattice": qim,
               "indicators": indicators,
               "detectors_available": {"spectral_tail": bool(tail.get("available")),
                                       "rmt_bulk": bool(rmt.get("available")),
                                       "qim_lattice": bool(qim.get("available"))},
               "note": "EXPERIMENTAL tensor detectors; per-architecture baseline not calibrated; capped at MEDIUM"}
    if tail_pos:
        ctx.finding("AI-TENSOR-001", sev,
                    f"Spectral-tail concentration anomaly in tensor '{label}' "
                    f"(tail energy {tail.get('tail_energy_ratio')}, excess vs power-law {tail.get('tail_excess_vs_powerlaw')})",
                    confidence="LOW", category="stego", carrier=carrier,
                    evidence={k: v for k, v in tail.items() if k != "available"},
                    method_attribution={"scheme": "Lattice-QIM / STMS spectral-tail embedding (experimental)",
                                        "confidence": "LOW"},
                    details={"cap": "MEDIUM (EXPERIMENTAL rule; neuralese-stego-sspj probes, not security proofs)"})
    if rmt_pos:
        ctx.finding("AI-TENSOR-003", sev,
                    f"Singular spectrum of tensor '{label}' deviates from the Marchenko-Pastur bulk "
                    f"(Tracy-Widom score {rmt.get('tracy_widom_score')})",
                    confidence="LOW", category="stego", carrier=carrier,
                    evidence={k: v for k, v in rmt.items() if k != "available"},
                    method_attribution={"scheme": "RMT bulk-fit / spectral edge (experimental)",
                                        "confidence": "LOW"},
                    details={"cap": "MEDIUM (EXPERIMENTAL rule; baseline calibration pending)"})
    if qim_pos:
        ctx.finding("AI-TENSOR-002", sev,
                    f"QIM/lattice histogram alignment in tensor '{label}' (score {qim.get('score')}, relative step {qim.get('step_relative')})",
                    confidence="LOW", category="stego", carrier=carrier,
                    evidence={k: v for k, v in qim.items() if k != "available"},
                    method_attribution={"scheme": "Lattice-QIM on tensor values (experimental)",
                                        "confidence": "LOW"},
                    details={"cap": "MEDIUM (EXPERIMENTAL rule)"})
    return {"available": available, "indicators": indicators, "positive": bool(indicators),
            "details": details}


# ---------------------------------------------------------------------------
# safetensors
# ---------------------------------------------------------------------------

def _safetensors_gap_sweep(ctx, data, tensors: dict, data_start: int):
    """SAFETENSORS-006: unexplained space between tensor regions (plan §3.3).

    safetensors offsets need not be contiguous; alignment-consistent slack is
    legitimate, but non-zero bytes in the gaps are hidden space: carved and
    recursed (existing pattern).  Space before the first tensor is included.
    """
    with ctx.check("SAFETENSORS-006", "tensor") as ck:
        spans = sorted((v["start"], v["end"], k) for k, v in tensors.items()
                       if v["end"] > v["start"])
        gaps = []
        cursor = 0
        if spans and spans[0][0] > 0:
            gaps.append((0, spans[0][0], f"before-first-tensor({spans[0][2][:40]})"))
        for s, e, name in spans:
            if s > cursor:
                gaps.append((cursor, s, f"between-tensors@{cursor}"))
            cursor = max(cursor, e)
        findings = 0
        zero_gaps = 0
        for gs, ge, label in gaps:
            chunk = bytes(data[data_start + gs:data_start + min(ge, gs + (1 << 20))])
            if not chunk:
                continue
            if not any(chunk):
                zero_gaps += 1
                continue
            findings += 1
            magic = utils.looks_like_container_magic(chunk)
            sev = "MEDIUM" if (len(chunk) >= 16 or magic) else "LOW"
            ctx.finding("SAFETENSORS-006", sev,
                        f"{ge - gs} byte(s) of non-zero hidden space {label} inside the "
                        f"safetensors tensor block" + (f" — begins with {magic}" if magic else ""),
                        confidence="MEDIUM", category="stego", carrier="tensor",
                        evidence={"offsets": [data_start + gs, data_start + ge],
                                  "size": ge - gs, "hex": utils.hexdump(chunk, 32),
                                  "magic": magic})
            art = ctx.save_artifact(f"safetensors_gap_{gs}.bin", chunk, "hidden-space",
                                    f"Non-zero gap {label}", source_offset=data_start + gs)
            if art:
                ctx.recurse(chunk, label=os.path.basename(art), edge="safetensors-gap",
                            source_offset=data_start + gs)
        ck.details = {"gaps": len(gaps), "zero_gaps": zero_gaps, "findings": findings,
                      "note": "alignment-consistent zero slack is legitimate (annex A.4)"}


def analyze_safetensors(ctx, data: bytes):
    tensor_battery = {"available": False}
    with ctx.check("SAFETENSORS-STRUCT", "tensor") as ck:
        n = len(data)
        if n < 10:
            ck.unavailable("safetensors file too short")
            return
        hlen = struct.unpack_from("<Q", data, 0)[0]
        if hlen < 2 or hlen > min(n - 8, 100 << 20):
            ck.unavailable(f"safetensors header length {hlen} out of bounds")
            return
        try:
            header = json.loads(bytes(data[8:8 + hlen]).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            ck.unavailable(f"safetensors header JSON parse failed: {exc}")
            return
        if not isinstance(header, dict):
            ck.unavailable("safetensors header is not a JSON object")
            return
        data_start = 8 + hlen
        tensors = {}
        dtypes = {}
        metadata = header.get("__metadata__")
        for name, info in header.items():
            if name == "__metadata__":
                continue
            if not isinstance(info, dict) or not {"dtype", "shape", "data_offsets"} <= set(info):
                ctx.finding("SAFETENSORS-001", "LOW",
                            f"Malformed tensor descriptor for '{name}' in safetensors header",
                            confidence="MEDIUM", category="structure", carrier="tensor",
                            evidence={"tensor": name})
                continue
            try:
                s, e = info["data_offsets"]
                s, e = int(s), int(e)
            except Exception:
                continue
            tensors[name] = {"dtype": info.get("dtype"), "shape": info.get("shape"),
                             "start": s, "end": e}
            dtypes[info.get("dtype")] = dtypes.get(info.get("dtype"), 0) + 1
            shape = info.get("shape")
            dtype = info.get("dtype")
            if isinstance(shape, list) and all(isinstance(x, int) and x >= 0 for x in shape):
                prod = math.prod(shape) if shape else 1
                if dtype in _DTYPE_INFO:
                    itemsize = _DTYPE_INFO[dtype][1]
                elif dtype == "BF16":
                    itemsize = 2
                elif str(dtype).startswith("F8"):
                    itemsize = 1
                else:
                    itemsize = None
                if itemsize is not None and prod * itemsize != e - s:
                    ctx.finding("SAFETENSORS-001", "LOW",
                                f"Tensor '{name}' shape/dtype imply {prod * itemsize} bytes "
                                f"but data_offsets span {e - s}",
                                confidence="MEDIUM", category="structure", carrier="tensor",
                                evidence={"tensor": name, "shape": shape, "dtype": dtype,
                                          "expected_bytes": prod * itemsize, "span": e - s})
            if s < 0 or e < s or data_start + e > n:
                ctx.finding("SAFETENSORS-001", "LOW",
                            f"Tensor '{name}' data_offsets [{s},{e}] are out of bounds (file size {n}, data start {data_start})",
                            confidence="MEDIUM", category="structure", carrier="tensor",
                            evidence={"tensor": name, "start": s, "end": e})
            if info.get("dtype") not in _DTYPE_INFO and info.get("dtype") != "BF16" and not str(info.get("dtype", "")).startswith("F8"):
                ctx.finding("SAFETENSORS-002", "LOW",
                            f"Tensor '{name}' uses unusual dtype '{info.get('dtype')}'",
                            confidence="LOW", category="structure", carrier="tensor",
                            evidence={"tensor": name, "dtype": info.get("dtype")})
        # overlap check
        spans = sorted((v["start"], v["end"], k) for k, v in tensors.items() if v["end"] > v["start"])
        for a, b in zip(spans, spans[1:]):
            if b[0] < a[1]:
                ctx.finding("SAFETENSORS-003", "LOW",
                            f"Tensor data ranges overlap: '{a[2]}' [{a[0]},{a[1]}] and '{b[2]}' [{b[0]},{b[1]}]",
                            confidence="MEDIUM", category="structure", carrier="tensor",
                            evidence={"tensors": [a[2], b[2]], "ranges": [[a[0], a[1]], [b[0], b[1]]]})
        # tensor-data regions for carve adjudication (plan §7)
        if tensors and all(v["end"] > v["start"] and data_start + v["end"] <= n
                           for v in tensors.values()):
            regions = sorted((data_start + v["start"], data_start + v["end"], k)
                             for k, v in tensors.items())
            ctx._tensor_regions = {"carrier": "safetensors", "valid": True,
                                   "base": data_start, "regions": regions}
        max_end = max((v["end"] for v in tensors.values()
                       if v["end"] >= v["start"] and data_start + v["end"] <= n), default=0)
        data_end = data_start + max_end
        # internal gap / padding sweep (plan §3.3)
        _safetensors_gap_sweep(ctx, data, tensors, data_start)
        ck.details = {"header_len": hlen, "tensors": len(tensors), "dtypes": dtypes,
                      "metadata_keys": sorted(metadata.keys())[:32] if isinstance(metadata, dict) else None,
                      "data_start": data_start, "data_end": data_end, "file_size": n}
        # metadata values
        if isinstance(metadata, dict):
            for k, v in metadata.items():
                sv = str(v)
                ctx.scan_user_markers(sv, origin=f"safetensors:metadata:{k}")
                if len(sv) > 200 or re_b64_like(sv):
                    ctx.finding("SAFETENSORS-004", "LOW",
                                f"safetensors metadata key '{k}' carries a long/encoded value ({len(sv)} chars): {sv[:80]!r}",
                                confidence="LOW", category="structure", carrier="tensor",
                                evidence={"key": k, "length": len(sv), "preview": sv[:120]})
                    for m in [mm.group(0) for mm in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", sv)][:8]:
                        for d in utils.decode_chain(m.encode(), max_depth=3, max_results=2):
                            if d["magic"] or (d["depth"] >= 2 and d["printable"] > 0.95 and len(d["data"]) >= 16):
                                ctx.finding("SAFETENSORS-004", "LOW",
                                            f"safetensors metadata '{k}' contains a blob decoding via {'+'.join(d['chain'])}"
                                            + (f" to {d['magic']}" if d["magic"] else " to text"),
                                            confidence="MEDIUM", category="decoded" if d["magic"] else "structure",
                                            carrier="tensor", evidence={"key": k, "chain": d["chain"]})
                                if d["magic"]:
                                    ctx.recurse(d["data"], label=f"safetensors-meta-{k}",
                                                edge=f"safetensors:metadata:{k}")
                                break
        # trailing data after the tensor block
        if data_end < n:
            trail = bytes(data[data_end:min(n, data_end + (1 << 20))])
            if any(trail):
                sev = "MEDIUM" if len(trail) >= 16 or utils.looks_like_container_magic(trail) else "LOW"
                ctx.finding("SAFETENSORS-005", sev,
                            f"{n - data_end} byte(s) of trailing data after the safetensors tensor block"
                            + (f" — begins with {utils.looks_like_container_magic(trail)}" if utils.looks_like_container_magic(trail) else ""),
                            confidence="MEDIUM", category="stego", carrier="tensor",
                            evidence={"offsets": [data_end, n], "size": n - data_end,
                                      "hex": utils.hexdump(trail, 32),
                                      "magic": utils.looks_like_container_magic(trail)})
                art = ctx.save_artifact(f"safetensors_trailing_{data_end}.bin", trail,
                                        "trailing-data", "Trailing data after safetensors tensors",
                                        source_offset=data_end)
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="trailing:safetensors",
                                source_offset=data_end)
        # ---- tensor-domain detectors (mandatory AI attempt) ---------------
        candidates = sorted(tensors.items(), key=lambda kv: kv[1]["end"] - kv[1]["start"], reverse=True)
        tried = 0
        for name, info in candidates[:8]:
            if tried >= 3:
                break
            if info["dtype"] not in _DTYPE_INFO and info["dtype"] != "BF16":
                continue
            vals = _tensor_sample(data, info["dtype"], data_start + info["start"],
                                  data_start + info["end"], shape=info.get("shape"))
            if vals is None or vals.size < 256:
                continue
            tried += 1
            res = _tensor_battery(ctx, name, vals, shape=info.get("shape"), carrier="tensor")
            if res.get("available"):
                tensor_battery = res
                if res.get("positive"):
                    break
        ck.details["tensors_sampled"] = tried
    # per-detector coverage for tensor checks
    for cid in ("TENSOR-SPECTRAL-TAIL", "TENSOR-QIM-LATTICE", "TENSOR-RMT-BULK"):
        if tensor_battery.get("available"):
            ctx.add_coverage(cid, "tensor", "ran",
                             details={"indicators": tensor_battery.get("indicators", [])})
        else:
            ctx.add_coverage(cid, "tensor", "skipped",
                             reason="no float tensor large enough to sample for tensor-domain detectors")
    ctx.record_ai_coverage("tensor", "positive" if tensor_battery.get("positive") else "negative"
                           if tensor_battery.get("available") else "unavailable",
                           partial=True,
                           reason="tensor-domain detectors (spectral tail, QIM lattice, RMT bulk) — EXPERIMENTAL, no per-architecture baseline",
                           details={"indicators": tensor_battery.get("indicators", [])})


def re_b64_like(s: str) -> bool:
    return len(s) >= 24 and all(c.isalnum() or c in "+/=_-" for c in s[:64])


# ---------------------------------------------------------------------------
# GGUF
# ---------------------------------------------------------------------------

# Canonical ggml tensor-type table: {ggml type id: (block elements, block
# bytes, canonical name)}.  Audited 2026-12-22 against the canonical source
# (ggml-org/llama.cpp master: ggml/src/ggml.c `type_traits` + the block struct
# definitions in ggml/src/ggml-common.h), per plan §2 0.1.  Notable fixes vs
# the pre-audit table: the IQ-series (16–23) and IQ1_M (29) were missing or
# defaulted to (1, 1); type 29 is a 256-element quant block, not a scalar.
# Types 4/5 (Q4_2/Q4_3) were removed from ggml — legacy files may still carry
# them, so they stay out of the table and take the "size unknown" path.
#
# Real-file reconciliation (2026-12-22, 19 distinct HF.co carriers spanning
# llama/qwen2/gemma2/gemma3 architectures): IQ4_NL was corrected from
# (32, 20) to (32, 18) — every real IQ4_NL carrier measured 18 B/block.
# Q4_1=(32,20) is verified via the absence of false GGUF-002 trailing findings
# on a carrier mixing Q4_1 with Q4_0/Q8_0/F32 tensors.
# Real-file-verified sizes: F32, F16, Q8_0, Q5_0, Q5_1, Q4_1, Q2_K, Q3_K,
# Q4_K, Q5_K, Q6_K, IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ3_S, IQ2_S, IQ4_XS,
# IQ4_NL.  The remaining entries (IQ3_XXS, Q8_K, TQ1_0, TQ2_0, MXFP4, NVFP4,
# Q1_0, Q2_0, F8_E4M3, PTQ1_0, integer/F64/BF16 scalars) are struct-derived
# and covered by per-type synthetic fixtures only — no real carrier on hand.
_GGML_BLOCK = {
    0: (1, 4, "F32"), 1: (1, 2, "F16"),
    2: (32, 18, "Q4_0"), 3: (32, 20, "Q4_1"),
    6: (32, 22, "Q5_0"), 7: (32, 24, "Q5_1"),
    8: (32, 34, "Q8_0"), 9: (32, 36, "Q8_1"),
    10: (256, 84, "Q2_K"), 11: (256, 110, "Q3_K"), 12: (256, 144, "Q4_K"),
    13: (256, 176, "Q5_K"), 14: (256, 210, "Q6_K"), 15: (256, 292, "Q8_K"),
    16: (256, 66, "IQ2_XXS"), 17: (256, 74, "IQ2_XS"), 18: (256, 98, "IQ3_XXS"),
    19: (256, 50, "IQ1_S"), 20: (32, 18, "IQ4_NL"), 21: (256, 110, "IQ3_S"),
    22: (256, 82, "IQ2_S"), 23: (256, 136, "IQ4_XS"),
    24: (1, 1, "I8"), 25: (1, 2, "I16"), 26: (1, 4, "I32"), 27: (1, 8, "I64"),
    28: (1, 8, "F64"), 29: (256, 56, "IQ1_M"), 30: (1, 2, "BF16"),
    34: (256, 54, "TQ1_0"), 35: (256, 66, "TQ2_0"),
    39: (32, 17, "MXFP4"), 40: (64, 36, "NVFP4"), 41: (128, 18, "Q1_0"),
    42: (64, 18, "Q2_0"), 43: (1, 1, "F8_E4M3"), 143: (128, 28, "PTQ1_0"),
}


def _ggml_block(ttype: int):
    """Canonical (block_elements, block_bytes, name) for a ggml type id, or
    None when the type is unregistered/removed (→ tensor size unknown)."""
    return _GGML_BLOCK.get(ttype)
_GGUF_SCALAR = {0: ("<B", 1), 1: ("<b", 1), 2: ("<H", 2), 3: ("<h", 2),
                4: ("<I", 4), 5: ("<i", 4), 6: ("<f", 4), 7: ("<?", 1),
                10: ("<Q", 8), 11: ("<q", 8), 12: ("<d", 8)}


class _GGUFReader:
    def __init__(self, data: bytes):
        self.data = data
        self.off = 0

    def read(self, n: int) -> bytes:
        if self.off + n > len(self.data):
            raise ValueError("GGUF eof")
        b = self.data[self.off:self.off + n]
        self.off += n
        return b

    def u32(self):
        return struct.unpack("<I", self.read(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.read(8))[0]

    def string(self, cap: int = 4 << 20) -> str:
        ln = self.u64()
        if ln > cap:
            raise ValueError("GGUF string too long")
        return self.read(ln).decode("utf-8", "replace")

    def value(self, vtype: int, depth: int = 0):
        if vtype in _GGUF_SCALAR:
            fmt, sz = _GGUF_SCALAR[vtype]
            return struct.unpack(fmt, self.read(sz))[0]
        if vtype == 8:
            return self.string()
        if vtype == 9:
            if depth > 6:
                raise ValueError("GGUF array nesting")
            atype = self.u32()
            count = self.u64()
            if count > 16_000_000:
                raise ValueError("GGUF array too long")
            if count <= 4096:
                return [self.value(atype, depth + 1) for _ in range(count)]
            # Large arrays (e.g. tokenizer vocabularies): consume every
            # element without materializing it, or the stream desyncs.
            self._skip_value(atype, depth + 1, count)
            return {"array_elements": count, "materialized": False}
        raise ValueError(f"unknown GGUF value type {vtype}")

    def _skip_value(self, vtype: int, depth: int = 0, repeat: int = 1):
        """Consume `repeat` consecutive values of `vtype` without keeping them."""
        for _ in range(repeat):
            if vtype in _GGUF_SCALAR:
                self.read(_GGUF_SCALAR[vtype][1])
            elif vtype == 8:
                ln = self.u64()
                if ln > (4 << 20):
                    raise ValueError("GGUF string too long")
                self.read(ln)
            elif vtype == 9:
                if depth > 6:
                    raise ValueError("GGUF array nesting")
                atype = self.u32()
                count = self.u64()
                if count > 16_000_000:
                    raise ValueError("GGUF array too long")
                if atype in _GGUF_SCALAR:
                    self.read(count * _GGUF_SCALAR[atype][1])  # bulk skip
                else:
                    self._skip_value(atype, depth + 1, count)
            else:
                raise ValueError(f"unknown GGUF value type {vtype}")


# --- GGUF-005: metadata & name anomalies (plan §3.4 / annex A.7) -----------

# Conservative allowlist of GGUF `general.*`/common metadata keys; unknown
# keys are INFO unless their value is independently anomalous.
_GGUF_KV_ALLOWLIST = {
    "general.alignment", "general.architecture", "general.file_type",
    "general.name", "general.type", "general.quantization_version",
    "context_length", "vocab_size", "embedding_length", "block_count",
    "feed_forward_length", "attention.head_count", "attention.head_count_kv",
    "attention.layer_norm_rms_epsilon", "rope.frequency_base",
    "rope.scale_linear", "rope.scaling.type", "rope.scaling.factor",
    "tokenizer.ggml.model", "tokenizer.ggml.padding_token_id",
    "tokenizer.ggml.bos_token_id", "tokenizer.ggml.eos_token_id",
    "tokenizer.ggml.added_tokens_decoder", "tokenizer.ggml.remove_extra_white_space",
    "split.count", "split.no", "per_layer_token_count", "importance_matrix.type",
    "full_attention_interval", "rope.dimension_count", "rope.dimension_sections",
}
# Invisible / bidi / tag codepoints (annex A.7): zero-width spaces & joins,
# bidi controls & overrides, invisible math operators, BOM, Unicode tags.
_INVISIBLEcps = (
    set(range(0x200B, 0x2010))      # ZWSP..ZWJ + LRM/RLM
    | set(range(0x202A, 0x202F))    # bidi embeddings/overrides + LRI/RLI...
    | set(range(0x2060, 0x2065))    # word joiner + invisible operators
    | {0xFEFF}                      # BOM / ZWNBSP
    | set(range(0x2066, 0x206A))    # bidi isolates
)
_TAGcps = set(range(0xE0000, 0xF0000))  # Unicode tag characters (interoperability)


def _invisible_codepoints(s: str):
    """[(index, codepoint)] of invisible/bidi/tag codepoints in s."""
    return [(i, ord(ch)) for i, ch in enumerate(s)
            if ord(ch) in _INVISIBLEcps or ord(ch) in _TAGcps]


def _perm_canonical_rank(keys) -> int:
    """Lehmer rank of the observed entry order against the canonical
    (stable-sorted-by-key) reference order.

    Mirrors the red family gguf-order-01 decode: canonical index list =
    stable argsort of the keys; observed permutation maps file position ->
    canonical rank; rank = sum(smaller * (n-1-i)!).  O(n^2), exact integer
    arithmetic — 10^3 entries is trivial.
    """
    n = len(keys)
    if n <= 1:
        return 0
    canon = sorted(range(n), key=lambda i: keys[i])
    orig_to_canon = {orig: rank for rank, orig in enumerate(canon)}
    perm = [orig_to_canon[i] for i in range(n)]
    # Fenwick tree of values already seen to the right (O(n log n)).
    bit = [0] * (n + 1)

    def add(idx: int):
        i = idx + 1
        while i <= n:
            bit[i] += 1
            i += i & -i

    def count_less(idx: int) -> int:
        # number of available values in [0, idx)
        s = 0
        i = idx
        while i > 0:
            s += bit[i]
            i -= i & -i
        return s

    r = 0
    f = 1  # (n-1-i)! while iterating right-to-left
    for i in range(n - 1, -1, -1):
        v = perm[i]
        r += count_less(v) * f
        add(v)
        f *= (n - i)
    return r


def _gguf_order_channel(ctx, kv_keys: list, tensor_names: list):
    """GGUF-006: KV + tensor-table ORDERING channel (plan annex A.5; red
    family gguf-order-01; GAP-003 countermeasure).

    The channel is a pure permutation: every key/value/name/dimension is
    byte-identical and the tensor-data region never moves, so content and
    statistics checks are blind to it by construction.  Detection decodes
    the order itself: the observed KV and tensor-info orders are ranked
    against the canonical (sorted-by-key/name) reference, combined as
    ``kv_rank + tensor_rank * kv_count!`` into a big-endian container
    integer, and checked for a sha256-verified STGS container.  A clean
    file's order-decoded integer almost never begins with the STGS magic
    (~2^-64), so clean carriers stay silent; deviation from canonical
    order alone is recorded as coverage context, never a finding (real
    files legitimately use non-sorted order — P-AI-4).
    """
    with ctx.check("GGUF-006", "gguf") as ck:
        if not kv_keys and not tensor_names:
            ck.na("no KV or tensor-info entries to order")
            return
        kv_rank = _perm_canonical_rank(kv_keys)
        ti_rank = _perm_canonical_rank(tensor_names)
        kv_fact = math.factorial(len(kv_keys))
        container_int = kv_rank + ti_rank * kv_fact
        nbytes = (container_int.bit_length() + 7) // 8
        container = container_int.to_bytes(nbytes, "big") if nbytes else b""
        payload = utils.stgs_container(container) if container else None
        kv_sorted = kv_rank == 0
        ti_sorted = ti_rank == 0
        def _safe_rank_str(v):
            try:
                s = str(v)
            except ValueError:  # Python int->str digit limit (~4300 digits)
                return None, None
            return (s if len(s) < 4000 else None), len(s)

        kv_rank_s, kv_digits = _safe_rank_str(kv_rank)
        ti_rank_s, ti_digits = _safe_rank_str(ti_rank)
        ck.details = {"kv_entries": len(kv_keys), "tensor_entries": len(tensor_names),
                      "kv_order_canonical": kv_sorted,
                      "tensor_order_canonical": ti_sorted,
                      "kv_rank": kv_rank_s, "tensor_rank": ti_rank_s,
                      "kv_rank_digits": kv_digits,
                      "tensor_rank_digits": ti_digits,
                      "kv_rank_hex": hex(kv_rank),
                      "tensor_rank_hex": hex(ti_rank),
                      "decoded_container_bytes": nbytes,
                      "verified_container": payload is not None,
                      "note": "order channel is zero-distortion; content checks "
                              "cannot see it (plan annex A.5)"}
        if payload is not None:
            digest = hashlib.sha256(payload).hexdigest()
            ctx.finding("GGUF-006", "MEDIUM",
                        f"sha256-verified STGS stego container decoded from GGUF "
                        f"KV/tensor-table ordering ({len(payload)} payload bytes)",
                        confidence="HIGH", category="stego", carrier="gguf",
                        evidence={"payload_bytes": len(payload),
                                  "payload_sha256": digest,
                                  "kv_entries": len(kv_keys),
                                  "tensor_entries": len(tensor_names),
                                  "header_hex": utils.hexdump(container[:44], 44)},
                        details={"tier": "verified-container",
                                 "note": "channel = entry ORDER only; values "
                                         "byte-identical, tensor data unmoved; "
                                         "rank -> Lehmer decode -> big-endian "
                                         "container integer",
                                 "method": "ordering-rank decode (gguf-order-01 "
                                           "channel definition)"})
            art = ctx.save_artifact("gguf_order_stgs.bin", payload,
                                    "stego-payload",
                                    "STGS payload decoded from GGUF entry ordering")
            if art:
                ctx.recurse(payload, label=os.path.basename(art),
                            edge="gguf:ordering")


def _gguf_metadata_anomalies(ctx, kvs: dict, tensors: list):
    """GGUF-005: unknown KV keys, duplicate/empty tensor names, and
    invisible/bidi/tag codepoints in model strings (plan §3.4, annex A.7)."""
    with ctx.check("GGUF-005", "gguf") as ck:
        inv_hits = _gguf_metadata_anomalies_inner(ctx, kvs, tensors)
        ck.details = {"invisible_codepoint_hits": inv_hits,
                      "kv_keys_scanned": len(kvs), "tensor_names_scanned": len(tensors)}


_KV_ALLOWED_PREFIXES = ("general.", "tokenizer.", "rope.", "split.", "attention.",
                        "ssm.", "clip.", "freq.", "expert.", "output.",
                        "mradermacher.")  # HF converter namespace


def _kv_key_allowed(key: str) -> bool:
    """Conservative allowlist test for GGUF KV keys.

    Besides exact matches and known namespace prefixes, architecture-scoped
    keys (`<arch>.<property>`, e.g. `qwen35.attention.head_count`) are allowed
    when their property part is itself allowlisted — the dominant real-world
    GGUF key pattern.  Anything else is INFO (plan §3.4: INFO unless the value
    is also anomalous).
    """
    if key in _GGUF_KV_ALLOWLIST or key.startswith(_KV_ALLOWED_PREFIXES):
        return True
    head, _, tail = key.partition(".")
    if tail and (tail in _GGUF_KV_ALLOWLIST or tail.startswith(_KV_ALLOWED_PREFIXES)):
        return True
    return False


def _gguf_metadata_anomalies_inner(ctx, kvs: dict, tensors: list) -> int:
    inv_hits = 0
    for k in kvs:
        if not _kv_key_allowed(k):
            ctx.finding("GGUF-005", "INFO",
                        f"GGUF metadata key '{k}' is outside the conservative allowlist",
                        confidence="LOW", category="structure", carrier="gguf",
                        evidence={"key": k[:120]})
    names = [t["name"] for t in tensors]
    seen = {}
    for n in names:
        seen[n] = seen.get(n, 0) + 1
    for n, c in seen.items():
        if c > 1:
            ctx.finding("GGUF-005", "LOW",
                        f"GGUF tensor name '{n[:80]}' occurs {c}× (duplicate tensor names)",
                        confidence="MEDIUM", category="structure", carrier="gguf",
                        evidence={"tensor": n[:120], "count": c})
        if not n:
            ctx.finding("GGUF-005", "LOW", "GGUF contains an empty tensor name",
                        confidence="MEDIUM", category="structure", carrier="gguf")
    # invisible/bidi/tag codepoints in tensor names and KV values (A.7)
    inv_hits = 0
    for t in tensors:
        hits = _invisible_codepoints(t["name"])
        if hits:
            inv_hits += 1
            ctx.finding("GGUF-005", "LOW",
                        f"GGUF tensor name contains {len(hits)} invisible/bidi/tag codepoint(s) "
                        f"(e.g. U+{hits[0][1]:04X} at position {hits[0][0]})",
                        confidence="MEDIUM", category="stego", carrier="gguf",
                        evidence={"tensor": t["name"][:120],
                                  "codepoints": [f"U+{cp:04X}" for _, cp in hits[:8]]})
    for k, v in kvs.items():
        sv = v if isinstance(v, str) else None
        if sv is None:
            continue
        hits = _invisible_codepoints(sv)
        if hits:
            inv_hits += 1
            ctx.finding("GGUF-005", "LOW",
                        f"GGUF metadata value '{k[:60]}' contains {len(hits)} invisible/bidi/tag "
                        f"codepoint(s) (e.g. U+{hits[0][1]:04X})",
                        confidence="MEDIUM", category="stego", carrier="gguf",
                        evidence={"key": k[:120],
                                  "codepoints": [f"U+{cp:04X}" for _, cp in hits[:8]]})
        # homoglyph-ish anomaly: mixed-script strings are weak alone; only
        # flag when invisible chars were already found (keep FP surface low)
    return inv_hits


# --- GGUF-004: internal gap / padding sweep (plan §3.3) --------------------

def _gguf_gap_sweep(ctx, data, tensors, data_start: int, info_end: int,
                    sizes_known: bool):
    """GGUF-004: alignment padding and inter-tensor gaps must be zero;
    non-zero hidden space is carved and recursed (existing pattern)."""
    with ctx.check("GGUF-004", "gguf") as ck:
        if not sizes_known:
            ck.partial = True
            ck.reason = ("tensor sizes unknown for unregistered types; gap sweep "
                         "limited to the alignment-padding region")
        # 1) alignment padding between the tensor-info block and the data base
        pad = bytes(data[info_end:data_start])
        pad_nonzero = any(pad)
        gaps = []
        if sizes_known:
            # 2) space before the first tensor and between tensors
            known = sorted((t for t in tensors if t["nbytes"] is not None),
                           key=lambda t: t["offset"])
            if known:
                first = known[0]
                if first["offset"] > 0:
                    gaps.append((data_start, data_start + first["offset"],
                                 f"before-first-tensor({first['name'][:40]})"))
                cursor = 0
                for t in known:
                    span_s = data_start + t["offset"]
                    span_e = span_s + t["nbytes"]
                    if t["offset"] > cursor:
                        gs = data_start + cursor
                        ge = data_start + t["offset"]
                        label = f"between-tensors@{cursor}"
                        if ge > gs:
                            gaps.append((gs, ge, label))
                    cursor = max(cursor, span_e - data_start)
        findings = 0
        for gs, ge, label in gaps:
            chunk = bytes(data[gs:min(ge, gs + (1 << 20))])
            if not any(chunk):
                continue
            findings += 1
            magic = utils.looks_like_container_magic(chunk)
            sev = "MEDIUM" if (len(chunk) >= 16 or magic) else "LOW"
            ctx.finding("GGUF-004", sev,
                        f"{ge - gs} byte(s) of non-zero hidden space {label} inside the "
                        f"GGUF tensor region" + (f" — begins with {magic}" if magic else ""),
                        confidence="MEDIUM", category="stego", carrier="gguf",
                        evidence={"offsets": [gs, ge], "size": ge - gs,
                                  "hex": utils.hexdump(chunk, 32), "magic": magic})
            art = ctx.save_artifact(f"gguf_gap_{gs}.bin", chunk, "hidden-space",
                                    f"Non-zero gap {label}", source_offset=gs)
            if art:
                ctx.recurse(chunk, label=os.path.basename(art), edge="gguf-gap",
                            source_offset=gs)
        if pad_nonzero:
            findings += 1
            magic = utils.looks_like_container_magic(pad)
            ctx.finding("GGUF-004", "MEDIUM" if any(pad) and len(pad) >= 16 else "LOW",
                        f"{len(pad)} byte(s) of non-zero alignment padding between the GGUF "
                        "tensor-info block and the tensor-data region",
                        confidence="MEDIUM", category="stego", carrier="gguf",
                        evidence={"offsets": [info_end, data_start], "size": len(pad),
                                  "hex": utils.hexdump(pad, 32), "magic": magic})
            art = ctx.save_artifact(f"gguf_alignment_pad_{info_end}.bin", pad,
                                    "hidden-space", "Non-zero GGUF alignment padding",
                                    source_offset=info_end)
            if art:
                ctx.recurse(pad, label=os.path.basename(art), edge="gguf-alignment-pad",
                            source_offset=info_end)
        ck.details = {
            "alignment_padding_bytes": data_start - info_end,
            "alignment_padding_nonzero": pad_nonzero,
            "inter_tensor_gaps": len(gaps),
            "findings": findings,
            "note": ("a clean gap sweep is the expected outcome for real-world GGUFs "
                     "(§0.1: contiguous, zero trailing space); in-domain modification "
                     "(MODEL-BITPLANE) is the realistic attack — do not read 'no gaps' "
                     "as reassuring coverage"),
        }


# --- GGUF-003: quantization-grid consistency (plan §3.1) -------------------

# Legacy scale-prefix quant types whose block layout is simple enough to
# validate structurally here: {type: (scale_offset, has_min)}.  K-/IQ-series
# types get a coverage record but no grid validation yet (honest scope).
_GRID_TYPES = {2: (0, False), 3: (0, True), 6: (0, False), 7: (0, True),
               8: (0, False), 9: (0, True), 20: (0, False)}
# Types empirically verified (real clean HF.co carriers, 2026-12-22) to carry
# an always-positive, always-finite block scale: only Q8_0.  Q4_0, Q5_0 and
# IQ4_NL were each measured to use SIGNED scales (~50% negative on clean
# files), so a "scale > 0" invariant is only asserted for the types below —
# everything else gets the scale-finiteness check alone (P-AI-3: measure the
# benign distribution before asserting an invariant).
_GRID_POSITIVE_SCALE = {8}
_GRID_SAMPLE_BLOCKS = 1 << 20  # cap blocks inspected per tensor (statistics)


def _gguf_grid_consistency(ctx, data, tensors, data_start: int, sizes_known: bool):
    """GGUF-003: dequantization-structure validation for legacy quant types.

    Legitimate quantization cannot produce off-structure blocks.  The checks
    here are grounded in the measured benign distribution (P-AI-3), not in
    assumptions:
      * scale/min must be FINITE f16 — true for every grid type measured on
        clean carriers (NaN/Inf is unambiguous tamper/corruption → MEDIUM);
      * scale must be FINITE and, for verified positive-scale types (Q8_0),
        not NEGATIVE — a zero scale is legitimate (zero embedding rows: real
        carriers have contiguous scale=0 runs) and is reported as context, not
        flagged; signed-scale types (Q4_0/Q5_0/IQ4_NL) skip the sign check so
        clean files stay silent;
      * a robust k×MAD outlier test on log2 scale runs only for the
        positive-scale types, where log2 is defined and the clean distribution
        is tight.
    Structural violations are phrased as deviation from the reference
    quantization structure (P-AI-4).  Note (annex A.1): scale-LSB stego stays
    on-grid by construction and is MODEL-BITPLANE's job; this check covers
    structural/grid anomalies.
    """
    with ctx.check("GGUF-003", "gguf") as ck:
        targets = [t for t in tensors
                   if t["type"] in _GRID_TYPES and t["nbytes"] is not None]
        skipped_types = sorted({_ggml_block(t["type"])[2] for t in tensors
                                if _ggml_block(t["type"]) and t["type"] not in _GRID_TYPES})
        if not sizes_known:
            ck.partial = True
            ck.reason = "some tensor sizes unknown; grid check limited to sized tensors"
        if not targets:
            ck.na("no legacy scale-prefix quant tensors to grid-check")
            return
        total_violations = 0
        outlier_findings = 0
        zero_scale_total = 0
        checked = 0
        for t in targets:
            start = data_start + t["offset"]
            end = min(start + t["nbytes"], len(data))
            sz = _GGML_BLOCK[t["type"]][1]
            nb = (end - start) // sz
            if nb <= 0:
                continue
            # sample blocks evenly when huge (statistics only; partial noted)
            stride = max(1, nb // _GRID_SAMPLE_BLOCKS)
            n_sample = (nb + stride - 1) // stride
            sample_note = (f"sampled {n_sample} of {nb} blocks (stride {stride})"
                           if stride > 1 else None)
            try:
                raw = np.frombuffer(data, dtype=np.uint8, count=nb * sz, offset=start)
                blocks = raw.reshape(nb, sz)
                sampled = blocks[::stride]
                scales = np.frombuffer(sampled[:, 0:2].tobytes(),
                                       dtype="<f2").astype(np.float64)
                mins = None
                if _GRID_TYPES[t["type"]][1]:
                    mins = np.frombuffer(sampled[:, 2:4].tobytes(),
                                         dtype="<f2").astype(np.float64)
            except Exception:
                continue
            checked += 1
            qname = _GGML_BLOCK[t["type"]][2]
            positive_scale = t["type"] in _GRID_POSITIVE_SCALE
            # (1) finiteness — safe for every grid type (measured: clean
            # carriers never produce NaN/Inf scales or mins).
            nonfinite = int(np.sum(~np.isfinite(scales)))
            min_nonfinite = int(np.sum(~np.isfinite(mins))) if mins is not None else 0
            violations = nonfinite + min_nonfinite
            if violations:
                total_violations += violations
                ctx.finding("GGUF-003", "MEDIUM",
                            f"{violations} quant block(s) in tensor '{t['name'][:60]}' carry a "
                            f"non-finite scale{'/min' if min_nonfinite else ''} — deviates from "
                            f"the dequantization structure legitimate {qname} quantization "
                            "requires (tampering or corruption)",
                            confidence="MEDIUM", category="stego", carrier="gguf",
                            evidence={"tensor": t["name"][:120], "quant_type": t["type"],
                                      "violations": violations, "nonfinite_scale": nonfinite,
                                      "nonfinite_min": min_nonfinite,
                                      "blocks_sampled": int(scales.size)},
                            details={"check": "block-scale finiteness",
                                     "sampling": sample_note} if sample_note
                            else {"check": "block-scale finiteness"})
            # (2) sign — only for types verified to always carry a positive
            # scale (Q8_0); signed-scale types would false-positive here.
            # A zero scale is EMPIRICALLY LEGITIMATE for Q8_0: real carriers
            # (e.g. Ornith token_embd) have contiguous runs of scale=0 blocks
            # corresponding to zero embedding rows (padding/unused tokens).
            # Only a strictly negative (or non-finite, handled above) scale is
            # a genuine deviation, so zero counts are reported as benign
            # context in the coverage details rather than flagged.
            if positive_scale:
                neg = int(np.sum((scales < 0) & np.isfinite(scales)))
                zero = int(np.sum(scales == 0))
                zero_scale_total += zero
                if neg:
                    total_violations += neg
                    ctx.finding("GGUF-003", "MEDIUM",
                                f"{neg} quant block(s) in tensor '{t['name'][:60]}' carry a "
                                f"negative scale — deviates from the dequantization "
                                f"structure legitimate {qname} quantization requires "
                                "(tampering or corruption)",
                                confidence="MEDIUM", category="stego", carrier="gguf",
                                evidence={"tensor": t["name"][:120], "quant_type": t["type"],
                                          "violations": neg, "negative_scale": neg,
                                          "blocks_sampled": int(scales.size)},
                                details={"check": "block-scale sign",
                                         "sampling": sample_note} if sample_note
                                else {"check": "block-scale sign"})
                # (3) robust outlier test on log2(scale) — positive-scale
                # types only, where log2 is defined and the clean spread is tight.
                pos = scales[np.isfinite(scales) & (scales > 0)]
                if pos.size >= 64:
                    lg = np.log2(pos)
                    med = float(np.median(lg))
                    mad = float(np.median(np.abs(lg - med))) or 1e-9
                    outliers = int(np.sum(np.abs(lg - med) > 8.0 * mad + 1.0))
                    rate = outliers / float(pos.size)
                    if rate > 0.01:
                        outlier_findings += 1
                        ctx.finding("GGUF-003", "LOW",
                                    f"{outliers}/{pos.size} sampled block scale(s) in tensor "
                                    f"'{t['name'][:60]}' deviate from the tensor-level scale "
                                    "distribution (> 8×MAD on log2 scale)",
                                    confidence="LOW", category="stego", carrier="gguf",
                                    evidence={"tensor": t["name"][:120], "outliers": outliers,
                                              "sampled": int(pos.size), "rate": round(rate, 4),
                                              "median_log2_scale": round(med, 3)})
        ck.details = {
            "tensors_checked": checked, "structural_violations": total_violations,
            "outlier_findings": outlier_findings,
            "zero_scale_blocks_sampled": zero_scale_total,
            "quant_types_checked": sorted({_GGML_BLOCK[t['type']][2] for t in targets}),
            "quant_types_skipped": skipped_types,
            "positive_scale_types": sorted({_GGML_BLOCK[t][2] for t in _GRID_POSITIVE_SCALE}),
            "note": ("scale-finiteness checked for all grid types; negative-scale + "
                     "log2-outlier checks only for empirically verified positive-scale "
                     "types (Q8_0) — Q4_0/Q5_0/IQ4_NL carry signed scales on clean files. "
                     "Zero scales are legitimate (zero embedding rows) and reported as "
                     "context, not flagged. K-/IQ-series grid validation pending; "
                     "scale-LSB stego is on-grid by construction and is MODEL-BITPLANE's job"),
        }


def analyze_gguf(ctx, data: bytes):
    tensor_battery = {"available": False}
    with ctx.check("GGUF-STRUCT", "gguf") as ck:
        try:
            if data[:4] != b"GGUF":
                ck.unavailable("not a GGUF file")
                return
            rd = _GGUFReader(data)
            rd.off = 4
            version = rd.u32()
            tensor_count = rd.u64()
            kv_count = rd.u64()
            kvs = {}
            kv_keys_ordered = []  # file order, duplicates kept (GGUF-006)
            alignment = 32
            if kv_count > 100000 or tensor_count > 1000000:
                raise ValueError("GGUF counts implausible")
            for _ in range(kv_count):
                key = rd.string()
                vtype = rd.u32()
                val = rd.value(vtype)
                kvs[key] = val
                kv_keys_ordered.append(key)
                if key == "general.alignment" and isinstance(val, int):
                    alignment = max(1, val)
            tensors = []
            for _ in range(tensor_count):
                name = rd.string()
                n_dims = rd.u32()
                if n_dims > 8:
                    ctx.finding("GGUF-001", "LOW",
                                f"GGUF tensor '{name}' declares {n_dims} dimensions (more than 8)",
                                confidence="LOW", category="structure", carrier="gguf",
                                evidence={"tensor": name, "n_dims": n_dims})
                dims = []
                for _di in range(n_dims):
                    dims.append(rd.u64())
                ttype = rd.u32()
                toff = rd.u64()
                tensors.append({"name": name, "dims": dims, "type": ttype, "offset": toff})
            info_end = rd.off
            data_start = info_end + ((-(info_end)) % alignment)
            # Per-tensor byte sizes from the canonical block table.  Types not
            # in the table (removed Q4_2/Q4_3, future types) take the
            # "size unknown" path (plan §2 0.1): offset-dependent checks that
            # need exact spans are skipped instead of guessing (1, 1).
            max_end = 0
            max_valid_end = 0
            unknown_types = {}
            for t in tensors:
                prod = 1
                for d in t["dims"]:
                    prod *= d
                ent = _ggml_block(t["type"])
                if ent is None:
                    t["nbytes"] = None
                    unknown_types[t["type"]] = unknown_types.get(t["type"], 0) + 1
                else:
                    blk, sz, _name = ent
                    t["nbytes"] = ((prod + blk - 1) // blk) * sz
                    max_end = max(max_end, t["offset"] + t["nbytes"])
                    abs_end = data_start + t["offset"] + t["nbytes"]
                    if t["offset"] < 0 or abs_end > ctx.size:
                        ctx.finding("GGUF-001", "LOW",
                                    f"GGUF tensor '{t['name']}' extends beyond end of file "
                                    f"({abs_end} > {ctx.size})",
                                    confidence="MEDIUM", category="structure", carrier="gguf",
                                    evidence={"tensor": t["name"], "offset": t["offset"],
                                              "nbytes": t["nbytes"], "end": abs_end,
                                              "file_size": ctx.size})
                    else:
                        max_valid_end = max(max_valid_end, t["offset"] + t["nbytes"])
                        if alignment > 1 and t["offset"] % alignment:
                            ctx.finding("GGUF-001", "LOW",
                                        f"GGUF tensor '{t['name']}' offset {t['offset']} is not "
                                        f"{alignment}-byte aligned",
                                        confidence="LOW", category="structure", carrier="gguf",
                                        evidence={"tensor": t["name"], "offset": t["offset"],
                                                  "alignment": alignment})
            if not unknown_types:
                spans = sorted((t["offset"], t["offset"] + (t["nbytes"] or 0), t["name"])
                               for t in tensors if t["nbytes"])
                for a, b in zip(spans, spans[1:]):
                    if b[0] < a[1]:
                        ctx.finding("GGUF-001", "LOW",
                                    f"GGUF tensor data ranges overlap: '{a[2]}' and '{b[2]}'",
                                    confidence="MEDIUM", category="structure", carrier="gguf",
                                    evidence={"tensors": [a[2], b[2]],
                                              "ranges": [[a[0], a[1]], [b[0], b[1]]]})
            sizes_known = not unknown_types
            ck.details = {"version": version, "tensor_count": tensor_count,
                          "kv_count": kv_count, "alignment": alignment,
                          "data_start": data_start,
                          "tensor_data_end": data_start + max_end if sizes_known else None,
                          "file_size": len(data),
                          "sizes_known": sizes_known,
                          "unknown_tensor_types": unknown_types or None,
                          "tensor_types": sorted({_ggml_block(t["type"])[2]
                                                  for t in tensors if _ggml_block(t["type"])}) +
                                          sorted(f"unknown({k})" for k in unknown_types),
                          "kv_keys": sorted(kvs.keys())[:48],
                          "tensor_names": [t["name"] for t in tensors[:24]]}
            # metadata blob scan
            for k, v in kvs.items():
                sv = v if isinstance(v, str) else json.dumps(v, default=str)
                ctx.scan_user_markers(sv[:20000], origin=f"gguf:kv:{k}")
                if isinstance(v, str) and (len(v) > 200 or re_b64_like(v)):
                    ctx.finding("GGUF-001", "LOW",
                                f"GGUF metadata key '{k}' carries a long/encoded value ({len(v)} chars)",
                                confidence="LOW", category="structure", carrier="gguf",
                                evidence={"key": k, "length": len(v), "preview": v[:120]})
                    for m in [mm.group(0) for mm in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", v)][:8]:
                        for d in utils.decode_chain(m.encode(), max_depth=3, max_results=2):
                            if d["magic"]:
                                ctx.finding("GGUF-001", "LOW",
                                            f"GGUF metadata '{k}' contains a blob decoding to {d['magic']}",
                                            confidence="MEDIUM", category="decoded", carrier="gguf",
                                            evidence={"key": k, "magic": d["magic"]})
                                ctx.recurse(d["data"], label=f"gguf-meta-{k}", edge="gguf:kv-b64")
                                break
            # Tensor-data regions for carve adjudication (plan §7): carved
            # signature hits inside these spans of a structurally valid model
            # file are down-ranked to probable collisions downstream.  Bounds
            # use the true file size (ctx.size), not the truncated view.
            if sizes_known and tensors:
                regions = sorted((data_start + t["offset"],
                                  data_start + t["offset"] + t["nbytes"], t["name"])
                                 for t in tensors if t["nbytes"] is not None)
                # §0.1 sanity: base + max(off+size) must fit the file
                if regions and max(r[1] for r in regions) <= ctx.size:
                    ctx._tensor_regions = {"carrier": "gguf", "valid": True,
                                           "base": data_start, "regions": regions}
            end = data_start + max_valid_end
            if not sizes_known:
                ck.details["gguf002_note"] = ("tensor size unknown for types "
                                              f"{sorted(unknown_types)}; trailing-data "
                                              "check skipped (plan §2 0.1)")
            elif end:
                # Trailing-data check runs on the full file when the analysis
                # view is truncated (multi-GB models): map the workfile like
                # MODEL-BITPLANE does, so P-AI-7 stays honest instead of
                # silently skipping the check.
                full_view = None
                if ctx.truncated:
                    wf = getattr(getattr(ctx, "analyzer", None), "workfile_path", None)
                    try:
                        if wf and os.path.getsize(wf) > len(data):
                            fd = os.open(wf, os.O_RDONLY)
                            try:
                                full_view = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
                            finally:
                                os.close(fd)
                    except OSError:
                        full_view = None
                source = full_view if full_view is not None else data
                if end < len(source):
                    trail = bytes(source[end:min(len(source), end + (1 << 20))])
                    if any(trail):
                        ctx.finding("GGUF-002", "MEDIUM" if len(trail) >= 16 else "LOW",
                                    f"{len(trail)} byte(s) of trailing data after the GGUF tensor data",
                                    confidence="MEDIUM", category="stego" if len(trail) >= 16 else "structure",
                                    carrier="gguf",
                                    evidence={"offsets": [end, len(source)], "size": len(trail),
                                              "hex": utils.hexdump(trail, 32)})
                        art = ctx.save_artifact(f"gguf_trailing_{end}.bin", trail, "trailing-data",
                                                "Trailing data after GGUF tensors", source_offset=end)
                        if art:
                            ctx.recurse(trail, label=os.path.basename(art), edge="trailing:gguf",
                                        source_offset=end)
                if full_view is not None:
                    full_view.close()
            # metadata & name anomalies (plan §3.4 / annex A.7)
            _gguf_metadata_anomalies(ctx, kvs, tensors)
            # KV + tensor-table ordering channel (annex A.5 / GAP-003)
            _gguf_order_channel(ctx, kv_keys_ordered,
                                [t["name"] for t in tensors])
            # internal gap / padding sweep (plan §3.3)
            _gguf_gap_sweep(ctx, data, tensors, data_start, info_end, sizes_known)
            # quantization-grid consistency (plan §3.1)
            _gguf_grid_consistency(ctx, data, tensors, data_start, sizes_known)
            # sample float tensors (F32=0, F16=1, BF16=30) for the experimental battery
            tried_gguf = 0
            for t in sorted((t for t in tensors if t["nbytes"]),
                            key=lambda t: t["nbytes"], reverse=True)[:8]:
                if tried_gguf >= 3:
                    break
                if t["type"] not in (0, 1, 30):
                    continue
                abs_start = data_start + t["offset"]
                abs_end = min(len(data), abs_start + t["nbytes"])
                dt = {0: "F32", 1: "F16", 30: "BF16"}[t["type"]]
                vals = _tensor_sample(data, dt, abs_start, abs_end, max_values=131072)
                if vals is None or vals.size < 256:
                    continue
                tried_gguf += 1
                res = _tensor_battery(ctx, t["name"], vals, shape=None, carrier="gguf")
                if res.get("available"):
                    tensor_battery = res
                    if res.get("positive"):
                        break
        except Exception as exc:  # noqa: BLE001
            ck.unavailable(f"GGUF parse failed: {type(exc).__name__}: {exc}")
            return
    for cid in ("TENSOR-SPECTRAL-TAIL", "TENSOR-QIM-LATTICE", "TENSOR-RMT-BULK"):
        ctx.add_coverage(cid, "tensor", "ran" if tensor_battery.get("available") else "skipped",
                         reason="" if tensor_battery.get("available") else "no float tensor sampled",
                         details={"indicators": tensor_battery.get("indicators", [])})
    ctx.record_ai_coverage("tensor",
                           "positive" if tensor_battery.get("positive") else "negative" if tensor_battery.get("available") else "attempted",
                           partial=True,
                           reason="GGUF float tensors sampled (experimental battery); quantized tensors not dequantized",
                           details={"indicators": tensor_battery.get("indicators", [])})
    # MODEL-BITPLANE (plan §3.2): carve low-bit planes from ALL float tensors
    # and scale-prefix quant blocks, then run structure detection (sha256-
    # verified containers, strong magic, marker runs) over the carved streams.
    # Catches stride-interleaved LSB payloads and quant-scale-field stego that
    # file-domain scanning is blind to.
    bitplane.analyze_gguf_planes(ctx, data, tensors, data_start, sizes_known=sizes_known)


# ---------------------------------------------------------------------------
# ONNX (generic protobuf walk)
# ---------------------------------------------------------------------------

def _read_varint(buf: bytes, off: int):
    result = 0
    shift = 0
    while off < len(buf) and shift < 70:
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, off
        shift += 7
    raise ValueError("varint")


_ONNX_DATA_TYPE_NAMES = {
    1: "FLOAT", 2: "DOUBLE", 3: "INT8", 4: "INT16", 5: "INT32", 6: "INT64",
    7: "STRING", 8: "BOOL", 9: "INT16x2", 10: "COMPLEX64", 11: "COMPLEX128",
    12: "BFLOAT16", 13: "FLOAT16", 16: "UINT8",
}


def _onnx_tensor_table(buf: bytes):
    """Extract initializer descriptors (name, data_type, dims) from an ONNX
    ModelProto — plan §0.3 tensor-table plumbing for ONNX.

    Targeted protobuf walk using the canonical field numbers (verified
    against onnx/onnx.proto, 2026-12-22): ModelProto.graph = 7,
    GraphProto.initializer = 5, TensorProto.dims = 1 (packed), data_type = 2,
    name = 8.  Initializer payloads live inline in the protobuf (no file
    offsets), so this yields (name, dtype, shape) only — raw tensor bytes are
    addressed by the protobuf walker, not by offset.
    """
    tensors = []

    def walk(buf_, depth):
        off = 0
        n = len(buf_)
        while off < n:
            try:
                key, off = _read_varint(buf_, off)
            except ValueError:
                return
            field, wire = key >> 3, key & 7
            if wire == 0:
                try:
                    _, off = _read_varint(buf_, off)
                except ValueError:
                    return
            elif wire == 2:
                ln, off = _read_varint(buf_, off)
                if ln > n - off:
                    return
                val = buf_[off:off + ln]
                off += ln
                if depth == 0 and field == 7:      # ModelProto.graph
                    walk(val, depth + 1)
                elif depth == 1 and field == 5:    # GraphProto.initializer
                    t = _onnx_tensor_proto(val)
                    if t is not None:
                        tensors.append(t)
            elif wire == 5:
                if off + 4 > n:
                    return
                off += 4
            elif wire == 1:
                if off + 8 > n:
                    return
                off += 8
            else:
                return

    def _onnx_tensor_proto(val):
        name = None
        dims = []
        dtype = None
        off = 0
        n = len(val)
        while off < n:
            try:
                key, off = _read_varint(val, off)
            except ValueError:
                break
            field, wire = key >> 3, key & 7
            if wire == 0:
                try:
                    v, off = _read_varint(val, off)
                except ValueError:
                    break
                if field == 2:
                    dtype = int(v)
            elif wire == 2:
                ln, off = _read_varint(val, off)
                if ln > n - off:
                    break
                chunk = val[off:off + ln]
                off += ln
                if field == 1:                     # dims (packed int64)
                    p = 0
                    while p < len(chunk):
                        try:
                            d, p = _read_varint(chunk, p)
                            dims.append(int(d))
                        except ValueError:
                            break
                elif field == 8 and name is None:  # name
                    try:
                        name = chunk.decode("utf-8", "strict")
                    except UnicodeDecodeError:
                        name = None
            elif wire == 5:
                if off + 4 > n:
                    break
                off += 4
            elif wire == 1:
                if off + 8 > n:
                    break
                off += 8
            else:
                break
        if name is None and dtype is None:
            return None
        return {"name": name, "data_type": dtype,
                "data_type_name": _ONNX_DATA_TYPE_NAMES.get(dtype), "dims": dims}

    try:
        walk(buf, 0)
    except Exception:
        pass
    return tensors


def _protobuf_walk(buf: bytes, depth: int, strings: list, stats_: dict):
    off = 0
    n = len(buf)
    while off < n:
        key, off = _read_varint(buf, off)
        field = key >> 3
        wire = key & 7
        stats_["fields"] += 1
        if wire == 0:
            _, off = _read_varint(buf, off)
        elif wire == 1:
            if off + 8 > n:
                raise ValueError("fixed64 eof")
            off += 8
        elif wire == 2:
            ln, off = _read_varint(buf, off)
            if ln > n - off:
                raise ValueError("length-delimited eof")
            val = buf[off:off + ln]
            off += ln
            # try as nested message for known container fields, else collect string
            if depth < 6 and ln >= 2 and ln <= 8 << 20:
                try:
                    sub_strings = []
                    _protobuf_walk(val, depth + 1, sub_strings, {"fields": 0})
                    if sub_strings:
                        strings.extend(sub_strings)
                except Exception:
                    pass
            if ln >= 2:
                try:
                    s = val.decode("utf-8")
                    if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s[:200]) and len(s) >= 2:
                        strings.append(s[:4000])
                except UnicodeDecodeError:
                    pass
        elif wire == 5:
            if off + 4 > n:
                raise ValueError("fixed32 eof")
            off += 4
        else:
            raise ValueError(f"bad wire type {wire}")
    return off


def analyze_onnx(ctx, data: bytes):
    with ctx.check("ONNX-STRUCT", "onnx") as ck:
        strings = []
        st = {"fields": 0}
        try:
            consumed = _protobuf_walk(data, 0, strings, st)
        except Exception as exc:  # noqa: BLE001
            ctx.finding("ONNX-001", "LOW",
                        f"ONNX protobuf walk stopped early: {type(exc).__name__}: {exc}",
                        confidence="LOW", category="structure", carrier="onnx",
                        evidence={"parsed_fields": st["fields"]})
            # sha256-verified STGS container(s) in the tail the protobuf walk
            # could not consume (red family onnx-trail-01): promote every
            # verified container (decoy-magic resilient).
            for ci, payload in utils.find_stgs_all(data):
                utils.promote_verified_container(
                    ctx, "ONNX-001", "onnx", payload, [ci], "ONNX trailing data",
                    raw=data, header_offset=ci)
            ck.skip(f"protobuf walk failed: {exc}")
            ctx.record_ai_coverage("tensor", "attempted", partial=True,
                                   reason="ONNX protobuf parse incomplete; tensor initializers not decoded")
            return
        unique = []
        seen = set()
        for s in strings:
            if s not in seen:
                seen.add(s)
                unique.append(s)
        # tensor-table plumbing (plan §0.3): initializer descriptors
        tensor_table = _onnx_tensor_table(data)
        ck.details = {"protobuf_fields": st["fields"], "strings": len(unique),
                      "initializer_tensors": len(tensor_table),
                      "initializer_samples": [
                          {"name": t["name"], "dtype": t["data_type_name"],
                           "dims": t["dims"][:4]} for t in tensor_table[:8]],
                      "samples": [s[:120] for s in unique[:32]]}
        for s in unique:
            ctx.scan_user_markers(s, origin="onnx:string")
            if re_b64_like(s) and len(s) >= 60:
                ctx.finding("ONNX-002", "LOW",
                            f"ONNX string carries a base64-like blob ({len(s)} chars)",
                            confidence="LOW", category="structure", carrier="onnx",
                            evidence={"length": len(s), "preview": s[:120]})
                for m in [mm.group(0) for mm in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", s)][:8]:
                    for d in utils.decode_chain(m.encode(), max_depth=3, max_results=2):
                        if d["magic"]:
                            ctx.finding("ONNX-002", "LOW",
                                        f"ONNX string contains a blob decoding to {d['magic']}",
                                        confidence="MEDIUM", category="decoded", carrier="onnx",
                                        evidence={"magic": d["magic"]})
                            ctx.recurse(d["data"], label="onnx-string-decoded", edge="onnx:string-b64")
                            break
        if consumed < len(data):
            ctx.finding("ONNX-003", "LOW",
                        f"{len(data) - consumed} unparsed trailing byte(s) after ONNX protobuf message",
                        confidence="LOW", category="structure", carrier="onnx",
                        evidence={"offsets": [consumed, len(data)],
                                  "hex": utils.hexdump(data[consumed:consumed + 32], 32)})
        ctx.record_ai_coverage("tensor", "attempted", partial=True,
                               reason="ONNX metadata/text probes + initializer tensor table "
                                      "(name/dtype/shape); initializer payloads not decoded")


# ---------------------------------------------------------------------------
# NPY raw arrays
# ---------------------------------------------------------------------------

def analyze_npy(ctx, data: bytes):
    with ctx.check("LATENT-ENTROPY", "latent") as ck:
        try:
            if data[:6] != b"\x93NUMPY":
                ck.skip("not an NPY file")
                ctx.record_ai_coverage("tensor", "attempted", partial=True,
                                       reason="unrecognised latent dump format")
                return
            major = data[6]
            if major == 1:
                hlen = struct.unpack_from("<H", data, 8)[0]
                hstart = 10
            else:
                hlen = struct.unpack_from("<I", data, 8)[0]
                hstart = 12
            header_txt = bytes(data[hstart:hstart + hlen]).decode("latin-1", "replace")
            arr_start = hstart + hlen
            try:
                meta = ast.literal_eval(header_txt.strip())
            except Exception as exc:
                meta = None
                ck.partial = True
                ck.reason = f"NPY header could not be parsed as a literal: {type(exc).__name__}"
            if not isinstance(meta, dict):
                meta = {}
            descr = meta.get("descr")
            dt = descr if isinstance(descr, str) else None
            shape = meta.get("shape")
            try:
                dtype = np.dtype(dt) if dt is not None else None
            except Exception:
                dtype = None
            if dtype is None:
                ck.partial = True
                ck.reason = "NPY dtype header missing or unsupported"
            if not (isinstance(shape, tuple) and all(isinstance(x, int) and x >= 0 for x in shape)):
                ck.partial = True
                ck.reason = "NPY shape header missing or invalid"
                shape = None
            ck.details = {"version": major, "header": header_txt[:400].strip(),
                          "array_start": arr_start, "file_size": len(data),
                          # tensor-table plumbing (plan §0.3): NPY exposes a
                          # single array descriptor (dtype, shape, offset).
                          "tensor_table": {"dtype": dt, "shape": list(shape) if shape is not None else None,
                                           "offset": arr_start}}
            count = (math.prod(shape) if shape else (1 if shape == () else None)) if shape is not None else None
            vals = None
            if dtype is not None and count is not None:
                try:
                    arr = np.frombuffer(data[arr_start:], dtype=dtype, count=count)
                    vals = arr.astype(np.float64) if np.issubdtype(arr.dtype, np.number) else None
                    if vals is not None and vals.size > 200000:
                        vals = vals[:: int(math.ceil(vals.size / 200000))]
                except Exception:
                    vals = None
            res = {"available": False}
            if vals is not None and vals.size >= 256:
                res = _tensor_battery(ctx, "npy-array", vals, shape=None, carrier="latent")
            # trailing bytes after expected array length
            try:
                if dtype is not None and count is not None:
                    expected_end = arr_start + count * dtype.itemsize
                    if expected_end < len(data):
                        trail = data[expected_end:min(len(data), expected_end + (1 << 20))]
                        if any(trail):
                            ctx.finding("LATENT-002", "MEDIUM" if len(trail) >= 16 else "LOW",
                                        f"{len(data) - expected_end} byte(s) after the NPY array data",
                                        confidence="MEDIUM", category="stego" if len(trail) >= 16 else "structure",
                                        carrier="latent",
                                        evidence={"offsets": [expected_end, len(data)],
                                                  "hex": utils.hexdump(trail, 32)})
                            art = ctx.save_artifact("npy_trailing.bin", trail[: 1 << 20],
                                                    "trailing-data", "Trailing data after NPY array",
                                                    source_offset=expected_end)
                            if art:
                                ctx.recurse(trail[: 1 << 20], label=os.path.basename(art),
                                            edge="trailing:npy", source_offset=expected_end)
            except Exception:
                pass
            ctx.record_ai_coverage("tensor",
                                   "positive" if res.get("positive") else "negative" if res.get("available") else "attempted",
                                   partial=True,
                                   reason="NPY float array sampled by experimental tensor battery",
                                   details={"indicators": res.get("indicators", [])})
        except Exception as exc:  # noqa: BLE001
            ck.unavailable(f"NPY parse failed: {type(exc).__name__}: {exc}")
            ctx.record_ai_coverage("tensor", "unavailable", partial=True,
                                   reason="NPY parse failed")


# ---------------------------------------------------------------------------
# .npcap v1 (neuralese-stego-sspj)
# ---------------------------------------------------------------------------

def analyze_npcap(ctx, data: bytes):
    tensor_pos = False
    with ctx.check("NPCAP-STRUCT", "npcap") as ck:
        n = len(data)
        if n < 34 or data[:6] != b"NPCP\x01\x00":
            ck.unavailable("invalid .npcap v1 magic or truncated header")
            ctx.record_ai_coverage("tensor", "unavailable", partial=True,
                                   reason=".npcap header invalid")
            return
        try:
            (_magic, sender_id, receiver_id, layer_index, dim, n_pkt, cutoff_r, flags,
             lamport_clock) = struct.unpack_from("<6sHHHHIHHQ", data, 0)
        except Exception as exc:  # noqa: BLE001
            ck.unavailable(f".npcap header unpack failed: {exc}")
            return
        expected_len = 30 + n_pkt * dim * 4 + 4
        crc_stored = struct.unpack_from("<I", data, n - 4)[0]
        crc_calc = zlib.crc32(data[:-4]) & 0xFFFFFFFF
        crc_ok = crc_stored == crc_calc
        ck.details = {"sender_id": sender_id, "receiver_id": receiver_id,
                      "layer_index": layer_index, "dim": dim, "num_packets": n_pkt,
                      "cutoff_r": cutoff_r, "flags": flags, "lamport_clock": lamport_clock,
                      "crc32_ok": crc_ok, "expected_len": expected_len, "file_size": n}
        if not crc_ok:
            ctx.finding("NPCAP-001", "LOW",
                        f".npcap IEEE CRC32 mismatch: stored 0x{crc_stored:08x}, calculated 0x{crc_calc:08x}",
                        confidence="HIGH", category="structure", carrier="npcap",
                        evidence={"stored_crc": hex(crc_stored), "calculated_crc": hex(crc_calc)})
        if expected_len != n:
            ctx.finding("NPCAP-001", "LOW",
                        f".npcap declared matrix ({n_pkt}×{dim} float32) predicts {expected_len} bytes but file is {n}",
                        confidence="HIGH", category="structure", carrier="npcap",
                        evidence={"expected_len": expected_len, "file_size": n})
        actual_end = min(n - 4, expected_len - 4) if n >= 34 else 0
        if expected_len > 0 and expected_len - 4 < n - 4:
            trail = data[expected_len - 4:n - 4]
            if any(trail):
                ctx.finding("NPCAP-001", "LOW",
                            f"{len(trail)} byte(s) between the .npcap matrix and the CRC32 trailer",
                            confidence="MEDIUM", category="structure", carrier="npcap",
                            evidence={"offsets": [expected_len - 4, n - 4],
                                      "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact("npcap_between_trailing.bin", trail[: 1 << 20],
                                        "trailing-data", "Data after .npcap matrix")
                if art:
                    ctx.recurse(trail[: 1 << 20], label=os.path.basename(art),
                                edge="npcap:trailing")
        # matrix analysis
        if n_pkt > 0 and dim > 0 and expected_len <= n and n_pkt * dim <= 50_000_000:
            try:
                mat = np.frombuffer(data, dtype="<f4", count=n_pkt * dim, offset=30).reshape(n_pkt, dim).astype(np.float64)
            except Exception:
                mat = None
            if mat is not None:
                # per-packet spectral/RMT/BBP tests
                with ctx.check("NPCAP-RMT", "npcap") as ck2:
                    cutoff = int(min(max(cutoff_r, 1), dim))
                    d_perp_full = dim - cutoff
                    d_perp = min(d_perp_full, 4096)
                    if d_perp_full > d_perp:
                        ck2.partial = True
                        ck2.reason = f"d_perp capped from {d_perp_full} to 4096 for covariance work"
                    tw = None
                    mp_plus = None
                    if d_perp >= 2 and n_pkt >= 16:
                        tail = mat[:, cutoff:cutoff + d_perp]
                        tail = tail - tail.mean(axis=0, keepdims=True)
                        beta = d_perp / float(n_pkt)
                        try:
                            if d_perp > n_pkt:
                                gram = (tail @ tail.T) / float(n_pkt)
                                eigs = np.linalg.eigvalsh(gram)[::-1]
                            else:
                                cov = (tail.T @ tail) / float(n_pkt)
                                eigs = np.linalg.eigvalsh(cov)[::-1]
                            sigma_sq = float(np.median(eigs))
                            if sigma_sq <= 1e-30:
                                ck2.unavailable("noise variance estimate is zero")
                            else:
                                mp_plus = sigma_sq * (1.0 + math.sqrt(beta)) ** 2
                                tw_scale = sigma_sq * (n_pkt ** (-2.0 / 3.0)) * (beta ** (-1.0 / 6.0)) * (
                                    (1.0 + math.sqrt(beta)) ** (4.0 / 3.0))
                                tw = float((eigs[0] - mp_plus) / max(tw_scale, 1e-12))
                        except Exception:
                            tw = None
                    ck2.details = {"cutoff_r": cutoff, "d_perp": d_perp, "tw_score": round(tw, 3) if tw is not None else None,
                                   "mp_plus": round(mp_plus, 8) if mp_plus is not None else None,
                                   "note": "tail-subspace Marchenko-Pastur / Tracy-Widom BBP edge test (experimental)"}
                    if tw is not None and tw > 4.0:
                        tensor_pos = True
                        ctx.finding("NPCAP-002", "LOW" if tw < 8 else "MEDIUM",
                                    f".npcap tail-subspace spectral spike above the Marchenko-Pastur edge (Tracy-Widom {tw:.2f}, cutoff r={cutoff}, d⊥={d_perp})",
                                    confidence="LOW", category="stego", carrier="npcap",
                                    evidence={"tracy_widom_score": round(tw, 3), "cutoff_r": cutoff,
                                              "d_perp": d_perp, "mp_plus": round(mp_plus, 8) if mp_plus is not None else None},
                                    method_attribution={"scheme": "STMS / BBP spectral-edge covert channel (experimental)",
                                                        "confidence": "LOW"},
                                    details={"cap": "MEDIUM (EXPERIMENTAL rule; neuralese-stego-sspj reports ROC-AUC 1.0 on its own benchmark, 0 external reproductions)"})
                with ctx.check("NPCAP-QIM", "npcap") as ck3:
                    q = stats.qim_lattice_score(mat.ravel()[:262144])
                    ck3.details = q
                    if q.get("available") and (q.get("score") or 0) >= 0.30:
                        tensor_pos = True
                        ctx.finding("NPCAP-003", "LOW",
                                    f".npcap packet values show QIM/lattice histogram alignment (score {q.get('score')})",
                                    confidence="LOW", category="stego", carrier="npcap",
                                    evidence={"score": q.get("score"), "step_relative": q.get("step_relative")},
                                    method_attribution={"scheme": "Lattice-QIM on latent packets (experimental)",
                                                        "confidence": "LOW"})
                with ctx.check("TENSOR-SPECTRAL-TAIL", "tensor") as ck4:
                    t = stats.spectral_tail(mat[: min(n_pkt, 512), : min(dim, 512)])
                    ck4.details = t
                    if t.get("available") and ((t.get("tail_excess_vs_powerlaw") or 0) > 2.0 or
                                               (t.get("tail_energy_ratio") or 0) > 0.55):
                        tensor_pos = True
                        ctx.finding("NPCAP-004", "LOW",
                                    f".npcap packet matrix shows spectral-tail concentration (tail energy {t.get('tail_energy_ratio')})",
                                    confidence="LOW", category="stego", carrier="npcap",
                                    evidence={k: v for k, v in t.items() if k != "available"},
                                    method_attribution={"scheme": "Spectral-tail concentration (STMS, experimental)",
                                                        "confidence": "LOW"})
                ctx.record_ai_coverage("tensor", "positive" if tensor_pos else "negative",
                                       partial=True,
                                       reason=".npcap latent-channel battery (RMT edge, QIM lattice, spectral tail) — EXPERIMENTAL",
                                       details={"indicators": tensor_pos})
    if "tensor" not in ctx._ai_recorded:
        ctx.record_ai_coverage("tensor", "attempted", partial=True,
                               reason=".npcap structure checks only")


def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]
    if "safetensors" in ident_ids:
        analyze_safetensors(ctx, data)
    if "gguf" in ident_ids:
        analyze_gguf(ctx, data)
    if "onnx" in ident_ids:
        analyze_onnx(ctx, data)
    if "npy" in ident_ids:
        analyze_npy(ctx, data)
    if "npcap" in ident_ids:
        analyze_npcap(ctx, data)
    if ident_ids & {"safetensors", "gguf", "onnx", "npy", "npcap"} and "tensor" not in ctx._ai_recorded:
        ctx.record_ai_coverage("tensor", "attempted", partial=True,
                               reason="no tensor-domain detector could be applied")
