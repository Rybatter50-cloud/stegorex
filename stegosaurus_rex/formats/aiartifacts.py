"""AI model artifacts & latent-vector channels (reviewed-plan §7/§8, P4.5).

safetensors (full structure + tensor-domain detectors), GGUF, ONNX, NPY, and
the neuralese `.npcap` v1 capture format.  Tensor detectors (spectral-tail
concentration, QIM lattice, random-matrix bulk/edge) are EXPERIMENTAL and
severity-capped at MEDIUM until locally calibrated against a baseline.
"""
from __future__ import annotations

import json
import math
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
    sev = "MEDIUM" if len(indicators) >= 2 else "LOW"
    details = {"tensor": label, "spectral_tail": tail, "rmt_bulk": rmt, "qim_lattice": qim,
               "indicators": indicators,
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
    return {"available": True, "indicators": indicators, "positive": bool(indicators),
            "details": details}


# ---------------------------------------------------------------------------
# safetensors
# ---------------------------------------------------------------------------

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
        max_end = max((v["end"] for v in tensors.values()), default=0)
        data_end = data_start + max_end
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

_GGML_BLOCK = {
    0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24),
    8: (32, 34), 9: (32, 36), 10: (256, 84), 11: (256, 110), 12: (256, 144),
    13: (256, 176), 14: (256, 210), 15: (256, 292), 24: (1, 1), 25: (1, 2),
    26: (1, 4), 27: (1, 8), 28: (1, 8), 29: (1, 1), 30: (1, 2),
}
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
            alignment = 32
            if kv_count > 100000 or tensor_count > 1000000:
                raise ValueError("GGUF counts implausible")
            for _ in range(kv_count):
                key = rd.string()
                vtype = rd.u32()
                val = rd.value(vtype)
                kvs[key] = val
                if key == "general.alignment" and isinstance(val, int):
                    alignment = max(1, val)
            tensors = []
            for _ in range(tensor_count):
                name = rd.string()
                n_dims = rd.u32()
                dims = [rd.u64() for _ in range(min(n_dims, 8))]
                ttype = rd.u32()
                toff = rd.u64()
                tensors.append({"name": name, "dims": dims, "type": ttype, "offset": toff})
            info_end = rd.off
            data_start = info_end + ((-(info_end)) % alignment)
            max_end = 0
            for t in tensors:
                prod = 1
                for d in t["dims"]:
                    prod *= d
                blk, sz = _GGML_BLOCK.get(t["type"], (1, 1))
                nbytes = ((prod + blk - 1) // blk) * sz
                t["nbytes"] = nbytes
                max_end = max(max_end, t["offset"] + nbytes)
            ck.details = {"version": version, "tensor_count": tensor_count,
                          "kv_count": kv_count, "alignment": alignment,
                          "data_start": data_start, "tensor_data_end": data_start + max_end,
                          "file_size": len(data),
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
            end = data_start + max_end
            if end and end < len(data) - 1:
                trail = bytes(data[end:min(len(data), end + (1 << 20))])
                if any(trail):
                    ctx.finding("GGUF-002", "MEDIUM" if len(trail) >= 16 else "LOW",
                                f"{len(trail)} byte(s) of trailing data after the GGUF tensor data",
                                confidence="MEDIUM", category="stego" if len(trail) >= 16 else "structure",
                                carrier="gguf",
                                evidence={"offsets": [end, len(data)], "size": len(trail),
                                          "hex": utils.hexdump(trail, 32)})
                    art = ctx.save_artifact(f"gguf_trailing_{end}.bin", trail, "trailing-data",
                                            "Trailing data after GGUF tensors", source_offset=end)
                    if art:
                        ctx.recurse(trail, label=os.path.basename(art), edge="trailing:gguf",
                                    source_offset=end)
            # sample float tensors (F32=0, F16=1, BF16=30) for the experimental battery
            for t in sorted(tensors, key=lambda t: t["nbytes"], reverse=True)[:8]:
                if t["type"] not in (0, 1, 30):
                    continue
                abs_start = data_start + t["offset"]
                abs_end = min(len(data), abs_start + t["nbytes"])
                dt = {0: "F32", 1: "F16", 30: "BF16"}[t["type"]]
                vals = _tensor_sample(data, dt, abs_start, abs_end, max_values=131072)
                if vals is None or vals.size < 256:
                    continue
                res = _tensor_battery(ctx, t["name"], vals, shape=None, carrier="gguf")
                if res.get("available"):
                    tensor_battery = res
                    if res.get("positive"):
                        break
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
    bitplane.analyze_gguf_planes(ctx, data, tensors, data_start)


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
        ck.details = {"protobuf_fields": st["fields"], "strings": len(unique),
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
                               reason="ONNX metadata/text probes only; tensor initializers not decoded")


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
            d = dict(re.findall(r"['\"]([a-zA-Z_]+)['\"]\s*:\s*('[^']*'|\([^)]*\)|\d+)", header_txt))
            arr_start = hstart + hlen
            ck.details = {"version": major, "header": header_txt[:400].strip(),
                          "array_start": arr_start, "file_size": len(data)}
            # sample floats from raw bytes
            dt = (d.get("descr", "'<f4'").strip("'"))
            try:
                arr = np.frombuffer(data[arr_start:], dtype=dt)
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
                expected = {"|u1": 1, "<u1": 1, "|b1": 1, "<i2": 2, "<u2": 2, "<i4": 4,
                            "<u4": 4, "<f4": 4, "<i8": 8, "<f8": 8, "<f2": 2}.get(dt, 0)
                shape = eval(d.get("shape", "()"), {"__builtins__": {}}) if d.get("shape") else None
                if expected and isinstance(shape, tuple):
                    cnt = 1
                    for s in shape:
                        cnt *= int(s)
                    expected_end = arr_start + cnt * expected
                    if expected_end < len(data):
                        trail = data[expected_end:]
                        if any(trail):
                            ctx.finding("LATENT-002", "MEDIUM" if len(trail) >= 16 else "LOW",
                                        f"{len(trail)} byte(s) after the NPY array data",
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
                    d_perp = dim - cutoff
                    tw = None
                    mp_plus = None
                    if d_perp >= 2 and n_pkt >= 16:
                        tail = mat[:, cutoff:]
                        tail = tail - tail.mean(axis=0, keepdims=True)
                        beta = d_perp / float(n_pkt)
                        try:
                            cov = (tail.T @ tail) / float(n_pkt)
                            eigs = np.linalg.eigvalsh(cov)[::-1]
                            sigma_sq = float(np.median(eigs))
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
