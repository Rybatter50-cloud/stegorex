"""MODEL-BITPLANE — low-bit-plane carving forensics (plan §3.2).

File-domain scanning is blind to payloads that live in the *low bits* of a
tensor carrier: stride-interleaved LSB stego (invisible to entropy/contiguous
scans) and quant-scale-field stego (grid-consistent by construction, so the
GGUF-003 grid checks pass it through).  This check extracts the low-bit
*planes* of the carrier and runs structure detection over the resulting
virtual streams:

  * float planes — low byte of every F32/F16/BF16 element (stride 4/2),
    tensors concatenated in offset order.
  * bit-0 planes — bit 0 of each float element's low byte (1 bit per float),
    concatenated across all float tensors in offset order.  This is the
    anti-dispersal countermeasure (plan annex A.2 / family gguf-spread-01):
    a one-bit-per-float encoder leaves no contiguous span in the file domain,
    but its container re-concatenates in the bit-0 plane.
  * scale planes — LSB of each Q-block scale's low byte (GGML types 2/3/8:
    f16 scale prefix + 32 weights), packed MSB-first across blocks in tensor
    offset order.

Detection is structure-first (plan §3.2 is explicit that marginal entropy /
uniformity statistics are weak signals and are deferred until a corpus
baseline exists — P-AI-3):

  T1  sha256-verified container: ``[8-byte marker][u32 len][32-byte sha256]
      [payload]`` with ``sha256(payload) == digest``.  Format-agnostic;
      false-positive rate ~2^-256.  Catches encrypted/random payloads that
      magic scanning cannot see.  Deep pass over the first 64 KiB of the
      plane (payloads up to 8 MiB), broad pass over the whole plane
      (payloads up to 256 KiB).
  T2  strong file magic (>= 4-byte signatures; weak ones carry a type
      context validator) located anywhere in the plane.  Hits are carved
      out, saved as artifacts and recursed into.
  T3  long printable runs (>= 256 bytes) are offered to the user marker
      scanner (no finding of its own — runs alone are too weak).

Severity per plan §3.2: MEDIUM on structure hits; confidence HIGH for T1
(cryptographically verified), MEDIUM for T2.  Carrier support: GGUF (v1);
safetensors/ONNX planes are a follow-up.
"""
from __future__ import annotations

import bisect
import hashlib
import mmap
import os
import re
import struct
from typing import Iterator, Optional

import numpy as np

from .. import utils

# Scale-prefix quant blocks: {ggml type: (weights per block, block bytes)}.
# Types 2 (Q4_0), 3 (Q4_1) and 8 (Q8_0) all begin with a 2-byte f16 scale.
# Mirrors _GGML_BLOCK in aiartifacts.py; kept local to avoid a circular import.
_QBLOCK = {2: 18, 3: 20, 8: 34}
# Float element sizes: F32=0, F16=1, BF16=30 -> bytes per element (low byte plane).
_FLOAT_STRIDE = {0: 4, 1: 2, 30: 2}

_T1_DEEP = 1 << 16          # scan every plane offset in the first 64 KiB ...
_T1_DEEP_MAX = 8 << 20      # ... with payloads up to 8 MiB
_T1_BROAD_MAX = 1 << 18     # ... plus the whole plane for payloads <= 256 KiB
_T1_MIN_PAYLOAD = 1
_MAGIC_CAP_PER_PATTERN = 8  # max reported hits per magic per plane
_BLOB_LIMIT = 8 << 20       # max bytes carved out for a magic hit
_MAX_RECURSE_PER_PLANE = 4
_PRINTABLE_RUN = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{256,}")


# ---------------------------------------------------------------------------
# carving
# ---------------------------------------------------------------------------

def _carve_float_planes(data, tensors, data_start: int,
                        budget) -> Iterator[tuple]:
    """Yield (tensor_name, plane) — low byte of each float element, tensors
    in offset order.  plane is one byte per element (the mantissa low byte)."""
    fl = sorted((t for t in tensors if t["type"] in _FLOAT_STRIDE),
                key=lambda t: t["offset"])
    n_data = len(data)
    for t in fl:
        budget()
        stride = _FLOAT_STRIDE[t["type"]]
        start = data_start + t["offset"]
        end = min(start + t["nbytes"], n_data)
        n = (end - start) // stride * stride
        if n < stride:
            continue
        arr = np.frombuffer(data, dtype=np.uint8, count=n, offset=start)
        yield t["name"], arr.reshape(-1, stride)[:, 0].tobytes()


def _carve_float_bit0_planes(data, tensors, data_start: int,
                             budget) -> Iterator[tuple]:
    """Yield (tensor_name, packed_plane, n_floats) — bit 0 of the low byte of
    every float element, packed MSB-first, tensors in offset order.

    This is the anti-dispersal countermeasure (plan annex A.2 / family
    gguf-spread-01): a one-bit-per-float encoder spreads a container over all
    float tensors with no contiguous span anywhere in the file domain, but
    the bit-0 *plane* re-concatenates it into a contiguous virtual stream
    where the T1/T2 batteries apply unchanged.
    """
    fl = sorted((t for t in tensors if t["type"] in _FLOAT_STRIDE),
                key=lambda t: t["offset"])
    n_data = len(data)
    for t in fl:
        budget()
        stride = _FLOAT_STRIDE[t["type"]]
        start = data_start + t["offset"]
        end = min(start + t["nbytes"], n_data)
        n = (end - start) // stride * stride
        if n < stride:
            continue
        arr = np.frombuffer(data, dtype=np.uint8, count=n, offset=start)
        bits = arr.reshape(-1, stride)[:, 0] & 1
        yield t["name"], np.packbits(bits).tobytes(), int(bits.size)


def _carve_scale_planes(data, tensors, data_start: int,
                        budget) -> Iterator[tuple]:
    """Yield (tensor_name, packed_plane, n_blocks) — LSB of each Q-block
    scale's low byte, packed MSB-first, blocks in memory order, tensors in
    offset order (matches the proven encoder bit order)."""
    qs = sorted((t for t in tensors if t["type"] in _QBLOCK),
                key=lambda t: t["offset"])
    n_data = len(data)
    for t in qs:
        budget()
        sz = _QBLOCK[t["type"]]
        nb = t["nbytes"] // sz
        start = data_start + t["offset"]
        end = min(start + nb * sz, n_data)
        nb = (end - start) // sz
        if nb <= 0:
            continue
        arr = np.frombuffer(data, dtype=np.uint8, count=nb * sz, offset=start)
        lsb = arr[0::sz] & 1
        yield t["name"], np.packbits(lsb).tobytes(), nb


# ---------------------------------------------------------------------------
# T1: sha256-verified containers
# ---------------------------------------------------------------------------

def _t1_candidates(plane: bytes, lo: int, hi: int, maxlen: int) -> Iterator[int]:
    """Yield plane offsets i in [lo, hi) whose u32 length field (at i+8) is
    plausible for a container payload of at most `maxlen` bytes that still
    fits in the plane.  Vectorized over 4 residue classes."""
    n = len(plane)
    hi = min(hi, n - 44 - _T1_MIN_PAYLOAD + 1)
    if hi <= lo:
        return
    for s in range(4):
        first = lo + ((s - lo) % 4)
        if first >= hi:
            continue
        count = min((hi - first + 3) // 4, (n - 8 - first) // 4)
        if count <= 0:
            continue
        lens = np.frombuffer(plane, dtype="<u4", offset=8 + first, count=count)
        ok = (lens >= _T1_MIN_PAYLOAD) & (lens <= maxlen)
        for j in np.flatnonzero(ok):
            i = first + 4 * int(j)
            if i + 44 + int(lens[j]) <= n:
                yield i


def _verified_containers(plane: bytes, budget) -> Iterator[tuple]:
    """Yield (offset, length) for sha256-verified containers in the plane."""
    n = len(plane)
    if n < 44 + _T1_MIN_PAYLOAD:
        return
    for lo, hi, maxlen in ((0, min(n, _T1_DEEP), _T1_DEEP_MAX),
                           (_T1_DEEP, n, _T1_BROAD_MAX)):
        for i in _t1_candidates(plane, lo, hi, maxlen):
            budget()
            (length,) = struct.unpack_from("<I", plane, i + 8)
            if length < _T1_MIN_PAYLOAD or length > maxlen:
                continue
            if hashlib.sha256(plane[i + 44:i + 44 + length]).digest() != plane[i + 12:i + 44]:
                continue
            yield i, length


# ---------------------------------------------------------------------------
# T2: strong magic with type-context validators
# ---------------------------------------------------------------------------

def _v_pdf(plane: bytes, i: int) -> bool:
    return i + 8 <= len(plane) and re.match(rb"%PDF-[1-9]", plane[i:i + 8]) is not None


def _v_zip(plane: bytes, i: int) -> bool:
    return b"PK\x05\x06" in plane[i:i + (8 << 20)]  # end-of-central-directory


def _v_bzip2(plane: bytes, i: int) -> bool:
    return i + 4 <= len(plane) and plane[i + 3:i + 4] in b"123456789"


def _v_elf(plane: bytes, i: int) -> bool:
    return i + 6 <= len(plane) and plane[i + 4:i + 6] in (
        b"\x01\x01", b"\x01\x02", b"\x02\x01", b"\x02\x02")  # class, data


def _v_flac(plane: bytes, i: int) -> bool:
    return i + 5 <= len(plane) and plane[i + 4:i + 5] == b"\x01"  # major version


def _v_ogg(plane: bytes, i: int) -> bool:
    return i + 5 <= len(plane) and plane[i + 4:i + 5] == b"\x00"  # version


def _v_riff(plane: bytes, i: int) -> bool:
    return i + 12 <= len(plane) and plane[i + 8:i + 12] in (b"WAVE", b"AVI ", b"WEBP")


def _v_pcap(plane: bytes, i: int) -> bool:
    return i + 6 <= len(plane) and struct.unpack_from("<H", plane, i + 4)[0] == 2


def _v_pcapng(plane: bytes, i: int) -> bool:
    if i + 12 > len(plane):
        return False
    (v,) = struct.unpack_from("<I", plane, i + 8)
    return v in (0x1A2B3C4D, 0x4D3C2B1A)  # byte-order magic of first SHB


def _v_gguf(plane: bytes, i: int) -> bool:
    return i + 8 <= len(plane) and struct.unpack_from("<I", plane, i + 4)[0] in (1, 2, 3)


def _v_pe(plane: bytes, i: int) -> bool:
    n = len(plane)
    if i + 0x40 > n:
        return False
    (eln,) = struct.unpack_from("<I", plane, i + 0x3C)
    return 0 < eln < n - i - 4 and plane[i + eln:i + eln + 4] == b"PE\0\0"


_PLANE_MAGICS = (
    (utils.STGS_MAGIC, "stgs", None),
    (b"%PDF-", "pdf", _v_pdf),
    (b"\x89PNG\r\n\x1a\n", "png", None),
    (b"GIF87a", "gif", None),
    (b"GIF89a", "gif", None),
    (b"PK\x03\x04", "zip", _v_zip),
    (b"BZh", "bzip2", _v_bzip2),
    (b"\xfd7zXZ\x00", "xz", None),
    (b"7z\xbc\xaf\x27\x1c", "7z", None),
    (b"Rar!\x1a\x07", "rar", None),
    (b"\x7fELF", "elf", _v_elf),
    (b"fLaC", "flac", _v_flac),
    (b"OggS", "ogg", _v_ogg),
    (b"RIFF", "riff", _v_riff),
    (b"\xd4\xc3\xb2\xa1", "pcap", _v_pcap),
    (b"\x0a\x0d\x0d\x0a", "pcapng", _v_pcapng),
    (b"GGUF", "gguf", _v_gguf),
    (b"NPCP\x01\x00", "npcap", None),
    (b"\x93NUMPY", "npy", None),
    (b"MZ", "pe", _v_pe),
)


def _magic_hits(plane: bytes, budget) -> Iterator[tuple]:
    """Yield (offset, magic_name) for strong-magic hits in the plane."""
    for pat, name, validator in _PLANE_MAGICS:
        pos, count = 0, 0
        while count < _MAGIC_CAP_PER_PATTERN:
            budget()
            i = plane.find(pat, pos)
            if i < 0:
                break
            pos = i + 1
            if validator is not None and not validator(plane, i):
                continue
            count += 1
            yield i, name


# ---------------------------------------------------------------------------
# non-GGUF LSB planes (PNG pixel / WAV PCM sample — GAP-001/002 countermeasures)
# ---------------------------------------------------------------------------

def carve_png_lsb_plane(raw: bytes, width: int, channels: int) -> bytes:
    """Bit-0 plane of the pixel bytes of a decompressed PNG IDAT stream,
    packed MSB-first, scanline order, filter bytes skipped.

    This is the exact channel definition of the commodity LSB rung
    (red family png-lsb-01 / GAP-001): the low bit of every pixel byte,
    all channels.  A container written into those slots re-concatenates
    here as a contiguous byte stream, where the T1/T2 batteries apply.
    """
    stride = 1 + width * channels
    rows = len(raw) // stride
    if rows <= 0 or width <= 0 or channels <= 0:
        return b""
    arr = np.frombuffer(raw, dtype=np.uint8,
                        count=rows * stride).reshape(rows, stride)[:, 1:]
    return np.packbits(arr & 1).tobytes()


def carve_wav_lsb_plane(pcm: bytes, sample_stride: int) -> bytes:
    """Bit-0 plane of the low byte of every PCM sample, packed MSB-first,
    file (interleave) order.

    Little-endian PCM stores the low byte first in each sample, so the
    plane is column 0 of the sample matrix — the exact channel definition
    of red family wav-lsb-01 / GAP-002 (1 bit/sample).
    """
    n = len(pcm) // sample_stride if sample_stride > 0 else 0
    if n <= 0:
        return b""
    arr = np.frombuffer(pcm, dtype=np.uint8,
                        count=n * sample_stride).reshape(n, sample_stride)[:, 0]
    return np.packbits(arr & 1).tobytes()


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def _slug(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", label)[:64]


def _build_scale_stream(parts):
    """Bit-level concatenation of per-tensor packed planes (MSB-first).

    parts: [(name, packed_bytes, n_blocks)] in stream order.  Returns
    (stream, idx) with idx = [(name, bit_start, n_blocks)].  Concatenation is
    bit-level, not byte-level, because a tensor's block count need not be a
    multiple of 8; this matches the proven encoder, which writes one
    container across the concatenated block stream of all scale tensors.
    """
    total = sum(nb for _, _, nb in parts)
    bits = np.empty(total, dtype=np.uint8)
    idx = []
    pos = 0
    for name, packed, nb in parts:
        idx.append((name, pos, nb))
        bits[pos:pos + nb] = np.unpackbits(np.frombuffer(packed, dtype=np.uint8))[:nb]
        pos += nb
    return np.packbits(bits).tobytes(), idx


def _locate(idx, starts, pos):
    """Stream entry covering position `pos` (byte or bit, matching idx units)."""
    i = bisect.bisect_right(starts, pos) - 1
    return idx[i] if i >= 0 else idx[0]


def analyze_gguf_planes(ctx, data, tensors, data_start: int, sizes_known: bool = True):
    """MODEL-BITPLANE for a parsed GGUF.  Called from analyze_gguf with the
    file view, the tensor table and the tensor-data base.

    The pipeline bounds ctx.data with --max-bytes, but bitplanes live across
    the whole tensor region — so when the view is truncated this check maps
    the workfile in full (read-only) for carving.  Containers are scanned on
    the concatenated per-tensor streams (float low bytes / bit-0-of-low-byte /
    Q-block scale LSBs) with tensor offset mapping, because the proven encoder
    writes one container across tensor boundaries.  The bit-0 stream is the
    dispersed-embedding countermeasure (annex A.2).
    """
    with ctx.check("MODEL-BITPLANE", "gguf") as ck:
        budget = ctx.check_budget

        # Full-file view for carving (the truncated view misses most tensors
        # on multi-GB models).  Read-only; falls back to the given view.
        view = data
        full_view = False
        if getattr(ctx, "truncated", False):
            wf = getattr(getattr(ctx, "analyzer", None), "workfile_path", None)
            try:
                if wf and os.path.getsize(wf) > len(view):
                    fd = os.open(wf, os.O_RDONLY)
                    try:
                        view = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
                    finally:
                        os.close(fd)
                    full_view = True
            except OSError:
                full_view = False

        float_parts = []
        bit0_parts = []
        scale_parts = []
        try:
            for name, plane in _carve_float_planes(view, tensors, data_start, budget):
                float_parts.append((name, plane))
            for name, packed, nf in _carve_float_bit0_planes(view, tensors, data_start, budget):
                bit0_parts.append((name, packed, nf))
            for name, plane, nb in _carve_scale_planes(view, tensors, data_start, budget):
                scale_parts.append((name, plane, nb))
        except MemoryError:
            ck.unavailable("bitplane carve exceeded available memory")
            return
        if not float_parts and not scale_parts:
            ck.na("no float or scale-prefix quant tensors to carve")
            return

        streams = {}
        if float_parts:
            fidx = []
            fstream = bytearray()
            for name, plane in float_parts:
                fidx.append((name, len(fstream), len(plane)))
                fstream += plane
            streams["float"] = (bytes(fstream), fidx)
        if bit0_parts:
            b0stream, b0idx = _build_scale_stream(bit0_parts)
            streams["bit0"] = (b0stream, b0idx)
        if scale_parts:
            sstream, sidx = _build_scale_stream(scale_parts)
            streams["scale"] = (sstream, sidx)

        findings = 0
        recursed = 0
        for kind in ("float", "bit0", "scale"):
            if kind not in streams:
                continue
            stream, idx = streams[kind]
            budget()
            starts = [s for _, s, _ in idx]
            stream_recurse = 0

            def where(off, kind=kind, idx=idx, starts=starts):
                pos = off if kind == "float" else 8 * off
                name, spos, _n = _locate(idx, starts, pos)
                if kind == "float":
                    return f"float:{name}", f"+{off - spos}"
                return f"{kind}:{name}", f"@bit{pos - spos}"

            # T1: sha256-verified containers (format-agnostic).
            for off, length in _verified_containers(stream, budget):
                findings += 1
                tlabel, tpos = where(off)
                payload = stream[off + 44: off + 44 + length]
                digest = hashlib.sha256(payload).hexdigest()
                ctx.finding(
                    "MODEL-BITPLANE", "MEDIUM",
                    f"sha256-verified stego container carved from {kind} bitplane "
                    f"({tlabel}{tpos})",
                    confidence="HIGH", category="stego", carrier="gguf",
                    evidence={"plane": tlabel, "plane_kind": kind,
                              "plane_offset": off, "payload_bytes": length,
                              "payload_sha256": digest,
                              "offsets": [off, off + 44 + length],
                              "header_hex": utils.hexdump(stream[off:off + 44], 44)},
                    details={"tier": "verified-container",
                             "note": "8B marker + u32 len + 32B sha256; digest "
                                     "matches payload; offsets are stream-relative",
                             "marker_hex": utils.hexdump(stream[off:off + 8], 8)})
                art = ctx.save_artifact(
                    f"bitplane_{kind}_{_slug(tlabel)}_{off}.bin", payload,
                    "stego-payload",
                    f"Payload carved from {kind} bitplane ({tlabel}{tpos})",
                    source_offset=off + 44)
                if art and stream_recurse < _MAX_RECURSE_PER_PLANE:
                    stream_recurse += 1
                    recursed += 1
                    ctx.recurse(payload, label=f"{kind}-payload-{off}",
                                edge=f"bitplane:{tlabel}", source_offset=off + 44)

            # T2: strong file magic anywhere in the stream.
            for off, mname in _magic_hits(stream, budget):
                findings += 1
                tlabel, tpos = where(off)
                blob = stream[off:off + _BLOB_LIMIT]
                ctx.finding(
                    "MODEL-BITPLANE", "MEDIUM",
                    f"{mname} magic carved from {kind} bitplane ({tlabel}{tpos})",
                    confidence="MEDIUM", category="stego", carrier="gguf",
                    evidence={"plane": tlabel, "plane_kind": kind,
                              "plane_offset": off, "magic": mname,
                              "blob_bytes": len(blob),
                              "offsets": [off, off + len(blob)],
                              "preview_hex": utils.hexdump(blob[:32], 32)},
                    details={"tier": "magic"})
                if stream_recurse < _MAX_RECURSE_PER_PLANE:
                    stream_recurse += 1
                    recursed += 1
                    art = ctx.save_artifact(
                        f"bitplane_{kind}_{_slug(tlabel)}_{mname}_{off}.bin", blob,
                        "carved-blob",
                        f"{len(blob)} bytes carved from {kind} bitplane at "
                        f"stream offset {off} ({mname} magic)", source_offset=off)
                    if art:
                        ctx.recurse(blob, label=f"{kind}-{mname}-{off}",
                                    edge=f"bitplane:{tlabel}", source_offset=off)

            # T3: long printable runs -> user marker scanner (no finding on its own).
            for m in _PRINTABLE_RUN.finditer(stream):
                budget()
                ctx.scan_user_markers(m.group(0).decode("latin-1", "replace"),
                                      origin=f"bitplane:{kind}",
                                      offset=m.start())

        if ctx.truncated and not full_view:
            ck.partial = True
            ck.reason = ("file truncated to --max-bytes and the full-file view "
                         "could not be mapped; planes carved from the partial "
                         "view only")
        if not sizes_known:
            ck.partial = True
            ck.reason = ((ck.reason + "; " if ck.reason else "")
                         + "tensor sizes unknown for unregistered types; planes "
                           "carved from sized tensors only — containers crossing "
                           "an unknown-sized tensor may be missed")

        ck.details = {
            "float_tensors": len(float_parts),
            "scale_tensors": len(scale_parts),
            "float_stream_bytes": len(streams["float"][0]) if "float" in streams else 0,
            "bit0_stream_bytes": len(streams["bit0"][0]) if "bit0" in streams else 0,
            "scale_stream_bytes": len(streams["scale"][0]) if "scale" in streams else 0,
            "scale_blocks": sum(nb for _, _, nb in scale_parts),
            "full_file_view": full_view,
            "findings": findings,
            "recursed": recursed,
            "tiers": ["verified-container(sha256)", "strong-magic+context",
                      "printable-runs->user-markers"],
            "streams": ["float-low-byte", "float-bit0 (dispersal countermeasure, annex A.2)",
                        "scale-lsb"],
            "statistics": "deferred — marginal entropy/uniformity signals need a "
                          "corpus baseline (plan §3.2, P-AI-3)",
        }

def scan_carved_stream(ctx, check_id: str, stream: bytes, carrier: str,
                       plane_label: str):
    """Run the T1/T2/T3 battery over an arbitrary carved plane stream.

    Carrier-agnostic companion to analyze_gguf_planes for LSB planes that
    live outside the GGUF tensor model (PNG pixel LSBs, WAV PCM sample
    LSBs — the GAP-001/GAP-002 countermeasures).  No tensor mapping: the
    stream is one virtual carrier-domain sequence, so findings carry the
    stream offset only.

    Tiers and severities mirror MODEL-BITPLANE (§3.2): T1 sha256-verified
    container → MEDIUM/HIGH; T2 strong magic + context → MEDIUM/MEDIUM;
    T3 printable runs → user marker scanner (no finding of its own).
    Returns (findings, recursed).
    """
    budget = ctx.check_budget
    findings = 0
    recursed = 0

    # T1: sha256-verified containers (format-agnostic).
    for off, length in _verified_containers(stream, budget):
        findings += 1
        payload = stream[off + 44: off + 44 + length]
        digest = hashlib.sha256(payload).hexdigest()
        ctx.finding(
            check_id, "MEDIUM",
            f"sha256-verified stego container carved from {plane_label}",
            confidence="HIGH", category="stego", carrier=carrier,
            evidence={"plane": plane_label, "plane_offset": off,
                      "payload_bytes": length, "payload_sha256": digest,
                      "offsets": [off, off + 44 + length],
                      "header_hex": utils.hexdump(stream[off:off + 44], 44)},
            details={"tier": "verified-container",
                     "note": "8B marker + u32 len + 32B sha256; digest "
                             "matches payload; offset is plane-relative",
                     "marker_hex": utils.hexdump(stream[off:off + 8], 8)})
        art = ctx.save_artifact(
            f"bitplane_{_slug(plane_label)}_{off}.bin", payload,
            "stego-payload",
            f"Payload carved from {plane_label}", source_offset=off + 44)
        if art and recursed < _MAX_RECURSE_PER_PLANE:
            recursed += 1
            ctx.recurse(payload, label=f"lsb-payload-{off}",
                        edge=f"bitplane:{plane_label}", source_offset=off + 44)

    # T2: strong file magic anywhere in the stream.
    for off, mname in _magic_hits(stream, budget):
        findings += 1
        blob = stream[off:off + _BLOB_LIMIT]
        ctx.finding(
            check_id, "MEDIUM",
            f"{mname} magic carved from {plane_label}",
            confidence="MEDIUM", category="stego", carrier=carrier,
            evidence={"plane": plane_label, "plane_offset": off, "magic": mname,
                      "blob_bytes": len(blob),
                      "offsets": [off, off + len(blob)],
                      "preview_hex": utils.hexdump(blob[:32], 32)},
            details={"tier": "magic"})
        if recursed < _MAX_RECURSE_PER_PLANE:
            recursed += 1
            art = ctx.save_artifact(
                f"bitplane_{_slug(plane_label)}_{mname}_{off}.bin", blob,
                "carved-blob",
                f"{len(blob)} bytes carved from {plane_label} at plane "
                f"offset {off} ({mname} magic)", source_offset=off)
            if art:
                ctx.recurse(blob, label=f"lsb-{mname}-{off}",
                            edge=f"bitplane:{plane_label}", source_offset=off)

    # T3: long printable runs -> user marker scanner (no finding on its own).
    for m in _PRINTABLE_RUN.finditer(stream):
        budget()
        ctx.scan_user_markers(m.group(0).decode("latin-1", "replace"),
                              origin=f"bitplane:{plane_label}",
                              offset=m.start())

    return findings, recursed
