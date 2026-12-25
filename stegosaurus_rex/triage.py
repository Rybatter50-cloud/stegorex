"""File-agnostic triage layer (reviewed-plan §4).

Identity vs claim, entropy analysis, EOF/overlay anomalies, embedded-format
carving with recursion, blob hunting (strings, base64/base32/hex/base85 decode
chains, XOR probes, hash-ID), padding anomalies, user markers.
"""
from __future__ import annotations

import base64
import binascii
import bz2
import hashlib
import json
import lzma
import os
import re
import struct
import zlib
from typing import Optional

from . import identify as I
from . import utils
from . import zipstruct
from .checks import get as check_spec

_MAX_BLOB_CANDIDATES = 64


# ---------------------------------------------------------------------------
# Structural end computation (for overlay/trailing data)
# ---------------------------------------------------------------------------

def _png_end(data, start=0) -> Optional[int]:
    n = len(data)
    if data[start:start + 8] != b"\x89PNG\r\n\x1a\n":
        return None
    off = start + 8
    while off + 8 <= n:
        ln = struct.unpack_from(">I", data, off)[0]
        ctype = bytes(data[off + 4:off + 8])
        end = off + 12 + ln
        if end > n:
            return None
        if ctype == b"IEND":
            return end
        off = end
    return None


def _jpeg_end(data, start=0) -> Optional[int]:
    """Offset just past the JPEG's real EOI marker (segment walk).

    Uses the marker structure, not `rfind(FF D9)`: bytes appended after the
    image — or inside a hidden payload (a PDF with an embedded JPEG, another
    JPEG, ...) — often contain `FF D9` and must not move the structural end.
    Walks SOI -> marker segments -> (SOS -> entropy-coded data, skipping
    byte stuffing `FF 00` and restart markers `FF D0-D7`) until EOI.
    Returns None when the structure is truncated or has no EOI.
    """
    n = len(data)
    if start < 0 or start + 2 > n or data[start:start + 2] != b"\xff\xd8":
        return None
    i = start + 2
    while i < n:
        if data[i] != 0xFF:
            i += 1
            continue
        while i < n and data[i] == 0xFF:      # fill bytes
            i += 1
        if i >= n:
            return None
        m = data[i]
        i += 1
        if m == 0xD9:                         # EOI
            return i
        if m == 0x00 or m == 0x01 or 0xD0 <= m <= 0xD7 or m == 0xD8:
            continue                          # stuffed byte / TEM / RSTn / SOI
        if i + 2 > n:
            return None
        ln = struct.unpack_from(">H", data, i)[0]
        if ln < 2:
            return None
        seg_end = i + ln
        if seg_end > n:
            return None
        i = seg_end
        if m == 0xDA:                         # SOS: entropy-coded data follows
            while i + 1 < n:
                j = data.find(b"\xff", i)
                if j < 0 or j + 1 >= n:
                    return None
                nxt = data[j + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                    i = j + 2                 # byte stuffing / restart marker
                    continue
                if nxt == 0xFF:
                    i = j + 1                 # fill byte; keep scanning
                    continue
                i = j                         # a real marker; outer loop reads it
                break
            else:
                return None
    return None


def _gif_end(data, start=0) -> Optional[int]:
    if data[start:start + 6] not in (b"GIF87a", b"GIF89a"):
        return None
    # Walk GIF blocks properly (bounded) to find the trailer byte.
    n = len(data)
    off = start + 6
    if off + 7 > n:
        return None
    flags = data[off + 4]
    off += 7
    if flags & 0x80:
        off += 3 * (1 << ((flags & 0x07) + 1))
    while off < n:
        b = data[off]
        if b == 0x3B:  # trailer
            return off + 1
        if b == 0x21:  # extension
            off += 2
            while off < n:
                sz = data[off]
                off += 1
                if sz == 0:
                    break
                off += sz
        elif b == 0x2C:  # image descriptor
            if off + 10 > n:
                return None
            lflags = data[off + 9]
            off += 10
            if lflags & 0x80:
                off += 3 * (1 << ((lflags & 0x07) + 1))
            off += 1  # LZW minimum code size
            while off < n:
                sz = data[off]
                off += 1
                if sz == 0:
                    break
                off += sz
        else:
            return None
    return None


def _zip_end(data, start=0) -> Optional[int]:
    """End of the ZIP's EOCD record + comment (robust EOCD walk, ZIP64 aware).

    Shares `zipstruct.find_eocd_record` with the archives module: candidates
    are validated backwards over the whole buffer, so EOCD signature bytes in
    the comment or an overlay longer than the 65,557-byte trailer window do
    not hide the real EOCD.  `archive_base=start` handles carved archives
    whose central-directory offsets are relative to the embedded start.
    """
    try:
        rec = zipstruct.find_eocd_record(data, start=max(0, start), archive_base=max(0, start))
    except Exception:
        return None
    return rec["end"] if rec else None


def _pdf_end(data, start=0) -> Optional[int]:
    idx = data.rfind(b"%%EOF")
    if idx < 0:
        return None
    end = idx + 5
    while end < len(data) and data[end] in (0x0D, 0x0A, 0x20, 0x09):
        end += 1
    return end


def _riff_end(data, start=0) -> Optional[int]:
    if len(data) < start + 12 or data[start:start + 4] != b"RIFF":
        return None
    size = struct.unpack_from("<I", data, start + 4)[0]
    end = start + 8 + size + (size & 1)
    return min(end, len(data)) if end >= start + 12 else None


def _sqlite_end(data, start=0) -> Optional[int]:
    if data[start:start + 16] != b"SQLite format 3\x00":
        return None
    try:
        page_size = struct.unpack_from(">H", data, start + 16)[0]
        if page_size == 1:
            page_size = 65536
        page_count = struct.unpack_from(">I", data, start + 28)[0]
        end = page_size * page_count
        if 512 <= end <= len(data):
            return end
    except Exception:
        pass
    return None


def _elf_end(data, start=0) -> Optional[int]:
    try:
        cls = data[start + 4]
        endian = "<" if data[start + 5] == 1 else ">"
        if cls == 2:  # 64-bit
            e_shoff = struct.unpack_from(endian + "Q", data, start + 0x28)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, start + 0x3A)[0]
            e_shnum = struct.unpack_from(endian + "H", data, start + 0x3C)[0]
        else:
            e_shoff = struct.unpack_from(endian + "I", data, start + 0x20)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, start + 0x2E)[0]
            e_shnum = struct.unpack_from(endian + "H", data, start + 0x30)[0]
        if e_shoff <= 0 or e_shentsize < 40 or e_shnum == 0 or e_shnum > 4096:
            return None
        end = e_shoff + e_shentsize * e_shnum
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if cls == 2:
                sh_type = struct.unpack_from(endian + "I", data, off + 4)[0]
                sh_offset = struct.unpack_from(endian + "Q", data, off + 0x18)[0]
                sh_size = struct.unpack_from(endian + "Q", data, off + 0x20)[0]
            else:
                sh_type = struct.unpack_from(endian + "I", data, off + 4)[0]
                sh_offset = struct.unpack_from(endian + "I", data, off + 0x10)[0]
                sh_size = struct.unpack_from(endian + "I", data, off + 0x14)[0]
            if sh_type != 8 and sh_size > 0:  # not SHT_NOBITS
                end = max(end, sh_offset + sh_size)
        return end if end <= len(data) else None
    except Exception:
        return None


def _pe_end(data, start=0) -> Optional[int]:
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        coff = e_lfanew + 4
        num_sections = struct.unpack_from("<H", data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x20B:
            num_dirs = struct.unpack_from("<I", data, opt + 108)[0]
            sec_start = opt + 112
        else:
            num_dirs = struct.unpack_from("<I", data, opt + 92)[0]
            sec_start = opt + 96
        sec_table = opt + opt_size
        end = sec_table + 40 * num_sections
        for i in range(min(num_sections, 512)):
            off = sec_table + 40 * i
            raw_size = struct.unpack_from("<I", data, off + 16)[0]
            raw_ptr = struct.unpack_from("<I", data, off + 20)[0]
            if raw_size:
                end = max(end, raw_ptr + raw_size)
        # certificate table (data directory index 4) is appended after sections
        if num_dirs > 4:
            dir_off = (opt + 112 if magic == 0x20B else opt + 96) + 4 * 8
            cert_size = struct.unpack_from("<I", data, dir_off + 4)[0]
            if cert_size:
                end = max(end, len(data))
        return end if end <= len(data) else None
    except Exception:
        return None


def _tar_end(data, start=0) -> Optional[int]:
    size = len(data)
    if size < 1024:
        return None
    off = 0
    while off + 512 <= size:
        block = data[off:off + 512]
        if block.count(0) == 512:
            end = off + 512
            if end + 512 <= size and data[end:end + 512].count(0) == 512:
                end += 512
            return end
        name = block[:100].rstrip(b"\x00")
        if not name:
            return None
        try:
            fsize = int(block[124:136].rstrip(b"\x00 ").decode("ascii") or "0", 8)
        except Exception:
            return None
        off += 512 + ((fsize + 511) // 512) * 512
    return None


def _gzip_end(data, start=0) -> Optional[int]:
    try:
        d = zlib.decompressobj(31)
        d.decompress(data[start:start + (64 << 20)])
        if not d.eof:
            return None
        consumed = len(data[start:start + (64 << 20)]) - len(d.unused_data)
        return start + consumed
    except Exception:
        return None


def _ebml_skip(data, off: int) -> Optional[int]:
    """Offset just past the EBML element at `off`.

    Returns None when the element cannot be parsed or carries the
    unknown-size (all-ones) marker, so callers can't trust a structural
    end. EBML VINTs: the position of the first 1-bit from the MSB gives
    the field length (leading zeros + 1); for sizes that marker bit is
    stripped from the value, for IDs it is part of it.
    """
    n = len(data)
    if off >= n or data[off] == 0:
        return None
    # Element ID: length from the first 1-bit; the ID value is those bytes.
    pos = 0
    while pos < 8 and not (data[off] & (0x80 >> pos)):
        pos += 1
    id_len = pos + 1
    so = off + id_len
    if so + 1 > n:
        return None
    sb = data[so]
    if sb == 0:
        return None
    # Size: same length detection, marker bit stripped from the value.
    spos = 0
    while spos < 8 and not (sb & (0x80 >> spos)):
        spos += 1
    size_len = spos + 1
    if so + size_len > n:
        return None
    size_val = ((sb & ((1 << (7 - spos)) - 1)) << (8 * (size_len - 1))
                | int.from_bytes(data[so + 1:so + size_len], "big"))
    if size_val == (1 << (7 * size_len)) - 1:
        return None  # unknown-size marker
    end = so + size_len + size_val
    return end if end <= n else None


def _matroska_end(data, start=0) -> Optional[int]:
    """Structural end of Matroska/WebM: the end of the Segment element.

    A Matroska file is [EBML header][Segment]; the Segment's size field
    declares the payload length, so anything past it is trailing data
    (red family mkv-trail-01). Returns None when the structure can't be
    walked or the Segment size is unknown.
    """
    n = len(data)
    if start + 16 > n or data[start:start + 4] != b"\x1aE\xdf\xa3":
        return None
    hdr_end = _ebml_skip(data, start)
    if hdr_end is None:
        return None
    if hdr_end + 8 > n or data[hdr_end:hdr_end + 4] != b"\x18S\x80g":
        return None
    return _ebml_skip(data, hdr_end)


_END_FUNCS = {
    "png": _png_end, "jpeg": _jpeg_end, "gif": _gif_end, "zip": _zip_end,
    "pdf": _pdf_end, "wav": _riff_end, "avi": _riff_end, "webp": _riff_end,
    "riff": _riff_end, "sqlite": _sqlite_end, "elf": _elf_end, "pe": _pe_end,
    "tar": _tar_end, "gzip": _gzip_end, "mkv": _matroska_end,
}


def structural_end(data, fmt_id: str) -> Optional[int]:
    fn = _END_FUNCS.get(fmt_id)
    if not fn:
        return None
    try:
        return fn(data, 0)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Carving
# ---------------------------------------------------------------------------

def carve_exact(data: bytes, offset: int, fmt_id: str, max_size: int = 64 << 20) -> bytes:
    """Return the exact embedded object's bytes when its framing is known."""
    try:
        if fmt_id == "png":
            end = _png_end(data, offset)
        elif fmt_id == "jpeg":
            end = _jpeg_end(data, offset)
        elif fmt_id == "gif":
            end = _gif_end(data, offset)
        elif fmt_id == "zip":
            sub = _zip_end(data, offset)
            end = sub
        elif fmt_id == "pdf":
            idx = data.find(b"%%EOF", offset)
            end = idx + 5 if idx >= 0 else None
        elif fmt_id == "gzip":
            end = _gzip_end(data, offset)
        elif fmt_id in ("bzip2", "xz"):
            import lzma as _lzma
            if fmt_id == "bzip2":
                d = bz2.BZ2Decompressor()
            else:
                d = _lzma.LZMADecompressor()
            d.decompress(data[offset:offset + max_size], max_length=max_size)
            if getattr(d, "eof", False):
                end = len(data[offset:offset + max_size]) - len(d.unused_data) + offset
            else:
                end = None
        elif fmt_id == "elf":
            end = _elf_end(data, offset)
        else:
            end = None
        if end is None or end <= offset:
            end = min(len(data), offset + (1 << 20))
        end = min(end, offset + max_size, len(data))
        return bytes(data[offset:end])
    except Exception:
        return bytes(data[offset:min(len(data), offset + (1 << 20), offset + max_size)])


# ---------------------------------------------------------------------------
# Entropy / padding helpers
# ---------------------------------------------------------------------------

def _entropy_findings(ctx, data):
    n = len(data)
    global_ent = utils.shannon_entropy(data[: min(n, 4 << 20)])
    chi2 = utils.entropy_chi_square(data[: min(n, 4 << 20)])
    serial = utils.serial_correlation(data[: min(n, 4 << 20)])
    windows = utils.window_entropy(data, window=4096, max_windows=1024)
    high_spikes = []
    valleys = []
    if len(windows) >= 4:
        ents = [w[1] for w in windows]
        mean = sum(ents) / len(ents)
        for off, ent, _c in windows:
            if ent > 7.92 and global_ent < 7.2 and n > 16384:
                high_spikes.append({"offset": off, "entropy": round(ent, 3)})
            if ent < 0.25 and mean > 4.0 and n > 16384:
                valleys.append({"offset": off, "entropy": round(ent, 3)})
    details = {
        "global_entropy": round(global_ent, 4), "chi_square": round(chi2, 1),
        "serial_correlation": round(serial, 4), "windows": len(windows),
        "high_entropy_spike_windows": len(high_spikes), "valley_windows": len(valleys),
    }
    if high_spikes:
        ctx.finding("TRIAGE-002", "LOW",
                    f"{len(high_spikes)} high-entropy window(s) stand out against a low-entropy file",
                    confidence="LOW", category="structure", carrier="any",
                    evidence={"windows": high_spikes[:8], "global_entropy": round(global_ent, 3)})
    if valleys:
        ctx.finding("TRIAGE-002", "LOW",
                    f"{len(valleys)} near-zero entropy window(s) inside an otherwise high-entropy file",
                    confidence="LOW", category="structure", carrier="any",
                    evidence={"windows": valleys[:8], "global_entropy": round(global_ent, 3)})
    if (high_spikes or valleys) and windows:
        try:
            import numpy as _np
            ents = _np.array([min(8.0, max(0.0, w[1])) / 8.0 for w in windows], dtype=_np.float64)
            strip = _np.clip(ents * 255.0, 0, 255).astype(_np.uint8).reshape(1, -1)
            if strip.shape[1] > 1200:
                idx = _np.linspace(0, strip.shape[1] - 1, 1200).astype(int)
                strip = strip[:, idx]
            png = utils.write_gray_png(strip, scale=1)
            # stretch vertically so the strip is visible in a viewer
            png = utils.write_gray_png(_np.repeat(strip, 48, axis=0), scale=1)
            ctx.save_artifact("entropy_map.png", png, "entropy-map",
                              "Windowed Shannon entropy strip (0-8 bits/byte mapped to black-white)")
        except Exception:
            pass
    return details


def _padding_findings(ctx, data):
    n = len(data)
    if n == 0:
        return
    zero_runs = []
    for m in re.finditer(rb"\x00{512,}", data[: 64 << 20]):
        zero_runs.append((m.start(), m.end() - m.start()))
        if len(zero_runs) >= 16:
            break
    ff_runs = []
    for m in re.finditer(rb"\xff{256,}", data[: 64 << 20]):
        ff_runs.append((m.start(), m.end() - m.start()))
        if len(ff_runs) >= 16:
            break
    other_runs = []
    for m in re.finditer(rb"([\x01-\xfe])\1{511,}", data[: 64 << 20]):
        other_runs.append((m.start(), m.end() - m.start(), m.group(1)[0]))
        if len(other_runs) >= 16:
            break
    if zero_runs:
        ctx.finding("TRIAGE-006", "INFO",
                    f"{len(zero_runs)} long zero run(s) detected (possible padding or hidden gap)",
                    confidence="LOW", category="structure", carrier="any",
                    evidence={"runs": [{"offset": o, "length": l} for o, l in zero_runs[:8]]})
    for off, ln in ff_runs:
        ctx.finding("TRIAGE-006", "LOW",
                    f"Long 0xFF run ({ln} bytes) at offset {off}",
                    confidence="LOW", category="structure", carrier="any",
                    evidence={"offsets": [off], "length": ln})
    for off, ln, b in other_runs:
        ctx.finding("TRIAGE-006", "LOW",
                    f"Long repeated-byte run (0x{b:02x} × {ln}) at offset {off}",
                    confidence="LOW", category="structure", carrier="any",
                    evidence={"offsets": [off], "length": ln, "byte": f"0x{b:02x}"})


# ---------------------------------------------------------------------------
# Blob hunting
# ---------------------------------------------------------------------------

def _outer_is_markup(ident_ids: set) -> bool:
    return bool(ident_ids & {"html", "svg", "xml", "eml", "epub", "ooxml", "json"})


def _blob_hunt(ctx, data, ident_ids: set, struct_end: Optional[int]):
    strings = utils.extract_strings(data, min_len=8, max_strings=ctx.options.max_strings)
    candidates = []
    hash_hits = []
    for off, s, enc in strings:
        ctx.scan_user_markers(s, origin="triage:strings", offset=off)
        # base64-like chunks
        for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", s):
            candidates.append((off, m.group(0), "base64"))
        for m in re.finditer(r"(?:[0-9a-fA-F]{2}){16,}", s):
            candidates.append((off, m.group(0), "hex"))
        for m in re.finditer(r"\b[A-Z2-7]{24,}={0,6}\b", s):
            if re.fullmatch(r"[A-Z2-7=]+", m.group(0)):
                candidates.append((off, m.group(0), "base32"))
        st = s.strip()
        if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128}", st):
            fams = utils.hash_type_families(st)
            if fams:
                hash_hits.append({"offset": off, "length": len(st),
                                  "families": [f["family"] for f in fams]})
    # dedupe candidates by content
    seen_vals = set()
    uniq = []
    for off, val, typ in candidates:
        key = val[:80]
        if key in seen_vals:
            continue
        seen_vals.add(key)
        uniq.append((off, val, typ))
        if len(uniq) >= _MAX_BLOB_CANDIDATES:
            break

    markup = _outer_is_markup(ident_ids)
    text_outer = bool(ident_ids & {"text", "html", "xml", "json", "svg", "eml", "mbox",
                                   "ooxml", "epub", "pdf", "rtf"})
    details = {"strings": len(strings), "blob_candidates": len(uniq),
               "hash_shaped_strings": len(hash_hits), "decoded": []}
    for off, val, typ in uniq:
        try:
            raw = val.encode("ascii", "ignore")
            for d in utils.decode_chain(raw, max_depth=4, max_results=4):
                dec = d["data"]
                magic = d["magic"]
                preview = dec[:120].decode("utf-8", "replace") if d["printable"] > 0.9 else None
                decoy = ctx.analyzer.registry.decoy_match(preview or "")
                details["decoded"].append({"offset": off, "chain": d["chain"], "magic": magic,
                                           "size": len(dec),
                                           "preview": (preview or "")[:80]})
                if preview:
                    ctx.scan_user_markers(preview, origin="triage:decoded-blob", offset=off)
                # finding logic
                meaningful = False
                sev = "LOW"
                cat = "structure"
                title = f"Blob at offset {off} decodes via {'+'.join(d['chain'])}"
                if magic:
                    meaningful = True
                    title += f" to a {magic} file ({len(dec)} bytes)"
                    cat = "decoded"
                    if markup and magic in ("png", "jpeg", "gif", "webp"):
                        sev = "INFO"
                    elif d["depth"] >= 2:
                        sev = "MEDIUM"
                    else:
                        sev = "LOW"
                elif d["depth"] >= 2 and preview and len(dec) >= 16 and not decoy:
                    meaningful = True
                    sev = "MEDIUM"
                    title += f" to printable text ({len(dec)} bytes): {preview[:60]!r}"
                elif decoy:
                    meaningful = False
                    if magic:
                        meaningful = True
                    else:
                        details["decoded"][-1]["decoy"] = decoy.id
                if meaningful and text_outer:
                    # Text/document modules run their own blob checks with carrier context;
                    # keep the triage decode-chain visible for recursion only.
                    details["decoded"][-1]["handled_by_doc_module"] = True
                    if magic:
                        art = ctx.save_artifact(
                            f"blob_{off}_{'_'.join(d['chain'])}.{magic}", dec,
                            "decoded-blob", f"Decoded via {'+'.join(d['chain'])}",
                            source_offset=off)
                        ctx.recurse(dec, label=os.path.basename(art) if art else f"blob-{off}",
                                    edge="triage:" + "+".join(d["chain"]), source_offset=off)
                    break
                if meaningful:
                    ctx.finding("TRIAGE-005", sev, title,
                                confidence="MEDIUM", category=cat, carrier="any",
                                evidence={"offsets": [off], "chain": d["chain"],
                                          "decoded_size": len(dec), "magic": magic,
                                          "preview": (preview or "")[:200]},
                                details={"decoy_entry": decoy.id if decoy else None})
                    if magic:
                        art = ctx.save_artifact(
                            f"blob_{off}_{'_'.join(d['chain'])}.{magic}", dec,
                            "decoded-blob", f"Decoded via {'+'.join(d['chain'])}",
                            source_offset=off)
                        ctx.recurse(dec, label=os.path.basename(art) if art else f"blob-{off}",
                                    edge="triage:" + "+".join(d["chain"]), source_offset=off)
                    break
                # single-layer base64 -> plain text: no finding, just coverage detail
                if magic and d["depth"] >= 1:
                    break
        except Exception:
            continue

    # XOR probe on opaque / unknown files and decoded binary blobs
    if (data and len(data) <= (1 << 20) and
            (ident_ids <= {"unknown"} or not ident_ids) and
            utils.text_printable_ratio(data) < 0.8):
        best = utils.single_byte_xor_probe(data)
        if best:
            preview = best["data"][:120].decode("utf-8", "replace")
            ctx.scan_user_markers(preview, origin="triage:xor", offset=0)
            ctx.finding("TRIAGE-005", "LOW",
                        f"Single-byte XOR key 0x{best['key']:02x} yields printable text ({preview[:60]!r})",
                        confidence="LOW", category="structure", carrier="any",
                        evidence={"key": f"0x{best['key']:02x}", "preview": preview[:200],
                                  "offsets": [0]})
    ctx.add_coverage("TRIAGE-BLOB", "any", "ran", details=details)
    if hash_hits:
        ctx.add_coverage("TRIAGE-HASHINTEL", "any", "ran",
                         details={"note": "hash-shaped strings identified (no local hash corpus configured)",
                                  "hash_shaped": hash_hits[:16]})
    else:
        ctx.add_coverage("TRIAGE-HASHINTEL", "any", "n/a",
                         reason="no compact hash corpus configured; hash-shaped strings are identified when present")


_METADATA_FORMATS = {"png", "jpeg", "gif", "bmp", "tiff", "webp", "heic", "avif", "psd",
                     "wav", "flac", "mp3", "ogg", "aiff", "au", "mp4", "mov", "mkv", "avi",
                     "flv", "mpegts", "pdf", "ooxml", "epub", "zip", "ole", "rtf", "woff",
                     "woff2", "ttf", "otf", "svg", "eml", "mbox", "isobmff"}


def _exiftool_metadata(ctx, ident_ids: set, ck):
    """Optional exiftool adapter (bounded, no shell)."""
    if not (ident_ids & _METADATA_FORMATS):
        ck.na("no metadata-bearing container identified")
        return
    tool = ctx.tool("exiftool")
    workfile = getattr(ctx.analyzer, "workfile_path", None)
    if not tool:
        ck.skip("exiftool not installed (optional adapter)")
        return
    if not workfile:
        ck.skip("no workfile for exiftool")
        return
    res = ctx.run_tool([tool, "-j", "-G1", "-a", "-u", "-s", workfile], timeout=25)
    if not res.ok:
        ck.skip(f"exiftool failed: {res.error or res.stderr[:120]}")
        return
    try:
        parsed = json.loads(res.text())
        tags = parsed[0] if isinstance(parsed, list) and parsed else parsed
    except Exception as exc:  # noqa: BLE001
        ck.skip(f"exiftool JSON parse failed: {exc}")
        return
    if not isinstance(tags, dict):
        ck.skip("unexpected exiftool output shape")
        return
    interesting = {}
    decoded_hits = 0
    for k, v in tags.items():
        if k in ("SourceFile", "ExifTool:ExifToolVersion"):
            continue
        sv = v if isinstance(v, str) else json.dumps(v, default=str)
        if not sv:
            continue
        ctx.scan_user_markers(sv[:4096], origin=f"exif:{k}")
        blob_like = (len(sv) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=\s]+", sv[:200] or "")) or len(sv) > 512
        if blob_like:
            interesting[k] = len(sv)
            for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", sv):
                for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                    if d["magic"]:
                        decoded_hits += 1
                        ctx.finding("TRIAGE-005", "LOW",
                                    f"exiftool tag '{k}' contains a base64 blob decoding to {d['magic']}",
                                    confidence="MEDIUM", category="decoded", carrier="any",
                                    evidence={"tag": k, "chain": d["chain"], "magic": d["magic"],
                                              "decoded_size": len(d["data"])})
                        art = ctx.save_artifact(f"exif_{utils.sanitize_name(k)}.{d['magic']}",
                                                d["data"], "decoded-blob",
                                                f"Decoded metadata tag {k}")
                        if art:
                            ctx.recurse(d["data"], label=os.path.basename(art),
                                        edge=f"exif:{k}:b64")
                        break
    ck.details = {"tag_count": len(tags), "long_or_blob_tags": interesting,
                  "decoded_blobs": decoded_hits,
                  "tag_names": sorted(str(k) for k in tags.keys())[:40]}


# ---------------------------------------------------------------------------
# Main triage entry
# ---------------------------------------------------------------------------

def analyze(ctx, identifications: list):
    data = ctx.data
    ident_ids = {i.format_id for i in identifications}
    filename = ctx.declared_name

    # ---- identity vs claim ---------------------------------------------
    with ctx.check("TRIAGE-IDENTITY", "any") as ck:
        mismatch = I.check_extension_claim(filename, identifications)
        ck.details = {"claimed_extension": os.path.splitext(filename)[1].lower(),
                      "identified": sorted(ident_ids)}
        if mismatch:
            ctx.finding("TRIAGE-001", "LOW",
                        f"Extension claim mismatch: '{mismatch['claimed_extension']}' but content is "
                        f"{', '.join(mismatch['identified']) or 'unknown'}",
                        confidence="HIGH", category="structure", carrier="any",
                        evidence={"claimed_extension": mismatch["claimed_extension"],
                                  "expected_families": mismatch["expected_families"],
                                  "identified": mismatch["identified"]})

    # ---- entropy ---------------------------------------------------------
    with ctx.check("TRIAGE-ENTROPY", "any") as ck:
        ck.details = _entropy_findings(ctx, data)

    # ---- structural end + overlay ---------------------------------------
    struct_end = None
    struct_fmt = None
    for fid in sorted(ident_ids):
        e = structural_end(data, fid)
        if e is not None and (struct_end is None or e > struct_end):
            struct_end = e
            struct_fmt = fid
    with ctx.check("TRIAGE-OVERLAY", "any") as ck:
        ck.details = {"structural_end": struct_end, "structural_format": struct_fmt}
        if struct_end is not None and struct_end < len(data):
            trailing = bytes(data[struct_end:])
            zeros = trailing.count(0) / len(trailing) if trailing else 1.0
            magic_fid = utils.looks_like_container_magic(trailing)
            entropy = utils.shannon_entropy(trailing[: 1 << 20])
            if zeros > 0.98 and len(trailing) < 4096:
                ctx.finding("TRIAGE-003", "INFO",
                            f"{len(trailing)} byte(s) of zero padding after {struct_fmt} end at offset {struct_end}",
                            confidence="HIGH", category="structure", carrier="any",
                            evidence={"offsets": [struct_end, len(data)]})
            else:
                sev = "MEDIUM" if (len(trailing) >= 16 or magic_fid) else "LOW"
                ctx.finding("TRIAGE-003", sev,
                            f"{len(trailing):,} byte(s) of trailing data after {struct_fmt} end at offset {struct_end}"
                            + (f" — begins with {magic_fid} signature" if magic_fid else ""),
                            confidence="HIGH" if magic_fid else "MEDIUM",
                            category="stego" if sev == "MEDIUM" else "structure", carrier="any",
                            evidence={"offsets": [struct_end, len(data)], "size": len(trailing),
                                      "entropy": round(entropy, 4),
                                      "hex": utils.hexdump(trailing, 32), "magic": magic_fid})
                # sha256-verified STGS container in the trailing data (red
                # families mkv-trail-01 and friends): verified-container tier.
                # Cryptographic evidence stands alone; the payload is extracted
                # and recursed directly, so the generic overlay recursion is
                # skipped to avoid re-analyzing the same container.
                hits = utils.find_stgs_all(trailing)
                if hits:
                    for ci, payload in hits:
                        utils.promote_verified_container(
                            ctx, "TRIAGE-003", struct_fmt or "overlay", payload,
                            [struct_end + ci], f"{struct_fmt} trailing data",
                            raw=trailing, header_offset=ci)
                else:
                    art = ctx.save_artifact(f"overlay_{struct_fmt}_{struct_end}.bin", trailing,
                                            "overlay", f"Trailing data after {struct_fmt} end",
                                            source_offset=struct_end)
                    if art:
                        ctx.recurse(trailing, label=os.path.basename(art),
                                    edge=f"overlay:{struct_fmt}", source_offset=struct_end)

    # ---- embedded signature carving + recursion -------------------------
    with ctx.check("TRIAGE-CARVE", "any") as ck:
        hits = I.carve_signatures(data, max_hits=64, min_offset=1)
        carved = []
        opaque = ident_ids <= {"unknown", "text"} or not ident_ids
        audio_outer = bool(ident_ids & {"wav", "flac", "mp3", "ogg", "aiff", "au", "midi"})
        zip_outer = bool(ident_ids & {"zip", "ooxml", "epub"})
        # 16-bit PCM is full of FF/00 high bytes, so 3-byte magics like JPEG's
        # FFD8FF occur naturally; only trust long/distinctive magics in audio.
        audio_weak = {"jpeg", "gif", "rtf", "pcap-le", "pcapng"}
        for hit in hits:
            off = hit["offset"]
            fid = hit["format_id"]
            if struct_end is not None and off >= struct_end:
                continue  # overlay handled above
            if fid == "regf" and off == 0:
                continue
            if audio_outer and (fid in audio_weak or not I.validate_carve(data, off, fid)):
                continue
            # Inside a ZIP the local headers are entry structures, not embedded
            # artifacts — the archive module extracts and recurses into entries.
            if zip_outer and fid == "zip":
                continue
            if "safetensors" in ident_ids and fid == "safetensors":
                continue
            if audio_outer and fid == "safetensors":
                continue
            if zip_outer and struct_end is not None and off < struct_end and fid in ("zip", "png", "jpeg", "gif"):
                continue
            try:
                blob = carve_exact(data, off, fid, max_size=min(ctx.options.max_carved_bytes, 16 << 20))
            except Exception:
                continue
            if not blob:
                continue
            h = hashlib.sha256(blob).hexdigest()
            if h == ctx.hashes.get("sha256"):
                continue
            carved.append({"offset": off, "format": fid, "size": len(blob), "sha256": h[:16]})
            if opaque:
                ctx.finding("TRIAGE-004", "LOW",
                            f"Embedded {fid} signature at offset {off} inside {', '.join(sorted(ident_ids)) or 'opaque'} content ({len(blob)} bytes carved)",
                            confidence="MEDIUM", category="structure", carrier="any",
                            evidence={"offsets": [off], "format": fid, "size": len(blob),
                                      "sha256": h})
            # Recurse only into carved objects that look like whole artefacts; skip tiny fragments.
            if len(blob) >= 16:
                art = ctx.save_artifact(f"carved_{off}_{fid}.bin", blob, "carved",
                                        f"Carved {fid} at offset {off}", source_offset=off)
                ctx.recurse(blob, label=os.path.basename(art) if art else f"carved-{off}",
                            edge=f"carve:{fid}@{off}", source_offset=off)
        ck.details = {"hits": len(hits), "carved": carved[:32]}

    # ---- blob hunting ----------------------------------------------------
    if "TRIAGE-BLOB" in ctx.options.disabled_checks:
        ctx.add_coverage("TRIAGE-BLOB", "any", "skipped", reason="disabled by user")
    else:
        try:
            # _blob_hunt emits its own detailed coverage record.
            _blob_hunt(ctx, data, ident_ids, struct_end)
        except Exception as exc:  # noqa: BLE001
            ctx.add_coverage("TRIAGE-BLOB", "any", "unavailable",
                             reason=f"{type(exc).__name__}: {str(exc)[:200]}")
            ctx.errors.append({"check_id": "TRIAGE-BLOB", "error": str(exc)[:200]})
            ctx.optional_gaps.append({"check_id": "TRIAGE-BLOB", "carrier": "any",
                                      "reason": str(exc)[:120]})

    # ---- optional exiftool metadata adapter -----------------------------
    with ctx.check("TRIAGE-METADATA", "any") as ck:
        _exiftool_metadata(ctx, ident_ids, ck)

    # ---- padding ---------------------------------------------------------
    with ctx.check("TRIAGE-PADDING", "any"):
        _padding_findings(ctx, data)

