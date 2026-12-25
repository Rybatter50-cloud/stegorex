"""H.264 / HEVC bitstream module — custom SEI injection detection (reviewed-plan §5).

Annex-B and AVCC (length-prefixed / MP4 sample) framing; spec-grade SEI parser;
§5.3 heuristic battery: UUID shape forensics, registry matching, payload
structure interpretation, serial forensics, cadence, emission mode, fabricated
encoder signatures, negative-control baseline, placement checks, payload
extraction.  The registry (applied later by the adjudicator) supplies the
known-benign demotions and known-attack escalations.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
from typing import Optional

from .. import utils
from ..model import SEV_RANK, max_sev, min_sev

# Known/standard SEI payload types (H.264 Annex D / HEVC).
_STANDARD_SEI_TYPES = set(range(0, 65)) | set(range(128, 146)) | set(range(200, 208))

_KNOWN_PLATFORM_UUID_PREFIX = "a4dcf53f130a291c9bd61ac002e6"

_X264_FULL_MARKERS = (b"options:", b"http://www.videolan.org", b"Copyleft")


# ---------------------------------------------------------------------------
# Bit / RBSP helpers
# ---------------------------------------------------------------------------

def unescape_rbsp(data: bytes) -> bytes:
    """Remove emulation_prevention_three_byte (00 00 03 -> 00 00)."""
    return unescape_rbsp_with_map(data)[0]


def unescape_rbsp_with_map(data: bytes) -> tuple:
    """Return (rbsp, raw_offsets); raw_offsets[i] is the raw index of rbsp[i]."""
    out = bytearray()
    offsets = []
    i = 0
    n = len(data)
    zeros = 0
    while i < n:
        b = data[i]
        if zeros >= 2 and b == 0x03:
            zeros = 0
            i += 1
            continue
        out.append(b)
        offsets.append(i)
        if b == 0:
            zeros += 1
        else:
            zeros = 0
        i += 1
    return bytes(out), offsets


class _BitReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def bits_left(self) -> int:
        return len(self.data) * 8 - self.pos

    def read_bits(self, n: int) -> int:
        if n <= 0:
            return 0
        if self.pos + n > len(self.data) * 8:
            raise ValueError("bitreader eof")
        v = 0
        for _ in range(n):
            byte = self.data[self.pos >> 3]
            bit = (byte >> (7 - (self.pos & 7))) & 1
            v = (v << 1) | bit
            self.pos += 1
        return v

    def ue(self) -> int:
        zeros = 0
        while self.read_bits(1) == 0:
            zeros += 1
            if zeros > 31:
                raise ValueError("ue overflow")
        if zeros == 0:
            return 0
        return (1 << zeros) - 1 + self.read_bits(zeros)

    def se(self) -> int:
        k = self.ue()
        return (k + 1) // 2 if k % 2 else -(k // 2)


# ---------------------------------------------------------------------------
# Framing: Annex B and AVCC
# ---------------------------------------------------------------------------

def iter_annexb_nals(data: bytes, max_nals: int = 400000, base_offset: int = 0) -> list:
    """Split an Annex-B stream into NAL units. Returns [{offset,data,header}]."""
    n = len(data)
    nals = []
    if max_nals <= 0:
        return nals
    # locate start codes: find 00 00 01 and include a preceding zero as a 4-byte start code
    positions = []  # (start_of_start_code, first_nal_byte)
    i = 0
    while len(positions) < max_nals:
        idx = data.find(b"\x00\x00\x01", i)
        if idx < 0:
            break
        if idx > 0 and data[idx - 1] == 0:
            sc_start = idx - 1
            data_start = idx + 3
        else:
            sc_start = idx
            data_start = idx + 3
        positions.append((sc_start, data_start))
        i = idx + 3
    capped_end = None
    if len(positions) == max_nals:
        idx = data.find(b"\x00\x00\x01", i)
        if idx >= 0:
            capped_end = idx - 1 if idx > 0 and data[idx - 1] == 0 else idx
    for k, (sc_start, data_start) in enumerate(positions):
        if k + 1 < len(positions):
            data_end = positions[k + 1][0]
        elif capped_end is not None:
            data_end = capped_end
        else:
            data_end = n
        if data_end <= data_start:
            continue
        nal = data[data_start:data_end]
        # Trim trailing zero padding at every start-code boundary.
        while len(nal) > 1 and nal.endswith(b"\x00"):
            nal = nal[:-1]
        if nal:
            nals.append({"offset": base_offset + data_start, "data": nal, "header": nal[0]})
    return nals


def iter_avcc_nals(sample: bytes, length_size: int, max_nals: int = 100000,
                   base_offset: int = 0) -> list:
    nals = []
    off = 0
    n = len(sample)
    if length_size not in (1, 2, 3, 4):
        length_size = 4
    while off + length_size <= n and len(nals) < max_nals:
        ln = int.from_bytes(sample[off:off + length_size], "big")
        off += length_size
        if ln == 0:
            continue
        if ln > n - off:
            ln = n - off
        nal = sample[off:off + ln]
        if nal:
            nals.append({"offset": base_offset + off, "data": nal, "header": nal[0]})
        off += ln
    return nals


# ---------------------------------------------------------------------------
# SEI parsing (Annex D syntax, shared by H.264 and HEVC)
# ---------------------------------------------------------------------------

Unknown_SEI_TYPES = _STANDARD_SEI_TYPES  # alias for readability


def parse_sei_rbsp(rbsp: bytes, base_offset: int = 0, max_messages: int = 1000,
                   raw_offsets: Optional[list] = None) -> list:
    """Parse SEI messages from an SEI NAL RBSP (NAL header already removed)."""
    msgs = []
    i = 0
    n = len(rbsp)
    while i < n and len(msgs) < max_messages:
        # trailing bits: a single 0x80 followed by zeros
        rest = rbsp[i:]
        if rest and (rest == b"\x80" or (rest[0] == 0x80 and all(b == 0 for b in rest[1:]))):
            break
        start = i
        raw_start = raw_offsets[start] if raw_offsets is not None and start < len(raw_offsets) else start
        # payloadType
        ptype = 0
        while i < n and rbsp[i] == 0xFF:
            ptype += 255
            i += 1
        if i >= n:
            msgs.append({"offset": base_offset + raw_start, "payload_type": None,
                         "payload_size": 0, "payload": b"", "truncated": True,
                         "error": "truncated payloadType"})
            break
        ptype += rbsp[i]
        i += 1
        # payloadSize
        psize = 0
        while i < n and rbsp[i] == 0xFF:
            psize += 255
            i += 1
        if i >= n:
            msgs.append({"offset": base_offset + raw_start, "payload_type": ptype,
                         "payload_size": psize, "payload": b"", "truncated": True,
                         "error": "truncated payloadSize"})
            break
        psize += rbsp[i]
        i += 1
        payload = rbsp[i:i + psize]
        truncated = len(payload) < psize
        msgs.append({
            "offset": base_offset + raw_start,
            "payload_type": ptype,
            "payload_size": psize,
            "payload": payload,
            "truncated": truncated,
        })
        i += len(payload)
        if truncated:
            break
    return msgs


def canonical_uuid(b: bytes) -> str:
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _uuid_forensics(uuid: bytes) -> dict:
    version = (uuid[6] >> 4) & 0xF
    variant_nibble = (uuid[8] >> 4) & 0xF
    variant = "RFC4122/9562 (10xx)" if 8 <= variant_nibble <= 11 else \
              "Microsoft/reserved (110x)" if 12 <= variant_nibble <= 13 else \
              "NCS (0xxx)" if variant_nibble <= 7 else "future (111x)"
    return {
        "version": version,
        "variant": variant,
        "variant_nibble": variant_nibble,
        "dce_version_with_rfc_variant": version == 2 and 8 <= variant_nibble <= 11,
    }


# ---------------------------------------------------------------------------
# SPS parsing (minimal: profile / level / resolution)
# ---------------------------------------------------------------------------

def parse_sps(nal: bytes, hevc: bool = False) -> Optional[dict]:
    try:
        rbsp = unescape_rbsp(nal[2:] if hevc else nal[1:])
        br = _BitReader(rbsp)
        if not hevc:
            profile_idc = br.read_bits(8)
            constraint = br.read_bits(8)
            level_idc = br.read_bits(8)
            br.ue()  # seq_parameter_set_id
            chroma_format_idc = 1
            if profile_idc in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
                chroma_format_idc = br.ue()
                if chroma_format_idc == 3:
                    br.read_bits(1)
                br.ue()  # bit_depth_luma_minus8
                br.ue()  # bit_depth_chroma_minus8
                br.read_bits(1)  # qpprime_y_zero_transform_bypass_flag
                if br.read_bits(1):  # seq_scaling_matrix_present_flag
                    for k in range(8 if chroma_format_idc != 3 else 12):
                        if br.read_bits(1):
                            size = 16 if k < 6 else 64
                            last = 8
                            nxt = 8
                            for _ in range(size):
                                if nxt != 0:
                                    nxt = (last + br.se() + 256) % 256
                                last = last if nxt == 0 else nxt
            br.ue()  # log2_max_frame_num_minus4
            poc_type = br.ue()
            if poc_type == 0:
                br.ue()
            elif poc_type == 1:
                br.read_bits(1)
                br.se()
                br.se()
                for _ in range(br.ue()):
                    br.se()
            br.ue()  # max_num_ref_frames
            br.read_bits(1)
            pw = br.ue()
            ph = br.ue()
            frame_mbs_only = br.read_bits(1)
            width = (pw + 1) * 16
            height = (ph + 1) * 16 * (2 - frame_mbs_only)
            return {"codec": "h264", "profile_idc": profile_idc,
                    "constraint_flags": constraint, "level_idc": level_idc,
                    "width": width, "height": height}
        else:
            br.read_bits(4)  # sps_video_parameter_set_id
            max_sub_layers_minus1 = br.read_bits(3)
            br.read_bits(1)
            # profile_tier_level
            br.read_bits(2 + 1 + 5)
            br.read_bits(32)
            br.read_bits(48)
            profile_idc = 0  # not exposed simply
            level_idc = br.read_bits(8)
            sub_profile = []
            sub_level = []
            for _ in range(max_sub_layers_minus1):
                sub_profile.append(br.read_bits(1))
                sub_level.append(br.read_bits(1))
            if max_sub_layers_minus1 > 0:
                for _ in range(max_sub_layers_minus1, 8):
                    br.read_bits(2)
            for i in range(max_sub_layers_minus1):
                if sub_profile[i]:
                    br.read_bits(2 + 1 + 5 + 32 + 48)
                if sub_level[i]:
                    br.read_bits(8)
            br.ue()  # sps_seq_parameter_set_id
            chroma_format_idc = br.ue()
            if chroma_format_idc == 3:
                br.read_bits(1)
            width = br.ue()
            height = br.ue()
            return {"codec": "hevc", "profile_idc": None, "level_idc": level_idc,
                    "width": width, "height": height}
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Picture boundary scan (for cadence)
# ---------------------------------------------------------------------------

def _scan_pictures(nals: list, hevc: bool) -> dict:
    """Group NAL units into pictures using slice-header first_mb / first_slice bits."""
    pictures = []
    pending_sei = []
    cur = None
    for nal in nals:
        d = nal["data"]
        if not d:
            continue
        if not hevc:
            ntype = d[0] & 0x1F
            is_sei = ntype == 6
            is_vcl = ntype in (1, 2, 3, 4, 5)
            is_idr = ntype == 5
        else:
            if len(d) < 2:
                continue
            ntype = (d[0] >> 1) & 0x3F
            if ntype == 40:  # HEVC suffix SEI attaches to the current picture
                if cur is not None:
                    cur["suffix_sei"].append(nal)
                else:
                    pending_sei.append(nal)
                continue
            is_sei = ntype == 39
            is_vcl = 0 <= ntype <= 31
            is_idr = ntype in (19, 20)
        if is_sei:
            pending_sei.append(nal)
            continue
        if is_vcl:
            new_pic = False
            try:
                hdr = 2 if hevc else 1
                rbsp = unescape_rbsp(d[hdr:hdr + 16])
                br = _BitReader(rbsp)
                if hevc:
                    new_pic = br.read_bits(1) == 1  # first_slice_segment_in_pic_flag
                else:
                    new_pic = br.ue() == 0  # first_mb_in_slice
            except Exception:
                new_pic = True
            if new_pic or cur is None:
                cur = {"index": len(pictures), "is_idr": is_idr, "pic_type": ntype,
                       "prefix_sei": pending_sei, "suffix_sei": [], "nal_refs": []}
                pending_sei = []
                pictures.append(cur)
            else:
                if is_idr:
                    cur["is_idr"] = True
            cur["nal_refs"].append(nal)
            continue
        # other NAL types ignored for picture grouping
    return {"pictures": pictures, "unassigned_sei": pending_sei}


# ---------------------------------------------------------------------------
# Payload interpretation
# ---------------------------------------------------------------------------

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _interpret_payload(rem: bytes) -> dict:
    info = {
        "length": len(rem),
        "entropy": round(utils.shannon_entropy(rem[:4096]), 4) if rem else 0.0,
        "kind": "empty",
        "ascii_text": None,
        "decimal_serial": None,
        "serial_uint64_fits": None,
        "hash_families": [],
        "inner_magic": None,
        "base64_inner_magic": None,
        "zlib_decompressed": False,
        "payload_bearing": False,
        "flags": [],
    }
    if not rem:
        return info
    stripped = rem.rstrip(b"\x00")
    try:
        txt = stripped.decode("ascii")
        printable = all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt)
    except Exception:
        txt = None
        printable = False
    if printable and txt:
        info["ascii_text"] = txt[:512]
        digits = txt.rstrip("\x00")
        if digits.isdigit():
            info["kind"] = "decimal_serial"
            info["decimal_serial"] = digits
            try:
                v = int(digits)
                info["serial_uint64_fits"] = v <= (1 << 64) - 1
                info["serial_bits_gt_63"] = v > (1 << 63)
                info["serial_digits"] = len(digits)
                if v > (1 << 63) and len(digits) == 20:
                    info["flags"].append("20-digit >2^63 serial (%llu+NUL shape, 37-byte payload)")
                if v <= (1 << 64) - 1 and 19 <= len(digits) <= 20:
                    info["flags"].append("not a Snowflake-shaped small integer (full uint64 range)")
                info["snowflake_checks"] = _snowflake_checks(v)
                info["factor_hint"] = _factor_hint(v)
            except Exception:
                pass
            info["payload_bearing"] = False
        else:
            if len(txt) >= 8:
                info["kind"] = "ascii_text"
                info["payload_bearing"] = True
                info["flags"].append("printable ASCII payload")
            elif len(info["flags"]) == 0:
                info["kind"] = "short_ascii"
        if txt and txt.startswith("x264 - core"):
            info["x264_signature"] = True
        if txt and (txt.startswith("x265 ") or txt.startswith("x265(") or txt.startswith("x265 -")):
            info["x265_signature"] = True
            info["kind"] = "encoder_signature"
            info["payload_bearing"] = False
            info["flags"].append("x265 encoder signature payload")
    elif rem.rstrip(b"\x00").startswith(b"x264 - core"):
        info["kind"] = "encoder_signature"
        info["x264_signature"] = True
    elif rem.rstrip(b"\x00").startswith(b"x265"):
        info["kind"] = "encoder_signature"
        info["x265_signature"] = True

    # Hash-shaped blobs
    if txt and _HEX_RE.match(txt.strip()):
        fams = utils.hash_type_families(txt.strip())
        if fams:
            info["hash_families"] = fams
            info["flags"].append("hash-shaped payload")
            if info["kind"] == "decimal_serial" and len(txt.strip()) == 64:
                info["kind"] = "hex_hash"

    # Inner magic / base64 inner magic / compressed payload
    magic = utils.looks_like_container_magic(rem)
    if magic:
        info["inner_magic"] = magic
        info["payload_bearing"] = True
        info["kind"] = "embedded_file"
    if not magic and 16 <= len(rem) <= (4 << 20):
        try:
            txt_rem = rem.strip()
            if len(txt_rem) % 4 in (0, 2, 3) and re.fullmatch(rb"[A-Za-z0-9+/=\r\n]+", txt_rem):
                dec = base64.b64decode(txt_rem + b"=" * ((-len(txt_rem)) % 4), validate=False)
                m2 = utils.looks_like_container_magic(dec)
                if m2:
                    info["base64_inner_magic"] = m2
                    info["payload_bearing"] = True
                    info["kind"] = "base64_embedded_file"
        except Exception:
            pass
    if not magic and len(rem) >= 32 and rem[:1] in (b"\x78", b"\x1f"):
        dec = utils.bounded_zlib_decompress(rem, 4 << 20)
        if dec and len(dec) > 8:
            info["zlib_decompressed"] = True
            m3 = utils.looks_like_container_magic(dec)
            if m3:
                info["inner_magic"] = m3
                info["payload_bearing"] = True
            elif utils.is_probably_text(dec):
                info["decoded_text_preview"] = dec[:200].decode("utf-8", "replace")
                info["payload_bearing"] = True
    if info["entropy"] >= 7.5 and len(rem) >= 64 and not magic:
        info["flags"].append("high-entropy payload (possible encrypted/compressed blob)")
        info["payload_bearing"] = True
        if info["kind"] == "empty":
            info["kind"] = "high_entropy_blob"
    if info["length"] > 256 and info["payload_bearing"]:
        info["flags"].append(f"large payload ({info['length']} bytes)")
    return info


def _snowflake_checks(v: int) -> list:
    """Decode Snowflake-style epochs (Twitter/Discord/Unix ms/s/us); report plausibility."""
    out = []
    epochs = {
        "twitter": 1288834974657,
        "discord": 1420070400000,
        "unix_ms": 0,
        "unix_s": 0,
        "unix_us": 0,
    }
    for name, epoch in epochs.items():
        ts = (v >> 22) + epoch if name in ("twitter", "discord") else v
        unit = "ms" if name in ("twitter", "discord", "unix_ms") else ("s" if name == "unix_s" else "us")
        try:
            sec = ts / 1000.0 if unit == "ms" else (ts if unit == "s" else ts / 1e6)
            plausible = 946684800 <= sec <= 4102444800  # 2000..2100
            if plausible:
                import datetime
                dt = datetime.datetime.fromtimestamp(sec, datetime.timezone.utc)
                out.append({"scheme": name, "timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ")})
        except Exception:
            continue
    return out


def _factor_hint(v: int) -> dict:
    """Small-prime factorization hint for 64-bit serials (bounded trial division)."""
    if v <= 0:
        return {}
    x = v
    factors = []
    for p in range(2, 100000):
        if p > 2 and p % 2 == 0:
            continue
        while x % p == 0:
            factors.append(p)
            x //= p
        if p * p > x:
            break
        if len(factors) > 12:
            break
    if x > 1:
        factors.append(x)
    # deterministic Miller-Rabin for 64-bit primality
    def is_prime(n):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d = n - 1
        s = 0
        while d % 2 == 0:
            s += 1
            d //= 2
        for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
            a %= n
            if a == 0:
                continue
            x0 = pow(a, d, n)
            if x0 in (1, n - 1):
                continue
            for _ in range(s - 1):
                x0 = (x0 * x0) % n
                if x0 == n - 1:
                    break
            else:
                return False
        return True
    return {"factors": factors if len(factors) <= 12 else factors[:12],
            "cofactor_prime": bool(is_prime(factors[-1])) if factors else False}


# ---------------------------------------------------------------------------
# Baseline (negative-control) helper
# ---------------------------------------------------------------------------

def reference_marker_baseline(ctx, uuids: list, container_info: Optional[dict]) -> Optional[dict]:
    """Compare marker presence against user-supplied reference corpus (if any)."""
    corpus = ctx.options.reference_corpus
    if not corpus or not os.path.isdir(corpus):
        return None
    cache = getattr(ctx.analyzer, "baseline_cache", None)
    if cache is None:
        cache = {}
        ctx.analyzer.baseline_cache = cache
    key = ("sei_uuids", tuple(sorted(uuids)), corpus)
    if key in cache:
        return cache[key]
    corpus_uuids = set()
    files_scanned = 0
    for root, _dirs, files in os.walk(corpus):
        for fn in sorted(files):
            if files_scanned >= 32:
                break
            p = os.path.join(root, fn)
            try:
                if os.path.getsize(p) > (32 << 20):
                    continue
                with open(p, "rb") as fh:
                    raw = fh.read()
                for nal in iter_annexb_nals(raw, max_nals=20000):
                    if nal["data"] and (nal["data"][0] & 0x1F) == 6:
                        for msg in parse_sei_rbsp(unescape_rbsp(nal["data"][1:]), max_messages=200):
                            if msg.get("payload_type") == 5 and len(msg.get("payload", b"")) >= 16:
                                corpus_uuids.add(msg["payload"][:16].hex())
                files_scanned += 1
            except Exception:
                continue
    present = [u for u in uuids if u in corpus_uuids]
    result = {"reference_files_scanned": files_scanned,
              "markers_present_in_reference": len(present),
              "present_uuids": present,
              "baseline_available": files_scanned > 0}
    cache[key] = result
    return result


# ---------------------------------------------------------------------------
# Core analyzer
# ---------------------------------------------------------------------------

def analyze_nals(ctx, nals: list, *, mode: str = "h264", container_info: Optional[dict] = None,
                 sample_times: Optional[list] = None, total_pictures: Optional[int] = None):
    """Analyze a parsed NAL inventory (H.264 or HEVC)."""
    hevc = mode == "hevc"
    carrier = mode
    prefix = "HEVC-SEI" if hevc else "H264-SEI"
    parse_check = "HEVC-SEI-PARSE" if hevc else "H264-SEI-PARSE"
    container_info = container_info or {}
    platform_evidence = container_info.get("platform_evidence", "")
    base_candidates_container = []
    if container_info.get("brand"):
        base_candidates_container.append({"field": "container_brand", "value": container_info["brand"]})
    if container_info.get("hdlr_name"):
        base_candidates_container.append({"field": "hdlr_name", "value": container_info["hdlr_name"]})
    if platform_evidence:
        base_candidates_container.append({"field": "platform_evidence", "value": platform_evidence})

    # ---- NAL inventory --------------------------------------------------
    with ctx.check("H264-NAL-INVENTORY", carrier) as ck:
        counts = {}
        for nal in nals:
            d = nal.get("data") or b""
            if not d:
                continue
            if hevc:
                if len(d) < 2:
                    continue
                t = (d[0] >> 1) & 0x3F
            else:
                t = d[0] & 0x1F
            counts[t] = counts.get(t, 0) + 1
        sei_types = (39, 40) if hevc else (6,)
        n_sei = sum(counts.get(t, 0) for t in sei_types)
        sps_types = (33,) if hevc else (7,)
        pps_types = (34,) if hevc else (8,)
        sps_list = []
        for nal in nals:
            d = nal.get("data") or b""
            if not d:
                continue
            if hevc:
                if len(d) < 2:
                    continue
                t = (d[0] >> 1) & 0x3F
            else:
                t = d[0] & 0x1F
            if t in sps_types:
                parsed = parse_sps(d, hevc=hevc)
                if parsed:
                    sps_list.append(parsed)
        summary = {
            "codec": mode.upper(),
            "nal_count": len(nals),
            "type_histogram": {str(k): v for k, v in sorted(counts.items())},
            "sei_nal_count": n_sei,
            "sps_count": sum(counts.get(t, 0) for t in sps_types),
            "pps_count": sum(counts.get(t, 0) for t in pps_types),
            "sps": sps_list[:4],
        }
        ck.details = summary
        if nals:
            ctx.finding("H264-NAL-INVENTORY", "INFO",
                        f"{mode.upper()} stream inventory: {len(nals)} NAL units, {n_sei} SEI NAL(s)"
                        + (f", {sps_list[0]['width']}x{sps_list[0]['height']}" if sps_list else ""),
                        confidence="HIGH", category="structure", carrier=carrier,
                        evidence={"offsets": [nals[0].get("offset", 0)],
                                  "nal_type_histogram": summary["type_histogram"]},
                        details={"sps": sps_list[:2]})
        if not nals:
            ck.skip("no NAL units parsed")

    # ---- SEI parser -----------------------------------------------------
    sei_messages = []   # one per message, with nal index & picture info
    sei_nals = []       # per SEI NAL: messages + emission notes
    malformed = []
    unknown_types = {}
    with ctx.check(parse_check, carrier) as ck:
        for ni, nal in enumerate(nals):
            d = nal.get("data") or b""
            if not d:
                continue
            try:
                if hevc:
                    if len(d) < 2:
                        continue
                    ntype = (d[0] >> 1) & 0x3F
                    if ntype not in (39, 40):
                        continue
                    suffix = ntype == 40
                    raw = d[2:]
                    header_len = 2
                else:
                    ntype = d[0] & 0x1F
                    if ntype != 6:
                        continue
                    suffix = False
                    raw = d[1:]
                    header_len = 1
                rbsp, raw_offsets = unescape_rbsp_with_map(raw)
                msgs = parse_sei_rbsp(rbsp, base_offset=nal.get("offset", 0) + header_len,
                                      raw_offsets=raw_offsets)
            except Exception as exc:  # malformed SEI must not escape to module error
                malformed.append({"nal_index": ni, "offset": nal.get("offset", 0),
                                  "error": f"{type(exc).__name__}: {exc}"})
                ck.partial = True
                ck.reason = "one or more SEI NALs could not be parsed"
                continue
            types_in_nal = [m["payload_type"] for m in msgs]
            sei_nals.append({"nal_index": ni, "offset": nal.get("offset", 0),
                             "messages": msgs, "suffix": suffix,
                             "has_empty_type128": any(t == 128 and (m.get("payload_size", 0) == 0)
                                                      for m, t in zip(msgs, types_in_nal))})
            for msg in msgs:
                msg["nal_index"] = ni
                msg["suffix"] = suffix
                if msg.get("truncated"):
                    malformed.append(msg)
                    ck.partial = True
                    ck.reason = "one or more SEI messages were truncated"
                sei_messages.append(msg)
                ptype = msg.get("payload_type")
                if ptype is not None and ptype not in _STANDARD_SEI_TYPES and not (
                        ptype == 128 and msg.get("payload_size") == 0):
                    unknown_types.setdefault(ptype, []).append(msg.get("offset", 0))
        ck.details = {
            "sei_nal_count": len(sei_nals),
            "sei_message_count": len(sei_messages),
            "payload_type_histogram": _hist([m.get("payload_type") for m in sei_messages]),
            "malformed_messages": len(malformed),
        }

    # ---- picture / cadence scan ----------------------------------------
    for _i, _n in enumerate(nals):
        _n.setdefault("nal_index", _i)
    pic_scan = _scan_pictures(nals, hevc)
    pictures = pic_scan["pictures"]
    idr_indices = [p["index"] for p in pictures if p["is_idr"]]
    # map: message offset -> picture index (prefix SEI belongs to following picture)
    pic_of_pending = {}
    for p in pictures:
        for nal in p["prefix_sei"]:
            pic_of_pending[nal.get("offset", 0)] = (p["index"], p["is_idr"])
        for nal in p["suffix_sei"]:
            pic_of_pending[nal.get("offset", 0)] = (p["index"], p["is_idr"])
    # fallback: if NAL offsets don't match exactly (AVCC), attach by seam index
    sei_nal_by_index = {s["nal_index"]: s for s in sei_nals}
    nal_idx_to_pic = {}
    for p in pictures:
        for nal in p["prefix_sei"] + p["suffix_sei"]:
            nal_idx_to_pic[nal.get("nal_index")] = (p["index"], p["is_idr"])
    for s in sei_nals:
        s["picture"] = nal_idx_to_pic.get(s["nal_index"])

    # ---- per-type-5 grouping + heuristics --------------------------------
    groups = {}
    for msg in sei_messages:
        if msg.get("payload_type") != 5:
            continue
        payload = msg.get("payload") or b""
        if len(payload) < 16:
            malformed.append(msg)
            continue
        uuid = payload[:16]
        uh = uuid.hex()
        rem = payload[16:]
        key = (uh, rem[:64] if len(rem) > 64 else rem)
        g = groups.get(key)
        if g is None:
            g = {
                "uuid_hex": uh,
                "uuid": canonical_uuid(uuid),
                "uuid_prefix": uh[:28],
                "uuid_tail": uh[28:],
                "payloads": [],
                "count": 0,
                "offsets": [],
                "nal_indices": set(),
                "interpretations": [],
                "forensics": _uuid_forensics(uuid),
            }
            groups[key] = g
        g["count"] += 1
        if len(g["offsets"]) < 16:
            g["offsets"].append(msg.get("offset", 0))
        g["nal_indices"].add(msg.get("nal_index"))
        if len(g["payloads"]) < 8 and rem not in g["payloads"]:
            g["payloads"].append(rem)
            g["interpretations"].append(_interpret_payload(rem))

    # distinct UUID structure: fixed 14-byte prefix + varying tail
    all_uuids = sorted(groups.keys())
    prefixes = {}
    for (uh, _rem) in groups.keys():
        prefixes.setdefault(uh[:28], set()).add(uh[28:])
    structured_families = {p: sorted(tails) for p, tails in prefixes.items() if len(tails) > 1}

    # malformed / unknown type findings
    with ctx.check("H264-SEI-HEURISTICS", carrier) as ck:
        if malformed:
            ctx.finding(f"{prefix}-006", "LOW",
                        f"{len(malformed)} malformed/truncated SEI message(s)",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"offsets": [m.get("offset", 0) for m in malformed[:16]],
                                  "errors": [m.get("error", "truncated payload") for m in malformed[:8]]})
        for ptype, offs in unknown_types.items():
            ctx.finding(f"{prefix}-007", "LOW",
                        f"Unregistered SEI payload type {ptype} ({len(offs)} occurrence(s))",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"offsets": offs[:16], "payload_type": ptype})
        empty128 = [s for s in sei_nals if s.get("has_empty_type128")]
        if empty128:
            ctx.finding(f"{prefix}-009", "INFO",
                        f"Empty SEI type-128 trailer in {len(empty128)} SEI NAL(s) (appended-message emission mode)",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"offsets": [s["offset"] for s in empty128[:8]]})

        # ---- known-registered non-type-5 message summary -----------------
        typed = _hist([m.get("payload_type") for m in sei_messages
                       if m.get("payload_type") not in (5,)])
        if typed:
            ck.details = {"non_type5_message_types": typed}

        unknown_groups = []
        known_groups = []
        for g in groups.values():
            # merged interpretation over unique payloads
            interps = g["interpretations"]
            payload_bearing = any(i["payload_bearing"] for i in interps)
            kinds = sorted({i["kind"] for i in interps})
            serials = sorted({i["decimal_serial"] for i in interps if i.get("decimal_serial")})
            ascii_texts = [i["ascii_text"] for i in interps if i.get("ascii_text")]
            x264_sig = any(i.get("x264_signature") for i in interps)
            x265_sig = any(i.get("x265_signature") for i in interps)
            if x265_sig:
                payload_bearing = any(i.get("payload_bearing") and not i.get("x265_signature")
                                      for i in interps)
            g["payload_bearing"] = payload_bearing
            g["kinds"] = kinds
            g["serials"] = serials
            g["x264_signature"] = x264_sig
            g["x265_signature"] = x265_sig
            g["is_custom_family"] = (g["uuid_prefix"] == _KNOWN_PLATFORM_UUID_PREFIX or
                                     g["uuid_prefix"] in {p for p in structured_families})
            candidates = [
                {"field": "uuid_hex", "value": g["uuid_hex"]},
                {"field": "uuid_prefix", "value": g["uuid_prefix"]},
                {"field": "uuid_tail", "value": g["uuid_tail"]},
                {"field": "format", "value": carrier},
            ] + base_candidates_container
            for s in serials:
                candidates.append({"field": "serial", "value": s})
            for t in ascii_texts:
                candidates.append({"field": "ascii", "value": t})
            if platform_evidence:
                candidates.append({"field": "platform_evidence", "value": platform_evidence})
            g["registry_candidates"] = candidates

        # Determine registry matches early (for benign classification & candidate lookup)
        registry = ctx.analyzer.registry
        yt_known_uuid = False
        for g in groups.values():
            matches = registry.match_candidates(g["registry_candidates"])
            g["registry_entries"] = [e.id for e in matches]
            demoting = [e for e in matches if e.action in ("demote", "cap-severity")]
            if demoting:
                known_groups.append(g)
                if g["uuid_prefix"] == _KNOWN_PLATFORM_UUID_PREFIX:
                    yt_known_uuid = True
            else:
                unknown_groups.append(g)

        # ---- baseline negative control ----------------------------------
        baseline = reference_marker_baseline(ctx, sorted(g["uuid_hex"] for g in groups.values()),
                                             container_info)

        # ---- emit findings per group -------------------------------------
        for g in groups.values():
            matches = registry.match_candidates(g["registry_candidates"])
            benign_demote = any(e.action == "demote" for e in matches)
            has_prefix_cap = any(e.action == "cap-severity" and e.id == "sei-youtube-stamp-unknown-tail"
                                 for e in matches)
            offsets = g["offsets"]
            serial = g["serials"][0] if g["serials"] else None

            # payload extraction + recursion (for non-benign or payload-bearing markers)
            if g["payload_bearing"] and not g["x264_signature"] and not g.get("x265_signature"):
                for idx, rem in enumerate(g["payloads"]):
                    interp = g["interpretations"][idx]
                    if not interp.get("payload_bearing"):
                        continue
                    inner = rem
                    if interp.get("inner_magic") or utils.looks_like_container_magic(rem):
                        try:
                            art = ctx.save_artifact(
                                f"sei_payload_{g['uuid_prefix'][:8]}_{g['uuid_tail']}_{idx}.bin",
                                rem, "sei-payload",
                                f"Payload of unknown SEI UUID {g['uuid']} (offset {offsets[0]})",
                                source_offset=offsets[0])
                            if art:
                                ctx.recurse(rem, label=os.path.basename(art),
                                            edge=f"sei-uuid-payload:{g['uuid']}",
                                            source_offset=offsets[0])
                        except Exception:
                            pass
                    elif interp.get("ascii_text"):
                        txt = interp["ascii_text"]
                        ctx.scan_user_markers(txt, origin=f"h264-sei:{g['uuid']}", offset=offsets[0] if offsets else None)
                        if len(txt) >= 16:
                            ctx.save_artifact(
                                f"sei_payload_{g['uuid_prefix'][:8]}_{g['uuid_tail']}_{idx}.txt",
                                rem, "sei-payload-text",
                                f"Text payload of unknown SEI UUID {g['uuid']}", source_offset=offsets[0])
                    elif interp.get("zlib_decompressed") and interp.get("decoded_text_preview"):
                        ctx.scan_user_markers(interp["decoded_text_preview"], origin="h264-sei:zlib",
                                              offset=offsets[0] if offsets else None)
                    # decode-chain on payloads (base64/hex inner layers)
                    if 8 <= len(rem) <= (1 << 20) and not interp.get("inner_magic"):
                        for d in utils.decode_chain(rem, max_depth=3, max_results=4):
                            if d["magic"]:
                                ctx.save_artifact(
                                    f"sei_payload_{g['uuid_prefix'][:8]}_{g['uuid_tail']}_decoded_{idx}.bin",
                                    d["data"], "sei-payload-decoded",
                                    f"Decoded payload ({'+'.join(d['chain'])}) of SEI UUID {g['uuid']}",
                                    source_offset=offsets[0])
                                ctx.recurse(d["data"], label=f"sei-decoded-{idx}",
                                            edge="sei:" + "+".join(d["chain"]),
                                            source_offset=offsets[0])
                                break

            # --- payload-bearing finding (HIGH) ------------------------
            if g["payload_bearing"] and not g.get("x264_signature") and not g.get("x265_signature"):
                sev = "HIGH"
                ctx.finding(f"{prefix}-008", sev,
                            f"SEI user_data_unregistered payload from UUID {g['uuid']} carries embedded content ({', '.join(g['kinds'])})",
                            confidence="MEDIUM", category="stego", carrier=carrier,
                            evidence={"offsets": offsets, "uuid": g["uuid"],
                                      "payload_lengths": [i["length"] for i in g["interpretations"]],
                                      "kinds": g["kinds"],
                                      "interpretations": _trim_interps(g["interpretations"])},
                            details={"count": g["count"], "baseline": baseline},
                            registry_candidates=g["registry_candidates"])
                continue

            # --- UUID-shaped but structured custom ID ------------------
            forensics = g["forensics"]
            structured = (forensics["dce_version_with_rfc_variant"] or
                          (g["uuid_prefix"] in structured_families and len(structured_families[g["uuid_prefix"]]) > 1))
            if benign_demote:
                # known platform marker → INFO; registry will attach the match
                sev = "INFO"
                title = f"Registered SEI user_data_unregistered marker: {g['uuid']} ×{g['count']}"
                if serial:
                    title += f" serial {serial}"
                category = "marker"
            elif has_prefix_cap or (g["uuid_prefix"] == _KNOWN_PLATFORM_UUID_PREFIX):
                sev = "LOW"
                title = (f"SEI user_data_unregistered marker in known YouTube stamp namespace "
                         f"with unrecognised tail {g['uuid_tail']} (×{g['count']})")
                category = "structure"
            elif serial is not None and not g["payload_bearing"] and len(g["kinds"]) == 1:
                sev = "MEDIUM"
                title = (f"Custom SEI user_data_unregistered marker: {g['uuid']} ×{g['count']}"
                         + (f", {len(serial)}-digit serial {serial}" if serial else ""))
                category = "structure"
            else:
                sev = "MEDIUM"
                title = f"Unknown SEI user_data_unregistered marker: {g['uuid']} ×{g['count']}"
                category = "structure"

            # Baseline negative control: marker also present in unrelated references → cap LOW
            if baseline and baseline.get("markers_present_in_reference", 0) > 0 and sev == "MEDIUM":
                sev = "LOW"
                title += " (marker also present in reference corpus — likely platform stamp)"

            eff_sev = sev
            # unknown-structured + structural custom ID evidence
            ev = {
                "offsets": offsets,
                "uuid": g["uuid"],
                "count": g["count"],
                "uuid_prefix": g["uuid_prefix"],
                "uuid_tail": g["uuid_tail"],
                "uuid_forensics": forensics,
                "fixed_prefix_varying_tail": len(structured_families.get(g["uuid_prefix"], [])) > 1,
                "payload_kinds": g["kinds"],
                "payload_lengths": sorted({i["length"] for i in g["interpretations"]}),
                "interpretations": _trim_interps(g["interpretations"]),
            }
            if serial:
                ev["serial"] = serial
                ev["serial_forensics"] = {k: v for k, v in g["interpretations"][0].items()
                                          if k in ("serial_uint64_fits", "serial_bits_gt_63",
                                                   "snowflake_checks", "factor_hint", "flags")}
            if baseline:
                ev["baseline"] = baseline
            ctx.finding(f"{prefix}-001", eff_sev, title,
                        confidence="MEDIUM", category=category, carrier=carrier,
                        evidence=ev,
                        details={
                            "structured_custom_id": structured,
                            "emission_mode": _emission_mode(sei_nals, g),
                            "cadence": _cadence(g, pictures, idr_indices, sei_nals, sample_times),
                        },
                        registry_candidates=g["registry_candidates"])

        # ---- fabricated / borrowed encoder signatures --------------------
        sig_groups = {}
        for msg in sei_messages:
            if msg.get("payload_type") != 5:
                continue
            payload = msg.get("payload") or b""
            rem = payload[16:] if len(payload) >= 16 else payload
            rem_clean = rem.rstrip(b"\x00")
            if rem_clean.startswith(b"x264 - core") or rem_clean.startswith(b"x265 ("):
                try:
                    txt = rem_clean.decode("ascii", "replace")
                except Exception:
                    continue
                sig_groups.setdefault(txt, []).append(msg.get("offset", 0))
            else:
                # also recognise encoder strings anywhere in type-5 payloads
                for marker in (b"x264 - core", b"Lavc", b"x265 - core", b"x265 (build"):
                    idx = rem.find(marker)
                    if idx >= 0:
                        end = rem.find(b"\x00", idx)
                        txt = rem[idx:end if end > 0 else idx + 128].decode("ascii", "replace")
                        sig_groups.setdefault(txt, []).append(msg.get("offset", 0))
                        break
        for txt, offs in sig_groups.items():
            is_x265_full = txt.startswith("x265") and len(txt) >= 80 and (
                "build" in txt or "options" in txt or "GCC" in txt or "bit" in txt)
            is_full = is_x265_full or (len(txt) >= 200 and all(m in txt.encode() for m in _X264_FULL_MARKERS))
            is_stub = not is_full
            if is_stub:
                # platform evidence: known YouTube UUID stamp in the same stream, or YouTube container shape
                has_platform = bool(yt_known_uuid or platform_evidence == "youtube")
                candidates = [{"field": "ascii", "value": txt},
                              {"field": "format", "value": carrier}] + base_candidates_container
                if has_platform:
                    candidates.append({"field": "platform_evidence", "value": "youtube"})
                ctx.finding(f"{prefix}-003", "LOW",
                            f"Fabricated/borrowed encoder signature stub: {txt[:64]!r} ({len(txt)} chars, ×{len(offs)})",
                            confidence="MEDIUM", category="structure", carrier=carrier,
                            evidence={"offsets": offs[:16], "ascii": txt[:200],
                                      "string_length": len(txt),
                                      "platform_evidence": has_platform,
                                      "full_x264_signature": False},
                            details={"note": "INFO only when co-occurring with platform evidence (known UUID stamp / YouTube container); never HIGH by itself"},
                            registry_candidates=candidates)
            else:
                ctx.finding(f"{prefix}-003", "INFO",
                            f"Full encoder signature SEI ({len(txt)} chars, ×{len(offs)})",
                            confidence="HIGH", category="structure", carrier=carrier,
                            evidence={"offsets": offs[:8], "preview": txt[:120],
                                      "string_length": len(txt),
                                      "full_x264_signature": not txt.startswith("x265"),
                                      "encoder_family": "x265" if txt.startswith("x265") else "x264",
                                      "platform_evidence": False},
                            registry_candidates=[{"field": "ascii", "value": txt}])
        if len(sig_groups) > 1:
            ctx.finding(f"{prefix}-004", "LOW",
                        f"Multiple conflicting encoder signatures in one stream: {len(sig_groups)} variants",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"signatures": [s[:80] for s in list(sig_groups.keys())[:8]],
                                  "offsets": [offs[0] for offs in list(sig_groups.values())[:8]]})

        # ---- cadence findings for non-benign markers ---------------------
        with ctx.check(f"{prefix}-CADENCE" if not hevc else "H264-SEI-CADENCE", carrier) as cad:
            cad_info = _cadence_summary(groups, pictures, idr_indices, sample_times)
            cad.details = cad_info
            if not pictures:
                cad.details = dict(cad_info)
                cad.details["note"] = "no VCL slice NAL units present; cadence not assessable (SEI-only or truncated stream)"
            else:
                for g in unknown_groups:
                    c = _cadence(g, pictures, idr_indices, sei_nals, sample_times)
                    if c.get("mid_gop_insertion"):
                        ctx.finding(f"{prefix}-005", "LOW",
                                    f"SEI marker for UUID {g['uuid']} appears on non-keyframe pictures (mid-GOP insertion)",
                                    confidence="MEDIUM", category="structure", carrier=carrier,
                                    evidence={"offsets": g["offsets"][:8], "cadence": c})
                    if c.get("one_off") and len(pictures) >= 4:
                        ctx.finding(f"{prefix}-005", "INFO",
                                    f"SEI marker for UUID {g['uuid']} is a one-off in a {len(pictures)}-picture stream (manual/tool artifact)",
                                    confidence="MEDIUM", category="structure", carrier=carrier,
                                    evidence={"offsets": g["offsets"][:4], "cadence": c},
                                    registry_candidates=g["registry_candidates"])

        # ---- placement: SEI after end-of-sequence etc. ------------------
        # SPS/PPS sanity: multiple SPS with conflicting resolution/profile
        if len(sps_list) > 1:
            uniq = {(s.get("width"), s.get("height"), s.get("profile_idc"), s.get("level_idc"))
                    for s in sps_list}
            if len(uniq) > 1:
                ctx.finding(f"{prefix}-010", "LOW",
                            f"Multiple conflicting SPS parameter sets in one stream ({len(uniq)} variants)",
                            confidence="MEDIUM", category="structure", carrier=carrier,
                            evidence={"sps_variants": list(uniq)[:4]})

        # coverage details for heuristics
        ck.details = {
            "user_data_unregistered_groups": len(groups),
            "unknown_groups": len(unknown_groups),
            "known_benign_groups": len(known_groups),
            "structured_prefix_families": {p[:16] + "…": tails[:8] for p, tails in structured_families.items()},
            "baseline": baseline,
            "platform_evidence": platform_evidence,
        }

    # ---- payload extraction coverage -----------------------------------
    if not hevc:
        with ctx.check("H264-SEI-PAYLOAD", carrier) as ck:
            payload_count = sum(1 for m in sei_messages
                                if m.get("payload_type") == 5 and
                                len(m.get("payload") or b"") > 16 and
                                not (m.get("payload") or b"")[16:].rstrip(b"\x00").startswith(b"x264 - core"))
            ck.details = {"non_encoder_type5_payloads": payload_count}

    # ---- optional mp4ff cross-validation --------------------------------
    if not hevc and container_info.get("workfile"):
        _mp4ff_crosscheck(ctx, container_info)


def _hist(vals):
    h = {}
    for v in vals:
        if v is None:
            continue
        k = str(v)
        h[k] = h.get(k, 0) + 1
    return h


def _trim_interps(interps):
    out = []
    for i in interps[:4]:
        d = {k: v for k, v in i.items() if k not in ("snowflake_checks", "factor_hint")}
        if "ascii_text" in d and isinstance(d["ascii_text"], str) and len(d["ascii_text"]) > 200:
            d["ascii_text"] = d["ascii_text"][:200] + "…"
        out.append(d)
    return out


def _emission_mode(sei_nals, g) -> str:
    extended = [s for s in sei_nals if s.get("has_empty_type128")]
    if extended:
        return "appended_inside_encoder_sei_with_trailing_empty_type128"
    # standalone SEI NAL containing only this marker
    for s in sei_nals:
        types = [m.get("payload_type") for m in s["messages"]]
        if 5 in types and all(t in (5, 128) for t in types):
            return "standalone_sei_nal"
    return "mixed"


def _cadence(g, pictures, idr_indices, sei_nals, sample_times) -> dict:
    """Marker cadence vs picture/IDR structure."""
    if not pictures:
        return {"assessable": False, "reason": "no VCL picture boundaries parsed"}
    marker_nals = g.get("nal_indices", set())
    marked_pictures = []
    for p in pictures:
        nals = p["prefix_sei"] + p["suffix_sei"] + p["nal_refs"]
        # a picture carries the marker when one of its prefix SEI NALs contains the UUID
        for nal in p["prefix_sei"]:
            if nal.get("nal_index") in marker_nals:
                marked_pictures.append(p)
                break
    marked_idx = sorted({p["index"] for p in marked_pictures})
    idr_set = set(idr_indices)
    on_idr = [i for i in marked_idx if i in idr_set]
    on_non_idr = [i for i in marked_idx if i not in idr_set]
    total = len(pictures)
    result = {
        "assessable": True,
        "pictures": total,
        "idr_pictures": len(idr_indices),
        "marker_pictures": len(marked_idx),
        "marker_on_idr": len(on_idr),
        "marker_on_non_idr": len(on_non_idr),
        "one_off": len(marked_idx) <= 1,
        "mid_gop_insertion": bool(on_non_idr),
        "once_per_idr": bool(len(idr_indices) > 0 and len(on_non_idr) == 0 and len(on_idr) == len(idr_indices)),
        "idr_gap_stats": None,
    }
    if len(marked_idx) > 1:
        gaps = [b - a for a, b in zip(marked_idx, marked_idx[1:])]
        result["marker_gap_pictures"] = {"min": min(gaps), "max": max(gaps),
                                         "unique": sorted(set(gaps))[:8]}
    if len(idr_indices) > 1:
        gaps = [b - a for a, b in zip(idr_indices, idr_indices[1:])]
        stats = {"min": min(gaps), "max": max(gaps), "mean": round(sum(gaps) / len(gaps), 2)}
        if sample_times and len(sample_times) > max(idr_indices):
            secs = [sample_times[i] - sample_times[j] for i, j in zip(idr_indices[1:], idr_indices[:-1])]
            secs = [s for s in secs if s and s > 0]
            if secs:
                stats["mean_seconds"] = round(sum(secs) / len(secs), 3)
        result["idr_gap_stats"] = stats
    if len(on_non_idr) == 0:
        result["interpretation"] = "marker emitted only on keyframes/IDR → encoder-side emission"
    else:
        result["interpretation"] = "marker emitted on non-keyframes → muxer/filter injection or mid-GOP insertion"
    return result


def _cadence_summary(groups, pictures, idr_indices, sample_times) -> dict:
    return {
        "pictures": len(pictures),
        "idr_pictures": len(idr_indices),
        "groups": {g["uuid"]: _cadence(g, pictures, idr_indices, [], sample_times)
                   for g in list(groups.values())[:8]},
        "sample_timing_available": bool(sample_times),
    }


def _mp4ff_crosscheck(ctx, container_info):
    with ctx.check("H264-MP4FF-XCHECK", "h264") as ck:
        tool = ctx.analyzer.find_extra_tool("mp4ff-nallister")
        if not tool:
            ck.skip("mp4ff-nallister not available (optional adapter)")
            return
        workfile = container_info.get("workfile")
        if not workfile or not os.path.isfile(workfile):
            ck.skip("no container workfile for mp4ff-nallister")
            return
        res = ctx.run_tool([tool, "-sei", "1", workfile], timeout=60)
        if not res.ok:
            ck.skip(f"mp4ff-nallister failed: {res.error or res.stderr[:120]}")
            return
        out = res.text()
        uuids = re.findall(r'uuid="([0-9a-fA-F]+)"', out)
        counts = {}
        for u in uuids:
            u = u.lower().replace("0x", "")
            counts[u] = counts.get(u, 0) + 1
        our = container_info.get("our_uuid_counts", {})
        mismatch = {u: {"mp4ff": counts.get(u, 0), "in_house": our.get(u, 0)}
                    for u in set(counts) | set(our)
                    if counts.get(u, 0) != our.get(u, 0)}
        ck.details = {"mp4ff_uuid_counts": counts, "in_house_counts": our,
                      "mismatches": mismatch}
        if mismatch:
            ctx.finding("H264-MP4FF-XCHECK", "INFO",
                        "mp4ff-nallister cross-validation disagrees with in-house SEI UUID counts",
                        confidence="MEDIUM", category="structure", carrier="h264",
                        evidence={"mismatches": mismatch})


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

def analyze_annexb(ctx, data: bytes, mode: str = "h264", container_info: Optional[dict] = None):
    nals = iter_annexb_nals(data)
    for i, n in enumerate(nals):
        n["nal_index"] = i
    if not nals:
        ctx.unavailable_check("H264-SEI-PARSE" if mode == "h264" else "HEVC-SEI-PARSE",
                              mode, "no NAL units could be split from Annex-B stream")
        return
    analyze_nals(ctx, nals, mode=mode, container_info=container_info)


def analyze_avcc(ctx, samples: list, *, mode: str = "h264", length_size: int = 4,
                 container_info: Optional[dict] = None, timescale: Optional[int] = None):
    """samples: list of {offset:int, data:bytes, is_idr_hint:bool?, time:float?}."""
    nals = []
    sample_times = []
    for si, s in enumerate(samples):
        sb = s.get("data") or b""
        base = s.get("offset", 0)
        for nal in iter_avcc_nals(sb, length_size, base_offset=base):
            nal["sample_index"] = si
            nals.append(nal)
        if s.get("time") is not None:
            sample_times.append(s["time"])
    for i, n in enumerate(nals):
        n["nal_index"] = i
    if not nals:
        ctx.unavailable_check("H264-SEI-PARSE" if mode == "h264" else "HEVC-SEI-PARSE",
                              mode, "no NAL units could be extracted from container samples")
        return
    analyze_nals(ctx, nals, mode=mode, container_info=container_info,
                 sample_times=sample_times or None)
