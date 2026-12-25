"""MP4 / ISOBMFF container module (reviewed-plan §7 Containers + §5.1).

Box-tree walk, unknown/uuid/duplicate boxes, size arithmetic, edit lists,
track/attachment hiding, metadata blobs, creation_time sanity, and AVC/HEVC
sample extraction feeding the SEI module (progressive and fragmented MP4).
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import io
import json
import math
import os
import re
import struct
import zipfile
from typing import Optional

from .. import utils
from . import h264 as H

_CONTAINER_BOXES = {
    b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"udta",
    b"moof", b"traf", b"mvex", b"mfra", b"tref", b"ipro", b"sinf", b"schi",
    b"rinf", b"strk", b"stri", b"wave", b"hnti", b"hinf", b"tapt", b"gmhd",
}
_TOP_LEVEL_STANDARD = {
    b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"moof",
    b"mfra", b"meta", b"styp", b"sidx", b"ssix", b"prft", b"pdin", b"emsg",
    b"pnot", b"junk", b"pict", b"udta",
}
_SAMPLE_ENTRY_VIDEO = {b"avc1", b"avc3", b"hev1", b"hvc1", b"mp4v", b"vp08", b"vp09",
                       b"av01", b"encv", b"dvh1", b"dvhe"}
_SAMPLE_ENTRY_AUDIO = {b"mp4a", b"ac-3", b"ec-3", b"Opus", b"fLaC", b"alac", b"samr",
                       b"ulaw", b"alaw"}
_KNOWN_UUID_BOXES = {
    "be7acfcb97a942e89c71999491e3afac": "XMP metadata",
    "d4807ef2ca3946958e5426cb9e46a79f": "Tfxd",
    "6d1d9b0542d544e680e2141daff757b2": "Tfrf",
    "a2394f525a9b4f14a2446c427c648df4": "Piff sample encryption",
    "8974dbce7be74c5184f97148f9882554": "Piff track encryption",
}

# Common MP4 brands that are not suspicious by themselves
_STANDARD_BRANDS = {"isom", "iso2", "iso3", "iso4", "iso5", "iso6", "mp41", "mp42", "avc1",
                    "M4V ", "M4A ", "mp71", "dash", "msdh", "msix", "cmfc", "qt  ",
                    "f4v ", "F4V ", "3gp4", "3gp5", "3g2a", "mj2s", "mjp2", "heic",
                    "heix", "mif1", "msf1", "avif", "avis", "mif2"}


class Box:
    __slots__ = ("type", "offset", "size", "header_size", "body_offset", "end", "children", "uuid", "valid")

    def __init__(self, btype, offset, size, header_size):
        self.type = btype
        self.offset = offset
        self.size = size
        self.header_size = header_size
        self.body_offset = offset + header_size
        self.end = offset + size if size > 0 else offset + header_size
        self.children = []
        self.uuid = ""
        self.valid = True

    def find(self, btype):
        return [c for c in self.children if c.type == btype]

    def descendants(self):
        for c in self.children:
            yield c
            yield from c.descendants()


def parse_boxes(data, start: int, end: int, depth: int = 0, max_depth: int = 12,
                max_boxes: int = 10000) -> tuple:
    """Parse boxes in [start,end). Returns (boxes, errors)."""
    boxes = []
    errors = []
    pos = start
    end = min(end, len(data))
    count = 0
    while pos + 8 <= end and count < max_boxes:
        count += 1
        size = struct.unpack_from(">I", data, pos)[0]
        btype = bytes(data[pos + 4:pos + 8])
        header = 8
        if size == 1:
            if pos + 16 > end:
                errors.append({"offset": pos, "type": btype.decode("latin-1", "replace"),
                               "error": "truncated 64-bit box size"})
                break
            size = struct.unpack_from(">Q", data, pos + 8)[0]
            header = 16
        elif size == 0:
            size = end - pos
        if size < header:
            errors.append({"offset": pos, "type": btype.decode("latin-1", "replace"),
                           "error": f"invalid box size {size} (smaller than header)"})
            break
        declared_ok = True
        if pos + size > end:
            errors.append({"offset": pos, "type": btype.decode("latin-1", "replace"),
                           "error": f"box size {size} exceeds parent boundary {end - pos}"})
            size = end - pos
            declared_ok = False
        box = Box(btype, pos, size, header)
        box.valid = declared_ok and all(32 <= c < 127 for c in btype)
        if btype == b"uuid":
            if pos + header + 16 <= end:
                box.uuid = bytes(data[pos + header:pos + header + 16]).hex()
                box.body_offset = pos + header + 16
                box.header_size = header + 16
        if btype in _CONTAINER_BOXES and depth < max_depth:
            box.children, sub_err = parse_boxes(data, box.body_offset, box.end, depth + 1,
                                                max_depth, max_boxes - count)
            errors.extend(sub_err)
            count += len(list(box.descendants()))
        elif btype == b"meta" and depth < max_depth:
            # meta is a FullBox: 4 bytes version/flags before children
            box.children, sub_err = parse_boxes(data, box.body_offset + 4, box.end, depth + 1,
                                                max_depth, max_boxes - count)
            errors.extend(sub_err)
        boxes.append(box)
        pos += size
        if size == 0:
            break
    if pos < end and not boxes and end - pos > 0:
        errors.append({"offset": pos, "error": "trailing non-box bytes inside container"})
    return boxes, errors


# ---------------------------------------------------------------------------
# Track / sample-table extraction
# ---------------------------------------------------------------------------

def _parse_hdlr(data, box) -> Optional[dict]:
    try:
        body = box.body_offset
        limit = min(box.end, len(data))
        if body + 24 > limit:
            return None
        handler = bytes(data[body + 8:body + 12]).decode("latin-1", "replace")
        name_start = body + 24
        raw = bytes(data[name_start:limit])
        if raw and raw[0] == len(raw) - 1 and len(raw) > 1:
            name = raw[1:].decode("utf-8", "replace").rstrip("\x00")
        else:
            name = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
        return {"handler_type": handler, "name": name[:200]}
    except Exception:
        return None


def _parse_mdhd(data, box) -> Optional[dict]:
    try:
        body = box.body_offset
        version = data[body]
        if version == 1:
            timescale = struct.unpack_from(">I", data, body + 20)[0]
            duration = struct.unpack_from(">Q", data, body + 24)[0]
        else:
            timescale = struct.unpack_from(">I", data, body + 12)[0]
            duration = struct.unpack_from(">I", data, body + 16)[0]
        return {"timescale": timescale, "duration": duration}
    except Exception:
        return None


def _parse_tkhd_dims(data, box) -> Optional[dict]:
    try:
        body = box.body_offset
        limit = min(box.end, len(data))
        version = data[body]
        w_off = body + (88 if version == 1 else 76)
        if w_off + 8 > limit:
            return None
        width = struct.unpack_from(">I", data, w_off)[0] >> 16
        height = struct.unpack_from(">I", data, w_off + 4)[0] >> 16
        return {"width": width, "height": height}
    except Exception:
        return None


def _parse_tkhd_track_id(data, box) -> Optional[int]:
    try:
        body = box.body_offset
        limit = min(box.end, len(data))
        version = data[body]
        off = body + (20 if version == 1 else 12)
        if off + 4 > limit:
            return None
        return struct.unpack_from(">I", data, off)[0]
    except Exception:
        return None


def _track_spec(data, trak: Box) -> dict:
    """Track id, handler and first sample-entry descriptor for a trak box."""
    hdlr = None
    track_id = None
    desc = None
    for c in trak.descendants():
        if c.type == b"hdlr" and hdlr is None:
            hdlr = _parse_hdlr(data, c)
        elif c.type == b"tkhd" and track_id is None:
            track_id = _parse_tkhd_track_id(data, c)
        elif c.type == b"stbl" and desc is None:
            descs = _parse_stsd(data, c)
            desc = descs[0] if descs else None
    htype = (hdlr or {}).get("handler_type", "????")
    if desc:
        fmt = desc.get("format")
        cfg = desc.get("config") or {}
        if fmt in ("avc1", "avc3") or cfg.get("codec") == "h264":
            mode, length_size = "h264", cfg.get("length_size", 4)
        elif fmt in ("hev1", "hvc1") or cfg.get("codec") == "hevc":
            mode, length_size = "hevc", cfg.get("length_size", 4)
        else:
            mode, length_size = None, 4
    else:
        fmt, mode, length_size = None, None, 4
    return {"handler": htype, "track_id": track_id, "desc": desc or {},
            "format": fmt, "mode": mode, "length_size": length_size}


def _parse_times(data, box) -> Optional[dict]:
    """Parse creation/modification times from mvhd/tkhd/mdhd."""
    try:
        body = box.body_offset
        version = data[body]
        if version == 1:
            creation = struct.unpack_from(">Q", data, body + 4)[0]
            modification = struct.unpack_from(">Q", data, body + 12)[0]
        else:
            creation = struct.unpack_from(">I", data, body + 4)[0]
            modification = struct.unpack_from(">I", data, body + 8)[0]
        epoch = datetime.datetime(1904, 1, 1, tzinfo=datetime.timezone.utc)
        out = {}
        for k, v in (("creation", creation), ("modification", modification)):
            if v == 0:
                out[k] = None
            else:
                try:
                    out[k] = (epoch + datetime.timedelta(seconds=v)).strftime("%Y-%m-%dT%H:%M:%SZ")
                except Exception:
                    out[k] = f"out_of_range({v})"
        out["raw_creation"] = creation
        out["raw_modification"] = modification
        return out
    except Exception:
        return None


def _parse_avcc(payload: bytes) -> Optional[dict]:
    try:
        if len(payload) < 7:
            return None
        profile = payload[1]
        level = payload[3]
        length_size = (payload[4] & 3) + 1
        num_sps = payload[5] & 0x1F
        off = 6
        sps_list = []
        for _ in range(num_sps):
            ln = struct.unpack_from(">H", payload, off)[0]
            off += 2
            sps_list.append(payload[off:off + ln])
            off += ln
        pps_list = []
        if off < len(payload):
            num_pps = payload[off]
            off += 1
            for _ in range(num_pps):
                if off + 2 > len(payload):
                    break
                ln = struct.unpack_from(">H", payload, off)[0]
                off += 2
                pps_list.append(payload[off:off + ln])
                off += ln
        return {"codec": "h264", "profile_idc": profile, "level_idc": level,
                "length_size": length_size, "sps": sps_list, "pps": pps_list}
    except Exception:
        return None


def _parse_hvcc(payload: bytes) -> Optional[dict]:
    try:
        if len(payload) < 23:
            return None
        length_size = (payload[21] & 3) + 1
        num_arrays = payload[22]
        off = 23
        sps_list = []
        nal_arrays = {}
        for _ in range(num_arrays):
            if off + 3 > len(payload):
                break
            nal_type = payload[off] & 0x3F
            num_nalus = struct.unpack_from(">H", payload, off + 1)[0]
            off += 3
            for _ in range(num_nalus):
                if off + 2 > len(payload):
                    break
                ln = struct.unpack_from(">H", payload, off)[0]
                off += 2
                nal = payload[off:off + ln]
                off += ln
                if nal:
                    nal_arrays.setdefault(nal_type, []).append(nal)
                if nal_type == 33:
                    sps_list.append(nal)
        return {"codec": "hevc", "length_size": length_size, "sps": sps_list, "pps": [],
                "nal_arrays": nal_arrays}
    except Exception:
        return None


def _parse_stsd(data, stbl: Box) -> list:
    """Return list of sample description dicts found in stsd."""
    out = []
    stsd = next((c for c in stbl.children if c.type == b"stsd"), None)
    if not stsd:
        return out
    body = stsd.body_offset
    if body + 8 > stsd.end:
        return out
    entry_count = struct.unpack_from(">I", data, body + 4)[0]
    off = body + 8
    for _ in range(min(entry_count, 64)):
        if off + 8 > stsd.end:
            break
        size = struct.unpack_from(">I", data, off)[0]
        fmt = bytes(data[off + 4:off + 8])
        if size < 8 or off + size > stsd.end:
            break
        entry = {"format": fmt.decode("latin-1", "replace"), "offset": off, "size": size,
                 "config": None, "width": None, "height": None}
        if fmt in _SAMPLE_ENTRY_VIDEO or fmt in _SAMPLE_ENTRY_AUDIO:
            # visual sample entry: 78 bytes after 8-byte header; audio: 28 bytes
            fixed = 78 if fmt in _SAMPLE_ENTRY_VIDEO else 28
            if fmt in _SAMPLE_ENTRY_VIDEO and off + 8 + fixed <= stsd.end:
                entry["width"] = struct.unpack_from(">H", data, off + 32)[0]
                entry["height"] = struct.unpack_from(">H", data, off + 34)[0]
            child_start = off + 8 + fixed
            children, _errs = parse_boxes(data, child_start, off + size, depth=8, max_depth=9)
            for c in children:
                if c.type == b"avcC":
                    entry["config"] = _parse_avcc(bytes(data[c.body_offset:c.end]))
                elif c.type == b"hvcC":
                    entry["config"] = _parse_hvcc(bytes(data[c.body_offset:c.end]))
                elif c.type == b"encv":
                    pass
        out.append(entry)
        off += size
    return out


def _read_u32_table(data, box, versioned=True) -> list:
    """stsc-like tables."""
    entries = []
    body = box.body_offset + (4 if versioned else 0)
    if body + 4 > box.end:
        return entries
    count = struct.unpack_from(">I", data, body)[0]
    count = min(count, 100000)
    off = body + 4
    for _ in range(count):
        if off + 12 > box.end:
            break
        entries.append(struct.unpack_from(">III", data, off))
        off += 12
    return entries


def _parse_stsz(data, box) -> list:
    body = box.body_offset + 4
    if body + 8 > box.end:
        return []
    sample_size, sample_count = struct.unpack_from(">II", data, body)
    sample_count = min(sample_count, 500000)
    if sample_size:
        return [sample_size] * sample_count
    sizes = []
    off = body + 8
    for _ in range(sample_count):
        if off + 4 > box.end:
            break
        sizes.append(struct.unpack_from(">I", data, off)[0])
        off += 4
    return sizes


def _parse_stco(data, box, co64=False) -> list:
    body = box.body_offset + 4
    if body + 4 > box.end:
        return []
    count = min(struct.unpack_from(">I", data, body)[0], 200000)
    off = body + 4
    step = 8 if co64 else 4
    fmt = ">Q" if co64 else ">I"
    out = []
    for _ in range(count):
        if off + step > box.end:
            break
        out.append(struct.unpack_from(fmt, data, off)[0])
        off += step
    return out


def _parse_stts(data, box) -> list:
    body = box.body_offset + 4
    if body + 4 > box.end:
        return []
    count = min(struct.unpack_from(">I", data, body)[0], 100000)
    off = body + 4
    out = []
    for _ in range(count):
        if off + 8 > box.end:
            break
        out.append(struct.unpack_from(">II", data, off))
        off += 8
    return out


def extract_track_samples(data, trak: Box) -> Optional[dict]:
    """Extract sample bytes for a track using stbl tables."""
    try:
        stbl = None
        for c in trak.descendants():
            if c.type == b"stbl":
                stbl = c
                break
        if stbl is None:
            return None
        descs = _parse_stsd(data, stbl)
        if not descs:
            return None
        desc = descs[0]
        if desc["format"] in ("encv",):
            return {"encrypted": True, "desc": desc, "samples": []}
        stsz = next((c for c in stbl.children if c.type == b"stsz"), None)
        stsc = next((c for c in stbl.children if c.type == b"stsc"), None)
        stco = next((c for c in stbl.children if c.type == b"stco"), None)
        co64 = next((c for c in stbl.children if c.type == b"co64"), None)
        stts = next((c for c in stbl.children if c.type == b"stts"), None)
        if not (stsz and stsc and (stco or co64)):
            return {"desc": desc, "samples": [], "error": "missing sample tables"}
        sizes = _parse_stsz(data, stsz)
        stsc_entries = _read_u32_table(data, stsc)
        chunk_offsets = _parse_stco(data, stco) if stco else _parse_stco(data, co64, co64=True)
        stts_entries = _parse_stts(data, stts) if stts else []
        # sample -> chunk mapping
        samples = []
        sample_idx = 0
        chunk_count = len(chunk_offsets)
        if not stsc_entries:
            return {"desc": desc, "samples": [], "error": "empty stsc"}
        for ci in range(chunk_count):
            chunk_no = ci + 1
            # find applicable stsc entry (last entry with first_chunk <= chunk_no)
            spc = stsc_entries[0][1]
            for fc, nspc, _sdi in stsc_entries:
                if fc <= chunk_no:
                    spc = nspc
                else:
                    break
            off = chunk_offsets[ci]
            for _ in range(min(spc, 100000)):
                if sample_idx >= len(sizes):
                    break
                sz = sizes[sample_idx]
                if sz <= 0 or off + sz > len(data):
                    samples.append({"offset": off, "size": 0, "data": b"",
                                    "index": sample_idx, "time": None})
                else:
                    samples.append({"offset": off, "size": sz,
                                    "data": bytes(data[off:off + sz]),
                                    "index": sample_idx, "time": None})
                off += sz
                sample_idx += 1
            if sample_idx >= len(sizes):
                break
        # timing from stts
        times = []
        t = 0
        for count, delta in stts_entries:
            for _ in range(min(count, 500000)):
                times.append(t)
                t += delta
                if len(times) >= len(samples):
                    break
            if len(times) >= len(samples):
                break
        mdhd = None
        for c in trak.descendants():
            if c.type == b"mdhd":
                mdhd = _parse_mdhd(data, c)
                break
        timescale = (mdhd or {}).get("timescale") or 0
        for i, s in enumerate(samples):
            if i < len(times) and timescale:
                s["time"] = times[i] / float(timescale)
        return {"desc": desc, "samples": samples, "timescale": timescale,
                "duration": (mdhd or {}).get("duration")}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}", "samples": [], "desc": None}


def _extract_fragmented(data, moov: Box, moofs: list) -> dict:
    """Extract samples from fragmented MP4 (moof/traf/trun). Returns {track_id: [...]}."""
    out = {}
    trex = {}
    for c in moov.descendants():
        if c.type == b"trex":
            try:
                body = c.body_offset + 4
                track_id, _sdi, dur, size, flags = struct.unpack_from(">IIIII", data, body)
                trex[track_id] = {"duration": dur, "size": size, "flags": flags}
            except Exception:
                continue
    for moof in moofs:
        for traf in [c for c in moof.children if c.type == b"traf"]:
            tfhd = next((c for c in traf.children if c.type == b"tfhd"), None)
            if not tfhd:
                continue
            try:
                body = tfhd.body_offset
                flags = int.from_bytes(bytes(data[body:body + 4]), "big") & 0xFFFFFF
                track_id = struct.unpack_from(">I", data, body + 4)[0]
                off = body + 8
                base_data_offset = moof.offset
                if flags & 0x000001:
                    base_data_offset = struct.unpack_from(">Q", data, off)[0]
                    off += 8
                if flags & 0x000002:
                    off += 4
                default_dur = trex.get(track_id, {}).get("duration", 0)
                default_size = trex.get(track_id, {}).get("size", 0)
                default_flags = trex.get(track_id, {}).get("flags", 0)
                if flags & 0x000008:
                    default_dur = struct.unpack_from(">I", data, off)[0]
                    off += 4
                if flags & 0x000010:
                    default_size = struct.unpack_from(">I", data, off)[0]
                    off += 4
                if flags & 0x000020:
                    default_flags = struct.unpack_from(">I", data, off)[0]
                    off += 4
            except Exception:
                continue
            base_time = 0
            tfdt = next((c for c in traf.children if c.type == b"tfdt"), None)
            if tfdt:
                try:
                    b = tfdt.body_offset
                    ver = data[b]
                    base_time = struct.unpack_from(">Q" if ver == 1 else ">I", data, b + 4)[0]
                except Exception:
                    base_time = 0
            truns = [c for c in traf.children if c.type == b"trun"]
            cur_off = base_data_offset
            cur_time = base_time
            for trun in truns:
                try:
                    b = trun.body_offset
                    tr_flags = int.from_bytes(bytes(data[b:b + 4]), "big") & 0xFFFFFF
                    sample_count = struct.unpack_from(">I", data, b + 4)[0]
                    p = b + 8
                    data_offset = None
                    if tr_flags & 0x000001:
                        data_offset = struct.unpack_from(">i", data, p)[0]
                        p += 4
                    first_flags = None
                    if tr_flags & 0x000004:
                        first_flags = struct.unpack_from(">I", data, p)[0]
                        p += 4
                    sample_count = min(sample_count, 200000)
                    sizes = []
                    durations = []
                    for i in range(sample_count):
                        dur = default_dur
                        sz = default_size
                        if tr_flags & 0x000100:
                            dur = struct.unpack_from(">I", data, p)[0]
                            p += 4
                        if tr_flags & 0x000200:
                            sz = struct.unpack_from(">I", data, p)[0]
                            p += 4
                        if tr_flags & 0x000400:
                            p += 4
                        if tr_flags & 0x000800:
                            p += 4
                        sizes.append(sz)
                        durations.append(dur)
                    if data_offset is not None:
                        cur_off = base_data_offset + data_offset
                    for i, sz in enumerate(sizes):
                        sample = bytes(data[cur_off:cur_off + sz]) if cur_off + sz <= len(data) else b""
                        out.setdefault(track_id, []).append({
                            "offset": cur_off, "size": sz, "data": sample,
                            "time": (cur_time / 1e6) if cur_time else None,
                        })
                        cur_off += sz
                        cur_time += durations[i]
                except Exception:
                    continue
    return out


# ---------------------------------------------------------------------------
# Main module entry
# ---------------------------------------------------------------------------

def analyze(ctx, identifications=None):
    data = ctx.data
    carrier = "mp4"
    registry = ctx.analyzer.registry
    top_all, errs = parse_boxes(data, 0, len(data), depth=0)
    top = [b for b in top_all if b.valid]
    # Bytes after the last valid top-level box are trailing/overlay data — not
    # pseudo-boxes (a ZIP appended to an MP4 must not be parsed as a box).
    last_valid_end = max((b.end for b in top), default=0)
    trailing_after_boxes = bytes(data[last_valid_end:]) if (top and last_valid_end < len(data)) else b""
    if trailing_after_boxes:
        errs = [e for e in errs if e.get("offset", 0) < last_valid_end]

    def _kids(btype):
        return [b for b in top if b.type == btype]

    ftyp = next((b for b in top if b.type == b"ftyp"), None)
    moov = next((b for b in top if b.type == b"moov"), None)
    moofs = _kids(b"moof")
    brands = set()
    major_brand = ""
    if ftyp:
        try:
            major_brand = bytes(data[ftyp.body_offset:ftyp.body_offset + 4]).decode("latin-1", "replace")
            brands.add(major_brand)
            for off in range(ftyp.body_offset + 8, ftyp.end - 3, 4):
                b = bytes(data[off:off + 4]).decode("latin-1", "replace")
                if all(32 <= ord(c) < 127 for c in b):
                    brands.add(b)
        except Exception:
            pass

    # ---- container shape / platform evidence ---------------------------
    hdlr_names = []
    hdlr_types = {}
    for b in top:
        for c in b.descendants():
            if c.type == b"hdlr":
                h = _parse_hdlr(data, c)
                if h:
                    hdlr_names.append(h["name"])
                    hdlr_types[h["handler_type"]] = hdlr_types.get(h["handler_type"], 0) + 1
    platform_evidence = ""
    if "produced by Google" in " ".join(hdlr_names) or ("dash" in brands and
                                                         any("Google" in n for n in hdlr_names)):
        platform_evidence = "youtube"
    container_info = {
        "brand": major_brand,
        "brands": sorted(brands),
        "hdlr_name": " | ".join(n for n in hdlr_names if n)[:300],
        "platform_evidence": platform_evidence,
        "workfile": getattr(ctx.analyzer, "workfile_path", None),
    }

    # ---- box tree findings ---------------------------------------------
    with ctx.check("MP4-BOX-TREE", carrier) as ck:
        ck.details = {"top_level_boxes": [b.type.decode("latin-1", "replace") for b in top][:64],
                      "box_errors": errs[:16]}
        if not top or not ftyp:
            ctx.finding("MP4-001", "LOW",
                        "MP4 structure anomaly: missing ftyp box or unparseable box tree",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"offsets": [0], "box_errors": errs[:8]})
        if errs:
            ctx.finding("MP4-001", "LOW",
                        f"MP4 box arithmetic anomaly: {len(errs)} structural error(s)",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"box_errors": errs[:8]})
        unknown_top = [b for b in top if b.type not in _TOP_LEVEL_STANDARD]
        for b in unknown_top[:8]:
            ctx.finding("MP4-002", "LOW",
                        f"Unknown/uncommon top-level MP4 box '{b.type.decode('latin-1', 'replace')}' ({b.size} bytes)",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"offsets": [b.offset], "type": b.type.decode("latin-1", "replace"),
                                  "size": b.size})
        # duplicate boxes
        for btype in (b"ftyp", b"moov", b"mvhd"):
            hits = []
            if btype in (b"moov", b"ftyp"):
                hits = [b for b in top if b.type == btype]
            else:
                for b in top:
                    for c in b.descendants():
                        if c.type == btype:
                            hits.append(c)
            if len(hits) > 1:
                ctx.finding("MP4-004", "MEDIUM",
                            f"Duplicate '{btype.decode()}' box present ({len(hits)} occurrences)",
                            confidence="MEDIUM", category="structure", carrier=carrier,
                            evidence={"offsets": [h.offset for h in hits[:8]]})
        # uuid boxes
        for b in top:
            for c in [b] + list(b.descendants()):
                if c.type == b"uuid":
                    known = _KNOWN_UUID_BOXES.get(c.uuid)
                    payload = bytes(data[c.body_offset:c.end])
                    if known:
                        ctx.finding("MP4-005", "INFO",
                                    f"Known uuid box: {known} ({len(payload)} bytes)",
                                    confidence="HIGH", category="structure", carrier=carrier,
                                    evidence={"offsets": [c.offset], "uuid": c.uuid,
                                              "size": len(payload)})
                    else:
                        ctx.finding("MP4-005", "LOW",
                                    f"Unknown uuid box {c.uuid[:32]}… ({len(payload)} bytes payload)",
                                    confidence="MEDIUM", category="structure", carrier=carrier,
                                    evidence={"offsets": [c.offset], "uuid": c.uuid,
                                              "size": len(payload), "hex": utils.hexdump(payload, 32)})
                    if len(payload) >= 16:
                        _scan_blob_bytes(ctx, payload, f"mp4-uuid-{c.uuid[:8]}",
                                         source_offset=c.offset, carrier=carrier,
                                         rule_id="MP4-005")
        # trailing data after last top-level box
        if trailing_after_boxes:
            _report_trailing(ctx, trailing_after_boxes, last_valid_end, carrier, "MP4-009",
                             "after last top-level MP4 box")

    # ---- metadata / times / hdlr ---------------------------------------
    with ctx.check("MP4-METADATA", carrier) as ck:
        meta_summary = {"major_brand": major_brand, "brands": sorted(brands)[:32],
                        "hdlr": hdlr_types, "hdlr_names": hdlr_names[:8]}
        # creation times
        time_boxes = []
        for b in top:
            if b.type == b"moov":
                for c in [b] + list(b.descendants()):
                    if c.type in (b"mvhd", b"tkhd", b"mdhd"):
                        t = _parse_times(data, c)
                        if t:
                            time_boxes.append({"box": c.type.decode(), "offset": c.offset, **t})
        meta_summary["times"] = time_boxes[:16]
        now = datetime.datetime.now(datetime.timezone.utc)
        for t in time_boxes:
            for key in ("creation", "modification"):
                val = t.get(key)
                if val is None:
                    continue
                raw = t.get("raw_" + key, 0)
                if raw == 0:
                    continue
                try:
                    dt = datetime.datetime.strptime(val, "%Y-%m-%dT%H:%M:%SZ").replace(
                        tzinfo=datetime.timezone.utc)
                except Exception:
                    ctx.finding("MP4-006", "LOW",
                                f"{t['box']} {key}_time out of range ({val})",
                                confidence="MEDIUM", category="structure", carrier=carrier,
                                evidence={"offsets": [t["offset"]], "value": val})
                    continue
                if dt > now + datetime.timedelta(days=2) or dt.year < 1970:
                    ctx.finding("MP4-006", "LOW",
                                f"{t['box']} {key}_time epoch anomaly: {val}",
                                confidence="MEDIUM", category="structure", carrier=carrier,
                                evidence={"offsets": [t["offset"]], "value": val})
        # container shape finding (registry-demotable)
        shape_cands = [{"field": "hdlr_name", "value": container_info["hdlr_name"]},
                       {"field": "container_brand", "value": major_brand}] + \
                      [{"field": "container_brand", "value": br} for br in brands]
        if platform_evidence:
            shape_cands.append({"field": "platform_evidence", "value": platform_evidence})
            ctx.finding("MP4-012", "INFO",
                        "MP4 container shape matches YouTube/Google transcode pipeline "
                        f"(brand '{major_brand}', hdlr '{hdlr_names[0] if hdlr_names else ''}')",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"offsets": [ftyp.offset if ftyp else 0],
                                  "brand": major_brand,
                                  "hdlr": hdlr_names[:4]},
                        registry_candidates=shape_cands)
        # strings / blobs in metadata region (moov/udta/meta/free/wide)
        for b in top:
            if b.type in (b"moov", b"udta", b"meta", b"free", b"skip", b"wide"):
                if b.type in (b"free", b"skip"):
                    payload = bytes(data[b.body_offset:b.end])
                    if len(payload) > 0:
                        ent = utils.shannon_entropy(payload[: 1 << 20])
                        nonpad = payload.count(0) / max(len(payload), 1) < 0.95
                        if nonpad and len(payload) >= 16:
                            ctx.finding("MP4-010", "LOW",
                                        f"Non-zero data in MP4 '{b.type.decode()}' box ({len(payload)} bytes, entropy {ent:.2f})",
                                        confidence="MEDIUM", category="structure", carrier=carrier,
                                        evidence={"offsets": [b.offset, b.end],
                                                  "hex": utils.hexdump(payload, 32),
                                                  "entropy": round(ent, 4)})
                            _scan_blob_bytes(ctx, payload, f"mp4-{b.type.decode()}-{b.offset}",
                                             source_offset=b.offset, carrier=carrier,
                                             rule_id="MP4-010")
                        # ZIP-in-MP4 polyglot upgrade (red family
                        # mp4-zip-polyglot-01 / SteganographierGUI mechanism):
                        # a complete ZIP archive inside a padding box is
                        # anomalous by construction (free/skip boxes are
                        # padding; players skip them by declared size).  The
                        # ZIP may carry an STGS container (sha256-verifiable);
                        # the container is usually DEFLATE-compressed inside
                        # the archive, so raw magic scanning cannot see it —
                        # the archive must be opened and its entries read.
                        zres = find_zip_in(payload)
                        if zres is not None:
                            zblob, zf = zres
                            try:
                                names = zf.namelist()
                            except (zipfile.BadZipFile, RuntimeError):
                                names = []
                            verified = None
                            for nm in names[:64]:
                                try:
                                    entry = zf.read(nm)
                                except (zipfile.BadZipFile, RuntimeError,
                                        KeyError, OSError):
                                    continue
                                p = utils.stgs_container(entry)
                                if p is not None:
                                    verified = (nm, p)
                                    break
                            if verified is not None:
                                nm, p = verified
                                digest = hashlib.sha256(p).hexdigest()
                                ctx.finding(
                                    "MP4-010", "MEDIUM",
                                    f"sha256-verified STGS stego container inside a "
                                    f"ZIP embedded in the MP4 '{b.type.decode()}' box "
                                    f"({len(p)} payload bytes; polyglot channel — "
                                    f"players skip the box by declared size)",
                                    confidence="HIGH", category="stego", carrier=carrier,
                                    evidence={"offsets": [b.offset, b.end],
                                              "zip_bytes": len(zblob),
                                              "zip_entries": names[:8],
                                              "container_entry": nm,
                                              "payload_bytes": len(p),
                                              "payload_sha256": digest},
                                    details={"tier": "verified-container",
                                             "note": "ZIP archive opened from the "
                                                     "box payload; sha256-verified "
                                                     "STGS container read from its "
                                                     "entries (DEFLATE-safe)"})
                                art = ctx.save_artifact(
                                    "mp4_zip_stgs.bin", p, "stego-payload",
                                    "STGS payload from ZIP embedded in MP4 padding box")
                                if art:
                                    ctx.recurse(p, label=os.path.basename(art),
                                                edge="mp4:free-box-zip")
                            elif names:
                                ctx.finding(
                                    "MP4-010", "MEDIUM",
                                    f"ZIP archive structure inside MP4 "
                                    f"'{b.type.decode()}' box ({len(zblob)} bytes, "
                                    f"{len(names)} entries; no verified container — "
                                    f"polyglot channel)",
                                    confidence="MEDIUM", category="structure",
                                    carrier=carrier,
                                    evidence={"offsets": [b.offset, b.end],
                                              "zip_bytes": len(zblob),
                                              "zip_entries": names[:8]},
                                    details={"tier": "zip-structure"})
                elif b.type == b"moov":
                    meta_area = bytes(data[b.body_offset:b.end])
                    _scan_metadata_strings(ctx, meta_area, b.body_offset, carrier)
        # ffprobe cross-check
        ffprobe = ctx.tool("ffprobe")
        workfile = container_info.get("workfile")
        if ffprobe and workfile and os.path.isfile(workfile):
            res = ctx.run_tool([ffprobe, "-v", "error", "-show_format", "-show_streams",
                                "-of", "json", workfile], timeout=30)
            if res.ok:
                try:
                    probe = json.loads(res.text())
                    tags = {}
                    fmt_tags = probe.get("format", {}).get("tags", {}) or {}
                    for k, v in fmt_tags.items():
                        tags[str(k)] = str(v)[:300]
                    for st in probe.get("streams", []):
                        for k, v in (st.get("tags") or {}).items():
                            tags[f"stream{st.get('index')}.{k}"] = str(v)[:300]
                    meta_summary["ffprobe_tags"] = tags
                    for k, v in tags.items():
                        b64 = _extract_b64_candidates(v)
                        for cand in b64:
                            for d in utils.decode_chain(cand.encode(), max_depth=3, max_results=3):
                                ctx.finding("MP4-013", "LOW",
                                            f"ffprobe metadata tag '{k}' contains a base64 blob decoding via {'+'.join(d['chain'])}",
                                            confidence="MEDIUM", category="structure", carrier=carrier,
                                            evidence={"tag": k, "chain": d["chain"],
                                                      "decoded_preview": utils.hexdump(d["data"], 32),
                                                      "magic": d["magic"]})
                                if d["magic"]:
                                    ctx.recurse(d["data"], label=f"mp4-meta-{k}", edge="mp4:tag-b64",
                                                declared_name=None)
                                break
                        ctx.scan_user_markers(v, origin=f"mp4:tag:{k}")
                except Exception:
                    pass
            else:
                ck.details = meta_summary
                ck.details["ffprobe_note"] = res.error or res.stderr[:120]
        ck.details = meta_summary

    # ---- edits ----------------------------------------------------------
    with ctx.check("MP4-EDITS", carrier) as ck:
        elst_entries = []
        for b in top:
            for c in b.descendants():
                if c.type == b"elst":
                    try:
                        body = c.body_offset
                        ver = data[body]
                        count = struct.unpack_from(">I", data, body + 4)[0]
                        off = body + 8
                        for _ in range(min(count, 1000)):
                            if ver == 1:
                                dur, mt = struct.unpack_from(">Qq", data, off)
                                off += 20
                            else:
                                dur, mt = struct.unpack_from(">Ii", data, off)
                                off += 12
                            elst_entries.append({"offset": c.offset, "duration": dur,
                                                 "media_time": mt})
                    except Exception:
                        continue
        ck.details = {"elst_entries": len(elst_entries)}
        for e in elst_entries[:32]:
            if e["media_time"] == -1:
                ctx.finding("MP4-014", "LOW",
                            f"Empty edit-list entry (media_time=-1) at offset {e['offset']}",
                            confidence="LOW", category="structure", carrier=carrier,
                            evidence={"offsets": [e["offset"]]})
            elif e["media_time"] < -1:
                ctx.finding("MP4-014", "LOW",
                            f"Edit-list entry with negative media_time ({e['media_time']})",
                            confidence="MEDIUM", category="structure", carrier=carrier,
                            evidence={"offsets": [e["offset"]]})

    # ---- tracks + samples + SEI dispatch --------------------------------
    video_tracks = []
    audio_tracks = []
    other_tracks = []
    video_specs = {}
    track_count = 0
    with ctx.check("MP4-TRACKS", carrier) as ck:
        moov_for_tracks = moov
        if moov_for_tracks:
            traks = [c for c in moov_for_tracks.children if c.type == b"trak"]
            track_count = len(traks)
            for ti, trak in enumerate(traks):
                hdlr = None
                mdhd = None
                dims = None
                for c in trak.descendants():
                    if c.type == b"hdlr" and hdlr is None:
                        hdlr = _parse_hdlr(data, c)
                    elif c.type == b"mdhd" and mdhd is None:
                        mdhd = _parse_mdhd(data, c)
                    elif c.type == b"tkhd" and dims is None:
                        dims = _parse_tkhd_dims(data, c)
                htype = (hdlr or {}).get("handler_type", "????")
                spec = _track_spec(data, trak)
                info = {"index": ti, "handler": htype, "name": (hdlr or {}).get("name", ""),
                        "dims": dims, "timescale": (mdhd or {}).get("timescale"),
                        "track_id": spec.get("track_id"), "format": spec.get("format"),
                        "mode": spec.get("mode"), "length_size": spec.get("length_size")}
                if htype == "vide":
                    video_tracks.append((trak, info))
                    if spec.get("track_id") is not None:
                        video_specs[spec["track_id"]] = spec
                elif htype == "soun":
                    audio_tracks.append((trak, info))
                else:
                    other_tracks.append((trak, info))
                    ctx.finding("MP4-015", "LOW",
                                f"Non-audio/video track present: handler '{htype}' ({info['name'] or 'unnamed'})",
                                confidence="MEDIUM", category="structure", carrier=carrier,
                                evidence={"offsets": [trak.offset], "handler": htype,
                                          "name": info["name"]},
                                details={"note": "subtitles, chapters, hints or attachments can hide payloads"})
            # chapters
            for c in moov_for_tracks.descendants():
                if c.type == b"chpl":
                    ctx.finding("MP4-015", "LOW", "Chapter list (chpl) present in container",
                                confidence="MEDIUM", category="structure", carrier=carrier,
                                evidence={"offsets": [c.offset], "size": c.size})
        ck.details = {"track_count": track_count,
                      "video_tracks": [i for _, i in video_tracks],
                      "audio_tracks": [i for _, i in audio_tracks],
                      "other_tracks": [i for _, i in other_tracks]}

    # extract samples and feed H.264 / HEVC module
    our_uuid_counts = {}
    extracted_ok = False
    for trak, info in video_tracks:
        with ctx.check("MP4-SAMPLES", carrier) as ck:
            res = extract_track_samples(data, trak)
            track_id = info.get("track_id")
            desc = ((res or {}).get("desc")
                    or (video_specs.get(track_id) or {}).get("desc") or {})
            fmt = desc.get("format") or info.get("format")
            cfg = desc.get("config") or {}
            if res is not None and res.get("encrypted"):
                ck.details["note"] = "encrypted video track (encv): sample bytes not parseable"
                continue
            samples = list((res or {}).get("samples") or [])
            # fragmented fallback / extension
            if moofs and (not samples or (res or {}).get("error")):
                frag = _extract_fragmented(data, moov, moofs)
                fsamples = frag.get(track_id) if track_id is not None else None
                if not fsamples:
                    fsamples = next((v for v in frag.values() if v), [])
                if fsamples:
                    samples = fsamples
                    res = {"desc": desc, "samples": samples}
            ck.details = {"track": info, "format": fmt}
            if not res or res.get("error"):
                ck.details["error"] = (res or {}).get("error")
                continue
            samples = [s for s in samples if s.get("data")]
            if not samples:
                if fmt in ("avc1", "avc3"):
                    ctx.unavailable_check("H264-SEI-PARSE", "h264",
                                          f"video track {fmt} present but no sample bytes could be extracted")
                continue
            if fmt in ("avc1", "avc3") or cfg.get("codec") == "h264":
                extracted_ok = True
                length_size = cfg.get("length_size", 4)
                info_for_h = dict(container_info)
                info_for_h["our_uuid_counts"] = our_uuid_counts
                # pre-count UUIDs for mp4ff cross-check
                for s in samples[:20000]:
                    for nal in H.iter_avcc_nals(s["data"], length_size, max_nals=1000):
                        d = nal["data"]
                        if d and (d[0] & 0x1F) == 6:
                            for msg in H.parse_sei_rbsp(H.unescape_rbsp(d[1:]), max_messages=100):
                                if msg.get("payload_type") == 5 and len(msg.get("payload") or b"") >= 16:
                                    uh = msg["payload"][:16].hex()
                                    our_uuid_counts[uh] = our_uuid_counts.get(uh, 0) + 1
                H.analyze_avcc(ctx, samples, mode="h264", length_size=length_size,
                               container_info=info_for_h)
            elif fmt in ("hev1", "hvc1") or cfg.get("codec") == "hevc":
                length_size = cfg.get("length_size", 4)
                # HEVC muxers may place VPS/SPS/PPS and prefix SEI in hvcC arrays
                # rather than in-band: prepend them as a pseudo-sample so the SEI
                # parser and NAL inventory see the full configuration.
                arrays = cfg.get("nal_arrays") or {}
                prefix_nals = []
                for atype in (32, 33, 34, 39, 40):
                    prefix_nals.extend(arrays.get(atype, []))
                if prefix_nals:
                    pseudo = b"".join(len(n).to_bytes(length_size, "big") + n for n in prefix_nals)
                    first_off = samples[0].get("offset", 0) if samples else 0
                    samples = [{"offset": first_off, "data": pseudo, "time": None}] + samples
                H.analyze_avcc(ctx, samples, mode="hevc", length_size=length_size,
                               container_info=container_info)
            else:
                ck.details["note"] = f"codec {fmt}: metadata-only checks (no SEI semantics)"

    if not video_tracks and moofs and moov:
        # fragmented-only file: try extraction and dispatch
        frag = _extract_fragmented(data, moov, moofs)
        specs = [_track_spec(data, c) for c in moov.children if c.type == b"trak"]
        matched = False
        for spec in specs:
            if spec.get("mode") not in ("h264", "hevc"):
                continue
            samples = [s for s in frag.get(spec.get("track_id"), []) if s.get("data")]
            if samples:
                H.analyze_avcc(ctx, samples, mode=spec["mode"],
                               length_size=spec.get("length_size", 4),
                               container_info=container_info)
                matched = True
                break
        if not matched:
            for tid, fsamples in frag.items():
                samples = [s for s in fsamples if s.get("data")]
                if samples:
                    H.analyze_avcc(ctx, samples, mode="h264", length_size=4,
                                   container_info=container_info)
                    break

    # audio & video frame analysis (optional ffmpeg)
    if not video_tracks:
        ctx.record_ai_coverage("video", "n/a", reason="no video track in container")
    _analyze_audio_tracks(ctx, audio_tracks, container_info)
    _analyze_video_frames(ctx, video_tracks, samples=[])

    # unknown/opaque sub-boxes carrying high entropy? (mdat handled by triage)
    return {"container_info": container_info}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_b64_candidates(s: str) -> list:
    out = []
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", s or ""):
        out.append(m.group(0))
    return out[:8]


def _scan_metadata_strings(ctx, area: bytes, base_offset: int, carrier: str):
    """Find embedded blobs in metadata areas (bounded)."""
    try:
        for off, s, enc in utils.extract_strings(area, min_len=24, max_strings=400, utf16=False):
            ctx.scan_user_markers(s, origin="mp4:metadata", offset=base_offset + off)
            for cand in _extract_b64_candidates(s):
                for d in utils.decode_chain(cand.encode(), max_depth=3, max_results=3):
                    if d["magic"] or d["printable"] > 0.95 and len(d["data"]) > 32:
                        ctx.finding("MP4-011", "LOW",
                                    f"Base64-like metadata string at offset {base_offset + off} decodes via {'+'.join(d['chain'])}"
                                    + (f" to {d['magic']}" if d["magic"] else ""),
                                    confidence="MEDIUM", category="structure", carrier=carrier,
                                    evidence={"offsets": [base_offset + off],
                                              "chain": d["chain"],
                                              "decoded_preview": d["data"][:64].decode("latin-1", "replace")},
                                    registry_candidates=[{"field": "tag", "value": "MP4_METADATA_B64"}])
                        if d["magic"]:
                            ctx.recurse(d["data"], label=f"mp4-meta-b64-{base_offset + off}",
                                        edge="mp4:metadata-b64", source_offset=base_offset + off)
                        break
    except Exception:
        pass


def find_zip_in(data: bytes):
    """Locate a ZIP archive embedded in `data` (polyglot embed).

    Scans for the EOCD signature, derives the ZIP start from the
    central-directory offset (raw-embed polyglots keep standard relative
    offsets — red family mp4-zip-polyglot-01), and validates with zipfile.
    Returns (zip_bytes, ZipFile) or None.  Module-level so unit tests can
    exercise it without a carrier.
    """
    i = data.rfind(b"PK\x05\x06")
    tries = 0
    while i >= 0 and tries < 4:
        tries += 1
        if i + 22 <= len(data):
            (cd_size,) = struct.unpack_from("<I", data, i + 12)
            (cd_off,) = struct.unpack_from("<I", data, i + 16)
            zip_start = i - (cd_off + cd_size)
            if 0 <= zip_start:
                blob = data[zip_start:i + 22]
                try:
                    zf = zipfile.ZipFile(io.BytesIO(blob))
                    if zf.namelist():
                        return blob, zf
                except (zipfile.BadZipFile, RuntimeError, ValueError):
                    pass
        i = data.rfind(b"PK\x05\x06", 0, i)
    return None


def _scan_blob_bytes(ctx, blob: bytes, label: str, source_offset: int, carrier: str,
                     rule_id: str):
    """Decode-chain probe on a binary blob (metadata, trailing data, payloads)."""
    try:
        for d in utils.decode_chain(blob, max_depth=3, max_results=4):
            if d["magic"]:
                ctx.finding(rule_id, "LOW",
                            f"Embedded data decodes via {'+'.join(d['chain'])} to {d['magic']} ({len(d['data'])} bytes)",
                            confidence="MEDIUM", category="structure", carrier=carrier,
                            evidence={"offsets": [source_offset], "chain": d["chain"],
                                      "magic": d["magic"], "decoded_size": len(d["data"])},
                            registry_candidates=[{"field": "tag", "value": d["magic"].upper() + "_DECODED"}])
                ctx.save_artifact(f"{label}_decoded." + _ext(d["magic"]), d["data"],
                                  "decoded-blob", f"Decoded via {'+'.join(d['chain'])}",
                                  source_offset=source_offset)
                ctx.recurse(d["data"], label=f"{label}-decoded", edge=f"mp4:{'+'.join(d['chain'])}",
                            source_offset=source_offset)
                break
    except Exception:
        pass


def _ext(fid: str) -> str:
    return {"png": "png", "jpeg": "jpg", "gif": "gif", "zip": "zip", "pdf": "pdf",
            "gzip": "gz", "bzip2": "bz2", "xz": "xz", "7z": "7z", "rar": "rar",
            "elf": "elf", "wav": "wav", "flac": "flac", "ogg": "ogg", "pcap": "pcap",
            "pcapng": "pcapng", "regf": "hiv", "gguf": "gguf", "npcap": "npcap",
            "isobmff": "mp4", "h264-annexb": "h264"}.get(fid, "bin")


def _report_trailing(ctx, trailing: bytes, offset: int, carrier: str, rule_id: str,
                     where: str):
    """Trailing-data finding + recursion.  Used by MP4 and other containers."""
    if not trailing:
        return
    zeros = trailing.count(0) / len(trailing)
    import hashlib
    magic_fid = utils.looks_like_container_magic(trailing)
    if zeros > 0.98 and len(trailing) < 4096:
        ctx.finding(rule_id, "INFO",
                    f"{len(trailing)} byte(s) of zero padding {where}",
                    confidence="HIGH", category="structure", carrier=carrier,
                    evidence={"offsets": [offset, offset + len(trailing)]})
        return
    entropy = utils.shannon_entropy(trailing[: 1 << 20])
    sev = "MEDIUM" if (len(trailing) >= 16 or magic_fid) else "LOW"
    ctx.finding(rule_id, sev,
                f"{len(trailing):,} byte(s) of trailing data {where}"
                + (f" — begins with {magic_fid} signature" if magic_fid else ""),
                confidence="HIGH" if magic_fid else "MEDIUM",
                category="stego", carrier=carrier,
                evidence={"offsets": [offset, offset + len(trailing)],
                          "size": len(trailing), "entropy": round(entropy, 4),
                          "hex": utils.hexdump(trailing, 32),
                          "magic": magic_fid})
    art = ctx.save_artifact(f"trailing_{carrier}_{offset}.bin", trailing,
                            "trailing-data", f"Trailing data {where}", source_offset=offset)
    if art:
        ctx.recurse(trailing, label=os.path.basename(art), edge=f"trailing:{carrier}",
                    source_offset=offset)


def _analyze_audio_tracks(ctx, audio_tracks, container_info):
    if not audio_tracks:
        return
    workfile = container_info.get("workfile")
    if not workfile:
        return
    ffmpeg = ctx.tool("ffmpeg")
    if not ffmpeg:
        ctx.skip_check("AUD-GENERATIVE", "audio",
                       "ffmpeg not installed — cannot decode container audio for the generative battery")
        ctx.record_ai_coverage("audio", "unavailable", partial=True,
                               reason="container audio decode unavailable (ffmpeg missing)")
        return
    out_wav = os.path.join(ctx.workdir, "container_audio.wav")
    res = ctx.run_tool([ffmpeg] + (["-hwaccel", "auto"] if ctx.options.gpu else []) + ["-v", "error", "-y", "-i", workfile, "-vn",
                        "-t", "300", "-ac", "2", "-ar", "44100", "-c:a", "pcm_s16le",
                        out_wav], timeout=120)
    if not res.ok or not os.path.isfile(out_wav):
        ctx.skip_check("AUD-GENERATIVE", "audio",
                       f"ffmpeg audio extraction failed: {res.error or res.stderr[:120]}")
        ctx.record_ai_coverage("audio", "unavailable", partial=True,
                               reason="container audio extraction failed")
        return
    try:
        from . import audio as A
        A.analyze_decoded_wav(ctx, out_wav, container=True)
    except Exception as exc:  # noqa: BLE001
        ctx.unavailable_check("AUD-GENERATIVE", "audio",
                              f"audio analysis failed: {type(exc).__name__}: {exc}")


def _analyze_video_frames(ctx, video_tracks, samples=None):
    """Per-frame entropy/outlier scoring via ffmpeg (optional) + frame-size outliers."""
    if not video_tracks:
        return
    with ctx.check("MP4-VIDEO-FRAMES", "video") as ck:
        ffmpeg = ctx.tool("ffmpeg")
        workfile = getattr(ctx.analyzer, "workfile_path", None)
        if not ffmpeg or not workfile:
            ck.skip("ffmpeg not installed or no workfile — per-frame video residual check skipped")
            return
        res = ctx.run_tool([ffmpeg] + (["-hwaccel", "auto"] if ctx.options.gpu else []) + ["-v", "error", "-i", workfile, "-t", "60",
                            "-vf", "fps=2,scale=160:90", "-frames:v", "120",
                            "-f", "rawvideo", "-pix_fmt", "gray", "-"], timeout=60)
        if not res.ok or len(res.stdout) < 160 * 90:
            ck.skip(f"ffmpeg frame extraction failed: {res.error or res.stderr[:120]}")
            return
        frame_size = 160 * 90
        n_frames = len(res.stdout) // frame_size
        if n_frames < 4:
            ck.details = {"frames": n_frames,
                          "note": "too few frames for robust outlier scoring; residual battery limited"}
            ctx.record_ai_coverage("video", "negative" if n_frames > 0 else "attempted",
                                   partial=True,
                                   reason=f"only {n_frames} frame(s) sampled; per-frame residual battery limited",
                                   details={"frames_analyzed": n_frames})
            return
        import numpy as np
        arr = np.frombuffer(res.stdout[: n_frames * frame_size], dtype=np.uint8).reshape(n_frames, frame_size)
        ent = []
        for f in arr:
            counts = np.bincount(f, minlength=256).astype(np.float64)
            p = counts[counts > 0] / f.size
            ent.append(float(-(p * np.log2(p)).sum()))
        ent = np.array(ent)
        med = float(np.median(ent))
        mad = float(np.median(np.abs(ent - med))) + 1e-6
        outliers = [(i, float(e)) for i, e in enumerate(ent) if abs(e - med) / (1.4826 * mad) > 4.0]
        ck.details = {"frames": n_frames, "entropy_median": round(med, 3),
                      "entropy_outliers": len(outliers)}
        if outliers:
            ctx.finding("MP4-VIDEO-001", "LOW",
                        f"{len(outliers)} video frame(s) with anomalous entropy (possible frame-level payload)",
                        confidence="LOW", category="structure", carrier="video",
                        evidence={"frames": [i for i, _ in outliers[:16]],
                                  "entropies": [round(e, 3) for _, e in outliers[:16]]})
        # record mandatory AI-video probe coverage (residual/frame battery)
        ctx.record_ai_coverage("video", "negative" if not outliers else "positive",
                               partial=True,
                               reason="per-frame entropy/residual battery only; no learned video probe installed",
                               details={"frames_analyzed": n_frames, "outliers": len(outliers),
                                        "audio_battery": "see AUD-GENERATIVE"})
