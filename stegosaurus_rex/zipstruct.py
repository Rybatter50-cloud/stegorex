"""Shared ZIP structural helpers: robust EOCD discovery and ZIP64 resolution.

Both the triage structural-end walker and the archives module use these, so a
valid archive cannot be declared corrupt (or its overlay hidden) by EOCD
signature bytes inside the archive comment or by an overlay longer than the
classic 65,557-byte trailer window.

Spec references: APPNOTE 6.3.10 §4.3 (EOCD), §4.3.14 (ZIP64 EOCD locator),
§4.3.15 (ZIP64 EOCD record), §4.5.3 (zip64 extended information extra field).
"""
from __future__ import annotations

import struct
from typing import Optional

EOCD_SIG = b"PK\x05\x06"
ZIP64_LOCATOR_SIG = b"PK\x06\x07"
ZIP64_EOCD_SIG = b"PK\x06\x06"
CD_SIG = b"PK\x01\x02"
LOCAL_SIG = b"PK\x03\x04"

_EOCD_MIN = 22
_LOCATOR_LEN = 20
_ZIP64_EOCD_MIN = 56
_MAX_CANDIDATES = 128


def _resolve_zip64(data: bytes, idx: int, eocd_idx: int, rec: dict) -> dict:
    """Resolve ZIP64 fields when the EOCD carries sentinel values.

    The ZIP64 EOCD locator sits immediately before the (classic) EOCD and
    points at the ZIP64 EOCD record.  Only when a valid locator + record pair
    is found are the sentinel fields replaced; otherwise the record is left
    unchanged (and the plausibility checks decide).
    """
    n = len(data)
    loc = eocd_idx - _LOCATOR_LEN
    if loc < 0 or data[loc:loc + 4] != ZIP64_LOCATOR_SIG:
        return rec
    try:
        _disk_with_eocd64, eocd64_off, _total_disks = struct.unpack_from("<IQI", data, loc + 4)
    except struct.error:
        return rec
    if eocd64_off + _ZIP64_EOCD_MIN > n or data[eocd64_off:eocd64_off + 4] != ZIP64_EOCD_SIG:
        return rec
    try:
        (_size, _ver_made, _ver_need, _z_disk, _z_cd_disk, z_disk_entries,
         z_total_entries, z_cd_size, z_cd_offset) = struct.unpack_from(
            "<QHHIIQQQQ", data, eocd64_off + 4)
    except struct.error:
        return rec
    rec = dict(rec)
    rec.update({
        "disk_entries": z_disk_entries,
        "total_entries": z_total_entries,
        "cd_size": z_cd_size,
        "cd_offset": z_cd_offset,
        "zip64": True,
        "zip64_eocd": eocd64_off,
    })
    return rec


def _parse_candidate(data: bytes, idx: int) -> Optional[dict]:
    n = len(data)
    if idx < 0 or idx + _EOCD_MIN > n:
        return None
    try:
        (disk, cd_disk, disk_entries, total_entries, cd_size, cd_offset,
         comment_len) = struct.unpack_from("<HHHHIIH", data, idx + 4)
    except struct.error:
        return None
    end = idx + _EOCD_MIN + comment_len
    if end > n:
        return None
    rec = {
        "eocd": idx, "end": end, "comment_len": comment_len,
        "disk": disk, "cd_disk": cd_disk,
        "disk_entries": disk_entries, "total_entries": total_entries,
        "cd_size": cd_size, "cd_offset": cd_offset,
        "zip64": False,
    }
    sentinel = (total_entries == 0xFFFF or disk_entries == 0xFFFF or
                cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF)
    if sentinel:
        rec = _resolve_zip64(data, idx, idx, rec)
    return rec


def find_eocd_record(data: bytes, start: int = 0, archive_base: int = 0,
                     max_candidates: int = _MAX_CANDIDATES) -> Optional[dict]:
    """Find the real End-Of-Central-Directory record.

    Walks every `PK\\x05\\x06` candidate backwards (whole file, not only the
    last 65,557 bytes) and validates it: the declared comment must fit, the
    central directory must end before the EOCD, and a non-empty central
    directory must start with the `PK\\x01\\x02` signature (at `archive_base`
    + cd_offset, for embedded/carved archives).  The first strongly valid
    candidate wins; a length-consistent empty-archive candidate is kept as a
    fallback.

    Returns a dict with the resolved (ZIP64-aware) EOCD fields, or None.
    """
    n = len(data)
    if n < _EOCD_MIN:
        return None
    pos = n
    fallback = None
    for _ in range(max_candidates):
        idx = data.rfind(EOCD_SIG, start, pos)
        if idx < 0:
            break
        pos = idx  # next search ends before this candidate
        rec = _parse_candidate(data, idx)
        if rec is None:
            continue
        cd_abs = archive_base + rec["cd_offset"]
        if cd_abs < 0 or cd_abs > n:
            continue
        non_empty = rec["cd_size"] > 0 or rec["total_entries"] > 0
        if non_empty:
            # End-of-central-directory sanity: the CD must lie before the
            # EOCD (classic EOCD) or before the ZIP64 EOCD record, and start
            # with the central-directory signature.
            cd_limit = rec.get("zip64_eocd", rec["eocd"])
            if cd_abs + rec["cd_size"] > cd_limit:
                continue
            if data[cd_abs:cd_abs + 4] == CD_SIG:
                return rec
            # Length-consistent candidate whose CD signature is elsewhere
            # (e.g. a self-extracting archive with relative offsets): keep it
            # as a fallback rather than declaring a valid archive corrupt.
            if fallback is None:
                fallback = rec
            continue
        # Empty archive: accept when the (usually zero) CD offset is sane.
        if rec["cd_offset"] <= idx - archive_base and fallback is None:
            fallback = rec
    return fallback


def resolve_zip64_extra(extra: bytes, uncomp_size: Optional[int] = None,
                        comp_size: Optional[int] = None,
                        local_offset: Optional[int] = None,
                        disk_start: Optional[int] = None) -> dict:
    """Resolve sentinel (0xFFFFFFFF/0xFFFF) fields from the 0x0001 extra.

    Only the fields supplied as sentinel are read, in the order the spec
    defines: uncompressed size, compressed size, local-header offset, disk
    number.  Returns a dict with the resolved keys present in the input
    arguments (plus 'zip64' when an extra field was applied).
    """
    out = {}
    if uncomp_size is not None:
        out["uncomp_size"] = uncomp_size
    if comp_size is not None:
        out["comp_size"] = comp_size
    if local_offset is not None:
        out["local_offset"] = local_offset
    if disk_start is not None:
        out["disk_start"] = disk_start
    if not extra:
        return out
    # locate header id 0x0001
    i = 0
    z = None
    while i + 4 <= len(extra):
        hid, sz = struct.unpack_from("<HH", extra, i)
        if hid == 0x0001:
            z = extra[i + 4:i + 4 + sz]
            break
        i += 4 + sz
    if not z:
        return out
    off = 0
    if uncomp_size == 0xFFFFFFFF and off + 8 <= len(z):
        out["uncomp_size"] = struct.unpack_from("<Q", z, off)[0]
        off += 8
    if comp_size == 0xFFFFFFFF and off + 8 <= len(z):
        out["comp_size"] = struct.unpack_from("<Q", z, off)[0]
        off += 8
    if local_offset == 0xFFFFFFFF and off + 8 <= len(z):
        out["local_offset"] = struct.unpack_from("<Q", z, off)[0]
        off += 8
    if disk_start == 0xFFFF and off + 4 <= len(z):
        out["disk_start"] = struct.unpack_from("<I", z, off)[0]
        off += 4
    out["zip64"] = True
    return out
