"""Windows registry artifact module (reviewed-plan §7, P3b): offline regf hive
parsing, sk-cell analysis, SYSTEM_RESOURCE_ATTRIBUTE_ACE (0x12) payload
detection/extraction, sk-stash dedup-defeat pattern, app-hive namespace, and
raw NTFS volume scan for named $DATA attributes (alternate data streams).
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import struct
from typing import Optional

from .. import utils

_FILETIME_EPOCH_DIFF = 116444736000000000  # 100ns intervals between 1601 and 1970


def _filetime_to_iso(ft: int) -> Optional[str]:
    try:
        import datetime
        if ft <= 0:
            return None
        unix = (ft - _FILETIME_EPOCH_DIFF) / 1e7
        if unix < -62135596800 or unix > 253402300799:
            return f"out_of_range({ft})"
        return datetime.datetime.fromtimestamp(unix, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def _parse_acl_aces(sd: bytes, acl_off: int) -> list:
    """Parse ACEs from a self-relative security descriptor at acl_off."""
    aces = []
    if acl_off <= 0 or acl_off + 8 > len(sd):
        return aces
    try:
        rev = sd[acl_off]
        acl_size = struct.unpack_from("<H", sd, acl_off + 2)[0]
        ace_count = struct.unpack_from("<H", sd, acl_off + 4)[0]
    except Exception:
        return aces
    if acl_size < 8 or acl_off + acl_size > len(sd) + 8:
        acl_size = min(len(sd) - acl_off, max(acl_size, 8))
    off = acl_off + 8
    end = min(len(sd), acl_off + acl_size)
    for idx in range(min(ace_count, 512)):
        if off + 4 > end:
            break
        ace_type = sd[off]
        ace_flags = sd[off + 1]
        ace_size = struct.unpack_from("<H", sd, off + 2)[0]
        if ace_size < 4 or off + ace_size > end:
            break
        body = sd[off + 4:off + ace_size]
        aces.append({"index": idx, "type": ace_type, "flags": ace_flags,
                     "size": ace_size, "body": body})
        off += ace_size
    return aces


def _resource_attribute_payload(body: bytes) -> bytes:
    """SYSTEM_RESOURCE_ATTRIBUTE_ACE body: SID followed by attribute data."""
    if len(body) < 8:
        return b""
    # SID: revision(1), subauth_count(1), identifier_authority(6), subauth[subauth_count](4 each)
    sub_count = body[1]
    sid_len = 8 + 4 * sub_count
    if sid_len <= len(body):
        return body[sid_len:]
    return body


def _parse_regf(ctx, data: bytes):
    with ctx.check("REGF-STRUCT", "regf") as ck:
        n = len(data)
        if n < 4096 or data[:4] != b"regf":
            ck.unavailable("not a regf hive (magic/size)")
            return
        try:
            primary_seq, secondary_seq = struct.unpack_from("<II", data, 4)
            last_written = struct.unpack_from("<Q", data, 0x0C)[0]
            major, minor, file_type, file_format = struct.unpack_from("<IIII", data, 0x14)
            root_cell = struct.unpack_from("<I", data, 0x24)[0]
            bins_size = struct.unpack_from("<I", data, 0x28)[0]
            checksum = struct.unpack_from("<I", data, 0x1FC)[0]
            name = bytes(data[0x30:0x70]).decode("utf-16-le", "replace").split("\x00")[0]
        except Exception as exc:  # noqa: BLE001
            ck.unavailable(f"regf base block truncated: {exc}")
            return
        calc_checksum = 0
        for i in range(0, 0x1FC, 4):
            calc_checksum ^= struct.unpack_from("<I", data, i)[0]
        details = {
            "primary_sequence": primary_seq, "secondary_sequence": secondary_seq,
            "last_written": _filetime_to_iso(last_written), "major": major, "minor": minor,
            "file_type": file_type, "file_format": file_format, "root_cell_offset": root_cell,
            "hive_bins_size": bins_size, "checksum_ok": checksum == calc_checksum,
            "embedded_name": name, "file_size": n,
        }
        ck.details = details
        if checksum != calc_checksum:
            ctx.finding("REGF-001", "LOW",
                        f"regf base-block checksum mismatch (stored 0x{checksum:08x}, computed 0x{calc_checksum:08x})",
                        confidence="MEDIUM", category="structure", carrier="regf",
                        evidence={"offsets": [0x1FC]})
        if primary_seq != secondary_seq:
            ctx.finding("REGF-001", "LOW",
                        f"Hive is dirty: primary/secondary sequence numbers differ ({primary_seq} vs {secondary_seq}); transaction logs (.LOG) may hold orphans",
                        confidence="MEDIUM", category="structure", carrier="regf",
                        evidence={"primary_sequence": primary_seq, "secondary_sequence": secondary_seq})
        if bins_size == 0 or 0x1000 + bins_size > n + 4096:
            ctx.finding("REGF-001", "LOW",
                        f"regf hive-bins data size ({bins_size}) is inconsistent with file size ({n})",
                        confidence="MEDIUM", category="structure", carrier="regf",
                        evidence={"hive_bins_size": bins_size, "file_size": n})

    # ---- hbin/cell walk --------------------------------------------------
    sk_cells = []
    key_names = []
    cell_counts = {"cells": 0, "sk": 0, "nk": 0, "vk": 0, "other": 0}
    with ctx.check("REGF-SK-CELLS", "regf") as ck:
        start = 0x1000
        end = min(n, 0x1000 + bins_size) if bins_size else n
        pos = start
        hbins = 0
        cell_index = 0
        while pos + 32 <= end and hbins < 10000:
            if data[pos:pos + 4] != b"hbin":
                # resync to next hbin?
                nxt = data.find(b"hbin", pos + 1, end)
                if nxt < 0:
                    break
                pos = nxt
                continue
            hbin_size = struct.unpack_from("<I", data, pos + 8)[0]
            if hbin_size < 32 or pos + hbin_size > len(data):
                break
            hbins += 1
            cpos = pos + 32
            cend = min(pos + hbin_size, len(data))
            while cpos + 4 <= cend:
                raw_size = struct.unpack_from("<i", data, cpos)[0]
                csize = abs(raw_size)
                if csize < 4 or cpos + csize > cend:
                    break
                cell_counts["cells"] += 1
                body = data[cpos + 4:cpos + csize]
                sig = bytes(body[:2]) if len(body) >= 2 else b""
                if sig == b"sk":
                    cell_counts["sk"] += 1
                    sk_cells.append({"offset": cpos, "size": csize, "allocated": raw_size < 0,
                                     "body": bytes(body), "index": cell_index})
                elif sig == b"nk":
                    cell_counts["nk"] += 1
                    try:
                        name_len = struct.unpack_from("<H", body, 72)[0] if len(body) >= 76 else 0
                        flags = struct.unpack_from("<H", body, 2)[0] if len(body) >= 4 else 0
                        nm = bytes(body[76:76 + name_len]).decode("utf-16-le", "replace") if 0 < name_len <= 512 else ""
                        if nm:
                            key_names.append(nm)
                    except Exception:
                        pass
                elif sig == b"vk":
                    cell_counts["vk"] += 1
                else:
                    cell_counts["other"] += 1
                cell_index += 1
                cpos += csize
                if cell_index > 5_000_000:
                    break
            pos += hbin_size
        ck.details = {"hbins": hbins, "cells": cell_counts, "sk_cells": len(sk_cells),
                      "key_names_sampled": len(key_names)}
        if not hbins:
            ctx.finding("REGF-002", "LOW", "No valid hbin blocks found after the regf base block",
                        confidence="MEDIUM", category="structure", carrier="regf",
                        evidence={"offsets": [0x1000]})

    # ---- sk cell / ACE analysis -----------------------------------------
    ace12_hits = []
    sd_hashes = {}
    max_sd_cell = 0
    with ctx.check("REGF-ACE", "regf") as ck:
        for sk in sk_cells:
            body = sk["body"]
            max_sd_cell = max(max_sd_cell, sk["size"])
            if len(body) < 20:
                continue
            try:
                ref_count, sd_size = struct.unpack_from("<II", body, 12)
                sd = body[20:20 + min(sd_size, len(body) - 20)]
            except Exception:
                continue
            if len(sd) < 20:
                continue
            # self-relative security descriptor header
            try:
                rev = sd[0]
                control = struct.unpack_from("<H", sd, 2)[0]
                owner_off, group_off, sacl_off, dacl_off = struct.unpack_from("<IIII", sd, 4)
            except Exception:
                continue
            for which, acl_off in (("SACL", sacl_off), ("DACL", dacl_off)):
                for ace in _parse_acl_aces(sd, acl_off):
                    if ace["type"] == 0x12:
                        payload = _resource_attribute_payload(ace["body"])
                        hit = {"sk_offset": sk["offset"], "cell_size": sk["size"],
                               "sd_size": sd_size, "acl": which, "ace_index": ace["index"],
                               "ace_size": ace["size"], "payload_size": len(payload),
                               "payload": payload, "sd_sha256": hashlib.sha256(sd).hexdigest()}
                        ace12_hits.append(hit)
            # dedup-defeat grouping: SDs identical except trailing bytes
            if len(sd) >= 15:
                key = hashlib.sha256(sd[:-4]).hexdigest()
                sd_hashes.setdefault(key, []).append((sk["offset"], sd))
        ck.details = {"sk_cells": len(sk_cells), "max_sk_cell_size": max_sd_cell,
                      "resource_attribute_aces": len(ace12_hits),
                      "ace_payload_sizes": [h["payload_size"] for h in ace12_hits[:16]]}
        for h in ace12_hits[:32]:
            size = h["payload_size"]
            sev = "LOW" if size < 1024 else "MEDIUM"
            category = "structure" if size < 1024 else "known-tool"
            ctx.finding("REGF-ACE-001", sev,
                        f"SYSTEM_RESOURCE_ATTRIBUTE_ACE (0x12) in sk cell at 0x{h['sk_offset']:x}: "
                        f"{size} byte payload (ace_size={h['ace_size']}, {h['acl']})",
                        confidence="MEDIUM" if size < 4096 else "HIGH",
                        category=category, carrier="regf",
                        evidence={"offsets": [h["sk_offset"]], "ace_type": "0x12",
                                  "ace_size": h["ace_size"], "ace_payload_size": size,
                                  "acl": h["acl"], "sd_sha256": h["sd_sha256"],
                                  "payload_hex": utils.hexdump(h["payload"], 32)},
                        registry_candidates=[{"field": "ace_type", "value": "0x12"},
                                             {"field": "ace_payload_size", "value": size}],
                        details={"note": "sk-stash stages arbitrary data as opaque resource-attribute ACE payloads"})
            if size >= 16:
                payload = h["payload"]
                for off, s, enc in utils.extract_strings(payload[:65536], min_len=8, max_strings=64):
                    ctx.scan_user_markers(s, origin="regf:ace-payload", offset=h["sk_offset"])
                art = ctx.save_artifact(f"regf_ace_payload_{h['sk_offset']:x}.bin", payload,
                                        "ace-payload", f"Resource-attribute ACE payload from sk cell 0x{h['sk_offset']:x}",
                                        source_offset=h["sk_offset"])
                if art:
                    ctx.recurse(payload, label=os.path.basename(art),
                                edge=f"regf:ace0x12@0x{h['sk_offset']:x}",
                                source_offset=h["sk_offset"])

    with ctx.check("REGF-DEDUP", "regf") as ck:
        groups = []
        for key, items in sd_hashes.items():
            if len(items) >= 2:
                sds = [sd for _, sd in items]
                # verify they really differ only in the final bytes (exact duplicate SDs
                # are ordinary SD deduplication; differing trailers indicate dedup defeat)
                base = sds[0][:-4]
                if all(sd[:-4] == base for sd in sds) and len({sd[-4:] for sd in sds}) >= 2:
                    groups.append({"sk_offsets": [off for off, _ in items[:16]],
                                   "count": len(items),
                                   "trailer_hex": [sd[-4:].hex() for sd in sds[:8]]})
        ck.details = {"dedup_defeat_groups": len(groups), "groups": groups[:8]}
        for g in groups[:8]:
            ctx.finding("REGF-DEDUP-001", "MEDIUM",
                        f"{g['count']} sk cells share a near-identical security descriptor differing only in trailing bytes (dedup-defeat pattern)",
                        confidence="MEDIUM", category="known-tool", carrier="regf",
                        evidence={"sk_offsets": g["sk_offsets"], "trailer_hex": g["trailer_hex"]},
                        registry_candidates=[{"field": "tag", "value": "SK_STASH_DEDUP"}],
                        details={"note": "y637F9QQ2x/sk-stash appends a unique byte to each ACE payload to force per-key sk cell allocation"})

    with ctx.check("REGF-APP-HIVE", "regf") as ck:
        app_keys = [k for k in key_names if k.startswith("\\Registry\\A\\") or "\\Registry\\A\\" in k
                    or re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-", k) and len(k) <= 64]
        ck.details = {"app_hive_key_candidates": app_keys[:16], "key_names_sampled": len(key_names)}
        if app_keys:
            ctx.finding("REGF-APPHIVE-001", "LOW",
                        f"Application-hive namespace keys present (\\Registry\\A\\{{GUID}}): {len(app_keys)} candidate(s)",
                        confidence="LOW", category="structure", carrier="regf",
                        evidence={"keys": app_keys[:8]},
                        details={"note": "app-hive mounts are also used by ordinary applications; process-private staging is not detectable from a copied hive"})


# ---------------------------------------------------------------------------
# Raw NTFS volume image: named $DATA attributes = alternate data streams
# ---------------------------------------------------------------------------

def _parse_ntfs(ctx, data: bytes):
    mft_offset = 0
    with ctx.check("NTFS-STRUCT", "ntfs") as ck:
        n = len(data)
        if n < 512 or data[3:11] != b"NTFS    ":
            ck.unavailable("not a raw NTFS volume image")
            return
        try:
            bytes_per_sector = struct.unpack_from("<H", data, 0x0B)[0]
            sectors_per_cluster = data[0x0D]
            total_sectors = struct.unpack_from("<Q", data, 0x28)[0]
            mft_lcn = struct.unpack_from("<Q", data, 0x30)[0]
            cluster_size = max(512, bytes_per_sector * max(1, sectors_per_cluster))
            mft_offset = mft_lcn * cluster_size
        except Exception as exc:  # noqa: BLE001
            ck.unavailable(f"NTFS boot sector parse failed: {exc}")
            return
        ck.details = {"bytes_per_sector": bytes_per_sector,
                      "sectors_per_cluster": sectors_per_cluster,
                      "cluster_size": cluster_size, "total_sectors": total_sectors,
                      "mft_lcn": mft_lcn, "mft_offset": mft_offset}
        if total_sectors * bytes_per_sector > n + bytes_per_sector:
            ctx.finding("NTFS-001", "LOW",
                        f"NTFS boot sector declares a larger volume than the image ({total_sectors * bytes_per_sector} > {n})",
                        confidence="LOW", category="structure", carrier="ntfs",
                        evidence={"declared": total_sectors * bytes_per_sector, "actual": n})

    with ctx.check("NTFS-ADS", "ntfs") as ck:
        # Scan MFT records (aligned 1024) starting at the boot-sector MFT
        # location for named $DATA attributes.
        # (A full MFT data-run walk is out of scope; this bounded heuristic
        # sees resident and in-record attribute headers.)
        records_scanned = 0
        ads = []
        scan_start = mft_offset
        fallback = False
        if scan_start < 0 or scan_start >= len(data):
            scan_start = 0
            fallback = True
        limit = min(len(data), scan_start + (128 << 20))
        for off in range(scan_start, limit - 1023, 1024):
            rec = data[off:off + 1024]
            if rec[:4] != b"FILE":
                continue
            try:
                attr_off = struct.unpack_from("<H", rec, 0x14)[0]
                used_size = struct.unpack_from("<I", rec, 0x18)[0]
            except Exception:
                continue
            if attr_off < 0x30 or attr_off >= 1024:
                continue
            records_scanned += 1
            pos = attr_off
            end = min(1024, used_size if used_size > attr_off else 1024)
            for _ in range(64):
                if pos + 8 > end:
                    break
                atype, alen = struct.unpack_from("<II", rec, pos)
                if atype == 0xFFFFFFFF or alen < 8 or pos + alen > 1024:
                    break
                if atype == 0x80:  # $DATA
                    non_resident = rec[pos + 8]
                    name_len = rec[pos + 9]
                    name_off = struct.unpack_from("<H", rec, pos + 10)[0]
                    if name_len > 0 and pos + name_off + name_len * 2 <= 1024:
                        nm = rec[pos + name_off:pos + name_off + name_len * 2].decode("utf-16-le", "replace")
                        size = None
                        if non_resident == 0:
                            size = struct.unpack_from("<I", rec, pos + 16)[0]
                        else:
                            if pos + 0x38 <= 1024:
                                size = struct.unpack_from("<Q", rec, pos + 0x30)[0]
                        ads.append({"record_offset": off, "name": nm, "size": size,
                                    "non_resident": bool(non_resident)})
                pos += alen
        ck.details = {"mft_records_scanned": records_scanned, "named_data_attributes": len(ads),
                      "ads": ads[:32],
                      "mft_offset": mft_offset, "scan_start": scan_start,
                      "scan_end": limit, "fallback_scan_from_zero": fallback,
                      "slack_space": "not parsed (requires full filesystem parser); coverage gap"}
        if fallback:
            ck.partial = True
            ck.reason = (f"boot-sector MFT offset {mft_offset} is outside the image; "
                         "scanned 1024-byte records from offset 0 instead")
        for a in ads[:32]:
            ctx.finding("NTFS-ADS-001", "LOW",
                        f"NTFS alternate data stream ':{a['name']}' on MFT record at 0x{a['record_offset']:x}"
                        + (f" ({a['size']} bytes)" if a.get("size") is not None else ""),
                        confidence="MEDIUM", category="structure", carrier="ntfs",
                        evidence={"offsets": [a["record_offset"]], "stream_name": a["name"],
                                  "size": a.get("size"), "non_resident": a["non_resident"]})
        ctx.add_coverage("NTFS-SLACK", "ntfs", "skipped",
                         reason="slack-space analysis requires a full NTFS parser (not implemented); ADS names are checked")


def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]
    if "regf" in ident_ids:
        _parse_regf(ctx, data)
    if "ntfs" in ident_ids:
        _parse_ntfs(ctx, data)
