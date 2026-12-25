"""Archive module: ZIP (structure, hidden/overlapping entries, comment,
appended data, bounded entry recursion), tar, gzip/bzip2/xz, 7z, rar.
"""
from __future__ import annotations

import base64
import bz2
import hashlib
import lzma
import os
import re
import struct
import zlib
from typing import Optional

from .. import utils
from .. import zipstruct

MAX_ZIP_ENTRY = 16 << 20
MAX_ZIP_RATIO = 1000.0


# ---------------------------------------------------------------------------
# ZIP parsing helpers
# ---------------------------------------------------------------------------

def find_eocd(data: bytes) -> Optional[int]:
    """Offset of the real EOCD record (robust candidate walk, ZIP64 aware)."""
    rec = zipstruct.find_eocd_record(data)
    return rec["eocd"] if rec else None


def parse_central_directory(data: bytes) -> Optional[dict]:
    rec = zipstruct.find_eocd_record(data)
    if rec is None:
        return None
    eocd = rec["eocd"]
    total_entries = rec["total_entries"]
    cd_offset = rec["cd_offset"]
    cd_size = rec["cd_size"]
    eocd_comment_len = rec["comment_len"]
    entries = []
    off = cd_offset
    n = len(data)
    for _ in range(min(total_entries, 4096)):
        if off + 46 > n or data[off:off + 4] != b"PK\x01\x02":
            break
        try:
            (ver_made, ver_need, flags, method, mtime, mdate, crc, comp_size, uncomp_size,
             name_len, extra_len, comment_len, disk_start, int_attr, ext_attr,
             local_offset) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, off + 4)
        except Exception:
            break
        name_b = bytes(data[off + 46:off + 46 + name_len])
        extra = bytes(data[off + 46 + name_len:off + 46 + name_len + extra_len])
        comment = bytes(data[off + 46 + name_len + extra_len:off + 46 + name_len + extra_len + comment_len])
        # ZIP64 extended information extra field (0x0001): resolve sentinel
        # sizes/offsets before comparing against the local header.
        if (comp_size == 0xFFFFFFFF or uncomp_size == 0xFFFFFFFF or
                local_offset == 0xFFFFFFFF or disk_start == 0xFFFF):
            z = zipstruct.resolve_zip64_extra(
                extra, uncomp_size=uncomp_size, comp_size=comp_size,
                local_offset=local_offset, disk_start=disk_start)
            comp_size = z.get("comp_size", comp_size)
            uncomp_size = z.get("uncomp_size", uncomp_size)
            local_offset = z.get("local_offset", local_offset)
            disk_start = z.get("disk_start", disk_start)
        name = name_b.decode("utf-8", "replace")
        entries.append({
            "name": name, "name_bytes": name_b, "flags": flags, "method": method,
            "crc": crc, "comp_size": comp_size, "uncomp_size": uncomp_size,
            "local_offset": local_offset, "extra": extra, "comment": comment,
            "cd_offset": off,
        })
        off += 46 + name_len + extra_len + comment_len
    return {"eocd": eocd, "total_entries": total_entries, "cd_offset": cd_offset,
            "cd_size": cd_size,
            "comment": bytes(data[eocd + 22:eocd + 22 + eocd_comment_len]),
            "comment_len": eocd_comment_len, "entries": entries,
            "eocd_end": eocd + 22 + eocd_comment_len, "zip64": bool(rec.get("zip64"))}


def _read_local(data: bytes, entry: dict) -> Optional[dict]:
    off = entry["local_offset"]
    n = len(data)
    if off + 30 > n or data[off:off + 4] != b"PK\x03\x04":
        return None
    try:
        (ver_need, flags, method, mtime, mdate, crc, comp_size, uncomp_size,
         name_len, extra_len) = struct.unpack_from("<HHHHHIIIHH", data, off + 4)
    except Exception:
        return None
    name_b = bytes(data[off + 30:off + 30 + name_len])
    extra = bytes(data[off + 30 + name_len:off + 30 + name_len + extra_len])
    # ZIP64 local headers carry 0xFFFFFFFF placeholders with the real sizes in
    # the 0x0001 extra field (order: uncompressed, compressed).
    if comp_size == 0xFFFFFFFF or uncomp_size == 0xFFFFFFFF:
        z = zipstruct.resolve_zip64_extra(extra, uncomp_size=uncomp_size, comp_size=comp_size)
        comp_size = z.get("comp_size", comp_size)
        uncomp_size = z.get("uncomp_size", uncomp_size)
    body_off = off + 30 + name_len + extra_len
    return {"name": name_b.decode("utf-8", "replace"), "name_bytes": name_b,
            "flags": flags, "method": method, "crc": crc, "comp_size": comp_size,
            "uncomp_size": uncomp_size, "body_offset": body_off, "extra": extra,
            "end": body_off + comp_size}


def extract_entry_data(data: bytes, entry: dict, max_size: int = MAX_ZIP_ENTRY) -> Optional[bytes]:
    loc = _read_local(data, entry)
    if not loc:
        return None
    if entry["flags"] & 0x1:
        return None  # encrypted
    comp = entry["comp_size"]
    body = bytes(data[loc["body_offset"]:min(len(data), loc["body_offset"] + comp)])
    method = entry["method"]
    try:
        if method == 0:
            out = body
        elif method == 8:
            d = zlib.decompressobj(-15)
            out = d.decompress(body, max_size)
        elif method == 12:
            out = bz2.decompress(body)[:max_size]
        elif method == 14:
            out = lzma.decompress(body)[:max_size]
        else:
            return None
    except Exception:
        return None
    return out[:max_size]


def iter_zip_entries(data: bytes, max_entries: int = 32, max_entry_size: int = MAX_ZIP_ENTRY) -> list:
    """Bounded entry extraction for other modules (OOXML, EPUB, ...)."""
    cd = parse_central_directory(data)
    if not cd:
        return []
    out = []
    for e in cd["entries"][:max_entries]:
        body = extract_entry_data(data, e, max_size=max_entry_size)
        out.append({"name": e["name"], "size": len(body) if body is not None else 0,
                    "data": body, "method": e["method"], "flags": e["flags"]})
    return out


# ---------------------------------------------------------------------------
# ZIP module
# ---------------------------------------------------------------------------

def analyze_zip(ctx, data: bytes):
    cd = parse_central_directory(data)
    with ctx.check("ZIP-STRUCT", "zip") as ck:
        if cd is None:
            ck.unavailable("no valid ZIP end-of-central-directory record")
            ctx.finding("ZIP-001", "LOW", "ZIP structure invalid: no EOCD record found",
                        confidence="MEDIUM", category="structure", carrier="zip",
                        evidence={"offsets": [0]})
        else:
            entries = cd["entries"]
            ck.details = {"entries": len(entries), "eocd": cd["eocd"],
                          "cd_offset": cd["cd_offset"], "cd_size": cd["cd_size"],
                          "comment_len": cd["comment_len"],
                          "names": [e["name"] for e in entries[:32]]}
            local_by_offset = {}
            # locate local headers; compare
            for e in entries:
                loc = _read_local(data, e)
                if loc is None:
                    ctx.finding("ZIP-001", "LOW",
                                f"Central-directory entry '{e['name']}' has no valid local header at offset {e['local_offset']}",
                                confidence="MEDIUM", category="structure", carrier="zip",
                                evidence={"offsets": [e["local_offset"]], "name": e["name"]})
                    continue
                local_by_offset[e["local_offset"]] = e
                if loc["name"] != e["name"]:
                    ctx.finding("ZIP-001", "MEDIUM",
                                f"Local header name '{loc['name']}' differs from central-directory name '{e['name']}'",
                                confidence="MEDIUM", category="structure", carrier="zip",
                                evidence={"offsets": [e["local_offset"], e["cd_offset"]],
                                          "local_name": loc["name"], "central_name": e["name"]})
                if (loc["crc"], loc["comp_size"], loc["uncomp_size"]) != (e["crc"], e["comp_size"], e["uncomp_size"]):
                    ctx.finding("ZIP-001", "MEDIUM",
                                f"Entry '{e['name']}' local header sizes/CRC differ from central directory",
                                confidence="MEDIUM", category="structure", carrier="zip",
                                evidence={"offsets": [e["local_offset"], e["cd_offset"]],
                                          "local": [loc["crc"], loc["comp_size"], loc["uncomp_size"]],
                                          "central": [e["crc"], e["comp_size"], e["uncomp_size"]]})
                if e["uncomp_size"] > 0 and e["comp_size"] > 0:
                    ratio = e["uncomp_size"] / max(e["comp_size"], 1)
                    if ratio > MAX_ZIP_RATIO or e["uncomp_size"] > (512 << 20):
                        ctx.finding("ZIP-002", "LOW",
                                    f"ZIP entry '{e['name']}' has suspicious compression ratio {ratio:.1f}:1 "
                                    f"({e['comp_size']} → {e['uncomp_size']} bytes; zip-bomb hygiene cap applies)",
                                    confidence="MEDIUM", category="structure", carrier="zip",
                                    evidence={"offsets": [e["cd_offset"]], "name": e["name"],
                                              "ratio": round(ratio, 1)})
                if e["comment"]:
                    try:
                        txt = e["comment"].decode("utf-8", "replace")
                    except Exception:
                        txt = ""
                    ctx.scan_user_markers(txt, origin=f"zip:entry-comment:{e['name']}")
                    if len(e["comment"]) >= 16:
                        ctx.finding("ZIP-003", "LOW",
                                    f"ZIP entry '{e['name']}' carries a {len(e['comment'])}-byte comment",
                                    confidence="LOW", category="structure", carrier="zip",
                                    evidence={"offsets": [e["cd_offset"]], "name": e["name"],
                                              "comment": txt[:120]})
                if ".." in e["name"].replace("\\", "/").split("/") or e["name"].startswith("/"):
                    ctx.finding("ZIP-004", "LOW",
                                f"ZIP entry name '{e['name']}' contains path-traversal components",
                                confidence="MEDIUM", category="structure", carrier="zip",
                                evidence={"name": e["name"]})
            # hidden local headers not referenced by the central directory
            entry_ranges = []
            for e in entries:
                loc = _read_local(data, e)
                if loc and e["comp_size"] > 0:
                    entry_ranges.append((loc["body_offset"], loc["body_offset"] + e["comp_size"]))
            pos = 0
            hidden = 0
            while hidden < 16:
                idx = data.find(b"PK\x03\x04", pos)
                if idx < 0 or idx >= cd["eocd"]:
                    break
                if any(a <= idx < b for a, b in entry_ranges):
                    # local header bytes inside another entry's stored data are
                    # not a separate hidden entry (e.g. a nested ZIP)
                    pos = idx + 4
                    continue
                if idx not in local_by_offset:
                    if idx + 30 <= len(data):
                        name_len = struct.unpack_from("<H", data, idx + 26)[0]
                        nm = bytes(data[idx + 30:idx + 30 + name_len]).decode("utf-8", "replace")
                        printable = bool(nm) and all(32 <= ord(c) < 127 for c in nm)
                        if printable and len(nm) >= 4:
                            ctx.finding("ZIP-005", "MEDIUM",
                                        f"Hidden ZIP local header not listed in the central directory: '{nm}' at offset {idx}",
                                        confidence="MEDIUM", category="structure", carrier="zip",
                                        evidence={"offsets": [idx], "name": nm})
                            hidden += 1
                pos = idx + 4
            # stored entry with mismatching CRC (smuggled data)
            for e in entries[:64]:
                if e["flags"] & 0x1:
                    ctx.finding("ZIP-006", "INFO",
                                f"ZIP entry '{e['name']}' is encrypted (content not inspected)",
                                confidence="HIGH", category="structure", carrier="zip",
                                evidence={"name": e["name"]})
            # appended data after EOCD (triage also handles this; keep module note)
            if cd["eocd_end"] < len(data):
                trail = data[cd["eocd_end"]:]
                if any(trail):
                    ctx.finding("ZIP-007", "LOW",
                                f"{len(trail)} byte(s) after ZIP end-of-central-directory",
                                confidence="MEDIUM", category="structure", carrier="zip",
                                evidence={"offsets": [cd["eocd_end"], len(data)],
                                          "hex": utils.hexdump(trail, 32)})
            # archive comment
            if cd["comment"]:
                txt = cd["comment"].decode("utf-8", "replace")
                ctx.scan_user_markers(txt, origin="zip:comment")
                # STGS container verification (sha256-verify upgrade path;
                # red family zip-comment-01 stores the container verbatim in
                # the comment field).  Cryptographic evidence promotes the
                # comment-channel note from LOW to MEDIUM/HIGH.
                for ci, payload in utils.find_stgs_all(cd["comment"]):
                    digest = hashlib.sha256(payload).hexdigest()
                    ctx.finding("ZIP-008", "MEDIUM",
                                f"sha256-verified STGS stego container in ZIP archive "
                                f"comment ({len(payload)} payload bytes)",
                                confidence="HIGH", category="stego", carrier="zip",
                                evidence={"offsets": [cd["eocd"] + 22 + ci],
                                          "payload_bytes": len(payload),
                                          "payload_sha256": digest,
                                          "header_hex": utils.hexdump(cd["comment"][ci:ci + 44], 44)},
                                details={"tier": "verified-container",
                                         "note": "8B marker + u32 len + 32B sha256; "
                                                 "digest matches payload"})
                    art = ctx.save_artifact("zip_comment_stgs.bin", payload,
                                            "stego-payload",
                                            "STGS payload from ZIP archive comment",
                                            cd["eocd"] + 22 + ci)
                    if art:
                        ctx.recurse(payload, label=os.path.basename(art),
                                    edge="zip:comment")
                if len(cd["comment"]) >= 16:
                    clean_txt = txt.strip()
                    interesting = (len(cd["comment"]) > 64 or
                                   not all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt))
                    if interesting:
                        ctx.finding("ZIP-008", "LOW",
                                    f"ZIP archive comment contains {len(cd['comment'])} bytes "
                                    + ("of non-ASCII/binary data" if not all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt) else f"({clean_txt[:80]!r})"),
                                    confidence="LOW", category="structure", carrier="zip",
                                    evidence={"offsets": [cd["eocd"] + 22], "comment_len": len(cd["comment"]),
                                              "preview": txt[:120],
                                              "hex": utils.hexdump(cd["comment"], 32)})
                    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", txt):
                        for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                            if d["magic"] or (d["printable"] > 0.95 and d["depth"] >= 2 and len(d["data"]) >= 16):
                                ctx.finding("ZIP-008", "LOW",
                                            f"ZIP archive comment contains a blob decoding via {'+'.join(d['chain'])}"
                                            + (f" to {d['magic']}" if d["magic"] else " to text"),
                                            confidence="MEDIUM", category="decoded" if d["magic"] else "structure",
                                            carrier="zip",
                                            evidence={"offsets": [cd["eocd"] + 22], "chain": d["chain"]})
                                if d["magic"]:
                                    ctx.recurse(d["data"], label="zip-comment-decoded",
                                                edge="zip:comment-b64")
                                break

    # ---- bounded entry extraction + recursion ---------------------------
    with ctx.check("ZIP-ENTRIES", "zip") as ck:
        if cd is None:
            ck.skip("no central directory")
        else:
            if len(cd["entries"]) > 32:
                ck.partial = True
                ck.reason = f"ZIP entry extraction capped at 32 of {len(cd['entries'])} entries"
            extracted = 0
            total_bytes = 0
            names = []
            for e in cd["entries"][:32]:
                if extracted >= 24 or total_bytes >= ctx.options.max_carved_bytes:
                    ck.details = {"extracted": extracted, "truncated": True,
                                  "names": names}
                    ck.partial = True
                    ck.reason = (ck.reason + "; " if ck.reason else "") + \
                        "ZIP entry extraction/byte cap reached"
                    break
                if e["flags"] & 0x1:
                    continue  # encrypted
                if e["uncomp_size"] > MAX_ZIP_ENTRY:
                    continue
                body = extract_entry_data(data, e, max_size=min(MAX_ZIP_ENTRY, ctx.options.max_carved_bytes))
                if body is None:
                    continue
                extracted += 1
                total_bytes += len(body)
                names.append(e["name"])
                ctx.scan_user_markers(body[:65536].decode("utf-8", "ignore"),
                                      origin=f"zip:entry:{e['name']}")
                safe = utils.sanitize_name(e["name"].replace("/", "_"))
                art = ctx.save_artifact(f"zip_{extracted}_{safe}", body, "zip-entry",
                                        f"ZIP entry '{e['name']}'")
                if art and len(body) >= 4:
                    ctx.recurse(body, label=os.path.basename(art),
                                edge=f"zip:entry:{e['name']}", declared_name=os.path.basename(e["name"]))
            ck.details = {"extracted": extracted, "names": names[:24]}


# ---------------------------------------------------------------------------
# tar
# ---------------------------------------------------------------------------

def analyze_tar(ctx, data: bytes):
    with ctx.check("TAR-STRUCT", "tar") as ck:
        n = len(data)
        if n < 512:
            ck.skip("file shorter than one tar block")
            return
        off = 0
        entries = []
        block_count = 0
        while off + 512 <= n and block_count < 2000:
            block = data[off:off + 512]
            if block.count(0) == 512:
                break
            name = block[:100].rstrip(b"\x00").decode("utf-8", "replace")
            prefix = block[345:500].rstrip(b"\x00").decode("utf-8", "replace") if block[257:262] == b"ustar" else ""
            full = (prefix + "/" + name if prefix else name)
            try:
                size = int(block[124:136].rstrip(b"\x00 ").decode("ascii") or "0", 8)
            except Exception:
                ck.details = {"error": "invalid size field", "offset": off}
                break
            typeflag = chr(block[156]) if block[156] else "0"
            entries.append({"name": full, "offset": off, "size": size, "type": typeflag,
                            "data_offset": off + 512})
            off += 512 + ((size + 511) // 512) * 512
            block_count += 1
            if size > (512 << 20):
                break
        ck.details = {"entries": len(entries),
                      "names": [e["name"] for e in entries[:32]],
                      "parsed_end": off}
        for e in entries[:32]:
            if e["name"].startswith("/") or ".." in e["name"].split("/"):
                ctx.finding("TAR-001", "LOW", f"tar entry name '{e['name']}' contains absolute/traversal path",
                            confidence="LOW", category="structure", carrier="tar",
                            evidence={"offsets": [e["offset"]], "name": e["name"]})
    with ctx.check("TAR-ENTRIES", "tar") as ck:
        if n < 512:
            ck.skip("file shorter than one tar block")
            return
        extracted = 0
        names = []
        total = 0
        off = 0
        while off + 512 <= n and extracted < 24 and total < ctx.options.max_carved_bytes:
            block = data[off:off + 512]
            if block.count(0) == 512:
                break
            name = block[:100].rstrip(b"\x00").decode("utf-8", "replace")
            try:
                size = int(block[124:136].rstrip(b"\x00 ").decode("ascii") or "0", 8)
            except Exception:
                break
            typeflag = chr(block[156]) if block[156] else "0"
            data_off = off + 512
            if typeflag in ("0", "\x00") and 0 < size <= min(ctx.options.max_carved_bytes, 16 << 20):
                body = bytes(data[data_off:data_off + size])
                if len(body) == size:
                    extracted += 1
                    total += size
                    names.append(name)
                    art = ctx.save_artifact(f"tar_{extracted}_{utils.sanitize_name(name.replace('/', '_'))}",
                                            body, "tar-entry", f"tar entry '{name}'")
                    if art:
                        ctx.recurse(body, label=os.path.basename(art),
                                    edge=f"tar:entry:{name}", declared_name=os.path.basename(name))
                off += 512 + ((size + 511) // 512) * 512
            else:
                off += 512 + ((max(size, 0) + 511) // 512) * 512
        ck.details = {"extracted": extracted, "names": names[:24]}


# ---------------------------------------------------------------------------
# gzip / bzip2 / xz
# ---------------------------------------------------------------------------

def analyze_gzip_family(ctx, data: bytes, fmt: str):
    with ctx.check("GZIP-STRUCT", fmt) as ck:
        out = None
        consumed = None
        meta = {}
        # gzip header metadata
        if fmt == "gzip" and data[:3] == b"\x1f\x8b\x08" and len(data) >= 10:
            flg = data[3]
            p = 10
            if flg & 0x04:
                xlen = struct.unpack_from("<H", data, p)[0] if p + 2 <= len(data) else 0
                p += 2 + xlen
            if flg & 0x08 and p < len(data):
                end = data.find(b"\x00", p)
                meta["fname"] = data[p:end].decode("latin-1", "replace")[:200] if end > 0 else ""
                p = (end + 1) if end > 0 else p
            if flg & 0x10 and p < len(data):
                end = data.find(b"\x00", p)
                meta["fcomment"] = data[p:end].decode("latin-1", "replace")[:200] if end > 0 else ""
                p = (end + 1) if end > 0 else p
            for k in ("fname", "fcomment"):
                if meta.get(k):
                    ctx.scan_user_markers(meta[k], origin=f"gzip:{k}")
        try:
            if fmt == "gzip":
                d = zlib.decompressobj(31)
                out = d.decompress(data, ctx.options.max_carved_bytes)
                if d.eof:
                    consumed = len(data) - len(d.unused_data)
            elif fmt == "bzip2":
                d = bz2.BZ2Decompressor()
                out = d.decompress(data, max_length=ctx.options.max_carved_bytes)
                if getattr(d, "eof", False):
                    consumed = len(data) - len(d.unused_data)
            elif fmt == "xz":
                d = lzma.LZMADecompressor()
                out = d.decompress(data, max_length=ctx.options.max_carved_bytes)
                if getattr(d, "eof", False):
                    consumed = len(data) - len(d.unused_data)
        except Exception as exc:  # noqa: BLE001
            ck.skip(f"decompression failed: {type(exc).__name__}: {exc}")
        ck.details = {"format": fmt, "decompressed_size": len(out) if out is not None else 0,
                      "consumed": consumed, "size": len(data), **meta}
        if out is None:
            ck.unavailable("decompression produced no data")
            return
        if consumed is not None and consumed < len(data) - 1:
            trail = data[consumed:]
            if any(trail):
                ctx.finding("GZIP-001", "LOW",
                            f"{len(trail)} byte(s) of trailing data after the {fmt} stream",
                            confidence="MEDIUM", category="structure", carrier=fmt,
                            evidence={"offsets": [consumed, len(data)], "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact(f"{fmt}_trailing_{consumed}.bin", trail, "trailing-data",
                                        f"Data after {fmt} stream", source_offset=consumed)
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge=f"trailing:{fmt}",
                                source_offset=consumed)
        if out and len(out) >= 8:
            art = ctx.save_artifact(f"{fmt}_decompressed.bin", out, "decompressed",
                                    f"Decompressed {fmt} stream")
            if art:
                ctx.recurse(out, label=os.path.basename(art), edge=f"decompress:{fmt}")
            ck.details["recursed"] = bool(art)


# ---------------------------------------------------------------------------
# 7z / rar (header sanity only; external extractor optional)
# ---------------------------------------------------------------------------

def analyze_7z(ctx, data: bytes):
    with ctx.check("7Z-STRUCT", "7z") as ck:
        if len(data) < 32 or data[:6] != b"7z\xbc\xaf\x27\x1c":
            ck.unavailable("invalid 7z signature/header")
            return
        major, minor = data[6], data[7]
        start_crc = struct.unpack_from("<I", data, 8)[0]
        next_off = struct.unpack_from("<Q", data, 12)[0]
        next_size = struct.unpack_from("<Q", data, 20)[0]
        next_crc = struct.unpack_from("<I", data, 28)[0]
        # 7z spec: next_header_offset is relative to the end of the 32-byte
        # signature header, not an absolute file offset. Reading it as absolute
        # (the old behavior) put the next-header CRC at the wrong place and
        # made declared_end short by 32, so a normal 7z tripped two false LOWs
        # (CRC mismatch + a spurious 32-byte "trailing" region). Red-team QA
        # finding; the region the CRC covers is next_size bytes at 32+next_off.
        hdr_start = 32 + next_off
        hdr_end = hdr_start + next_size
        header_crc_ok = None
        if hdr_end <= len(data):
            calc = zlib.crc32(data[hdr_start:hdr_end]) & 0xFFFFFFFF
            header_crc_ok = calc == next_crc
        ck.details = {"version": f"{major}.{minor}", "start_header_crc": hex(start_crc),
                      "next_header_offset": next_off, "next_header_abs": hdr_start,
                      "next_header_size": next_size,
                      "header_crc_ok": header_crc_ok, "file_size": len(data)}
        if header_crc_ok is False:
            ctx.finding("7Z-001", "LOW", "7z next-header CRC mismatch (corrupted or modified header)",
                        confidence="MEDIUM", category="structure", carrier="7z",
                        evidence={"offsets": [28]})
        declared_end = hdr_end
        if declared_end < len(data) - 1:
            trail = data[declared_end:]
            if any(trail):
                ctx.finding("7Z-001", "LOW", f"{len(trail)} byte(s) after the 7z header/stream",
                            confidence="LOW", category="structure", carrier="7z",
                            evidence={"offsets": [declared_end, len(data)],
                                      "hex": utils.hexdump(trail, 32)})
                # sha256-verified STGS container(s) in the trail (red family
                # 7z-trail-01): promote every verified container, not only a
                # first magic occurrence (a decoy magic must not mask it).
                for ci, payload in utils.find_stgs_all(trail):
                    utils.promote_verified_container(
                        ctx, "7Z-001", "7z", payload, [declared_end + ci],
                        "7z trailing data", raw=trail, header_offset=ci)
        tool = ctx.tool("7z") or ctx.tool("7za")
        ck.details["external_extractor"] = bool(tool)


def analyze_rar(ctx, data: bytes):
    with ctx.check("RAR-STRUCT", "rar") as ck:
        n = len(data)
        rar5_sig = b"Rar!\x1a\x07\x01\x00"
        rar4_sig = b"Rar!\x1a\x07\x00"
        if data[:8] == rar5_sig:
            version, pos = 5, 8
        elif data[:7] == rar4_sig:
            version, pos = 4, 7
        else:
            ck.unavailable("invalid RAR signature")
            return
        blocks = 0
        official = None
        capped = False
        malformed = False

        def _read_vint(off):
            val = 0
            shift = 0
            while off < n and shift <= 56:
                b = data[off]
                val |= (b & 0x7F) << shift
                off += 1
                if not (b & 0x80):
                    return val, off
                shift += 7
            return None, off

        while pos < n:
            if blocks >= 512:
                capped = True
                break
            if version == 5:
                # RAR5 block: crc32(4) + vint header_size + vint header_type.
                # header_size counts from just after the 4-byte CRC.
                if pos + 5 > n:
                    malformed = True
                    break
                hsize, p = _read_vint(pos + 4)
                if hsize is None or hsize < 1:
                    malformed = True
                    break
                htype, _p2 = _read_vint(p)
                if htype is None:
                    malformed = True
                    break
                # hsize counts from HEAD_TYPE (after its own vint) to the end.
                end = p + hsize
                if end > n:
                    malformed = True
                    break
                blocks += 1
                if htype == 5:  # HEAD_ENDARC
                    official = end
                    break
                pos = end
            else:
                # RAR4 block: crc(2) + type(1) + flags(2) + size(2) + ...
                if pos + 7 > n:
                    malformed = True
                    break
                htype = data[pos + 2]
                size = struct.unpack_from("<H", data, pos + 5)[0]
                if size < 7 or pos + size > n:
                    malformed = True
                    break
                blocks += 1
                end = pos + size
                if htype == 0x7B:  # HEAD_ENDARC
                    official = end
                    break
                pos = end
        ck.details = {"version": version, "blocks": blocks, "end_marker_offset": official,
                      "size": n, "capped": capped, "malformed": malformed,
                      "unparsed_offset": pos if official is None else official}
        if capped or malformed:
            ck.partial = True
            ck.reason = ("block cap reached" if capped else
                         f"RAR{version} block structure ended early")
        if official is not None and official < n:
            trail = data[official:]
            if any(trail):
                ctx.finding("RAR-001", "LOW", f"{len(trail)} byte(s) after RAR end-of-archive block",
                            confidence="LOW", category="structure", carrier="rar",
                            evidence={"offsets": [official, n], "hex": utils.hexdump(trail, 32)})
        ck.details["external_extractor"] = bool(ctx.tool("unrar") or ctx.tool("7z"))


def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]
    if "zip" in ident_ids:
        analyze_zip(ctx, data)
    if "tar" in ident_ids:
        analyze_tar(ctx, data)
    for fmt in ("gzip", "bzip2", "xz"):
        if fmt in ident_ids:
            analyze_gzip_family(ctx, data, fmt)
    if "7z" in ident_ids:
        analyze_7z(ctx, data)
    if "rar" in ident_ids:
        analyze_rar(ctx, data)
    if ident_ids & {"zstd", "cab", "lz4"}:
        ctx.add_coverage("GZIP-STRUCT", "archive", "skipped",
                         reason=f"no in-house extractor for {', '.join(sorted(ident_ids & {'zstd', 'cab', 'lz4'}))} (external tool optional)")
