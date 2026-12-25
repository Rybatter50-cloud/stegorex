"""Executable/binary module: ELF, PE, Mach-O structure, section entropy,
resources/overlays (overlay trailing data is handled by triage §4.3)."""
from __future__ import annotations

import math
import os
import struct
from typing import Optional

from .. import utils


def pe_layout(data: bytes, start: int = 0) -> Optional[dict]:
    """Parse PE section/certificate extents.

    The certificate directory entry is (file offset, size), not an RVA; using
    the section end + certificate size produced false overlays on signed,
    padded PE files.  Returns the parsed extents or None when not a PE.
    """
    n = len(data)
    try:
        if start < 0 or start + 0x40 > n:
            return None
        e_lfanew = struct.unpack_from("<I", data, start + 0x3C)[0]
        pe_off = start + e_lfanew
        if pe_off + 24 > n or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        coff = pe_off + 4
        num_sections = struct.unpack_from("<H", data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        is64 = magic == 0x20B
        if is64:
            if opt + 112 > n:
                return None
            num_dirs = struct.unpack_from("<I", data, opt + 108)[0]
            dirs_off = opt + 112
        else:
            if opt + 96 > n:
                return None
            num_dirs = struct.unpack_from("<I", data, opt + 92)[0]
            dirs_off = opt + 96
        sec_table = opt + opt_size
        section_table_end = sec_table + 40 * num_sections
        max_section_end = section_table_end
        for i in range(min(num_sections, 512)):
            off = sec_table + 40 * i
            if off + 40 > n:
                break
            raw_size = struct.unpack_from("<I", data, off + 16)[0]
            raw_ptr = struct.unpack_from("<I", data, off + 20)[0]
            if raw_size:
                max_section_end = max(max_section_end, start + raw_ptr + raw_size)
        cert_va = cert_size = 0
        if num_dirs > 4 and dirs_off + 40 <= n:
            cert_va, cert_size = struct.unpack_from("<II", data, dirs_off + 4 * 8)
            cert_va += start
        cert_oob = bool(cert_size) and (cert_va < 0 or cert_va + cert_size > n)
        cert_end = 0
        if cert_size:
            if not cert_oob:
                cert_end = cert_va + cert_size
            elif cert_va >= max_section_end and cert_va < n:
                cert_end = cert_va
        effective_end = max(max_section_end, cert_end)
        return {"machine": struct.unpack_from("<H", data, coff)[0],
                "num_sections": num_sections, "num_dirs": num_dirs,
                "pe32_plus": is64, "opt": opt, "sec_table": sec_table,
                "max_section_end": max_section_end,
                "certificate_table_offset": cert_va or 0,
                "certificate_table_size": cert_size,
                "certificate_out_of_bounds": cert_oob,
                "certificate_end": cert_end,
                "effective_end": effective_end}
    except Exception:
        return None


def _section_entropy(data: bytes, offset: int, size: int, cap: int = 4 << 20) -> Optional[float]:
    if offset < 0 or size <= 0 or offset >= len(data):
        return None
    chunk = data[offset:min(len(data), offset + min(size, cap))]
    if len(chunk) < 16:
        return None
    return utils.shannon_entropy(chunk)


def analyze_elf(ctx, data: bytes):
    with ctx.check("ELF-STRUCT", "elf") as ck:
        n = len(data)
        if n < 52 or data[:4] != b"\x7fELF":
            ck.unavailable("not an ELF file")
            return
        cls = data[4]
        endian = "<" if data[5] == 1 else ">"
        is64 = cls == 2
        try:
            if is64:
                e_type, e_machine, e_version = struct.unpack_from(endian + "HHI", data, 16)
                e_entry = struct.unpack_from(endian + "Q", data, 24)[0]
                e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
                e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
                e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
                    struct.unpack_from(endian + "HHHHH", data, 54)
            else:
                e_type, e_machine, e_version = struct.unpack_from(endian + "HHI", data, 16)
                e_entry = struct.unpack_from(endian + "I", data, 24)[0]
                e_phoff = struct.unpack_from(endian + "I", data, 28)[0]
                e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
                e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
                    struct.unpack_from(endian + "HHHHH", data, 42)
        except Exception:
            ck.unavailable("ELF header truncated")
            return
        ck.details = {"class": "ELF64" if is64 else "ELF32", "type": e_type,
                      "machine": e_machine, "entry": hex(e_entry),
                      "section_offset": e_shoff, "section_count": e_shnum,
                      "program_headers": e_phnum}
        if e_shnum and (e_shentsize < (64 if is64 else 40)):
            ctx.finding("ELF-001", "LOW", f"Suspicious e_shentsize {e_shentsize}", confidence="MEDIUM",
                        category="structure", carrier="elf", evidence={"offsets": [0x3A]})
        if e_shoff and e_shoff + e_shnum * e_shentsize > n:
            ctx.finding("ELF-001", "LOW", "ELF section header table extends beyond end of file",
                        confidence="MEDIUM", category="structure", carrier="elf",
                        evidence={"offsets": [e_shoff]})

    with ctx.check("ELF-SECTIONS", "elf") as ck:
        n = len(data)
        sections = []
        try:
            if not is64 and e_shoff and e_shnum:
                for i in range(min(e_shnum, 2048)):
                    off = e_shoff + i * e_shentsize
                    if off + 40 > n:
                        break
                    name, stype, flags, addr, soff, ssize = struct.unpack_from(endian + "IIIIII", data, off)
                    link, info, align, entsize = struct.unpack_from(endian + "IIII", data, off + 24)
                    sections.append({"index": i, "name_off": name, "type": stype, "flags": flags,
                                     "offset": soff, "size": ssize, "entsize": entsize})
            elif is64 and e_shoff and e_shnum:
                for i in range(min(e_shnum, 2048)):
                    off = e_shoff + i * e_shentsize
                    if off + 64 > n:
                        break
                    name, stype, flags, addr, soff, ssize = struct.unpack_from(endian + "IIQQQQ", data, off)
                    link, info, align, entsize = struct.unpack_from(endian + "IIQQ", data, off + 40)
                    sections.append({"index": i, "name_off": name, "type": stype, "flags": flags,
                                     "offset": soff, "size": ssize, "entsize": entsize})
        except Exception as exc:  # noqa: BLE001
            ck.details = {"error": str(exc)}
            return
        # section name string table
        names = {}
        strtab = b""
        if e_shstrndx < len(sections):
            st = sections[e_shstrndx]
            if 0 <= st["offset"] < n:
                strtab = bytes(data[st["offset"]:min(n, st["offset"] + st["size"])])
        for s in sections:
            no = s["name_off"]
            if strtab and no < len(strtab):
                end = strtab.find(b"\x00", no)
                end = end if end >= 0 else no + 64
                names[s["index"]] = strtab[no:end].decode("latin-1", "replace")
            else:
                names[s["index"]] = f"<{s['index']}>"
        max_end = 0
        high_entropy = []
        for s in sections[:512]:
            nm = names.get(s["index"], "")
            s["name"] = nm
            if s["type"] != 8 and s["size"] > 0:
                max_end = max(max_end, s["offset"] + s["size"])
                if s["offset"] + s["size"] > n:
                    ctx.finding("ELF-002", "LOW",
                                f"ELF section '{nm}' extends beyond end of file ({s['offset']}+{s['size']} > {n})",
                                confidence="MEDIUM", category="structure", carrier="elf",
                                evidence={"offsets": [s["offset"]], "section": nm, "size": s["size"]})
                ent = _section_entropy(data, s["offset"], s["size"])
                if ent is not None:
                    s["entropy"] = round(ent, 3)
                    writable = bool(s["flags"] & 0x1)
                    executable = bool(s["flags"] & 0x4)
                    standard = nm in (".text", ".rodata", ".data", ".bss", ".plt", ".got", ".plt.got",
                                      ".init", ".fini", ".eh_frame", ".eh_frame_hdr", ".gnu.hash",
                                      ".dynsym", ".dynstr", ".rela.dyn", ".rela.plt", ".gnu.version",
                                      ".gnu.version_r", ".note.gnu.build-id", ".note.ABI-tag", ".comment")
                    if ent > 7.5 and s["size"] >= 256 and (not standard or writable or executable
                                                           or nm in (".text", ".rodata")):
                        high_entropy.append({"section": nm, "offset": s["offset"],
                                             "size": s["size"], "entropy": round(ent, 3),
                                             "writable": writable, "executable": executable})
        effective_end = max(max_end, (e_shoff + e_shnum * e_shentsize) if (e_shoff and e_shnum) else 0)
        ck.details = {"sections": [{k: v for k, v in s.items() if k != "flags"} for s in sections[:64]],
                      "max_section_end": max_end, "section_table_end": effective_end,
                      "note": "trailing data after the last section/section table is reported by triage (TRIAGE-003)"}
        for h in high_entropy[:8]:
            ctx.finding("ELF-003", "LOW",
                        f"High-entropy ELF section '{h['section']}' ({h['entropy']:.2f} bits/byte, {h['size']} bytes)"
                        + (" (writable)" if h["writable"] else "") + (" (executable)" if h["executable"] else ""),
                        confidence="LOW", category="structure", carrier="elf",
                        evidence={"offsets": [h["offset"]], **h})
        # overlay handling: triage structural_end(elf) == effective_end, so triage
        # reports and recurses into any trailing data (no duplicate finding here).


def analyze_pe(ctx, data: bytes):
    with ctx.check("PE-STRUCT", "pe") as ck:
        n = len(data)
        try:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if not (0 < e_lfanew < n - 24 and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"):
                ck.unavailable("PE header signature not found")
                return
            machine, num_sections, timestamp, _sym, _nsym, opt_size, chars = \
                struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
            opt = e_lfanew + 24
            magic = struct.unpack_from("<H", data, opt)[0]
            is64 = magic == 0x20B
            if is64:
                num_dirs = struct.unpack_from("<I", data, opt + 108)[0]
                dirs_off = opt + 112
            else:
                num_dirs = struct.unpack_from("<I", data, opt + 92)[0]
                dirs_off = opt + 96
            sec_table = opt + opt_size
            cert_va = cert_size = 0
            if num_dirs > 4 and dirs_off + 4 * 8 + 8 <= n:
                cert_va = struct.unpack_from("<I", data, dirs_off + 4 * 8)[0]
                cert_size = struct.unpack_from("<I", data, dirs_off + 4 * 8 + 4)[0]
        except Exception as exc:  # noqa: BLE001
            ck.unavailable(f"PE header parse failed: {exc}")
            return
        sections = []
        max_end = 0
        for i in range(min(num_sections, 512)):
            off = sec_table + 40 * i
            if off + 40 > n:
                break
            name = data[off:off + 8].rstrip(b"\x00").decode("latin-1", "replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            s_chars = struct.unpack_from("<I", data, off + 36)[0]
            sections.append({"name": name, "virtual_size": vsize, "virtual_address": vaddr,
                             "raw_size": raw_size, "raw_ptr": raw_ptr, "characteristics": s_chars})
            if raw_size:
                max_end = max(max_end, raw_ptr + raw_size)
        cert_oob = bool(cert_size) and (cert_va < 0 or cert_va + cert_size > n)
        cert_end = 0
        if cert_size:
            if not cert_oob:
                cert_end = cert_va + cert_size
            elif cert_va >= max_end and cert_va < n:
                cert_end = cert_va
        sections_end = max(max_end, sec_table + 40 * num_sections)
        effective_end = max(sections_end, cert_end)
        ck.details = {"machine": hex(machine), "pe32_plus": is64, "sections": len(sections),
                      "num_data_dirs": num_dirs, "certificate_table_size": cert_size,
                      "certificate_table_offset": cert_va,
                      "certificate_out_of_bounds": cert_oob,
                      "last_section_end": max_end, "effective_end": effective_end,
                      "file_size": n}
        if sec_table + 40 * num_sections > n:
            ctx.finding("PE-001", "LOW", "PE section table extends beyond end of file",
                        confidence="MEDIUM", category="structure", carrier="pe",
                        evidence={"offsets": [sec_table]})
        if cert_oob:
            ctx.finding("PE-002", "LOW",
                        "PE certificate table extends beyond end of file "
                        f"({cert_va}+{cert_size} > {n})",
                        confidence="MEDIUM", category="structure", carrier="pe",
                        evidence={"offsets": [cert_va], "certificate_table_offset": cert_va,
                                  "certificate_table_size": cert_size})

    with ctx.check("PE-SECTIONS", "pe") as ck:
        high = []
        weird = []
        for s in sections[:256]:
            if s["raw_ptr"] + s["raw_size"] > n:
                ctx.finding("PE-002", "LOW",
                            f"PE section '{s['name']}' raw data extends beyond end of file",
                            confidence="MEDIUM", category="structure", carrier="pe",
                            evidence={"section": s["name"], "raw_ptr": s["raw_ptr"],
                                      "raw_size": s["raw_size"]})
                continue
            ent = _section_entropy(data, s["raw_ptr"], s["raw_size"])
            if ent is not None:
                s["entropy"] = round(ent, 3)
                known = {".text", ".rdata", ".data", ".pdata", ".xdata", ".rsrc", ".reloc",
                         ".tls", ".bss", ".idata", ".edata", ".CRT", ".debug"}
                if ent > 7.5 and s["raw_size"] >= 256:
                    high.append({"section": s["name"], "offset": s["raw_ptr"],
                                 "size": s["raw_size"], "entropy": round(ent, 3)})
                if s["name"] not in known and s["name"] and not s["name"].startswith((".text", ".data", ".rdata")):
                    weird.append({"section": s["name"], "size": s["raw_size"],
                                  "entropy": round(ent, 3)})
        ck.details = {"sections": sections[:64], "high_entropy": high[:16], "unusual_names": weird[:16]}
        for h in high[:8]:
            ctx.finding("PE-003", "LOW",
                        f"High-entropy PE section '{h['section']}' ({h['entropy']:.2f} bits/byte, {h['size']} bytes)",
                        confidence="LOW", category="structure", carrier="pe",
                        evidence={"offsets": [h["offset"]], **h})
        for w in weird[:8]:
            ctx.finding("PE-004", "LOW", f"Unusual PE section name '{w['section']}' ({w['size']} bytes)",
                        confidence="LOW", category="structure", carrier="pe",
                        evidence={"section": w["section"], "size": w["size"]})
        if effective_end < n:
            trail = data[effective_end:min(n, effective_end + (1 << 20))]
            if any(trail):
                ctx.finding("PE-005", "MEDIUM" if len(trail) >= 16 else "LOW",
                            f"{n - effective_end} byte(s) of overlay data after the last PE section"
                            + ("/certificate table" if cert_size else ""),
                            confidence="MEDIUM", category="stego" if len(trail) >= 16 else "structure",
                            carrier="pe",
                            evidence={"offsets": [effective_end, n], "size": n - effective_end,
                                      "hex": utils.hexdump(trail, 32)})


def analyze_macho(ctx, data: bytes):
    with ctx.check("MACHO-STRUCT", "macho") as ck:
        try:
            magic = struct.unpack_from(">I", data, 0)[0]
            if magic in (0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE):
                endian = ">" if magic in (0xFEEDFACE, 0xFEEDFACF) else "<"
                is64 = magic in (0xFEEDFACF, 0xCFFAEDFE)
                ncmds, sizeofcmds = struct.unpack_from(endian + "II", data, 16)
                hdr_size = 32 if is64 else 28
                ck.details = {"magic": hex(magic), "is64": is64, "ncmds": ncmds,
                              "sizeofcmds": sizeofcmds, "header_size": hdr_size}
                if hdr_size + sizeofcmds > len(data):
                    ctx.finding("MACHO-001", "LOW", "Mach-O load commands extend beyond end of file",
                                confidence="MEDIUM", category="structure", carrier="macho",
                                evidence={"offsets": [16]})
            else:
                ck.details = {"magic": hex(magic), "note": "fat/universal binary or unknown magic"}
        except Exception:
            ck.unavailable("Mach-O header truncated")


def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]
    if "elf" in ident_ids:
        analyze_elf(ctx, data)
    if "pe" in ident_ids:
        analyze_pe(ctx, data)
    if "macho" in ident_ids:
        analyze_macho(ctx, data)
