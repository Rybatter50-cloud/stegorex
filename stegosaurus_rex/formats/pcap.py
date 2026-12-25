"""Light network-capture module (reviewed-plan §7): pcap/pcapng structure,
trailing data, capture comments, payload strings/blobs, cleartext credential
inventory, IP-ID/TTL header-field channel tests.  Deep stream reassembly is out
of scope and stated as such in the report.
"""
from __future__ import annotations

import base64
import os
import re
import struct
from typing import Optional

from .. import utils

_MAX_PACKETS = 20000
_MAX_PAYLOAD_PACKETS = 400


def _scan_payload_text(ctx, payload: bytes, capture_off: int, max_findings: int = 12):
    """Scan a packet payload for strings, creds, base64 blobs, user markers."""
    found = 0
    text = payload.decode("latin-1", "replace")
    ctx.scan_user_markers(text[:4096], origin="pcap:payload", offset=capture_off)
    # cleartext credentials
    for m in re.finditer(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]{4,})", text, re.I):
        try:
            dec = base64.b64decode(m.group(1)).decode("utf-8", "replace")
        except Exception:
            dec = "?"
        ctx.finding("PCAP-CREDS-001", "INFO",
                    f"Cleartext HTTP Basic credential: {dec[:80]}",
                    confidence="HIGH", category="structure", carrier="pcap",
                    evidence={"offsets": [capture_off], "credential": dec[:120]})
        found += 1
    for m in re.finditer(r"(?:password|passwd|pwd)=([^&\s;\"']{1,80})", text, re.I):
        ctx.finding("PCAP-CREDS-001", "INFO",
                    f"Cleartext credential parameter: {m.group(0)[:100]}",
                    confidence="MEDIUM", category="structure", carrier="pcap",
                    evidence={"offsets": [capture_off], "match": m.group(0)[:120]})
        found += 1
    if re.search(r"^(?:USER|PASS)\s+\S+", text, re.M):
        ctx.finding("PCAP-CREDS-001", "INFO",
                    f"FTP-style USER/PASS exchange: {text[:100]!r}",
                    confidence="MEDIUM", category="structure", carrier="pcap",
                    evidence={"offsets": [capture_off], "payload_preview": text[:200]})
        found += 1
    for m in re.finditer(r"AUTH\s+PLAIN\s+([A-Za-z0-9+/=]{8,})", text, re.I):
        ctx.finding("PCAP-CREDS-001", "INFO",
                    f"SMTP AUTH PLAIN token: {m.group(1)[:80]}",
                    confidence="MEDIUM", category="structure", carrier="pcap",
                    evidence={"offsets": [capture_off], "token": m.group(1)[:100]})
        found += 1

    # base64 blobs -> decode chain (magic / user markers)
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        if found >= max_findings:
            break
        for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
            if d["magic"]:
                ctx.finding("PCAP-PAYLOAD-001", "LOW",
                            f"Packet payload contains a base64 blob decoding to {d['magic']} ({len(d['data'])} bytes)",
                            confidence="MEDIUM", category="decoded", carrier="pcap",
                            evidence={"offsets": [capture_off], "chain": d["chain"],
                                      "magic": d["magic"], "size": len(d["data"])})
                art = ctx.save_artifact(f"pcap_payload_{capture_off}.{d['magic']}", d["data"],
                                        "pcap-payload", "Decoded packet payload blob",
                                        source_offset=capture_off)
                if art:
                    ctx.recurse(d["data"], label=os.path.basename(art), edge="pcap:payload-b64",
                                source_offset=capture_off)
                found += 1
                break
            if d["depth"] >= 2 and d["printable"] > 0.95 and len(d["data"]) >= 16:
                ctx.scan_user_markers(d["data"][:512].decode("utf-8", "ignore"), origin="pcap:payload-b64")
                found += 1
                break
    # long printable strings not part of standard creds (summary)
    return found


def _parse_dns_name(payload: bytes, off: int = 12, max_len: int = 255) -> list:
    names = []
    try:
        i = off
        labels = []
        steps = 0
        while i < len(payload) and steps < 64:
            steps += 1
            ln = payload[i]
            if ln == 0:
                break
            if ln & 0xC0 == 0xC0:
                break
            labels.append(payload[i + 1:i + 1 + ln].decode("latin-1", "replace"))
            i += 1 + ln
        name = ".".join(labels)
        if name:
            names.append(name)
    except Exception:
        pass
    return names


def _parse_pcap(data: bytes):
    if len(data) < 24:
        return None
    magic = data[:4]
    table = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
        b"\xa1\xb2\xc3\xd4": (">", 1e-6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
        b"\xa1\xb2\x3c\x4d": (">", 1e-9),
    }
    if magic not in table:
        return None
    endian, ts_scale = table[magic]
    try:
        ver_major, ver_minor, thiszone, sigfigs, snaplen, linktype = struct.unpack_from(
            endian + "HHiiii", data, 4)
    except Exception:
        return None
    packets = []
    off = 24
    n = len(data)
    truncated = False
    capped = False
    while off + 16 <= n:
        if len(packets) >= _MAX_PACKETS:
            capped = True
            break
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, off)
        if incl_len > 16 << 20:
            truncated = True
            break
        if off + 16 + incl_len > n:
            truncated = True
            break
        packets.append({"offset": off + 16, "cap_len": incl_len, "orig_len": orig_len,
                        "ts": ts_sec + ts_sub * ts_scale,
                        "data": bytes(data[off + 16:off + 16 + incl_len])})
        off += 16 + incl_len
    complete = (off == n) and not capped and not truncated
    trailing = b"" if (capped or truncated) else (bytes(data[off:]) if off < n else b"")
    return {"endian": endian, "version": f"{ver_major}.{ver_minor}", "snaplen": snaplen,
            "linktype": linktype, "packets": packets, "end_offset": off,
            "trailing": trailing, "truncated_record": truncated,
            "capped": capped, "complete": complete}


def _parse_pcapng(data: bytes):
    n = len(data)
    if n < 28:
        return None
    blocks = []
    comments = []
    off = 0
    interfaces = 0
    linktypes = []
    packets = 0
    endian = "<"
    capped = False
    malformed = False
    length_mismatches = 0
    while off + 12 <= n:
        if len(blocks) >= 100000:
            capped = True
            break
        btype_raw = data[off:off + 4]
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            # Section Header Block: (re)read the byte-order magic.
            bom = data[off + 8:off + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                malformed = True
                break
        btype = struct.unpack_from(endian + "I", data, off)[0]
        blen = struct.unpack_from(endian + "I", data, off + 4)[0]
        if blen < 12 or blen % 4 != 0 or off + blen > n:
            malformed = True
            break
        if struct.unpack_from(endian + "I", data, off + blen - 4)[0] != blen:
            malformed = True
            length_mismatches += 1
        blocks.append({"type": btype, "offset": off, "length": blen})
        body = data[off + 8:off + blen - 4]
        if btype == 1:
            interfaces += 1
            if len(body) >= 2:
                linktypes.append(struct.unpack_from(endian + "H", body, 0)[0])
            else:
                linktypes.append(None)
            _pcapng_options(body[8:] if len(body) > 8 else b"", endian, comments)
        elif btype == 6:
            packets += 1
            # EPB: interface_id(4), ts_high(4), ts_low(4), cap_len(4), orig_len(4), packet data, options
            if len(body) >= 20:
                iface = struct.unpack_from(endian + "I", body, 0)[0]
                cap_len = struct.unpack_from(endian + "I", body, 12)[0]
                pkt = body[20:20 + cap_len]
                opt_off = 20 + ((cap_len + 3) // 4) * 4
                if opt_off < len(body):
                    _pcapng_options(body[opt_off:], endian, comments)
                blocks[-1]["packet"] = pkt
                if iface < len(linktypes):
                    blocks[-1]["linktype"] = linktypes[iface]
        elif btype == 3:
            packets += 1
            if len(body) >= 4:
                orig = struct.unpack_from(endian + "I", body, 0)[0]
                blocks[-1]["packet"] = body[4:4 + orig]
                if linktypes:
                    blocks[-1]["linktype"] = linktypes[0]
        elif btype == 0x0A0D0D0A:
            # section header options start after 16 bytes (type,len,BOM,ver) + section length 8 = 24
            if len(body) > 16:
                _pcapng_options(body[16:], endian, comments)
        off += blen
    truncated = (off < n) and malformed
    complete = (off == n) and not capped and not malformed
    trailing = b"" if (capped or malformed) else (bytes(data[off:]) if off < n else b"")
    return {"blocks": blocks, "comments": comments, "interfaces": interfaces,
            "packet_count": packets, "end_offset": off,
            "trailing": trailing, "endian": endian,
            "capped": capped, "complete": complete, "malformed": malformed,
            "block_length_mismatches": length_mismatches,
            "truncated_record": truncated}


def _pcapng_options(buf: bytes, endian: str, comments: list):
    off = 0
    while off + 4 <= len(buf):
        try:
            code, length = struct.unpack_from(endian + "HH", buf, off)
        except Exception:
            break
        off += 4
        if code == 0:
            break
        val = buf[off:off + length]
        off += ((length + 3) // 4) * 4
        if code == 1:
            try:
                comments.append(val.decode("utf-8", "replace"))
            except Exception:
                pass


def _link_payload_offset(p: bytes, linktype) -> tuple:
    """Return (l3_offset, ethertype) for the capture link-layer type."""
    if linktype in (101, 12, 228):  # raw IP
        if not p:
            return None, None
        ver = p[0] >> 4
        if ver == 4:
            return 0, 0x0800
        if ver == 6:
            return 0, 0x86DD
        return None, None
    if linktype == 113:  # Linux SLL
        if len(p) >= 16:
            return 16, struct.unpack_from(">H", p, 14)[0]
        return None, None
    if linktype == 276:  # Linux SLL2
        if len(p) >= 20:
            return 20, struct.unpack_from(">H", p, 0)[0]
        return None, None
    if linktype == 0:  # BSD loopback
        if len(p) >= 4:
            fam = struct.unpack_from("<I", p, 0)[0]
            if fam == 2:
                return 4, 0x0800
            if fam in (24, 28, 30):
                return 4, 0x86DD
        return None, None
    # Ethernet (1) and default/unknown linktype: 14-byte header, VLAN aware.
    if len(p) >= 14:
        ethertype = struct.unpack_from(">H", p, 12)[0]
        off = 14
        if ethertype == 0x8100 and len(p) >= 18:
            ethertype = struct.unpack_from(">H", p, 16)[0]
            off = 18
        return off, ethertype
    return None, None


def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]
    parsed = None
    with ctx.check("PCAP-STRUCT", "pcap") as ck:
        if "pcapng" in ident_ids:
            parsed = _parse_pcapng(data)
        else:
            parsed = _parse_pcap(data)
        if parsed is None:
            ck.unavailable("pcap/pcapng header could not be parsed")
            return
        if "blocks" in parsed:
            ck.details = {"format": "pcapng", "blocks": len(parsed["blocks"]),
                          "packets": parsed["packet_count"],
                          "interfaces": parsed["interfaces"],
                          "trailing_bytes": len(parsed["trailing"]),
                          "capped": parsed.get("capped", False),
                          "complete": parsed.get("complete", False),
                          "malformed": parsed.get("malformed", False),
                          "block_length_mismatches": parsed.get("block_length_mismatches", 0),
                          "truncated_record": parsed.get("truncated_record", False)}
        else:
            ck.details = {"format": "pcap", "version": parsed["version"],
                          "snaplen": parsed["snaplen"], "linktype": parsed["linktype"],
                          "packets": len(parsed["packets"]),
                          "trailing_bytes": len(parsed["trailing"]),
                          "capped": parsed.get("capped", False),
                          "complete": parsed.get("complete", False),
                          "truncated_record": parsed.get("truncated_record", False)}
        if parsed.get("capped"):
            ck.partial = True
            ck.reason = ("packet/block cap reached; unparsed records not reported as trailing")
        if parsed["trailing"] and any(parsed["trailing"]):
            trail = parsed["trailing"]
            ctx.finding("PCAP-001", "MEDIUM" if len(trail) >= 16 else "LOW",
                        f"{len(trail)} byte(s) of trailing data after the last capture record",
                        confidence="MEDIUM", category="stego" if len(trail) >= 16 else "structure", carrier="pcap",
                        evidence={"offsets": [parsed["end_offset"], len(data)],
                                  "hex": utils.hexdump(trail, 32)})
            art = ctx.save_artifact("pcap_trailing.bin", trail, "trailing-data",
                                    "Trailing data after last pcap record",
                                    source_offset=parsed["end_offset"])
            if art:
                ctx.recurse(trail, label=os.path.basename(art), edge="trailing:pcap",
                            source_offset=parsed["end_offset"])
        if parsed.get("truncated_record") or parsed.get("malformed"):
            ctx.finding("PCAP-001", "LOW",
                        "Capture ends with a truncated or malformed packet record",
                        confidence="MEDIUM", category="structure", carrier="pcap",
                        evidence={"offsets": [parsed["end_offset"]],
                                  "reason": ("malformed pcapng block"
                                             if parsed.get("malformed")
                                             else "truncated packet record")})

    # ---- capture comments (pcapng) --------------------------------------
    with ctx.check("PCAP-COMMENTS", "pcap") as ck:
        comments = parsed.get("comments", []) if "comments" in parsed else []
        ck.details = {"comments": len(comments)}
        for i, c in enumerate(comments[:16]):
            ctx.scan_user_markers(c, origin=f"pcap:comment{i}")
            if c.strip():
                ctx.finding("PCAP-COMMENT-001", "LOW",
                            f"Capture comment field: {c[:120]!r}",
                            confidence="LOW", category="structure", carrier="pcap",
                            evidence={"index": i, "text": c[:300]})
                for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", c):
                    for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                        if d["magic"]:
                            ctx.finding("PCAP-COMMENT-001", "LOW",
                                        f"Capture comment contains a base64 blob decoding to {d['magic']}",
                                        confidence="MEDIUM", category="decoded", carrier="pcap",
                                        evidence={"index": i, "magic": d["magic"]})
                            ctx.recurse(d["data"], label=f"pcap-comment-{i}-decoded",
                                        edge="pcap:comment-b64")
                            break
                # sha256-verified STGS container base64-encoded in the comment
                # (red family pcap-comment-01): promote.
                r = utils.find_stgs_in_text(c)
                if r:
                    utils.promote_verified_container(
                        ctx, "PCAP-COMMENT-001", "pcap", r[0], [0],
                        "pcapng capture comment")

    # ---- packet payload + header-field channels -------------------------
    packets = []
    if "packets" in parsed:
        packets = parsed["packets"]
    else:
        for b in parsed.get("blocks", []):
            if "packet" in b:
                packets.append({"offset": b["offset"], "data": b["packet"]})

    flows = {}
    proto_counts = {}
    payload_hits = 0
    dns_names = []
    for pkt in packets[: min(len(packets), 5000)]:
        p = pkt["data"]
        linktype = pkt.get("linktype", parsed.get("linktype"))
        l3_off, ethertype = _link_payload_offset(p, linktype)
        if ethertype == 0x0800:
            if len(p) < l3_off + 20:
                continue
            ihl = (p[l3_off] & 0x0F) * 4
            if ihl < 20 or len(p) < l3_off + ihl:
                continue
            ip_id = struct.unpack_from(">H", p, l3_off + 4)[0]
            ttl = p[l3_off + 8]
            proto = p[l3_off + 9]
            src = ".".join(str(b) for b in p[l3_off + 12:l3_off + 16])
            dst = ".".join(str(b) for b in p[l3_off + 16:l3_off + 20])
            proto_counts[proto] = proto_counts.get(proto, 0) + 1
            key = (src, dst, proto)
            fl = flows.setdefault(key, {"ip_ids": [], "ttls": []})
            if len(fl["ip_ids"]) < 4096:
                fl["ip_ids"].append(ip_id)
                fl["ttls"].append(ttl)
            l4 = l3_off + ihl
            payload = b""
            dport = sport = 0
            if proto == 6 and len(p) >= l4 + 20:
                sport, dport = struct.unpack_from(">HH", p, l4)
                data_off = ((p[l4 + 12] >> 4) & 0xF) * 4
                if data_off >= 20:
                    payload = p[l4 + data_off:]
            elif proto == 17 and len(p) >= l4 + 8:
                sport, dport = struct.unpack_from(">HH", p, l4)
                payload = p[l4 + 8:]
            if payload and payload_hits < _MAX_PAYLOAD_PACKETS and (sport in (53, 80, 8080, 21, 25, 110, 143, 587) or dport in (53, 80, 8080, 21, 25, 110, 143, 587) or len(payload) > 100):
                payload_hits += 1
                if 53 in (sport, dport):
                    nm = _parse_dns_name(payload)
                    for name in nm:
                        dns_names.append(name)
                        for label in name.split("."):
                            if len(label) >= 24 and re.fullmatch(r"[A-Za-z0-9_-]+", label):
                                ctx.finding("PCAP-DNS-001", "LOW",
                                            f"Long DNS label ({len(label)} chars) — possible DNS-tunnel encoded data: {label[:60]!r}",
                                            confidence="LOW", category="structure", carrier="pcap",
                                            evidence={"offsets": [pkt["offset"]], "label": label[:120],
                                                      "query": name[:200]})
                                try:
                                    dec = base64.urlsafe_b64decode(label + "=" * (-len(label) % 4))
                                    if utils.is_probably_text(dec):
                                        ctx.scan_user_markers(dec.decode("utf-8", "ignore"),
                                                              origin="pcap:dns-label")
                                except Exception:
                                    pass
                                break
                _scan_payload_text(ctx, payload[:8192], pkt["offset"])
        elif ethertype == 0x86DD:
            proto_counts["ipv6"] = proto_counts.get("ipv6", 0) + 1

    with ctx.check("PCAP-PAYLOAD", "pcap") as ck:
        ck.details = {"packets_inspected": min(len(packets), 5000),
                      "payload_packets_scanned": payload_hits,
                      "protocols": {str(k): v for k, v in sorted(proto_counts.items())},
                      "dns_names": len(dns_names)}
        if len(packets) > 5000:
            ck.partial = True
            ck.reason = f"payload scan limited to 5000 of {len(packets)} packets"
        ck.details["note"] = "deep stream reassembly is out of scope (use Wireshark for full TCP reassembly)"

    with ctx.check("PCAP-IPID", "pcap") as ck:
        flow_details = []
        for (src, dst, proto), fl in list(flows.items())[:256]:
            ids = fl["ip_ids"]
            if len(ids) < 50:
                continue
            ttls = fl["ttls"]
            deltas = [((b - a) & 0xFFFF) for a, b in zip(ids, ids[1:])]
            seq_frac = sum(1 for d in deltas if d == 1) / max(len(deltas), 1)
            zero_frac = sum(1 for v in ids if v == 0) / len(ids)
            uniq = len(set(ids))
            counts = {}
            for v in ids:
                counts[v] = counts.get(v, 0) + 1
            p = np_arr = [c / len(ids) for c in counts.values()]
            ent = float(-sum(x * __import__("math").log2(x) for x in p if x > 0))
            ttl_set = sorted(set(ttls))
            flow_details.append({"src": src, "dst": dst, "proto": proto, "packets": len(ids),
                                 "sequential_fraction": round(seq_frac, 3),
                                 "zero_fraction": round(zero_frac, 3),
                                 "unique_ip_ids": uniq, "ip_id_entropy_bits": round(ent, 3),
                                 "ttl_values": ttl_set[:8]})
            if len(ttl_set) > 1:
                ctx.finding("PCAP-IPID-001", "LOW",
                            f"TTL varies within a single flow {src}→{dst} (proto {proto}): values {ttl_set[:6]} — possible TTL header-field channel",
                            confidence="LOW", category="structure", carrier="pcap",
                            evidence={"src": src, "dst": dst, "ttl_values": ttl_set[:12],
                                      "packets": len(ids)})
            if (seq_frac < 0.10 and zero_frac < 0.5 and ent > 2.5 and uniq > len(ids) * 0.5
                    and len(ids) >= 100):
                ctx.finding("PCAP-IPID-001", "LOW",
                            f"IP-ID values in flow {src}→{dst} (proto {proto}) look payload-like: "
                            f"entropy {ent:.2f} bits, sequential fraction {seq_frac:.2f} over {len(ids)} packets",
                            confidence="LOW", category="structure", carrier="pcap",
                            evidence={"src": src, "dst": dst, "ip_id_entropy_bits": round(ent, 3),
                                      "sequential_fraction": round(seq_frac, 3), "packets": len(ids)})
        ck.details = {"flows": flow_details[:32],
                      "note": "header-field channel tests are heuristic; random IP-ID generators exist"}

    # ---- cleartext credential coverage marker ---------------------------
    cred_findings = [f for f in ctx.findings if f.rule_id == "PCAP-CREDS-001"]
    ctx.add_coverage("PCAP-CREDS", "pcap", "ran",
                     details={"credentials_found": len(cred_findings)})
