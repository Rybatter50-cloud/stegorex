"""Text / document module: text stego (zero-width, Unicode tags, whitespace,
homoglyphs, line endings), HTML/XML/SVG hidden content, PDF structure/JS/
embedded files, OOXML/EPUB via ZIP, fonts, EML/MBOX, RTF/OLE basics.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import html as html_mod
import io
import os
import re
import struct
import zlib
from typing import Optional

from .. import utils
from . import archives

_ZW_ZERO = "\u200b"
_ZW_ONE = "\u200c"
_ZW_JOIN = "\u200d"
_INVISIBLE = {
    "\u200b": "ZERO WIDTH SPACE", "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER", "\u200e": "LEFT-TO-RIGHT MARK",
    "\u200f": "RIGHT-TO-LEFT MARK", "\u202a": "LRE", "\u202b": "RLE", "\u202c": "PDF",
    "\u202d": "LRO", "\u202e": "RLO", "\u2060": "WORD JOINER", "\u2061": "FUNCTION APPLICATION",
    "\u2062": "INVISIBLE TIMES", "\u2063": "INVISIBLE SEPARATOR", "\u2064": "INVISIBLE PLUS",
    "\u2066": "LRI", "\u2067": "RLI", "\u2068": "FSI", "\u2069": "PDI",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE / BOM", "\u00ad": "SOFT HYPHEN",
    "\u180e": "MONGOLIAN VOWEL SEPARATOR",
}
_BIDI = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")
_HOMOGLYPH_RANGES = [(0x0400, 0x04FF), (0x0370, 0x03FF), (0xFF00, 0xFFEF), (0x1D400, 0x1D7FF)]


def _decode_text(data: bytes, max_bytes: int = 16 << 20) -> Optional[str]:
    b = data[:max_bytes]
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return b.decode("utf-16")
        except Exception:
            pass
    if len(b) >= 4 and b.count(b"\x00") > len(b) * 0.25:
        try:
            return b.decode("utf-16-le")
        except Exception:
            pass
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("latin-1")


def _bits_to_ascii(bits: str, min_len: int = 6) -> Optional[str]:
    if len(bits) < 8 * min_len:
        return None
    n = len(bits) // 8
    out = bytearray()
    for i in range(min(n, 512)):
        byte = int(bits[i * 8:(i + 1) * 8], 2)
        out.append(byte)
    raw = bytes(out)
    # allow either bit order (MSB-first tried by caller)
    try:
        s = raw.split(b"\x00", 1)[0].decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s) >= min_len and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s):
        return s
    return None


def _pack_bits_msb(bit_list: list) -> str:
    return "".join(str(b) for b in bit_list)


def _scan_text_stego(ctx, text: str):
    n = len(text)
    # ---- zero-width / invisible Unicode ---------------------------------
    with ctx.check("TXT-UNICODE", "text") as ck:
        counts = {}
        positions = {}
        tag_chars = []
        for i, ch in enumerate(text):
            cp = ord(ch)
            if ch in _INVISIBLE:
                counts[ch] = counts.get(ch, 0) + 1
                positions.setdefault(ch, i)
            elif 0xE0000 <= cp <= 0xE007F:
                tag_chars.append(chr(cp - 0xE0000))
                positions.setdefault("tag", i)
        details = {"length": n,
                   "invisible_counts": {f"U+{ord(k):04X}": v for k, v in counts.items()},
                   "indices": {(f"U+{ord(k):04X}" if len(k) == 1 else k): v
                               for k, v in positions.items()},
                   "tag_chars": len(tag_chars)}
        ck.details = details
        # zero-width bit stream: ZWSP=0, ZWNJ=1 (ZWJ ignored as separator)
        bits = []
        for ch in text:
            if ch == _ZW_ZERO:
                bits.append("0")
            elif ch == _ZW_ONE:
                bits.append("1")
        if len(bits) >= 48:
            msg = _bits_to_ascii("".join(bits))
            rev = _bits_to_ascii("".join(bits[7::-1] + [])) if False else None
            if msg is None:
                # try reversed bit order within each byte
                by = []
                for i in range(0, len(bits) - 7, 8):
                    by.append(int("".join(bits[i:i + 8])[::-1], 2))
                raw = bytes(by)
                try:
                    s = raw.split(b"\x00", 1)[0].decode("utf-8")
                    if len(s) >= 6 and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s):
                        msg = s
                except Exception:
                    pass
            if msg:
                ctx.finding("TXT-ZW-001", "MEDIUM",
                            f"Zero-width characters decode to readable text: {msg[:80]!r}",
                            confidence="MEDIUM", category="decoded", carrier="text",
                            evidence={"decoded": msg[:200], "bits": len(bits),
                                      "indices": details["indices"]},
                            method_attribution={"scheme": "zero-width character bit encoding",
                                                "confidence": "MEDIUM"})
                ctx.scan_user_markers(msg, origin="text:zero-width")
                ctx.save_artifact("zero_width_decoded.txt", msg.encode("utf-8"), "decoded-text",
                                  "Text decoded from zero-width characters")
            else:
                ctx.finding("TXT-ZW-002", "LOW",
                            f"{len(bits)} zero-width characters present without a decodable ASCII message",
                            confidence="LOW", category="structure", carrier="text",
                            evidence={"bits": len(bits), "indices": details["indices"]})
        elif counts:
            # A lone soft hyphen (U+00AD) or BOM is ordinary text typography.
            significant = {k: v for k, v in counts.items()
                           if k not in ("\u00ad", "\ufeff")}
            total_sig = sum(significant.values())
            if total_sig >= 2 or any(v >= 2 for v in significant.values()):
                ctx.finding("TXT-ZW-002", "LOW",
                            "Invisible/zero-width Unicode characters present: "
                            + ", ".join(f"U+{ord(k):04X}×{v}" for k, v in list(counts.items())[:6]),
                            confidence="LOW", category="structure", carrier="text",
                            evidence={"invisible_counts": details["invisible_counts"],
                                      "indices": details["indices"]})
        if tag_chars:
            msg = "".join(tag_chars).split("\x00")[0]
            if len(msg) >= 4:
                ctx.finding("TXT-TAG-001", "HIGH",
                            f"Unicode tag characters (U+E0000 block) encode text: {msg[:80]!r}",
                            confidence="HIGH", category="decoded", carrier="text",
                            evidence={"decoded": msg[:200], "count": len(tag_chars)},
                            method_attribution={"scheme": "Unicode tag-character stego",
                                                "confidence": "HIGH"})
                ctx.scan_user_markers(msg, origin="text:unicode-tags")
        bidi = sum(1 for ch in text if ch in _BIDI)
        if bidi >= 4:
            ctx.finding("TXT-BIDI-001", "LOW",
                        f"{bidi} bidi control characters present (possible bidi smuggling/ordering manipulation)",
                        confidence="LOW", category="structure", carrier="text",
                        evidence={"count": bidi})
        homoglyphs = []
        for i, ch in enumerate(text):
            cp = ord(ch)
            if any(a <= cp <= b for a, b in _HOMOGLYPH_RANGES) and ch.isalpha():
                homoglyphs.append((i, ch))
                if len(homoglyphs) >= 64:
                    break
        if len(homoglyphs) >= 2:
            ctx.finding("TXT-HOMO-001", "LOW",
                        f"{len(homoglyphs)}+ non-Latin look-alike letters (Cyrillic/Greek/full-width) mixed into text — possible homoglyph stego",
                        confidence="LOW", category="structure", carrier="text",
                        evidence={"count": len(homoglyphs),
                                  "samples": [{"index": i, "char": c, "codepoint": f"U+{ord(c):04X}"}
                                              for i, c in homoglyphs[:12]]})

    # ---- whitespace / SNOW ---------------------------------------------
    with ctx.check("TXT-WHITESPACE", "text") as ck:
        lines = text.splitlines(keepends=True)
        trailing_bits_space0, trailing_bits_tab0 = [], []
        trailing_lines = 0
        for ln in lines:
            body = ln.rstrip("\r\n")
            m = re.search(r"[ \t]+$", body)
            if not m:
                continue
            trailing_lines += 1
            for ch in m.group(0):
                trailing_bits_space0.append("1" if ch == "\t" else "0")
                trailing_bits_tab0.append("0" if ch == "\t" else "1")
        crlf = text.count("\r\n")
        lf = text.count("\n") - crlf
        cr = text.count("\r") - crlf
        ck.details = {"lines": len(lines), "lines_with_trailing_whitespace": trailing_lines,
                      "trailing_bits": len(trailing_bits_space0), "crlf": crlf, "lf": lf, "cr": cr}
        decoded = None
        for bits in (trailing_bits_space0, trailing_bits_tab0):
            if len(bits) >= 48:
                msg = _bits_to_ascii("".join(bits))
                if msg:
                    decoded = msg
                    break
        if decoded:
            ctx.finding("TXT-WS-001", "MEDIUM",
                        f"Trailing whitespace encodes a message (spaces/tabs as bits): {decoded[:80]!r}",
                        confidence="MEDIUM", category="decoded", carrier="text",
                        evidence={"decoded": decoded[:200], "bits": len(trailing_bits_space0),
                                  "lines_with_trailing_whitespace": trailing_lines},
                        method_attribution={"scheme": "whitespace / SNOW-style stego",
                                            "confidence": "MEDIUM"})
            ctx.scan_user_markers(decoded, origin="text:whitespace")
        elif trailing_lines >= max(4, len(lines) * 0.2) and len(lines) > 3:
            ctx.finding("TXT-WS-002", "LOW",
                        f"{trailing_lines}/{len(lines)} lines carry trailing spaces/tabs (whitespace channel present)",
                        confidence="LOW", category="structure", carrier="text",
                        evidence={"lines_with_trailing_whitespace": trailing_lines,
                                  "trailing_bits": len(trailing_bits_space0)})
        kinds = sum(1 for x in (crlf, lf, cr) if x > 0)
        if kinds > 1 and min(crlf, lf) > 2:
            ctx.finding("TXT-WS-003", "LOW",
                        f"Mixed line endings (CRLF={crlf}, LF={lf}, CR={cr}) — possible line-ending bit channel",
                        confidence="LOW", category="structure", carrier="text",
                        evidence={"crlf": crlf, "lf": lf, "cr": cr})

    # ---- HTML/XML hidden content ---------------------------------------
    with ctx.check("TXT-HTML", "text") as ck:
        # Only run tag regexes on text that actually looks like markup: binary
        # data decoded as text can contain thousands of '<' without '>', which
        # makes naive tag regexes quadratic.
        probe = text[:200000]
        looks_markup = ("<" in probe and ">" in probe and
                        re.search(r"<[A-Za-z!/?]", probe) is not None and
                        ("</" in probe or "<!--" in probe or "/>" in probe or "<!doctype" in probe.lower()))
        if not looks_markup:
            ck.na("text does not look like HTML/XML markup")
            comments, hidden_styles, hidden_attr, data_uris, scripts = [], [], [], [], []
        else:
            mtext = text[: min(len(text), 2 << 20)]
            comments = re.findall(r"<!--(.*?)-->", mtext, flags=re.DOTALL)
            hidden_styles = re.findall(
                r"<[A-Za-z][^>]{0,4000}?style\s*=\s*[\"'][^\"']{0,500}?(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0)[^\"']{0,500}?[\"'][^>]{0,4000}?>",
                mtext, flags=re.IGNORECASE)
            hidden_attr = re.findall(r"<[A-Za-z][^<>]{0,2000}?\bhidden\b[^<>]{0,2000}?>", mtext, flags=re.IGNORECASE)
            data_uris = re.findall(r"data:([\w.+/-]+)?;base64,([A-Za-z0-9+/=\s]{8,})", mtext)
            scripts = re.findall(r"<script\b[^>]{0,2000}>(.*?)</script>", mtext, flags=re.DOTALL | re.IGNORECASE)
        ck.details = {"comments": len(comments), "hidden_styled_elements": len(hidden_styles),
                      "hidden_attributes": len(hidden_attr), "data_uris": len(data_uris),
                      "scripts": len(scripts)}
        for c in comments[:16]:
            c = c.strip()
            if not c:
                continue
            ctx.scan_user_markers(c, origin="text:html-comment")
            if len(c) >= 32 or "base64" in c.lower() or re.search(r"[A-Za-z0-9+/]{24,}={0,2}", c):
                ctx.finding("TXT-HTML-001", "LOW",
                            f"HTML/XML comment carries {len(c)} chars: {c[:100]!r}",
                            confidence="LOW", category="structure", carrier="text",
                            evidence={"preview": c[:200], "length": len(c)})
            for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", c):
                for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                    if d["magic"]:
                        ctx.finding("TXT-HTML-001", "LOW",
                                    f"HTML/XML comment contains a base64 blob decoding to {d['magic']}",
                                    confidence="MEDIUM", category="decoded", carrier="text",
                                    evidence={"chain": d["chain"], "magic": d["magic"]})
                        ctx.recurse(d["data"], label="html-comment-decoded", edge="html:comment-b64")
                        break
        if hidden_styles or hidden_attr:
            ctx.finding("TXT-HTML-002", "LOW",
                        f"{len(hidden_styles)} hidden-styled element(s) and {len(hidden_attr)} hidden attribute(s) present",
                        confidence="LOW", category="structure", carrier="text",
                        evidence={"samples": [(hidden_styles + hidden_attr)[:3]]})
        for mime, payload in data_uris[:12]:
            try:
                raw = base64.b64decode(re.sub(r"\s+", "", payload), validate=False)
            except Exception:
                continue
            # sha256-verified STGS container in a decoded data: URI (red
            # family svg-datauri-01 / GAP-006): promote above the INFO tier.
            # Every verified container is promoted; a decoy magic earlier in
            # the decoded bytes must not mask a later valid one.
            hits = utils.find_stgs_all(raw)
            if hits:
                for ci, stgs_payload in hits:
                    utils.promote_verified_container(
                        ctx, "TXT-HTML-003", "text", stgs_payload, [ci],
                        f"data: URI ({mime or 'unknown'})", raw=raw, header_offset=ci)
                continue
            m = utils.looks_like_container_magic(raw)
            if raw:
                ctx.finding("TXT-HTML-003", "LOW" if m else "INFO",
                            f"data: URI ({mime or 'unknown'}) decodes to {len(raw)} bytes"
                            + (f" ({m})" if m else ""),
                            confidence="MEDIUM", category="decoded" if m else "structure",
                            carrier="text",
                            evidence={"mime": mime, "size": len(raw), "magic": m})
                if m:
                    art = ctx.save_artifact(f"data_uri_{len(raw)}.{m}", raw, "decoded-blob",
                                            f"Decoded data: URI ({mime})")
                    if art:
                        ctx.recurse(raw, label=os.path.basename(art), edge="html:data-uri")
        for sc in scripts[:8]:
            if sc.strip():
                ctx.scan_user_markers(sc, origin="text:html-script")
                if re.search(r"atob\s*\(|fromCharCode|eval\s*\(", sc):
                    ctx.finding("TXT-HTML-004", "LOW",
                                "HTML script contains decoder/eval constructs (atob/fromCharCode/eval)",
                                confidence="LOW", category="structure", carrier="text",
                                evidence={"preview": sc.strip()[:200]})

    # ---- base64/hex blobs in text ---------------------------------------
    with ctx.check("TXT-BLOB", "text") as ck:
        count = 0
        for m in re.finditer(r"[A-Za-z0-9+/]{32,}={0,2}", text):
            if count >= 24:
                break
            cand = m.group(0)
            if re.fullmatch(r"[0-9a-fA-F]+", cand):
                continue
            for d in utils.decode_chain(cand.encode(), max_depth=3, max_results=2):
                if d["magic"]:
                    count += 1
                    ctx.finding("TXT-BLOB-001", "LOW",
                                f"Text blob at char {m.start()} decodes via {'+'.join(d['chain'])} to {d['magic']}",
                                confidence="MEDIUM", category="decoded", carrier="text",
                                evidence={"index": m.start(), "chain": d["chain"],
                                          "magic": d["magic"], "size": len(d["data"])})
                    art = ctx.save_artifact(f"text_blob_{m.start()}.{d['magic']}", d["data"],
                                            "decoded-blob", "Decoded text base64 blob")
                    if art:
                        ctx.recurse(d["data"], label=os.path.basename(art),
                                    edge=f"text:blob@{m.start()}")
                    break
        ck.details = {"blobs_decoded": count}


# ---------------------------------------------------------------------------
# SVG (XML)
# ---------------------------------------------------------------------------

def analyze_svg(ctx, data: bytes):
    text = _decode_text(data) or ""
    with ctx.check("SVG-CHECKS", "svg") as ck:
        comments = re.findall(r"<!--(.*?)-->", text, flags=re.DOTALL)
        hidden = re.findall(
            r"<[^>]+(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0)[^>]*>",
            text, flags=re.IGNORECASE)
        metadata = re.findall(r"<metadata\b[^>]*>(.*?)</metadata>", text, flags=re.DOTALL | re.IGNORECASE)
        data_uris = re.findall(r"data:([\w.+/-]+)?;base64,([A-Za-z0-9+/=\s]+)", text)
        hidden_text = re.findall(r"<(?:desc|title|text)\b[^>]*>(.*?)</(?:desc|title|text)>", text,
                                 flags=re.DOTALL | re.IGNORECASE)
        ck.details = {"comments": len(comments), "hidden_elements": len(hidden),
                      "metadata_blocks": len(metadata), "data_uris": len(data_uris)}
        for c in comments:
            c = c.strip()
            if c:
                ctx.scan_user_markers(c, origin="svg:comment")
                if len(c) >= 16:
                    ctx.finding("SVG-001", "LOW", f"SVG comment carries {len(c)} chars: {c[:100]!r}",
                                confidence="LOW", category="structure", carrier="svg",
                                evidence={"preview": c[:200]})
        for md in metadata:
            md = md.strip()
            if md:
                ctx.finding("SVG-002", "LOW", f"SVG <metadata> block carries {len(md)} chars",
                            confidence="LOW", category="structure", carrier="svg",
                            evidence={"preview": md[:200]})
                ctx.scan_user_markers(md, origin="svg:metadata")
                for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", md):
                    for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                        if d["magic"]:
                            ctx.finding("SVG-002", "LOW",
                                        f"SVG metadata contains a base64 blob decoding to {d['magic']}",
                                        confidence="MEDIUM", category="decoded", carrier="svg",
                                        evidence={"chain": d["chain"], "magic": d["magic"]})
                            ctx.recurse(d["data"], label="svg-metadata-decoded", edge="svg:metadata-b64")
                            break
        if hidden:
            ctx.finding("SVG-003", "LOW",
                        f"{len(hidden)} hidden SVG element(s) (display:none/visibility:hidden/opacity:0)",
                        confidence="LOW", category="structure", carrier="svg",
                        evidence={"samples": [h[:160] for h in hidden[:4]]})
        for mime, payload in data_uris[:8]:
            try:
                raw = base64.b64decode(re.sub(r"\s+", "", payload), validate=False)
            except Exception:
                continue
            # sha256-verified STGS container in an SVG data: URI (red family
            # svg-datauri-01 / GAP-006): promote above the INFO tier.
            # Every verified container is promoted (decoy-magic resilient).
            hits = utils.find_stgs_all(raw)
            if hits:
                for ci, stgs_payload in hits:
                    utils.promote_verified_container(
                        ctx, "SVG-004", "svg", stgs_payload, [ci],
                        f"SVG data: URI ({mime})", raw=raw, header_offset=ci)
                continue
            m = utils.looks_like_container_magic(raw)
            if raw:
                ctx.finding("SVG-004", "LOW" if m else "INFO",
                            f"SVG data: URI ({mime}) decodes to {len(raw)} bytes" + (f" ({m})" if m else ""),
                            confidence="MEDIUM", category="decoded" if m else "structure", carrier="svg",
                            evidence={"mime": mime, "size": len(raw), "magic": m})
                if m:
                    art = ctx.save_artifact(f"svg_data_uri.{m}", raw, "decoded-blob",
                                            f"Decoded SVG data: URI ({mime})")
                    if art:
                        ctx.recurse(raw, label=os.path.basename(art), edge="svg:data-uri")
        for t in hidden_text:
            t = html_mod.unescape(t.strip())
            if t:
                ctx.scan_user_markers(t, origin="svg:text")
                if len(t) >= 128 and not re.search(r"<", t[:200]):
                    ctx.finding("SVG-005", "LOW", f"SVG text/desc/title element carries {len(t)} chars of text",
                                confidence="LOW", category="structure", carrier="svg",
                                evidence={"preview": t[:160]})


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

_PDF_JS_PATTERNS = (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch",
                    b"/RichMedia", b"/XFA")


def _pdf_filters_from_head(head: bytes) -> list:
    m = re.search(rb"/Filter\s*(\[[^\]]*\]|/[A-Za-z0-9]+)", head)
    if not m:
        return []
    return [name.decode("latin-1") for name in re.findall(rb"/([A-Za-z0-9]+)", m.group(1))]


def _pdf_lzw_decode(data: bytes, max_out: int = 16 << 20) -> bytes:
    """Minimal PDF LZW decoder (9–12 bit codes, early change)."""
    out = bytearray()
    table = {i: bytes([i]) for i in range(256)}
    next_code = 258
    code_size = 9
    bitpos = 0
    total_bits = len(data) * 8
    prev = None

    def read_code() -> Optional[int]:
        nonlocal bitpos
        if bitpos + code_size > total_bits:
            return None
        val = 0
        for _ in range(code_size):
            byte = data[bitpos >> 3]
            val = (val << 1) | ((byte >> (7 - (bitpos & 7))) & 1)
            bitpos += 1
        return val

    while len(out) < max_out:
        code = read_code()
        if code is None or code == 257:
            break
        if code == 256:
            table = {i: bytes([i]) for i in range(256)}
            next_code = 258
            code_size = 9
            prev = None
            continue
        if code in table:
            entry = table[code]
        elif prev is not None and code == next_code:
            entry = prev + prev[:1]
        else:
            break
        out.extend(entry)
        if prev is not None and next_code < 4096:
            table[next_code] = prev + entry[:1]
            next_code += 1
            if next_code == (1 << code_size) - 1 and code_size < 12:
                code_size += 1
        prev = entry
    return bytes(out[:max_out])


def _pdf_decode_stream(raw: bytes, filters: list):
    """Decode a PDF stream through its /Filter chain.

    Returns (decoded_bytes, unsupported_filter_name_or_None).  A missing or
    failing filter yields (None, reason) so callers do not pretend the raw
    bytes were decoded.
    """
    out = raw
    cap = 16 << 20
    for fname in filters:
        if fname in ("FlateDecode", "Fl"):
            out = utils.bounded_zlib_decompress(out, cap)
        elif fname in ("ASCII85Decode", "A85"):
            try:
                out = base64.a85decode(out, adobe=True)
            except Exception:
                out = None
        elif fname in ("ASCIIHexDecode", "AHx"):
            try:
                clean = re.sub(rb"\s+", b"", out).split(b">", 1)[0]
                if len(clean) % 2:
                    clean += b"0"
                out = bytes.fromhex(clean.decode("ascii"))
            except Exception:
                out = None
        elif fname in ("LZWDecode", "LZW"):
            out = _pdf_lzw_decode(out, cap)
        else:
            return None, f"unsupported PDF filter {fname}"
        if out is None:
            return None, f"PDF filter {fname} failed"
        if len(out) > cap:
            out = out[:cap]
    return out, None


def analyze_pdf(ctx, data: bytes):
    with ctx.check("PDF-STRUCT", "pdf") as ck:
        n = len(data)
        version = data[5:8].decode("latin-1", "replace") if data[:5] == b"%PDF-" else "?"
        eof_count = data.count(b"%%EOF")
        obj_count = len(re.findall(rb"\d+\s+\d+\s+obj\b", data[: min(n, 32 << 20)]))
        ck.details = {"version": version, "eof_markers": eof_count, "objects": obj_count,
                      "size": n}
        if eof_count > 1:
            ctx.finding("PDF-001", "LOW",
                        f"PDF has {eof_count} %%EOF markers — incremental updates leave ghost revisions in the file",
                        confidence="MEDIUM", category="structure", carrier="pdf",
                        evidence={"eof_markers": eof_count})
            # STGS container verification (sha256-verify upgrade path; red
            # family pdf-incr-01 carries the container in an appended
            # /EmbeddedFile stream).  A verified container is cryptographic
            # evidence — promote from the ghost-revision LOW note.  Every
            # verified container is promoted (a decoy magic must not mask a
            # later valid one).
            for pi, payload in utils.find_stgs_all(data[: min(n, 32 << 20)]):
                digest = hashlib.sha256(payload).hexdigest()
                ctx.finding("PDF-001", "MEDIUM",
                            f"sha256-verified STGS stego container in PDF stream "
                            f"({len(payload)} payload bytes)",
                            confidence="HIGH", category="stego", carrier="pdf",
                            evidence={"offsets": [pi], "payload_bytes": len(payload),
                                      "payload_sha256": digest,
                                      "header_hex": utils.hexdump(data[pi:pi + 44], 44)},
                            details={"tier": "verified-container",
                                     "note": "8B marker + u32 len + 32B sha256; "
                                             "digest matches payload"})
                art = ctx.save_artifact("pdf_stgs_container.bin", payload,
                                        "stego-payload",
                                        "STGS payload from PDF stream", pi)
                if art:
                    ctx.recurse(payload, label=os.path.basename(art),
                                edge="pdf:stream")
        # trailing after last EOF handled by triage; note xref sanity
        if b"startxref" not in data[-2048:]:
            ctx.finding("PDF-001", "LOW", "PDF has no startxref near the end of file",
                        confidence="LOW", category="structure", carrier="pdf",
                        evidence={"offsets": [n - 64]})
        # metadata strings
        for m in re.finditer(rb"/(Title|Author|Subject|Keywords|Creator|Producer)\s*\(([^)]{1,2000})\)", data):
            try:
                s = m.group(2).decode("latin-1", "replace")
            except Exception:
                continue
            ctx.scan_user_markers(s, origin=f"pdf:{m.group(1).decode()}")
            for m2 in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", s):
                for d in utils.decode_chain(m2.group(0).encode(), max_depth=3, max_results=2):
                    if d["magic"]:
                        ctx.finding("PDF-002", "LOW",
                                    f"PDF metadata /{m.group(1).decode()} contains a base64 blob decoding to {d['magic']}",
                                    confidence="MEDIUM", category="decoded", carrier="pdf",
                                    evidence={"field": m.group(1).decode(), "magic": d["magic"]})
                        ctx.recurse(d["data"], label="pdf-metadata-decoded", edge="pdf:metadata-b64")
                        break

    # ---- streams + JS + embedded files ----------------------------------
    stream_count = 0
    decoded_streams = 0
    js_hits = []
    embedded_hits = []
    filter_notes = []
    js_seen = set()
    with ctx.check("PDF-STREAMS", "pdf") as ck:
        limit = min(len(data), 32 << 20)
        # Dictionary-level JS/active-content indicators, including objects
        # that have no stream body.
        for pat in _PDF_JS_PATTERNS:
            for mm in re.finditer(re.escape(pat), data[:limit]):
                key = (mm.start(), pat.decode("latin-1"))
                if key not in js_seen:
                    js_seen.add(key)
                    js_hits.append(key)
        stream_re = re.compile(rb"(?<![A-Za-z])stream(?:\r\n|\n|\r)")
        search_pos = 0
        while stream_count < 96:
            m = stream_re.search(data, search_pos, limit)
            if not m:
                break
            if stream_count >= 96:
                break
            start = m.end()
            end = data.find(b"endstream", start, limit)
            if end < 0:
                break
            search_pos = end + len(b"endstream")
            raw = data[start:end]
            if raw.endswith(b"\r\n"):
                raw = raw[:-2]
            elif raw.endswith(b"\n") or raw.endswith(b"\r"):
                raw = raw[:-1]
            if len(raw) > 32 << 20:
                continue
            stream_count += 1
            head = data[max(0, m.start() - 1024):m.start()]
            filters = _pdf_filters_from_head(head)
            if filters:
                out, filter_err = _pdf_decode_stream(raw, filters)
            else:
                out, filter_err = raw, None
            if filter_err:
                filter_notes.append((m.start(), filter_err))
                continue
            if out is None:
                continue
            decoded_streams += 1
            # embedded file content inside the stream?
            magic = utils.looks_like_container_magic(out)
            if magic:
                embedded_hits.append((m.start(), magic, len(out)))
                ctx.finding("PDF-EMBED-001", "LOW",
                            f"PDF stream at offset {m.start()} is a {magic} file ({len(out)} bytes)",
                            confidence="MEDIUM", category="decoded", carrier="pdf",
                            evidence={"offsets": [m.start()], "magic": magic, "size": len(out)})
                art = ctx.save_artifact(f"pdf_stream_{m.start()}.{magic}", out, "pdf-stream",
                                        f"Embedded {magic} stream from PDF", source_offset=m.start())
                if art:
                    ctx.recurse(out, label=os.path.basename(art), edge=f"pdf:stream@{m.start()}",
                                source_offset=m.start())
            text = out[: min(len(out), 4 << 20)].decode("latin-1", "replace")
            for pat in _PDF_JS_PATTERNS:
                if pat.decode("latin-1") in text:
                    key = (m.start(), pat.decode("latin-1"))
                    if key not in js_seen:
                        js_seen.add(key)
                        js_hits.append(key)
            if "/EmbeddedFile" in text or "/Filespec" in text:
                embedded_hits.append((m.start(), "EmbeddedFile", len(out)))
            ctx.scan_user_markers(text[:200000], origin=f"pdf:stream@{m.start()}", offset=m.start())
            for m2 in re.finditer(r"[A-Za-z0-9+/]{60,}={0,2}", text[:200000]):
                for d in utils.decode_chain(m2.group(0).encode(), max_depth=3, max_results=2):
                    if d["magic"]:
                        ctx.finding("PDF-EMBED-002", "LOW",
                                    f"PDF stream contains a base64 blob decoding to {d['magic']}",
                                    confidence="MEDIUM", category="decoded", carrier="pdf",
                                    evidence={"offsets": [m.start()], "magic": d["magic"]})
                        ctx.recurse(d["data"], label=f"pdf-stream-b64-{m.start()}",
                                    edge=f"pdf:stream-b64@{m.start()}")
                        break
        ck.details = {"streams_seen": stream_count, "streams_decoded": decoded_streams,
                      "filter_notes": filter_notes[:16],
                      "js_indicators": js_hits[:16], "embedded_indicators": embedded_hits[:16]}
        if filter_notes:
            ck.partial = True
            ck.reason = f"{len(filter_notes)} PDF stream(s) not decoded by the filter chain"
    with ctx.check("PDF-JS", "pdf") as ck:
        ck.details = {"js_indicators": js_hits[:16]}
        if js_hits:
            pats = sorted({p for _, p in js_hits})
            ctx.finding("PDF-JS-001", "LOW",
                        f"PDF contains active-content indicators: {', '.join(pats)}",
                        confidence="MEDIUM", category="structure", carrier="pdf",
                        evidence={"offsets": [o for o, _ in js_hits[:8]], "indicators": pats})
    with ctx.check("PDF-EMBED", "pdf") as ck:
        ck.details = {"embedded_indicators": len(embedded_hits)}
        if embedded_hits:
            ctx.finding("PDF-EMBED-003", "LOW",
                        f"PDF declares {len(embedded_hits)} embedded-file/attachment stream(s)",
                        confidence="MEDIUM", category="structure", carrier="pdf",
                        evidence={"offsets": [o for o, _, _ in embedded_hits[:8]]})


# ---------------------------------------------------------------------------
# OOXML / EPUB (ZIP-based office documents)
# ---------------------------------------------------------------------------

def _scan_xml_strings(ctx, xml_text: str, origin: str, carrier: str, rule_id: str, source_offset: int = 0):
    ctx.scan_user_markers(xml_text, origin=origin)
    for m in re.finditer(r"[A-Za-z0-9+/]{32,}={0,2}", xml_text):
        for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
            if d["magic"]:
                ctx.finding(rule_id, "LOW",
                            f"{origin} contains a base64 blob decoding to {d['magic']}",
                            confidence="MEDIUM", category="decoded", carrier=carrier,
                            evidence={"origin": origin, "chain": d["chain"], "magic": d["magic"]})
                return


def analyze_ooxml(ctx, data: bytes):
    entries = archives.iter_zip_entries(data, max_entries=64, max_entry_size=8 << 20)
    with ctx.check("OOXML-CHECKS", "ooxml") as ck:
        names = [e["name"] for e in entries]
        details = {"entries": len(entries), "names": names[:32]}
        ck.details = details
        if len(entries) >= 64:
            ck.partial = True
            ck.reason = "OOXML/EPUB ZIP entry list capped at 64 entries"
        for e in entries:
            nm = e["name"]
            body = e["data"]
            if body is None:
                continue
            low = nm.lower()
            if low.startswith("customxml/") and not low.endswith("/"):
                ctx.finding("OOXML-001", "LOW",
                            f"OOXML custom XML part present: '{nm}' ({len(body)} bytes)",
                            confidence="MEDIUM", category="structure", carrier="ooxml",
                            evidence={"name": nm, "size": len(body)})
                txt = _decode_text(body) or ""
                _scan_xml_strings(ctx, txt, f"ooxml:{nm}", "ooxml", "OOXML-001")
                # sha256-verified STGS container (raw or base64-encoded) inside
                # the customXml part (red family ooxml-customxml-01): promote.
                # Scan every raw magic occurrence (decoy-magic resilient); fall
                # back to the base64-in-text scanner when no raw container is
                # verified.
                hits = utils.find_stgs_all(body)
                if not hits:
                    r = utils.find_stgs_in_text(txt)
                    if r:
                        hits = [(0, r[0])]
                for ci, payload in hits:
                    utils.promote_verified_container(
                        ctx, "OOXML-001", "ooxml", payload, [ci],
                        f"OOXML custom XML part '{nm}'", raw=body, header_offset=ci)
                ctx.recurse(body, label=f"ooxml-{utils.sanitize_name(nm.replace('/', '_'))}",
                            edge=f"ooxml:part:{nm}", declared_name=os.path.basename(nm))
            elif low.startswith("ppt/slides/slide") and low.endswith(".xml"):
                txt = _decode_text(body) or ""
                if re.search(r"\bshow\s*=\s*[\"']0[\"']", txt):
                    ctx.finding("OOXML-002", "MEDIUM",
                                f"PowerPoint slide is marked hidden (show=\"0\"): '{nm}'",
                                confidence="HIGH", category="structure", carrier="ooxml",
                                evidence={"name": nm})
            elif low.startswith("xl/worksheets/sheet") and low.endswith(".xml"):
                txt = _decode_text(body) or ""
                if re.search(r"state\s*=\s*[\"'](?:hidden|veryHidden)[\"']", txt):
                    ctx.finding("OOXML-002", "MEDIUM",
                                f"Excel sheet is marked hidden: '{nm}'",
                                confidence="MEDIUM", category="structure", carrier="ooxml",
                                evidence={"name": nm})
            elif "vbaproject.bin" in low:
                ctx.finding("OOXML-003", "LOW",
                            f"OOXML VBA macro project present: '{nm}' ({len(body)} bytes)",
                            confidence="HIGH", category="structure", carrier="ooxml",
                            evidence={"name": nm, "size": len(body)})
            elif low.startswith("embeddings/") or "/embeddings/" in low:
                ctx.finding("OOXML-004", "LOW",
                            f"OOXML embedded object present: '{nm}' ({len(body)} bytes)",
                            confidence="MEDIUM", category="structure", carrier="ooxml",
                            evidence={"name": nm, "size": len(body)})
                ctx.recurse(body, label=f"ooxml-embed-{utils.sanitize_name(nm.replace('/', '_'))}",
                            edge=f"ooxml:embedding:{nm}", declared_name=os.path.basename(nm))
            elif low.startswith("docprops/") or low.endswith(".xml") or low.endswith(".rels"):
                txt = _decode_text(body) or ""
                if "TargetMode=\"External\"" in txt:
                    ctx.finding("OOXML-005", "LOW", f"OOXML external relationship in '{nm}'",
                                confidence="LOW", category="structure", carrier="ooxml",
                                evidence={"name": nm})
                _scan_xml_strings(ctx, txt, f"ooxml:{nm}", "ooxml", "OOXML-006")
            if low.startswith("word/comments") or low.startswith("word/header") or low.startswith("word/footer"):
                txt = _decode_text(body) or ""
                if len(txt) > 1000 and low.startswith("word/comments"):
                    ctx.finding("OOXML-007", "LOW", f"Large comments part '{nm}' ({len(txt)} chars)",
                                confidence="LOW", category="structure", carrier="ooxml",
                                evidence={"name": nm})
        if not entries:
            ck.skip("could not read ZIP entries")


def analyze_epub(ctx, data: bytes):
    entries = archives.iter_zip_entries(data, max_entries=64, max_entry_size=8 << 20)
    with ctx.check("EPUB-CHECKS", "epub") as ck:
        names = [e["name"] for e in entries]
        ck.details = {"entries": len(entries), "names": names[:32]}
        if entries and entries[0]["name"] != "mimetype":
            ctx.finding("EPUB-001", "LOW", "EPUB mimetype entry is not the first ZIP entry",
                        confidence="LOW", category="structure", carrier="epub",
                        evidence={"first": names[0] if names else None})
        for e in entries:
            nm = e["name"]
            body = e["data"]
            if body is None:
                continue
            low = nm.lower()
            if low == "meta-inf/encryption.xml":
                ctx.finding("EPUB-002", "LOW",
                            f"EPUB encryption.xml present ({len(body)} bytes) — some resources may be obfuscated/encrypted",
                            confidence="MEDIUM", category="structure", carrier="epub",
                            evidence={"name": nm, "size": len(body)})
            elif low.endswith((".xhtml", ".html", ".htm", ".xml", ".opf")):
                txt = _decode_text(body) or ""
                if re.search(r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0\b", txt, re.I):
                    ctx.finding("EPUB-003", "LOW", f"Hidden element in EPUB resource '{nm}'",
                                confidence="LOW", category="structure", carrier="epub",
                                evidence={"name": nm})
                _scan_xml_strings(ctx, txt, f"epub:{nm}", "epub", "EPUB-004")
            elif low.startswith("meta-inf/") and low.endswith(".xml"):
                _scan_xml_strings(ctx, _decode_text(body) or "", f"epub:{nm}", "epub", "EPUB-004")
        if not entries:
            ck.skip("could not read ZIP entries")


# ---------------------------------------------------------------------------
# Fonts
# ---------------------------------------------------------------------------

def _parse_sfnt(data: bytes) -> Optional[dict]:
    n = len(data)
    if n < 12:
        return None
    try:
        sfnt = data[:4]
        num_tables = struct.unpack_from(">H", data, 4)[0]
        if num_tables == 0 or num_tables > 512:
            return None
        tables = []
        max_end = 0
        for i in range(num_tables):
            off = 12 + 16 * i
            if off + 16 > n:
                break
            tag = data[off:off + 4].decode("latin-1", "replace")
            checksum, toff, tlen = struct.unpack_from(">III", data, off + 4)
            tables.append({"tag": tag, "offset": toff, "length": tlen, "checksum": checksum})
            if toff + tlen <= n:
                max_end = max(max_end, toff + tlen)
        return {"sfnt": sfnt.hex(), "num_tables": num_tables, "tables": tables,
                "max_table_end": max_end}
    except Exception:
        return None


def _font_names(data: bytes, info: dict) -> list:
    out = []
    for t in info.get("tables", []):
        if t["tag"] != "name":
            continue
        off, ln = t["offset"], min(t["length"], 1 << 20)
        if off + 6 > len(data):
            continue
        try:
            _fmt, count, str_off = struct.unpack_from(">HHH", data, off)
            for i in range(min(count, 256)):
                rec = off + 6 + 12 * i
                if rec + 12 > min(len(data), off + ln):
                    break
                pid, eid, lid, nid, length, roff = struct.unpack_from(">HHHHHH", data, rec)
                s_start = off + str_off + roff
                if s_start + length > len(data) or length > 4096:
                    continue
                raw = data[s_start:s_start + length]
                if pid == 3 or pid == 0:
                    try:
                        s = raw.decode("utf-16-be")
                    except Exception:
                        s = raw.decode("latin-1", "replace")
                else:
                    s = raw.decode("latin-1", "replace")
                s = s.strip("\x00")
                if s and nid in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21, 22):
                    out.append({"name_id": nid, "platform": pid, "text": s[:300]})
        except Exception:
            pass
    return out


def analyze_font(ctx, data: bytes):
    with ctx.check("FONT-CHECKS", "font") as ck:
        n = len(data)
        if data[:4] in (b"wOFF", b"wOF2"):
            if n >= 44:
                flavor = data[4:8].decode("latin-1", "replace")
                length = struct.unpack_from(">I", data, 8)[0]
                num_tables = struct.unpack_from(">H", data, 12)[0]
                ck.details = {"woff": data[:4].decode("latin-1"), "flavor": flavor,
                              "declared_length": length, "file_size": n,
                              "num_tables": num_tables}
                if length and length < n - 1:
                    trail = data[length:]
                    if any(trail):
                        ctx.finding("FONT-001", "LOW", f"{len(trail)} byte(s) after declared WOFF length",
                                    confidence="LOW", category="structure", carrier="font",
                                    evidence={"offsets": [length, n], "hex": utils.hexdump(trail, 32)})
                        ctx.recurse(trail, label="woff-trailing", edge="font:trailing")
            return
        info = _parse_sfnt(data)
        if info is None:
            ck.skip("not a parseable sfnt font")
            return
        ck.details = {"sfnt": info["sfnt"], "num_tables": info["num_tables"],
                      "tables": info["tables"][:64], "max_table_end": info["max_table_end"],
                      "size": n}
        # overlapping / out-of-range tables
        tables = sorted(info["tables"], key=lambda t: t["offset"])
        for a, b in zip(tables, tables[1:]):
            if a["offset"] + a["length"] > b["offset"] and a["length"] > 0 and b["length"] > 0:
                if a["tag"] not in ("head",) and b["offset"] > a["offset"]:
                    ctx.finding("FONT-002", "LOW",
                                f"Font tables '{a['tag']}' and '{b['tag']}' overlap in file",
                                confidence="LOW", category="structure", carrier="font",
                                evidence={"tables": [a["tag"], b["tag"]],
                                          "offsets": [a["offset"], b["offset"]]})
        for t in info["tables"]:
            if t["length"] > 0 and t["offset"] + t["length"] > n:
                ctx.finding("FONT-002", "LOW",
                            f"Font table '{t['tag']}' extends beyond end of file",
                            confidence="MEDIUM", category="structure", carrier="font",
                            evidence={"table": t["tag"], "offset": t["offset"], "length": t["length"]})
        if info["max_table_end"] and info["max_table_end"] < n - 1:
            trail = data[info["max_table_end"]:]
            if any(trail):
                ctx.finding("FONT-003", "MEDIUM" if len(trail) >= 16 else "LOW",
                            f"{len(trail)} byte(s) after the last font table — trailing data channel",
                            confidence="MEDIUM", category="stego" if len(trail) >= 16 else "structure",
                            carrier="font",
                            evidence={"offsets": [info["max_table_end"], n], "size": len(trail),
                                      "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact(f"font_trailing_{info['max_table_end']}.bin", trail,
                                        "trailing-data", "Data after last font table",
                                        source_offset=info["max_table_end"])
                if art:
                    ctx.recurse(trail, label=os.path.basename(art), edge="font:trailing",
                                source_offset=info["max_table_end"])
        for rec in _font_names(data, info)[:64]:
            txt = rec["text"]
            ctx.scan_user_markers(txt, origin=f"font:name{rec['name_id']}")
            if len(txt) >= 80 or re.search(r"[A-Za-z0-9+/]{32,}={0,2}", txt) or "http" in txt.lower():
                ctx.finding("FONT-004", "LOW",
                            f"Unusual font name-table string (nameID {rec['name_id']}, {len(txt)} chars): {txt[:80]!r}",
                            confidence="LOW", category="structure", carrier="font",
                            evidence={"name_id": rec["name_id"], "text": txt[:200]})
                for m in re.finditer(r"[A-Za-z0-9+/]{32,}={0,2}", txt):
                    for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                        if d["magic"]:
                            ctx.finding("FONT-004", "MEDIUM",
                                        f"Font name table embeds a base64 blob decoding to {d['magic']}",
                                        confidence="MEDIUM", category="decoded", carrier="font",
                                        evidence={"name_id": rec["name_id"], "magic": d["magic"]})
                            ctx.recurse(d["data"], label="font-name-decoded", edge="font:name-b64")
                            break


# ---------------------------------------------------------------------------
# Email (EML / MBOX)
# ---------------------------------------------------------------------------

def _parse_mime_part(part: bytes, depth: int = 0):
    """Return dict with headers, body, parts (recursive, bounded)."""
    if depth > 4:
        return {"headers": [], "body": part, "parts": []}
    sep = part.find(b"\r\n\r\n")
    sep_len = 4
    if sep < 0:
        sep = part.find(b"\n\n")
        sep_len = 2
    if sep < 0:
        return {"headers": [], "body": part, "parts": []}
    head = part[:sep].decode("latin-1", "replace")
    body = part[sep + sep_len:]
    headers = []
    last = None
    for ln in head.splitlines():
        if ln[:1] in (" ", "\t") and headers:
            headers[-1][1] += " " + ln.strip()
        elif ":" in ln:
            k, v = ln.split(":", 1)
            headers.append([k.strip(), v.strip()])
            last = headers[-1]
        else:
            headers.append(["_raw", ln])
    hdict = {k.lower(): v for k, v in headers}
    ctype = hdict.get("content-type", "")
    m = re.search(r'boundary\s*=\s*"?([^";]+)"?', ctype)
    parts = []
    if m and ctype.lower().startswith("multipart/"):
        boundary = ("--" + m.group(1).strip()).encode("latin-1", "replace")
        segs = body.split(boundary)
        for seg in segs[1:]:
            if seg.startswith(b"--"):
                break
            if seg.startswith(b"\r\n"):
                seg = seg[2:]
            elif seg.startswith(b"\n"):
                seg = seg[1:]
            if seg.rstrip().endswith(b"--"):
                seg = seg.rstrip()[:-2]
            if seg.strip():
                parts.append(_parse_mime_part(seg, depth + 1))
    return {"headers": headers, "hdict": hdict, "body": body, "parts": parts,
            "content_type": ctype, "depth": depth}


def _walk_mime(part: dict):
    yield part
    for p in part.get("parts", []):
        yield from _walk_mime(p)


def _analyze_email_part(ctx, part: dict, carrier: str, prefix: str = ""):
    h = part.get("hdict", {})
    body = part.get("body", b"")
    ctype = part.get("content_type", "")
    cte = h.get("content-transfer-encoding", "").lower()
    disp = h.get("content-disposition", "")
    filename = ""
    fm = re.search(r'filename\s*=\s*"?([^";\r\n]+)', disp + ";" + ctype)
    if fm:
        filename = fm.group(1).strip()
    for k, v in part.get("headers", []):
        if k == "_raw":
            continue
        ctx.scan_user_markers(v, origin=f"{prefix}email:{k}")
        if len(v) > 900:
            ctx.finding("EMAIL-001", "LOW",
                        f"Very long email header '{k}' ({len(v)} chars) — header-injection/covert-data candidate",
                        confidence="LOW", category="structure", carrier=carrier,
                        evidence={"header": k, "length": len(v), "preview": v[:120]})
        if re.search(r"[A-Za-z0-9+/]{80,}={0,2}", v):
            ctx.finding("EMAIL-001", "LOW",
                        f"Base64-like blob in email header '{k}' ({len(v)} chars)",
                        confidence="LOW", category="structure", carrier=carrier,
                        evidence={"header": k, "length": len(v)})
            for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", v):
                for d in utils.decode_chain(m.group(0).encode(), max_depth=3, max_results=2):
                    if d["magic"]:
                        ctx.finding("EMAIL-002", "LOW",
                                    f"Email header '{k}' contains a base64 blob decoding to {d['magic']}",
                                    confidence="MEDIUM", category="decoded", carrier=carrier,
                                    evidence={"header": k, "magic": d["magic"]})
                        ctx.recurse(d["data"], label="email-header-decoded", edge=f"email:{k}:b64")
                        break
    decoded = None
    if "base64" in cte:
        try:
            decoded = base64.b64decode(re.sub(rb"\s+", b"", body), validate=False)
        except Exception:
            decoded = None
    elif "quoted-printable" in cte:
        try:
            import quopri
            decoded = quopri.decodestring(body)
        except Exception:
            decoded = None
    else:
        # binary / 8bit / absent CTE: the body is already the raw attachment.
        decoded = body
    blob = decoded if decoded is not None else body
    if ctype.lower().startswith("text/"):
        text = _decode_text(blob) or ""
        ctx.scan_user_markers(text, origin=f"{prefix}email:body")
        if ctype.lower().startswith("text/html"):
            if re.search(r"display\s*:\s*none|visibility\s*:\s*hidden|<!--", text, re.I):
                ctx.finding("EMAIL-003", "LOW", f"HTML email part contains hidden content (hidden style/comment)",
                            confidence="LOW", category="structure", carrier=carrier,
                            evidence={"content_type": ctype})
    elif decoded is not None and decoded:
        magic = utils.looks_like_container_magic(decoded)
        ctx.scan_user_markers(_decode_text(decoded[:65536]) or "", origin=f"{prefix}email:attachment")
        # sha256-verified STGS container in a (possibly bare) MIME part (red
        # family email-hidden-01 / GAP-010): verified-container tier. Crypto
        # evidence stands alone; the payload is extracted and recursed
        # directly, so the generic attachment path is skipped for it.  All
        # verified containers are promoted (decoy-magic resilient).
        hits = utils.find_stgs_all(decoded)
        if hits:
            for ci, payload in hits:
                utils.promote_verified_container(
                    ctx, "EMAIL-004", carrier, payload, [ci],
                    f"email MIME part ({ctype})", raw=decoded, header_offset=ci)
        elif magic or filename:
            ctx.finding("EMAIL-004", "INFO" if magic in ("png", "jpeg", "gif") else "LOW",
                        f"Email MIME part (content-type '{ctype}', filename '{filename or 'none'}', {len(decoded)} bytes"
                        + (f", {magic}" if magic else "") + ")",
                        confidence="MEDIUM", category="structure", carrier=carrier,
                        evidence={"filename": filename, "content_type": ctype,
                                  "size": len(decoded), "magic": magic,
                                  "hex": utils.hexdump(decoded, 24)})
            art = ctx.save_artifact(f"email_part_{utils.sanitize_name(filename or ctype.replace('/', '_'))}",
                                    decoded[: min(len(decoded), ctx.options.max_carved_bytes)],
                                    "email-attachment", f"Decoded email MIME part ({ctype})")
            if art:
                ctx.recurse(decoded[: min(len(decoded), ctx.options.max_carved_bytes)],
                            label=os.path.basename(art), edge=f"email:part:{ctype}",
                            declared_name=filename or None)


def analyze_email(ctx, data: bytes, is_mbox: bool = False):
    with ctx.check("EMAIL-CHECKS", "email") as ck:
        messages = []
        if is_mbox:
            positions = [m.start() for m in re.finditer(rb"^From ", data[: min(len(data), 8 << 20)], re.M)]
            positions = positions[:32]
            for i, pos in enumerate(positions):
                end = positions[i + 1] if i + 1 < len(positions) else len(data)
                messages.append(data[pos:end])
        else:
            messages.append(data)
        details = {"messages": len(messages), "parts": 0}
        ck.details = details
        for msg in messages[:16]:
            if is_mbox:
                nl = msg.find(b"\n")
                msg = msg[nl + 1:] if nl >= 0 else msg
            part = _parse_mime_part(msg)
            nparts = 0
            for p in _walk_mime(part):
                nparts += 1
                if nparts > 64:
                    break
                _analyze_email_part(ctx, p, "email")
            details["parts"] += nparts
        # header injection heuristics
        head = data[: min(len(data), 65536)]
        if head.count(b"\r\n\r\n") == 0 and head.count(b"\n\n") == 0:
            ctx.finding("EMAIL-005", "LOW", "Email message has no header/body separator",
                        confidence="LOW", category="structure", carrier="email",
                        evidence={"offsets": [0]})
        ck.details = details


# ---------------------------------------------------------------------------
# RTF / OLE misc
# ---------------------------------------------------------------------------

def analyze_rtf(ctx, data: bytes):
    with ctx.check("TXT-BLOB", "text") as ck:
        # hex-encoded embedded objects (\objdata / \bin)
        count = 0
        for m in re.finditer(rb"\\objdata\s+([0-9a-fA-F\s]{32,})", data[: min(len(data), 8 << 20)]):
            count += 1
            hexs = re.sub(rb"\s+", b"", m.group(1))
            try:
                raw = bytes.fromhex(hexs.decode("ascii"))
            except Exception:
                continue
            magic = utils.looks_like_container_magic(raw)
            ctx.finding("TXT-RTF-001", "LOW",
                        f"RTF embedded object (\\objdata) decodes to {len(raw)} bytes" + (f" ({magic})" if magic else ""),
                        confidence="MEDIUM", category="decoded" if magic else "structure",
                        carrier="text", evidence={"offsets": [m.start()], "size": len(raw),
                                                  "magic": magic})
            if magic:
                art = ctx.save_artifact(f"rtf_objdata_{m.start()}.{magic}", raw, "rtf-object",
                                        "Decoded RTF \\objdata")
                if art:
                    ctx.recurse(raw, label=os.path.basename(art), edge="rtf:objdata")
        for off, s, enc in utils.extract_strings(data[: min(len(data), 4 << 20)], min_len=16, max_strings=200):
            ctx.scan_user_markers(s, origin="rtf:text")
        ck.details = {"objdata_objects": count, "note": "text blob hunting"}


def analyze_ole(ctx, data: bytes):
    with ctx.check("TXT-BLOB", "text") as ck:
        # OLE compound files: light pass - strings + embedded zip/PDF signatures handled by triage
        n = 0
        for off, s, enc in utils.extract_strings(data[: min(len(data), 8 << 20)], min_len=12, max_strings=500):
            ctx.scan_user_markers(s, origin="ole:strings", offset=off)
            n += 1
        ck.details = {"strings_scanned": n,
                      "note": "deep OLE directory parsing is not implemented; triage carving, entropy and blob checks still apply"}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]

    if "pdf" in ident_ids:
        analyze_pdf(ctx, data)
    if "svg" in ident_ids:
        analyze_svg(ctx, data)
    if "ooxml" in ident_ids:
        analyze_ooxml(ctx, data)
    if "epub" in ident_ids:
        analyze_epub(ctx, data)
    if ident_ids & {"ttf", "otf", "woff", "woff2"}:
        analyze_font(ctx, data)
    if "eml" in ident_ids:
        analyze_email(ctx, data, is_mbox=False)
    if "mbox" in ident_ids:
        analyze_email(ctx, data, is_mbox=True)
    if "rtf" in ident_ids:
        analyze_rtf(ctx, data)
    if "ole" in ident_ids:
        analyze_ole(ctx, data)

    is_plain_text = bool(ident_ids & {"text", "html", "xml", "json"})
    if is_plain_text or ident_ids & {"svg", "ooxml", "epub", "eml", "mbox", "rtf"}:
        # Run generic text stego checks for text-like carriers (skip for huge binaries).
        if ctx.size <= (32 << 20):
            text = _decode_text(data, max_bytes=16 << 20)
            if text is not None:
                ctx.scan_user_markers(text, origin="text:document")
                _scan_text_stego(ctx, text)
        else:
            ctx.skip_check("TXT-UNICODE", "text", "text larger than 32 MiB; text stego checks skipped")
