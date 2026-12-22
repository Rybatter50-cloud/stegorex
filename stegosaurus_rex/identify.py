"""Content-first format identification (magic bytes + structure).

Polyglot-aware: returns *all* candidate formats; never trusts the extension.
"""
from __future__ import annotations

import json
import os
import re
import struct
from typing import Optional

from .model import Identification
from .utils import is_probably_text

# Magic signatures usable both at offset 0 and for embedded-signature carving.
# (format_id, magic, description)
SIGNATURES = [
    ("png", b"\x89PNG\r\n\x1a\n", "PNG image"),
    ("jpeg", b"\xff\xd8\xff", "JPEG image"),
    ("gif", b"GIF87a", "GIF image (87a)"),
    ("gif", b"GIF89a", "GIF image (89a)"),
    ("zip", b"PK\x03\x04", "ZIP archive / ZIP-based document"),
    ("pdf", b"%PDF-", "PDF document"),
    ("gzip", b"\x1f\x8b\x08", "gzip stream"),
    ("bzip2", b"BZh", "bzip2 stream"),
    ("xz", b"\xfd7zXZ\x00", "xz stream"),
    ("zstd", b"\x28\xb5\x2f\xfd", "zstd stream"),
    ("7z", b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    ("rar", b"Rar!\x1a\x07", "RAR archive"),
    ("elf", b"\x7fELF", "ELF executable"),
    ("pcap-be", b"\xa1\xb2\xc3\xd4", "pcap capture (big-endian)"),
    ("pcap-le", b"\xd4\xc3\xb2\xa1", "pcap capture (little-endian)"),
    ("pcap-ns", b"\x4d\x3c\xb2\xa1", "pcap capture (ns, little-endian)"),
    ("pcap-ns-be", b"\xa1\xb2\x3c\x4d", "pcap capture (ns, big-endian)"),
    ("pcapng", b"\x0a\x0d\x0d\x0a", "pcapng capture"),
    ("regf", b"regf", "Windows registry hive (regf)"),
    ("gguf", b"GGUF", "GGUF model file"),
    ("npcap", b"NPCP\x01\x00", "Neuralese .npcap v1 capture"),
    ("flac", b"fLaC", "FLAC audio"),
    ("ogg", b"OggS", "Ogg container"),
    ("sqlite", b"SQLite format 3\x00", "SQLite database"),
    ("npy", b"\x93NUMPY", "NumPy array dump"),
    ("ttf", b"\x00\x01\x00\x00", "TrueType font"),
    ("otf", b"OTTO", "OpenType font"),
    ("woff", b"wOFF", "WOFF font"),
    ("woff2", b"wOF2", "WOFF2 font"),
    ("wasm", b"\x00asm", "WebAssembly module"),
    ("java-class", b"\xca\xfe\xba\xbe", "Java class / Mach-O fat binary"),
    ("psd", b"8BPS", "Photoshop PSD"),
    ("ico", b"\x00\x00\x01\x00", "Windows icon"),
    ("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE/CFB document (DOC/XLS/PPT/MSI)"),
    ("midi", b"MThd", "MIDI"),
    ("rtf", b"{\\rtf", "RTF document"),
    ("bmp", b"BM", "BMP image"),
    ("tiff-le", b"II*\x00", "TIFF image (little-endian)"),
    ("tiff-be", b"MM\x00*", "TIFF image (big-endian)"),
    ("mp3-id3", b"ID3", "MP3 with ID3 tag"),
    ("cab", b"MSCF", "Microsoft Cabinet"),
    ("lz4", b"\x04\x22\x4d\x18", "LZ4 frame"),
]

# Signatures worth scanning for at arbitrary offsets (triage carving).
CARVE_SIGNATURES = [
    ("png", b"\x89PNG\r\n\x1a\n"), ("jpeg", b"\xff\xd8\xff"), ("gif", b"GIF87a"),
    ("gif", b"GIF89a"), ("zip", b"PK\x03\x04"), ("pdf", b"%PDF-"),
    ("gzip", b"\x1f\x8b\x08"), ("bzip2", b"BZh"), ("xz", b"\xfd7zXZ\x00"),
    ("7z", b"7z\xbc\xaf\x27\x1c"), ("rar", b"Rar!\x1a\x07"), ("elf", b"\x7fELF"),
    ("pcap-le", b"\xd4\xc3\xb2\xa1"), ("pcapng", b"\x0a\x0d\x0d\x0a"),
    ("regf", b"regf"), ("gguf", b"GGUF"), ("npcap", b"NPCP\x01\x00"),
    ("flac", b"fLaC"), ("ogg", b"OggS"), ("sqlite", b"SQLite format 3\x00"),
    ("woff", b"wOFF"), ("woff2", b"wOF2"), ("rtf", b"{\\rtf"),
    ("safetensors", b"{\""),  # validated separately
]

EXTENSION_FAMILIES = {
    ".png": {"png"}, ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".jpe": {"jpeg"}, ".gif": {"gif"},
    ".bmp": {"bmp"}, ".tif": {"tiff"}, ".tiff": {"tiff"}, ".webp": {"webp"},
    ".mp4": {"mp4", "isobmff", "mov", "heic", "avif"}, ".m4v": {"mp4", "isobmff", "mov"},
    ".mov": {"mov", "isobmff"}, ".mkv": {"mkv"}, ".webm": {"mkv"}, ".avi": {"avi"},
    ".flv": {"flv"}, ".ts": {"mpegts"}, ".mpg": {"mpeg", "mpegts"}, ".mpeg": {"mpeg"},
    ".wav": {"wav"}, ".flac": {"flac"}, ".mp3": {"mp3"}, ".ogg": {"ogg"}, ".oga": {"ogg"},
    ".opus": {"ogg"}, ".aiff": {"aiff"}, ".aif": {"aiff"}, ".au": {"au"}, ".m4a": {"mp4", "isobmff"},
    ".pdf": {"pdf"}, ".docx": {"zip", "ooxml"}, ".xlsx": {"zip", "ooxml"},
    ".pptx": {"zip", "ooxml"}, ".epub": {"zip", "epub"}, ".zip": {"zip"}, ".gz": {"gzip"},
    ".tgz": {"gzip", "tar"}, ".bz2": {"bzip2"}, ".xz": {"xz"}, ".7z": {"7z"},
    ".rar": {"rar"}, ".tar": {"tar"}, ".html": {"html", "text"}, ".htm": {"html", "text"},
    ".xml": {"xml", "text"}, ".svg": {"svg", "xml", "text"}, ".json": {"json", "text"},
    ".txt": {"text"}, ".md": {"text"}, ".csv": {"text"}, ".log": {"text"},
    ".h264": {"h264-annexb", "h264-avcc"}, ".264": {"h264-annexb", "h264-avcc"},
    ".h265": {"hevc-annexb", "hevc-avcc"}, ".hevc": {"hevc-annexb", "hevc-avcc"},
    ".265": {"hevc-annexb", "hevc-avcc"},
    ".so": {"elf"}, ".elf": {"elf"}, ".exe": {"pe"}, ".dll": {"pe"}, ".wasm": {"wasm"},
    ".class": {"java-class"}, ".pcap": {"pcap", "pcap-le", "pcap-be", "pcap-ns", "pcap-ns-be"},
    ".pcapng": {"pcapng"},
    ".hiv": {"regf"}, ".safetensors": {"safetensors"}, ".gguf": {"gguf"},
    ".onnx": {"onnx"}, ".npcap": {"npcap"}, ".npy": {"npy"},
    ".pt": {"pickle"}, ".pth": {"pickle"}, ".pkl": {"pickle"},
    ".pickle": {"pickle"}, ".ckpt": {"pickle"}, ".bin": {"pickle", "unknown"},
    ".ttf": {"ttf"}, ".otf": {"otf"}, ".woff": {"woff"}, ".woff2": {"woff2"},
    ".eml": {"eml", "text"}, ".mbox": {"mbox", "email", "text"}, ".sqlite": {"sqlite"},
    ".db": {"sqlite"}, ".doc": {"ole"}, ".xls": {"ole"}, ".ppt": {"ole"},
}


def _is_hevc_nal_types(type_byte: int) -> bool:
    t = (type_byte >> 1) & 0x3F
    return 0 <= t <= 40


def _is_h264_nal_types(type_byte: int) -> bool:
    if type_byte & 0x80:  # forbidden_zero_bit must be 0
        return False
    t = type_byte & 0x1F
    return t in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 19, 20, 21)


def _annexb_nal_headers(data: bytes, limit: int = 64) -> list:
    """Return list of first header bytes of Annex-B NAL units (bounded)."""
    headers = []
    n = len(data)
    # find first start code
    pos = data.find(b"\x00\x00\x01")
    if pos < 0:
        return []
    i = pos
    while i < n and len(headers) < limit:
        if data[i:i + 3] == b"\x00\x00\x01":
            off = i + 3
        elif data[i:i + 4] == b"\x00\x00\x00\x01":
            off = i + 4
        else:
            nxt = data.find(b"\x00\x00\x01", i + 1)
            if nxt < 0:
                break
            i = nxt
            continue
        if off < n:
            headers.append(data[off])
        nxt = data.find(b"\x00\x00\x01", off)
        if nxt < 0:
            break
        i = nxt
    return headers


def _detect_avcc(data: bytes) -> Optional[tuple]:
    n = len(data)
    if n < 8:
        return None
    off = 0
    h264 = hevc = 0
    count = 0
    while off + 4 <= n and count < 64:
        length = struct.unpack_from(">I", data, off)[0]
        if length == 0 or length > n - off - 4:
            break
        hdr = data[off + 4]
        if (hdr & 0x80) == 0:
            if (hdr & 0x1F) in (1, 5, 6, 7, 8, 9):
                h264 += 1
            if _is_hevc_nal_types(hdr):
                hevc += 1
        off += 4 + length
        count += 1
        if count == 1 and off > n:
            break
    if count == 0:
        return None
    if h264 >= max(1, count // 2) and h264 >= hevc and h264 >= 1:
        return ("h264-avcc", h264, count, off)
    if hevc >= max(1, count // 2) and hevc > h264 and hevc >= 1:
        return ("hevc-avcc", hevc, count, off)
    return None


def _detect_safetensors(data: bytes) -> Optional[dict]:
    if len(data) < 10:
        return None
    hlen = struct.unpack_from("<Q", data, 0)[0]
    # Header sizes are small in practice; bounding this keeps embedded-signature
    # carving cheap when random tensor bytes happen to contain '{"'.
    if hlen < 2 or hlen > min(len(data) - 8, 8 << 20):
        return None
    head = data[8:8 + hlen]
    if not head.lstrip().startswith(b"{"):
        return None
    if head.count(b"\x00") > max(4, len(head) // 100):
        return None
    try:
        doc = json.loads(head.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict) or not doc:
        return None
    n_tensors = 0
    for k, v in doc.items():
        if k == "__metadata__":
            continue
        if isinstance(v, dict) and "dtype" in v and "shape" in v and "data_offsets" in v:
            n_tensors += 1
    if n_tensors == 0:
        return None
    return {"header_len": hlen, "tensors": n_tensors, "metadata": "__metadata__" in doc}


def _looks_like_pickle(data: bytes) -> bool:
    """True when `data` starts with a plausible pickle PROTO opcode and a
    short static disassembly succeeds.  Never unpickles (P-AI-5): we only
    read opcodes with pickletools.genops."""
    if len(data) < 2 or data[0] != 0x80 or not (1 <= data[1] <= 5):
        return False
    import pickletools
    try:
        count = 0
        for _op, _arg, _pos in pickletools.genops(data[: min(len(data), 1 << 20)]):
            count += 1
            if count >= 8:
                return True
        return count >= 1
    except Exception:
        return False


def _detect_isobmff(data: bytes) -> Optional[dict]:
    if len(data) < 12 or data[4:8] != b"ftyp":
        return None
    size = struct.unpack_from(">I", data, 0)[0]
    if size < 12 or size > len(data):
        # allow slightly truncated ftyp to still identify
        pass
    major = data[8:12].decode("latin-1", "replace")
    compat = []
    end = min(size if 12 <= size <= len(data) else len(data), 256)
    for off in range(16, end - 3, 4):
        b = data[off:off + 4]
        if all(32 <= c < 127 for c in b):
            compat.append(b.decode("latin-1"))
    brands = {major} | set(compat)
    fid = "mp4"
    if brands & {"qt  "}:
        fid = "mov"
    if brands & {"heic", "heix", "mif1", "msf1"}:
        fid = "heic"
    if brands & {"avif", "avis"}:
        fid = "avif"
    return {"format": fid, "brand": major, "brands": sorted(brands)[:32]}


def _detect_mp3(data: bytes) -> bool:
    if data[:3] == b"ID3":
        return True
    if len(data) < 4 or data[0] != 0xFF or (data[1] & 0xE0) != 0xE0:
        return False
    ver = (data[1] >> 3) & 0x03
    layer = (data[1] >> 1) & 0x03
    br = (data[2] >> 4) & 0x0F
    sr = (data[2] >> 2) & 0x03
    return ver != 1 and layer != 0 and br not in (0, 15) and sr != 3


def identify(data: bytes, filename: Optional[str] = None) -> list:
    """Return candidate identifications (polyglot-aware, may be multiple)."""
    out: list = []
    n = len(data)
    if n == 0:
        return [Identification("empty", "Zero-byte file", "HIGH", [0])]

    def add(fid, desc, conf="HIGH", offsets=None, mime=None, details=None):
        out.append(Identification(fid, desc, conf, offsets or [0], mime, details or {}))

    # --- signature scan at offset 0 -------------------------------------
    for fid, magic, desc in SIGNATURES:
        if data.startswith(magic):
            # a few signatures need extra sanity checks
            if fid == "bmp":
                if n < 14:
                    continue
                declared = struct.unpack_from("<I", data, 2)[0]
                if declared != 0 and not (14 <= declared <= n + 1024):
                    continue
            if fid == "ico" and n >= 6 and data[4] != 0:
                continue
            add(fid, desc, "HIGH" if fid not in ("java-class",) else "MEDIUM")

    # --- MP4 / ISOBMFF ---------------------------------------------------
    iso = _detect_isobmff(data)
    if iso:
        mime = "video/mp4"
        if iso["format"] == "heic":
            mime = "image/heif"
        elif iso["format"] == "avif":
            mime = "image/avif"
        add(iso["format"], f"ISOBMFF container (ftyp brand '{iso['brand']}')", {
            "mp4": "HIGH", "mov": "HIGH", "heic": "HIGH", "avif": "HIGH"}.get(iso["format"], "HIGH"),
            mime=mime, details={"brand": iso["brand"], "brands": iso["brands"]})

    if data[:4] == b"RIFF" and n >= 12:
        sub = data[8:12]
        if sub == b"WAVE":
            add("wav", "RIFF/WAVE audio", mime="audio/wav")
        elif sub == b"AVI ":
            add("avi", "RIFF/AVI video container", mime="video/x-msvideo")
        elif sub == b"WEBP":
            add("webp", "RIFF/WebP image", mime="image/webp")
        else:
            add("riff", f"RIFF container ({sub!r})", "MEDIUM")
    if data[:4] == b"FORM" and n >= 12 and data[8:12] in (b"AIFF", b"AIFC"):
        add("aiff", "AIFF/AIFC audio", mime="audio/aiff")
    if data[:4] == b".snd":
        add("au", "Sun AU audio", mime="audio/basic")
    if data[:4] == b"\x1aE\xdf\xa3":
        add("mkv", "EBML/Matroska or WebM", mime="video/x-matroska")
    if data[:3] == b"FLV":
        add("flv", "FLV video container", mime="video/x-flv")
    if data[:4] == b"MThd":
        add("midi", "Standard MIDI file", mime="audio/midi")
    if n >= 188 * 3 and data[0] == 0x47 and data[188] == 0x47 and data[376] == 0x47:
        add("mpegts", "MPEG transport stream", "HIGH", mime="video/mp2t")
    if data[:4] == b"\x1f\x9d" or (len(data) > 2 and data[0] == 0x1F and data[1] == 0x9D):
        add("compress", "Unix compress (.Z)", "MEDIUM")

    # --- MP3 frame-sync --------------------------------------------------
    if _detect_mp3(data):
        add("mp3", "MPEG audio (ID3/frame sync)", "HIGH", mime="audio/mpeg")

    # --- tar -------------------------------------------------------------
    if n > 512 and data[257:262] == b"ustar":
        add("tar", "POSIX tar archive", "HIGH")

    # --- PE / Mach-O -----------------------------------------------------
    if data[:2] == b"MZ" and n >= 0x40:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if 0 < e_lfanew < n - 4 and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
            add("pe", "Windows PE executable", "HIGH")
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                    b"\xcf\xfa\xed\xfe"):
        add("macho", "Mach-O executable", "HIGH")
    if data[:4] == b"\xca\xfe\xba\xbe" and n >= 8:
        # Java class vs Mach-O fat: Java has minor/major version with major >= 45 at bytes 6-7
        major = struct.unpack_from(">H", data, 6)[0]
        if 45 <= major <= 100:
            add("java-class", "Java class file", "HIGH")
        else:
            add("macho", "Mach-O universal binary", "MEDIUM")

    # --- raw H.264 / HEVC (Annex B and AVCC) ----------------------------
    hdr = _annexb_nal_headers(data[: min(n, 4 << 20)], 64)
    # A valid Annex-B elementary stream always contains at least three NAL
    # units (parameter sets SPS/PPS, plus VPS for HEVC, plus at least one
    # coded picture). Isolated one- or two-start-code "hits" inside
    # compressed or PCM payloads (PNG IDAT, WAV data) are statistical noise:
    # the permissive HEVC type check below passes ~64% of arbitrary bytes,
    # so a stray 00 00 01 followed by one byte can fake a stream (observed
    # on Pictograph PNGs and WAV fixtures). Require a real NAL sequence.
    if len(hdr) >= 3:
        h264 = sum(1 for b in hdr if _is_h264_nal_types(b))
        hevc = sum(1 for b in hdr if _is_hevc_nal_types(b))
        all_hevc = all(_is_hevc_nal_types(b) for b in hdr)
        ratio_h264 = h264 / len(hdr)
        ratio_hevc = hevc / len(hdr)
        # HEVC's 2-byte header: first byte type in 0..40; almost any low byte matches,
        # so require an HEVC-specific VPS/SPS/PPS/SEI type (32-40) for a strong call.
        hevc_specific = any(((b >> 1) & 0x3F) in (32, 33, 34, 39, 40) for b in hdr)
        h264_specific = any((b & 0x1F) in (5, 6, 7, 8) for b in hdr)
        if ratio_h264 >= 0.7 and h264_specific and h264 >= hevc:
            add("h264-annexb", f"H.264 Annex-B elementary stream ({len(hdr)} NAL units sampled)",
                "HIGH" if len(hdr) >= 2 else "MEDIUM",
                details={"nal_sample_count": len(hdr)})
        if all_hevc and hevc_specific and ratio_h264 < 0.95:
            add("hevc-annexb", f"HEVC Annex-B elementary stream ({len(hdr)} NAL units sampled)",
                "HIGH" if len(hdr) >= 2 else "MEDIUM",
                details={"nal_sample_count": len(hdr)})
        elif all_hevc and hevc_specific and not h264_specific:
            add("hevc-annexb", "HEVC Annex-B elementary stream (heuristic)",
                "MEDIUM", details={"nal_sample_count": len(hdr)})
    has_annexb = any(o.format_id in ("h264-annexb", "hevc-annexb") for o in out)
    if not has_annexb:
        avcc = _detect_avcc(data[: min(n, 4 << 20)])
        if avcc:
            fid, ok_count, total, consumed = avcc
            # Require the length-prefixed framing to consume essentially the whole
            # file (or most of it with several valid NALs) so MP4/ZIP bytes are not
            # misread as a raw AVCC stream.
            if consumed >= int(0.98 * n) or (total >= 3 and consumed >= int(0.5 * n)):
                add(fid, f"Length-prefixed {fid.split('-')[0].upper()} NAL stream ({ok_count}/{total} NAL units valid)",
                    "MEDIUM", details={"nal_count": total, "consumed": consumed})

    # --- safetensors -----------------------------------------------------
    st = _detect_safetensors(data[: min(n, 1 << 20)])
    if st:
        add("safetensors", f"safetensors model artifact ({st['tensors']} tensors)", "HIGH",
            details=st)

    # --- GPUs/AI model containers ---------------------------------------
    if data[:4] == b"GGUF":
        add("gguf", "GGUF model artifact", "HIGH")

    # --- legacy pickle streams (.pt/.bin/.pth) --------------------------
    if _looks_like_pickle(data[: min(n, 4 << 20)]):
        add("pickle", "Legacy pickle stream (static disassembly; never executed)", "HIGH")

    # --- text / markup / documents --------------------------------------
    head = data[:65536]
    stripped = head.lstrip()
    low = stripped[:512].lower()
    if low.startswith(b"<!doctype html") or low.startswith(b"<html") or b"<html" in low[:256]:
        add("html", "HTML document", "MEDIUM", mime="text/html")
    if low.startswith(b"<?xml") or (stripped.startswith(b"<") and b"<svg" in low[:512]):
        add("xml", "XML document", "MEDIUM", mime="application/xml")
    if b"<svg" in low[:2048]:
        add("svg", "SVG image (XML)", "HIGH", mime="image/svg+xml")
    if stripped[:1] in (b"{", b"[") and n < (32 << 20):
        try:
            json.loads(head.decode("utf-8", "strict"))
            add("json", "JSON document", "HIGH", mime="application/json")
        except Exception:
            pass
    # EML / MBOX heuristic
    if n > 32:
        head_txt = head[:4096].decode("latin-1", "replace")
        first_lines = head_txt.split("\n", 30)[:30]
        hdr_fields = ("from:", "to:", "subject:", "date:", "received:", "mime-version:",
                      "message-id:", "content-type:", "return-path:", "delivered-to:")
        hdr_hits = sum(1 for ln in first_lines if ln.lower().startswith(hdr_fields))
        if hdr_hits >= 2 and ("\n\n" in head_txt[:4096] or "\r\n\r\n" in head_txt[:4096]):
            add("eml", "Email message (EML/RFC 5322 headers)", "MEDIUM", mime="message/rfc822")
    if data.startswith(b"From ") and b"\nFrom " in data[: 1 << 20]:
        add("mbox", "Unix mbox mailbox", "MEDIUM")

    # --- ZIP-based document subtypes ------------------------------------
    if any(o.format_id == "zip" for o in out):
        probe = data[: min(n, 1 << 20)]
        if b"mimetype" in probe and b"application/epub+zip" in probe:
            add("epub", "EPUB (ZIP with application/epub+zip mimetype)", "HIGH")
        if b"[Content_Types].xml" in probe or b"[Content_Types].xml" in data[: (1 << 20)]:
            if b"word/" in probe:
                add("ooxml", "Office Open XML (Word document)", "MEDIUM")
            elif b"xl/" in probe:
                add("ooxml", "Office Open XML (Excel workbook)", "MEDIUM")
            elif b"ppt/" in probe:
                add("ooxml", "Office Open XML (PowerPoint presentation)", "MEDIUM")
            else:
                add("ooxml", "Office Open XML package", "MEDIUM")

    # --- raw NTFS volume -------------------------------------------------
    if n >= 512 and data[3:11] == b"NTFS    ":
        add("ntfs", "Raw NTFS volume image", "HIGH")

    # --- ONNX (protobuf heuristic, only when extension says .onnx) ------
    if filename and filename.lower().endswith(".onnx") and n >= 8:
        add("onnx", "ONNX model (protobuf; extension-assisted)", "MEDIUM")

    # --- generic text ----------------------------------------------------
    if is_probably_text(head):
        add("text", "Plain text (UTF-8/UTF-16/latin-1)", "MEDIUM", mime="text/plain")

    # --- fallback --------------------------------------------------------
    if not out:
        add("unknown", f"Unrecognised binary content (entropy {_quick_entropy(data):.2f} bits/byte)",
            "MEDIUM")

    # Deduplicate by format_id while keeping the strongest confidence / merging offsets.
    merged = {}
    for ident in out:
        key = ident.format_id
        if key not in merged or _conf_rank(ident.confidence) > _conf_rank(merged[key].confidence):
            merged[key] = ident
    result = list(merged.values())
    result.sort(key=lambda i: (-_conf_rank(i.confidence), i.format_id))
    return result


def _conf_rank(c: str) -> int:
    return {"LOW": 0, "MEDIUM": 1, "HIGH": 2}.get(c, 0)


def _quick_entropy(data: bytes) -> float:
    from .utils import shannon_entropy
    return shannon_entropy(data[: 1 << 20])


def validate_carve(data: bytes, offset: int, fid: str) -> bool:
    """Cheap structural validation so random binary data is not carved as files."""
    n = len(data)
    try:
        if fid == "png":
            return data[offset:offset + 8] == b"\x89PNG\r\n\x1a\n"
        if fid == "jpeg":
            if data[offset:offset + 3] != b"\xff\xd8\xff":
                return False
            # require a following marker segment and an EOI reasonably nearby
            m = data[offset + 3]
            if m not in (0xE0, 0xE1, 0xE2, 0xDB, 0xC0, 0xC1, 0xC2, 0xC4, 0xDA, 0xFE, 0xDD, 0xEE):
                return False
            eoi = data.find(b"\xff\xd9", offset + 4, min(n, offset + (8 << 20)))
            return eoi > offset + 8
        if fid == "zip":
            if data[offset:offset + 4] != b"PK\x03\x04":
                return False
            # local header sanity + EOCD somewhere after
            if offset + 30 > n:
                return False
            method = struct.unpack_from("<H", data, offset + 8)[0]
            if method not in (0, 1, 6, 8, 9, 12, 14, 93, 95, 98):
                return False
            return data.find(b"PK\x05\x06", offset + 4) > 0
        if fid == "pdf":
            return data[offset:offset + 5] == b"%PDF-" and data.find(b"%%EOF", offset) > offset
        if fid == "gif":
            return data[offset:offset + 6] in (b"GIF87a", b"GIF89a")
        if fid == "gzip":
            return data[offset:offset + 3] == b"\x1f\x8b\x08"
        if fid == "bzip2":
            return data[offset:offset + 4][:3] == b"BZh" and 0x31 <= data[offset + 3] <= 0x39
        if fid == "elf":
            return data[offset:offset + 4] == b"\x7fELF" and offset + 64 <= n
        if fid == "sqlite":
            return data[offset:offset + 16] == b"SQLite format 3\x00"
        if fid == "regf":
            return data[offset:offset + 4] == b"regf" and offset + 4096 <= n
        if fid == "safetensors":
            return _detect_safetensors(data[offset:offset + (1 << 20)]) is not None
        if fid == "ogg":
            return data[offset:offset + 4] == b"OggS" and data.find(b"OggS", offset + 4) > offset
        if fid == "flac":
            return data[offset:offset + 4] == b"fLaC" and data.find(b"\xff\xf8", offset + 4) > offset
        if fid == "rar":
            return data[offset:offset + 7] in (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")
        if fid == "7z":
            return data[offset:offset + 6] == b"7z\xbc\xaf\x27\x1c" and offset + 32 <= n
        if fid == "woff":
            return data[offset:offset + 4] == b"wOFF" and offset + 44 <= n
        if fid == "woff2":
            return data[offset:offset + 4] == b"wOF2" and offset + 48 <= n
        if fid == "rtf":
            return data[offset:offset + 5] == b"{\\rtf" and data.find(b"}", offset) > offset
        if fid in ("pcap-le", "pcapng"):
            return True
        return False
    except Exception:
        return False


def carve_signatures(data: bytes, max_hits: int = 32, min_offset: int = 0,
                     skip_offsets: Optional[set] = None) -> list:
    """Find embedded format signatures; returns [{offset, format_id}] bounded."""
    hits = []
    seen = set()
    skip = skip_offsets or set()
    for fid, magic in CARVE_SIGNATURES:
        if fid == "safetensors":
            # only validated when a JSON header actually parses
            pass
        start = max(min_offset, 0)
        while len(hits) < max_hits:
            idx = data.find(magic, start)
            if idx < 0:
                break
            if idx not in skip and idx not in seen:
                if fid == "safetensors":
                    if not validate_carve(data, idx, fid):
                        start = idx + 1
                        continue
                elif not validate_carve(data, idx, fid):
                    start = idx + 1
                    continue
                hits.append({"offset": idx, "format_id": fid})
                seen.add(idx)
            start = idx + max(1, len(magic))
    hits.sort(key=lambda h: h["offset"])
    return hits[:max_hits]


def check_extension_claim(filename: str, identifications: list) -> Optional[dict]:
    """Compare claimed extension with content IDs; returns mismatch details or None."""
    ext = os.path.splitext(filename)[1].lower()
    if ext not in EXTENSION_FAMILIES:
        return None
    expected = EXTENSION_FAMILIES[ext]
    got = {i.format_id if hasattr(i, "format_id") else i.get("format_id") for i in identifications}
    if got & expected:
        return None
    if not got:
        got = {"unknown"}
    return {
        "claimed_extension": ext,
        "expected_families": sorted(expected),
        "identified": sorted(got),
    }
