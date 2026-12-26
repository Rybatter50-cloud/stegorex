"""Test fixture builders for Stegosaurus Rex (pure Python, no external assets needed)."""
from __future__ import annotations

import base64
import io
import json
import struct
import wave
import zipfile
import zlib

import numpy as np


# ---------------------------------------------------------------------------
# Bit / NAL / SEI helpers
# ---------------------------------------------------------------------------

class BitWriter:
    def __init__(self):
        self.bits = []

    def put_bit(self, b):
        self.bits.append(1 if b else 0)

    def put_bits(self, v, n):
        for i in range(n - 1, -1, -1):
            self.bits.append((v >> i) & 1)

    def ue(self, v):
        code = v + 1
        n = code.bit_length()
        self.bits.extend([0] * (n - 1))
        self.put_bits(code, n)

    def rbsp_trailing(self):
        self.put_bit(1)
        while len(self.bits) % 8:
            self.put_bit(0)

    def bytes(self):
        out = bytearray()
        for i in range(0, len(self.bits), 8):
            b = 0
            for bit in self.bits[i:i + 8]:
                b = (b << 1) | bit
            out.append(b)
        return bytes(out)


def escape_rbsp(rbsp: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in rbsp:
        if zeros >= 2 and b <= 0x03:
            out.append(0x03)
            zeros = 0
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def sei_message(ptype: int, payload: bytes) -> bytes:
    out = bytearray()
    t = ptype
    while t >= 255:
        out.append(0xFF)
        t -= 255
    out.append(t)
    s = len(payload)
    while s >= 255:
        out.append(0xFF)
        s -= 255
    out.append(s)
    out += payload
    return bytes(out)


def sei_nal(messages: list, header_byte: int = 0x06, trailer_empty_128: bool = False) -> bytes:
    rbsp = b"".join(sei_message(t, p) for t, p in messages)
    if trailer_empty_128:
        rbsp += sei_message(128, b"")
    rbsp += b"\x80"
    return b"\x00\x00\x00\x01" + bytes([header_byte]) + escape_rbsp(rbsp)


def sps_nal(width_mbs_minus1: int = 9, height_map_minus1: int = 4) -> bytes:
    bw = BitWriter()
    bw.put_bits(66, 8)   # profile_idc baseline
    bw.put_bits(0, 8)    # constraint flags
    bw.put_bits(30, 8)   # level_idc
    bw.ue(0)             # sps id
    bw.ue(0)             # log2_max_frame_num_minus4
    bw.ue(0)             # pic_order_cnt_type
    bw.ue(0)             # log2_max_pic_order_cnt_lsb_minus4
    bw.ue(1)             # max_num_ref_frames
    bw.put_bit(0)        # gaps_in_frame_num_value_allowed_flag
    bw.ue(width_mbs_minus1)
    bw.ue(height_map_minus1)
    bw.put_bit(1)        # frame_mbs_only_flag
    bw.put_bit(0)        # direct_8x8_inference_flag
    bw.rbsp_trailing()
    return b"\x00\x00\x00\x01\x67" + escape_rbsp(bw.bytes())


PPS_NAL = b"\x00\x00\x00\x01\x68\xee\x3c\x80"
IDR_SLICE = b"\x00\x00\x00\x01\x65\x88\x84\x00"
NONIDR_SLICE = b"\x00\x00\x00\x01\x41\x9a\x24\x00"


def h264_stream(sei_before_pictures: list, n_idr: int = 4, n_nonidr: int = 2) -> bytes:
    """Build a synthetic Annex-B H.264 stream.

    sei_before_pictures: list of (picture_index, sei_bytes) pairs — inserted
    before that picture.  Picture 0 = IDR, picture 1 = non-IDR, 2 = IDR, ...
    """
    by_pic = {}
    for idx, s in sei_before_pictures:
        by_pic.setdefault(idx, []).append(s)
    out = [sps_nal(), PPS_NAL]
    pic = 0
    idrs_left = n_idr
    nonidr_left = n_nonidr
    seq = []
    while idrs_left or nonidr_left:
        if idrs_left:
            seq.append("idr")
            idrs_left -= 1
        if nonidr_left:
            seq.append("nonidr")
            nonidr_left -= 1
    for kind in seq:
        for s in by_pic.get(pic, []):
            out.append(s)
        out.append(IDR_SLICE if kind == "idr" else NONIDR_SLICE)
        pic += 1
    return b"".join(out)


def youtube_uuid(tail_hex: str = "bdab") -> bytes:
    return bytes.fromhex("a4dcf53f130a291c9bd61ac002e6" + tail_hex)


X264_UUID = bytes.fromhex("dc45e9bde6d948b7962cd820d923eeef")
UNKNOWN_UUID = bytes.fromhex("0102030405062107900a0b0c0d0e0f01")


# ---------------------------------------------------------------------------
# Image builders
# ---------------------------------------------------------------------------

def build_png(rgb: np.ndarray, declared_height: int | None = None) -> bytes:
    """Encode an RGB uint8 array as a minimal PNG (filter 0)."""
    h, w, _ch = rgb.shape
    raw = b"".join(b"\x00" + rgb[y].tobytes() for y in range(h))
    idat = zlib.compress(raw)

    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + ctype + data +
                struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", w, declared_height if declared_height is not None else h,
                       8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def cover_rgb(w: int = 128, h: int = 128, seed: int = 0) -> np.ndarray:
    """Calibration-friendly cover image: flat colour regions + fine texture.

    (Smooth sinusoid covers have almost uniform histograms, on which chi-square
    attacks have little power; posterised regions give the statistical detectors
    the pair-of-values contrast real photographs have.)
    """
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w]
    r = np.full((h, w), 30.0)
    g = np.full((h, w), 90.0)
    b = np.full((h, w), 140.0)
    for _ in range(10):
        cy, cx = rng.uniform(0, h), rng.uniform(0, w)
        rad = rng.uniform(8, max(9, min(h, w) / 3))
        mask = ((yy - cy) ** 2 + (xx - cx) ** 2) < rad * rad
        col = rng.integers(0, 12, 3) * 20 + rng.integers(0, 8, 3)
        r[mask], g[mask], b[mask] = col[0], col[1], col[2]
    tex = ((np.sin(xx / 2.3 + seed) * 30 + np.sin(yy / 1.7) * 30) * ((xx % 17) < 8))
    r = np.clip(r + tex, 0, 255)
    g = np.clip(g + tex * 0.5, 0, 255)
    b = np.clip(b - tex * 0.3, 0, 255)
    return np.stack([r, g, b], axis=2).astype(np.uint8)


def embed_lsb_text(rgb: np.ndarray, text: bytes, bits_per_sample: int = 1) -> np.ndarray:
    out = rgb.copy()
    flat = out.reshape(-1)
    bits = np.unpackbits(np.frombuffer(text, dtype=np.uint8))
    if bits_per_sample == 1:
        flat[: bits.size] = (flat[: bits.size] & 0xFE) | bits
    else:
        # embed only bit 0 of every 8 samples (one bit per 8 pixels)
        pass
    return out


def embed_lsb_bits(rgb: np.ndarray, bit_plane: int = 0) -> np.ndarray:
    """Full-capacity random LSB embedding (for statistical detectors)."""
    out = rgb.copy()
    flat = out.reshape(-1)
    bits = np.random.default_rng(5).integers(0, 2, flat.size, dtype=np.uint8)
    # NumPy 2 rejects a Python-negative mask against uint8; keep the mask
    # and shift in uint8 so this works identically on NumPy 1.x and 2.x.
    mask = np.uint8(0xFF ^ (1 << bit_plane))
    shift = np.uint8(bit_plane)
    flat[:] = (flat & mask) | (bits << shift)
    return out


def build_bmp(rgb: np.ndarray) -> bytes:
    h, w, _ = rgb.shape
    row = (w * 3 + 3) & ~3
    bgr = rgb[:, :, ::-1]
    data = bytearray()
    for y in range(h - 1, -1, -1):
        data += bgr[y].tobytes() + b"\x00" * (row - w * 3)
    dib = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(data), 2835, 2835, 0, 0)
    return b"BM" + struct.pack("<IHHI", 14 + len(dib) + len(data), 0, 0, 14 + len(dib)) + dib + bytes(data)


# ---------------------------------------------------------------------------
# Archive / AI / hive builders
# ---------------------------------------------------------------------------

def build_zip(entries: dict, comment: bytes = b"", filename_prefix: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
        if comment:
            z.comment = comment
    return buf.getvalue()


def build_zip_with_hidden(entries: dict, hidden_name: str, hidden_body: bytes) -> bytes:
    data = build_zip(entries)
    eocd = data.rfind(b"PK\x05\x06")
    nm = hidden_name.encode()
    local = (struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, 0, len(hidden_body),
                         len(hidden_body), len(nm), 0) + nm + hidden_body)
    return data[:eocd] + local + data[eocd:]


def build_safetensors(tensors: dict, metadata: dict | None = None, trailing: bytes = b"") -> bytes:
    header = {}
    offset = 0
    blobs = []
    for name, arr in tensors.items():
        a = np.ascontiguousarray(arr)
        raw = a.tobytes()
        dt = {np.dtype("float32"): "F32", np.dtype("float16"): "F16",
              np.dtype("float64"): "F64", np.dtype("int8"): "I8",
              np.dtype("int32"): "I32", np.dtype("int64"): "I64"}.get(a.dtype)
        if dt is None:
            raise ValueError(f"unsupported dtype {a.dtype}")
        header[name] = {"dtype": dt, "shape": list(a.shape),
                        "data_offsets": [offset, offset + len(raw)]}
        offset += len(raw)
        blobs.append(raw)
    if metadata:
        header["__metadata__"] = metadata
    hb = json.dumps(header).encode()
    return struct.pack("<Q", len(hb)) + hb + b"".join(blobs) + trailing


def build_npcap(packets: np.ndarray, cutoff_r: int, sender=101, receiver=202,
                layer=28, flags=0, lamport=20261213) -> bytes:
    p = np.ascontiguousarray(packets, dtype="<f4")
    n_pkt, dim = p.shape
    header = struct.pack("<6sHHHHIHHQ", b"NPCP\x01\x00", sender, receiver, layer,
                         dim, n_pkt, cutoff_r, flags, lamport)
    body = header + p.tobytes()
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack("<I", crc)


def _align8(n: int) -> int:
    return (n + 7) & ~7


def build_regf(sk_specs: list, bins_size: int = 0x2000, empty: bool = False,
               checksum_ok: bool = True, seq_mismatch: bool = False) -> bytes:
    """Build a minimal regf hive.

    sk_specs: list of dicts {"payload": bytes, "payload_size": int?}
    Each becomes an sk cell with SD > SACL > SYSTEM_RESOURCE_ATTRIBUTE_ACE (0x12).
    """
    cells = []
    for spec in sk_specs:
        payload = spec.get("payload", b"")
        ace_body = b"\x00\x00\x00\x00\x00\x05" + struct.pack("<I", 21) + payload
        ace_size = 4 + len(ace_body)
        acle = struct.pack("<BBHHH", 1, 0, 8 + ace_size, 1, 0) + struct.pack("<BBH", 0x12, 0, ace_size) + ace_body
        sd = struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 20, 0) + acle
        if spec.get("same_sd_trailer") is not None:
            sd = sd[:-1] + bytes([spec["same_sd_trailer"]])
        sk_body = struct.pack("<HHIII", 0x6B73, 0, 0, 0, 1) + struct.pack("<I", len(sd)) + sd
        # pad cell to 8 bytes
        cell_size = _align8(4 + len(sk_body))
        sk_body = sk_body + b"\x00" * (cell_size - 4 - len(sk_body))
        cells.append(struct.pack("<i", -cell_size) + sk_body)
    hbin = bytearray(bins_size)
    hbin[0:4] = b"hbin"
    struct.pack_into("<I", hbin, 4, 0)
    struct.pack_into("<I", hbin, 8, bins_size)
    pos = 32
    for cell in cells:
        if pos + len(cell) > bins_size:
            raise ValueError("cells do not fit in hive bin; increase bins_size")
        hbin[pos:pos + len(cell)] = cell
        pos += len(cell)
    base = bytearray(0x1000)
    base[0:4] = b"regf"
    struct.pack_into("<II", base, 4, 1, 2 if seq_mismatch else 1)
    struct.pack_into("<Q", base, 0x0C, 133000000000000000)
    struct.pack_into("<IIII", base, 0x14, 1, 3, 0, 1)
    struct.pack_into("<I", base, 0x24, 0x20)
    struct.pack_into("<I", base, 0x28, bins_size)
    ck = 0
    for i in range(0, 0x1FC, 4):
        ck ^= struct.unpack_from("<I", base, i)[0]
    struct.pack_into("<I", base, 0x1FC, ck if checksum_ok else ck ^ 0xDEADBEEF)
    return bytes(base) + bytes(hbin)


def build_pcap(packets: list, linktype: int = 1) -> bytes:
    """packets: list of (ts_sec, ts_usec, bytes)."""
    head = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    out = bytearray(head)
    for ts, us, data in packets:
        out += struct.pack("<IIII", ts, us, len(data), len(data)) + data
    return bytes(out)


def ethernet_ipv4_packet(payload: bytes, proto: int, sport: int, dport: int,
                         ip_id: int = 0x1234, ttl: int = 64,
                         src=(10, 0, 0, 1), dst=(10, 0, 0, 2)) -> bytes:
    eth = b"\x00" * 12 + b"\x08\x00"
    total = 20 + (20 if proto == 6 else 8) + len(payload)
    ip = bytes([0x45, 0, total >> 8, total & 0xFF]) + struct.pack(">HHBBH", ip_id, 0, ttl, proto, 0) + bytes(src) + bytes(dst)
    if proto == 6:
        l4 = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 8192, 0, 0)
    else:
        l4 = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    return eth + ip + l4 + payload


def build_eml_with_attachment(attachment: bytes, filename: str = "secret.zip") -> bytes:
    att = base64.b64encode(attachment).decode()
    eml = ("From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\r\n"
           "--BOUND\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
           "--BOUND\r\nContent-Type: application/octet-stream\r\n"
           f"Content-Disposition: attachment; filename=\"{filename}\"\r\n"
           "Content-Transfer-Encoding: base64\r\n\r\n" + att + "\r\n--BOUND--\r\n")
    return eml.encode()


def build_wav(samples_int16: np.ndarray, sr: int = 44100, channels: int = 1) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(2)
        w.setframerate(sr)
        w.writeframes(np.asarray(samples_int16, dtype="<i2").tobytes())
    return buf.getvalue()
