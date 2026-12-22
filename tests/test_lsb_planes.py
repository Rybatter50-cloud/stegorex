"""IMG-PNG-LSB-PLANE / AUD-LSB-PLANE tests (GAP-001/GAP-002 countermeasures).

Synthetic PNG and WAV carriers exercise the pixel/sample LSB plane carves
end-to-end through the analyzer: a sha256-verified STGS container written
into the LSB slots of the red-team channel definitions (families
png-lsb-01 / wav-lsb-01) must be detected with a payload sha256 match,
and clean carriers of the same geometry must stay silent on the new
checks.  The red held-out fixtures are used only for final acceptance
(held-out rule, plan Appendix B.4 step 6); these synthetic fixtures carry
the tuning burden.
"""
import hashlib
import struct
import zlib

import numpy as np

from conftest import analyze, coverage_for, findings_for
from stegosaurus_rex.formats import bitplane as bp

STGS_MAGIC = b"STGS\x01\x00\x00\x00"


def _container(payload: bytes) -> bytes:
    return (STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


# ---------------------------------------------------------------------------
# builders (mirror the red toolchain wire formats)
# ---------------------------------------------------------------------------

def _png_chunk(typ: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + typ + data
            + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF))


def _build_png(w: int, h: int, raw: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)  # 8-bit RGBA
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(raw, 9))
            + _png_chunk(b"IEND", b""))


def _embed_png_lsb(raw: bytearray, stream: bytes, width: int,
                   channels: int = 4) -> bytearray:
    """Write `stream` (MSB-first bit order) into the low bit of every pixel
    byte of the raw IDAT scanline stream, filter bytes skipped — the exact
    channel definition of red family png-lsb-01."""
    raw = bytearray(raw)
    bits = np.unpackbits(np.frombuffer(stream, dtype=np.uint8))
    stride = 1 + width * channels
    pos = []
    for off in range(0, len(raw), stride):
        pos.extend(range(off + 1, off + stride))
    for off, bit in zip(pos, bits):
        raw[off] = (raw[off] & np.uint8(0xFE)) | np.uint8(bit)
    return raw


def _build_wav(pcm: bytes) -> bytes:
    fmt = struct.pack("<HHIIHH", 1, 1, 16000, 32000, 2, 16)  # PCM mono 16-bit
    body = b"fmt " + struct.pack("<I", len(fmt)) + fmt
    body += b"data" + struct.pack("<I", len(pcm)) + pcm
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WAVE" + body


def _embed_wav_lsb(pcm: bytearray, stream: bytes) -> bytearray:
    """Write `stream` (MSB-first) into bit 0 of each sample's low byte,
    file order — the exact channel definition of red family wav-lsb-01."""
    pcm = bytearray(pcm)
    bits = np.unpackbits(np.frombuffer(stream, dtype=np.uint8))
    for i, bit in enumerate(bits):
        pcm[i * 2] = (pcm[i * 2] & np.uint8(0xFE)) | np.uint8(bit)
    return pcm


# ---------------------------------------------------------------------------
# unit: carve helpers invert the embedders
# ---------------------------------------------------------------------------

def test_png_carve_roundtrip():
    stream = bytes(range(64))
    rng = np.random.default_rng(1)
    raw = _embed_png_lsb(rng.integers(0, 256, 40 * 17, dtype=np.uint8),
                         stream, width=10)
    plane = bp.carve_png_lsb_plane(bytes(raw), 10, 4)
    assert plane[:len(stream)] == stream


def test_wav_carve_roundtrip():
    stream = bytes(range(64))
    rng = np.random.default_rng(2)
    pcm = _embed_wav_lsb(rng.integers(0, 256, 512 * 2, dtype=np.uint8), stream)
    plane = bp.carve_wav_lsb_plane(bytes(pcm), 2)
    assert plane[:len(stream)] == stream


# ---------------------------------------------------------------------------
# end-to-end: PNG pixel LSB container detected, clean control silent
# ---------------------------------------------------------------------------

def test_png_lsb_container_detected(tmp_path):
    rng = np.random.default_rng(3)
    payload = b"%PDF-1.3\n" + b"D" * 2039            # 2048 B -> 2092 B container
    cont = _container(payload)
    w, h = 32, 131                                   # 32*131*4 = 16768 pixel B
    # plane = 1 bit/pixel byte -> 2096 plane B; container (44+2048) fits
    raw = bytearray(rng.integers(0, 256, h * (1 + w * 4), dtype=np.uint8))
    for off in range(0, len(raw), 1 + w * 4):
        raw[off] = 0                                 # filter byte: none
    raw = _embed_png_lsb(raw, cont, width=w)
    p = tmp_path / "lsb.png"
    p.write_bytes(_build_png(w, h, bytes(raw)))

    rep = analyze(p)
    f = findings_for(rep, "IMG-PNG-LSB-PLANE")
    t1 = [x for x in f if x["confidence"] == "HIGH" and "sha256-verified" in x["title"]]
    assert t1, [x["title"] for x in f]
    ev = t1[0]["evidence"]
    assert ev["plane_offset"] == 0
    assert ev["payload_bytes"] == len(payload)
    assert ev["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    cov = coverage_for(rep, "IMG-PNG-LSB-PLANE")
    assert cov and cov[0]["status"] in ("ran", "positive")
    assert cov[0]["details"]["plane_bytes"] == (32 * 131 * 4) // 8
    assert rep["children"], "carved payload should be recursed into"


def test_png_clean_no_lsb_plane_findings(tmp_path):
    rng = np.random.default_rng(4)
    w, h = 32, 131
    raw = bytearray(rng.integers(0, 256, h * (1 + w * 4), dtype=np.uint8))
    for off in range(0, len(raw), 1 + w * 4):
        raw[off] = 0
    p = tmp_path / "clean.png"
    p.write_bytes(_build_png(w, h, bytes(raw)))
    rep = analyze(p)
    assert findings_for(rep, "IMG-PNG-LSB-PLANE") == [], \
        [x["title"] for x in rep["findings"]]
    cov = coverage_for(rep, "IMG-PNG-LSB-PLANE")
    assert cov and cov[0]["status"] in ("ran", "negative")


def test_png_lsb_plane_na_for_palette_png(tmp_path):
    # color type 3 (palette): plane undefined -> honest n/a, never "clean"
    ihdr = struct.pack(">IIBBBBB", 8, 8, 8, 3, 0, 0, 0)
    raw = zlib.compress(bytes(8 * (1 + 8)), 9)
    p = tmp_path / "pal.png"
    p.write_bytes(b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
                  + _png_chunk(b"PLTE", bytes(9)) + _png_chunk(b"IDAT", raw)
                  + _png_chunk(b"IEND", b""))
    rep = analyze(p)
    cov = coverage_for(rep, "IMG-PNG-LSB-PLANE")
    assert cov and cov[0]["status"] == "n/a"


# ---------------------------------------------------------------------------
# end-to-end: WAV sample LSB container detected, clean control silent
# ---------------------------------------------------------------------------

def test_wav_lsb_container_detected(tmp_path):
    rng = np.random.default_rng(5)
    payload = b"hello world\n" * 100                  # 1200 B -> 1244 B container
    cont = _container(payload)
    n_samples = len(cont) * 8 + 64                    # container + slack
    pcm = bytearray(rng.integers(0, 256, n_samples * 2, dtype=np.uint8))
    pcm = _embed_wav_lsb(pcm, cont)
    p = tmp_path / "lsb.wav"
    p.write_bytes(_build_wav(bytes(pcm)))

    rep = analyze(p)
    f = findings_for(rep, "AUD-LSB-PLANE")
    t1 = [x for x in f if x["confidence"] == "HIGH" and "sha256-verified" in x["title"]]
    assert t1, [x["title"] for x in f]
    ev = t1[0]["evidence"]
    assert ev["plane_offset"] == 0
    assert ev["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    cov = coverage_for(rep, "AUD-LSB-PLANE")
    assert cov and cov[0]["status"] in ("ran", "positive")
    assert cov[0]["details"]["samples"] == n_samples


def test_wav_clean_no_lsb_plane_findings(tmp_path):
    rng = np.random.default_rng(6)
    t = np.arange(4000) / 16000.0
    pcm = (np.sin(2 * np.pi * 220 * t) * 8000).astype(np.int16)
    p = tmp_path / "clean.wav"
    p.write_bytes(_build_wav(pcm.tobytes()))
    rep = analyze(p)
    assert findings_for(rep, "AUD-LSB-PLANE") == [], \
        [x["title"] for x in rep["findings"]]
    cov = coverage_for(rep, "AUD-LSB-PLANE")
    assert cov and cov[0]["status"] in ("ran", "negative")