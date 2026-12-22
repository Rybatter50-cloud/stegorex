"""IMG-PNG-009 — trailing-DEFLATE tail scan (GAP-004 countermeasure).

Red family png-deflate-tail-01 appends an STGS container after the end of
the zlib stream but inside the declared IDAT chunk length(s); decoders
inflate to the zlib end and ignore the tail, so chunk structure and pixel
statistics are blind by construction.  These tests build the channel
synthetically (the red held-out fixture is acceptance-only): a verified
container tail must be detected MEDIUM/HIGH with a payload sha256 match,
an unverified tail must raise a LOW structural note, and a clean PNG must
stay silent.
"""
import hashlib
import struct
import zlib

from conftest import analyze, coverage_for, findings_for

STGS_MAGIC = b"STGS\x01\x00\x00\x00"


def _container(payload: bytes) -> bytes:
    return (STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


def _png_chunk(typ: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + typ + data
            + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF))


def _build_png(idat_payload: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", idat_payload) + _png_chunk(b"IEND", b""))


def test_png_deflate_tail_verified_container(tmp_path):
    payload = b"deflate-tail-payload-xyz"
    idat = zlib.compress(b"\x00\x40") + _container(payload)  # tail after zlib end
    p = tmp_path / "tail.png"
    p.write_bytes(_build_png(idat))
    rep = analyze(p)
    f = [x for x in findings_for(rep, "IMG-PNG-009")
         if "sha256-verified" in x["title"]]
    assert f, [x["title"] for x in rep["findings"]]
    assert f[0]["severity"] == "MEDIUM" and f[0]["confidence"] == "HIGH"
    assert f[0]["evidence"]["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    cov = coverage_for(rep, "IMG-PNG-009")
    assert cov and cov[0]["status"] in ("ran", "positive")
    assert cov[0]["details"]["trailing_bytes"] == len(_container(payload))
    assert rep["children"], "carved tail payload should be recursed into"


def test_png_deflate_tail_unverified_is_low(tmp_path):
    idat = zlib.compress(b"\x00\x40") + bytes(range(64))  # junk tail, no container
    p = tmp_path / "junktail.png"
    p.write_bytes(_build_png(idat))
    rep = analyze(p)
    f = findings_for(rep, "IMG-PNG-009")
    assert f and f[0]["severity"] == "LOW", [x["title"] for x in f]
    assert "trailing data after" in f[0]["title"]


def test_png_clean_no_tail_findings(tmp_path):
    p = tmp_path / "clean.png"
    p.write_bytes(_build_png(zlib.compress(b"\x00\x40")))
    rep = analyze(p)
    assert findings_for(rep, "IMG-PNG-009") == [], \
        [x["title"] for x in rep["findings"]]
    cov = coverage_for(rep, "IMG-PNG-009")
    assert cov and cov[0]["status"] in ("ran", "negative")
    assert cov[0]["details"]["trailing_bytes"] == 0