"""Regression tests for the red-team gap upgrades (GAP-007/008/009/011/012).

Each family's commodity channel (JPEG COM, OOXML customXml, pcapng comment,
7z trail, ONNX trail) now promotes to MEDIUM when it carries a sha256-verified
STGS container.  Synthetic carriers per the held-out rule: the red-team
fixtures are acceptance-only, so these tests carry the tuning burden.
"""
import base64
import hashlib
import struct
import zlib

from conftest import analyze
from stegosaurus_rex import utils
from util import build_zip

PAYLOAD = b"%PDF-1.4 synthetic payload for upgrade regression tests" * 3


def make_container(payload: bytes = PAYLOAD) -> bytes:
    return (utils.STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


def verified_findings(rep, rule_id):
    return [f for f in rep.get("findings", [])
            if f["rule_id"] == rule_id
            and (f.get("details") or {}).get("tier") == "verified-container"]


def test_jpeg_com_verified_container(tmp_path):
    c = make_container()
    seg = b"\xff\xfe" + struct.pack(">H", len(c) + 2) + c
    p = tmp_path / "x.jpg"
    p.write_bytes(b"\xff\xd8" + seg + b"\xff\xd9")
    rep = analyze(p)
    hits = verified_findings(rep, "IMG-JPEG-003")
    assert hits and hits[0]["evidence"]["payload_sha256"] == DIGEST


def test_7z_trail_verified_container(tmp_path):
    c = make_container()
    head = (b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + b"\x00\x00\x00\x00"
            + struct.pack("<Q", 32) + struct.pack("<Q", 0)
            + struct.pack("<I", zlib.crc32(c[:32]) & 0xFFFFFFFF))
    assert len(head) == 32
    p = tmp_path / "x.7z"
    p.write_bytes(head + c)
    rep = analyze(p)
    assert verified_findings(rep, "7Z-001")


def test_onnx_trail_verified_container(tmp_path):
    # wire type 3 (start group) is invalid protobuf -> walk stops early,
    # leaving the container in the unconsumed tail.
    p = tmp_path / "model.onnx"
    p.write_bytes(b"\x1b" + make_container())
    rep = analyze(p)
    assert verified_findings(rep, "ONNX-001")


def test_ooxml_customxml_verified_container(tmp_path):
    b64 = base64.b64encode(make_container())
    body = b"<xml><data>" + b64 + b"</data></xml>"
    p = tmp_path / "x.docx"
    p.write_bytes(build_zip({"[Content_Types].xml": b"<Types/>",
                             "customXml/item1.xml": body}))
    rep = analyze(p)
    assert verified_findings(rep, "OOXML-001")


def test_pcap_comment_verified_container(tmp_path):
    b64 = base64.b64encode(make_container()).decode().encode()
    opt = struct.pack("<HH", 1, len(b64)) + b64
    opt += b"\x00" * ((4 - len(opt) % 4) % 4)          # value padding
    opt += struct.pack("<HH", 0, 0)                    # option end
    blen = 28 + len(opt)
    shb = (struct.pack("<II", 0x0A0D0D0A, blen)
           + b"\x4d\x3c\x2b\x1a" + struct.pack("<HH", 1, 0)
           + struct.pack("<Q", blen) + opt + struct.pack("<I", blen))
    p = tmp_path / "x.pcapng"
    p.write_bytes(shb)
    rep = analyze(p)
    assert verified_findings(rep, "PCAP-COMMENT-001")


def test_unverified_container_stays_low(tmp_path):
    # a corrupted digest must NOT promote (crypto evidence stands alone)
    c = make_container()
    bad = bytearray(c)
    bad[20] ^= 0xFF  # corrupt the embedded sha256
    seg = b"\xff\xfe" + struct.pack(">H", len(bad) + 2) + bytes(bad)
    p = tmp_path / "y.jpg"
    p.write_bytes(b"\xff\xd8" + seg + b"\xff\xd9")
    rep = analyze(p)
    assert not verified_findings(rep, "IMG-JPEG-003")