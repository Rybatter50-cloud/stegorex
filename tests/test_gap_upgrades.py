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
    # Spec-correct 7z signature header: next_header_offset is relative to the
    # end of the 32-byte signature header (NOT an absolute file offset — that
    # was the off-by-32 bug). An empty next header (next_off=0, next_size=0)
    # puts declared_end at 32, so the container appended after the header is
    # trailing data and gets promoted.
    head = (b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + b"\x00\x00\x00\x00"
            + struct.pack("<Q", 0) + struct.pack("<Q", 0)
            + struct.pack("<I", zlib.crc32(b"") & 0xFFFFFFFF))
    assert len(head) == 32
    p = tmp_path / "x.7z"
    p.write_bytes(head + c)
    rep = analyze(p)
    assert verified_findings(rep, "7Z-001")


def test_7z_pristine_no_false_positive(tmp_path):
    # Regression for the off-by-32 QA finding: a spec-correct 7z with no
    # trailing data must raise NO 7Z-001. Before the fix it tripped two false
    # LOWs — a next-header CRC mismatch (CRC read at the wrong position) and a
    # spurious 32-byte "trailing" region (declared_end short by 32).
    next_hdr = b"\x01\x02\x03\x04\x05\x06\x07\x08"  # small next-header region
    head = (b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + b"\x00\x00\x00\x00"
            + struct.pack("<Q", 0) + struct.pack("<Q", len(next_hdr))
            + struct.pack("<I", zlib.crc32(next_hdr) & 0xFFFFFFFF))
    assert len(head) == 32
    p = tmp_path / "clean.7z"
    p.write_bytes(head + next_hdr)  # file ends exactly at declared_end
    rep = analyze(p)
    assert not [f for f in rep.get("findings", []) if f["rule_id"] == "7Z-001"]


def _minimal_mkv(seg_payload: bytes) -> bytes:
    """Minimal EBML/Matroska: an EBML header element + a Segment element.
    Sizes are < 128 so each VINT is a single byte (0x80 | n)."""
    return (bytes.fromhex("1a45dfa3") + b"\x84" + b"\x00\x00\x00\x00"
            + bytes.fromhex("18538067") + bytes([0x80 | len(seg_payload)])
            + seg_payload)


def test_mkv_trail_verified_container(tmp_path):
    # GAP-013: Matroska now has a structural-end function (EBML walk), so a
    # container appended after the Segment is flagged by the overlay tier and
    # promoted via the sha256-verified tier.
    c = make_container()
    p = tmp_path / "x.mkv"
    p.write_bytes(_minimal_mkv(b"\x00\x00\x00\x00") + c)
    rep = analyze(p)
    assert verified_findings(rep, "TRIAGE-003")


def test_mkv_pristine_no_false_positive(tmp_path):
    # A Matroska file that ends exactly at its Segment must raise no
    # TRIAGE-003 (no spurious trailing region).
    p = tmp_path / "clean.mkv"
    p.write_bytes(_minimal_mkv(b"\x00\x00\x00\x00"))
    rep = analyze(p)
    assert not [f for f in rep.get("findings", []) if f["rule_id"] == "TRIAGE-003"]


def test_svg_datauri_verified_container(tmp_path):
    # GAP-006: a sha256-verified STGS container base64-encoded in an SVG
    # data: URI is promoted above the INFO tier (SVG-004 / TXT-HTML-003).
    c = make_container()
    b64 = base64.b64encode(c).decode()
    svg = ('<?xml version="1.0"?>'
           '<svg xmlns="http://www.w3.org/2000/svg" '
           'xmlns:xlink="http://www.w3.org/1999/xlink">'
           f'<image width="0" height="0" '
           f'xlink:href="data:application/octet-stream;base64,{b64}"/>'
           '</svg>').encode()
    p = tmp_path / "x.svg"
    p.write_bytes(svg)
    rep = analyze(p)
    assert verified_findings(rep, "SVG-004")


def test_email_hidden_part_verified_container(tmp_path):
    # GAP-010: a sha256-verified STGS container base64-encoded in a bare MIME
    # part (no filename) is promoted via the verified tier, not left at the
    # structural EMAIL-004 tier.
    c = make_container()
    b64 = base64.b64encode(c).decode()
    b64_lines = "\r\n".join(b64[i:i + 76] for i in range(0, len(b64), 76))
    eml = ("MIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=\"XXBOUNDARYXX\"\r\n\r\n"
           "--XXBOUNDARYXX\r\nContent-Type: text/plain\r\n\r\nhello body\r\n"
           "--XXBOUNDARYXX\r\nContent-Type: application/octet-stream\r\n"
           "Content-Transfer-Encoding: base64\r\n\r\n" + b64_lines + "\r\n"
           "--XXBOUNDARYXX--\r\n").encode()
    p = tmp_path / "x.eml"
    p.write_bytes(eml)
    rep = analyze(p)
    assert verified_findings(rep, "EMAIL-004")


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