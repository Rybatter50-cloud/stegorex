"""Regression tests for the P1 correctness batch (R-06 ...)."""
import base64
import hashlib
import json
import shutil
import struct
import subprocess
import zlib

import numpy as np
import pytest

from conftest import analyze, coverage_for, findings_for
from stegosaurus_rex import utils
from stegosaurus_rex.formats import aiartifacts as AI
from stegosaurus_rex.formats import audio
from stegosaurus_rex.formats import bitplane
from stegosaurus_rex.formats import h264 as H
from stegosaurus_rex.formats import images, mp4
from test_order_and_stgs import _build_gguf_ordered
from util import (build_npcap, build_pcap, build_png, build_wav, cover_rgb,
                  ethernet_ipv4_packet)


# ---------------------------------------------------------------------------
# R-06 / F-06 — image structure guards
# ---------------------------------------------------------------------------

def test_parse_dqt_ignores_truncated_16bit_table():
    # pq=1 needs 1 + 64*2 = 129 bytes; 65 bytes must not raise.
    payload = bytes([0x10]) + bytes(64)
    assert images._parse_dqt(payload) == []


def test_parse_dqt_reads_complete_16bit_table_and_caps_at_four():
    table = bytes([0x10]) + b"".join(struct.pack(">H", i) for i in range(64))
    parsed = images._parse_dqt(table)
    assert len(parsed) == 1
    assert parsed[0]["precision"] == 1
    assert len(parsed[0]["values_zz"]) == 64
    assert parsed[0]["values_zz"][3] == 3.0
    five = b"".join(bytes([i]) + bytes(range(64)) for i in range(5))
    assert len(images._parse_dqt(five)) == 4


def test_jpeg_truncated_16bit_dqt_keeps_provenance_check_running(tmp_path):
    dqt = b"\x10" + bytes(64)
    jpeg = (b"\xff\xd8\xff\xdb" + struct.pack(">H", 2 + len(dqt)) + dqt
            + b"\xff\xd9")
    p = tmp_path / "truncated_dqt.jpg"
    p.write_bytes(jpeg)
    rep = analyze(p)
    cov = coverage_for(rep, "IMG-JPEG-PROV")
    assert cov and cov[0]["status"] == "ran", cov
    assert not rep.get("errors")


def _bmp_header(n: int, dib: int, width: int = 10, height: int = 8,
                bpp: int = 24) -> bytes:
    b = bytearray(n)
    b[0:2] = b"BM"
    struct.pack_into("<I", b, 2, n)
    struct.pack_into("<I", b, 10, n)
    struct.pack_into("<I", b, 14, dib)
    if dib >= 40 and n >= 34:
        struct.pack_into("<i", b, 18, width)
        struct.pack_into("<i", b, 22, height)
        struct.pack_into("<H", b, 26, 1)
        struct.pack_into("<H", b, 28, bpp)
        struct.pack_into("<I", b, 30, 0)
    elif dib == 12 and n >= 26:
        struct.pack_into("<H", b, 18, width)
        struct.pack_into("<H", b, 20, height)
        struct.pack_into("<H", b, 24, bpp)
    return bytes(b)


def test_bmp_short_dib_header_is_a_clean_skip_not_unavailable(tmp_path):
    for n in (26, 30, 33):
        p = tmp_path / f"short_{n}.bmp"
        p.write_bytes(_bmp_header(n, 40))
        rep = analyze(p)
        cov = coverage_for(rep, "IMG-BMP-STRUCT")
        assert cov, rep
        assert cov[0]["status"] == "skipped", (n, cov)
        assert not rep.get("errors"), (n, rep.get("errors"))


def test_bmp_complete_dib_header_records_dimensions(tmp_path):
    p = tmp_path / "ok_header.bmp"
    p.write_bytes(_bmp_header(34, 40, width=10, height=8))
    rep = analyze(p)
    cov = coverage_for(rep, "IMG-BMP-STRUCT")
    assert cov and cov[0]["status"] == "ran", cov
    assert cov[0]["details"]["width"] == 10
    assert cov[0]["details"]["height"] == 8


def test_bmp_os2_header_reads_height_at_offset_20(tmp_path):
    p = tmp_path / "os2.bmp"
    p.write_bytes(_bmp_header(26, 12, width=4, height=3, bpp=24))
    rep = analyze(p)
    cov = coverage_for(rep, "IMG-BMP-STRUCT")
    assert cov and cov[0]["status"] == "ran", cov
    assert cov[0]["details"]["width"] == 4
    assert cov[0]["details"]["height"] == 3


# ---------------------------------------------------------------------------
# R-07 / F-07 — repaired PNG height is decoded and recursed
# ---------------------------------------------------------------------------

def test_png_height_repair_decodes_repaired_image_and_recurses(tmp_path):
    rgb = cover_rgb(64, 64, seed=11)
    payload = b"hidden-in-rows-below-the-declared-height"
    container = (utils.STGS_MAGIC + struct.pack("<I", len(payload))
                 + hashlib.sha256(payload).digest() + payload)
    stego = rgb.copy()
    flat = stego.reshape(-1)
    # bit-plane offset of the first hidden row (declared height is 32 of 64)
    start = 32 * 64 * 3
    bits = np.unpackbits(np.frombuffer(container, dtype=np.uint8))
    flat[start:start + bits.size] = (flat[start:start + bits.size] & 0xFE) | bits
    p = tmp_path / "tall.png"
    p.write_bytes(build_png(stego, declared_height=32))

    rep = analyze(p)
    f = findings_for(rep, "IMG-PNG-007")
    assert f and f[0]["evidence"]["declared_height"] == 32
    assert f[0]["evidence"]["actual_height"] == 64

    child = next((ch for ch in rep.get("children", [])
                  if ch.get("input", {}).get("path", "").endswith("repaired_height.png")), None)
    assert child is not None, [ch.get("input", {}).get("path") for ch in rep.get("children", [])]
    assert child["input"]["size"] == len(p.read_bytes())
    assert child["input"]["hashes"]["sha256"] != rep["input"]["hashes"]["sha256"]
    # the repaired child decoded all 64 rows (not the stale declared 32)
    ai = coverage_for(child, "AI-IMAGE-PROBE")
    if ai and ai[0].get("details", {}).get("features", {}).get("height"):
        assert ai[0]["details"]["features"]["height"] == 64
    found = findings_for(child, "IMG-PNG-LSB-PLANE")
    assert found and any(
        (f.get("evidence") or {}).get("payload_sha256") == hashlib.sha256(payload).hexdigest()
        for f in found
    ), found


# ---------------------------------------------------------------------------
# R-09 / F-09 — version-aware RAR block walking
# ---------------------------------------------------------------------------

def _rar4_block(htype: int, extra: bytes = b"") -> bytes:
    return struct.pack("<HBHH", 0, htype, 0, 7 + len(extra)) + extra


def _rar5_block(htype: int, extra: bytes = b"") -> bytes:
    body = bytes([htype]) + extra
    return b"\x00\x00\x00\x00" + bytes([len(body)]) + body


def test_rar4_endarc_and_trailing_data_detected(tmp_path):
    blob = (b"Rar!\x1a\x07\x00" + _rar4_block(0x73)
            + _rar4_block(0x7B) + b"TRAIL")
    p = tmp_path / "v4.rar"
    p.write_bytes(blob)
    rep = analyze(p)
    cov = coverage_for(rep, "RAR-STRUCT")[0]
    assert cov["details"]["version"] == 4
    assert cov["details"]["blocks"] == 2
    assert cov["details"]["end_marker_offset"] == len(blob) - 5
    found = findings_for(rep, "RAR-001")
    assert found and found[0]["evidence"]["offsets"][0] == len(blob) - 5


def test_rar5_crypt_header_then_endarc_and_trailing_data_detected(tmp_path):
    blob = (b"Rar!\x1a\x07\x01\x00" + _rar5_block(1)
            + _rar5_block(4) + _rar5_block(5) + b"AFTER-ENDARC")
    p = tmp_path / "v5.rar"
    p.write_bytes(blob)
    rep = analyze(p)
    cov = coverage_for(rep, "RAR-STRUCT")[0]
    assert cov["details"]["version"] == 5
    assert cov["details"]["blocks"] == 3
    assert cov["details"]["end_marker_offset"] == len(blob) - len(b"AFTER-ENDARC")
    found = findings_for(rep, "RAR-001")
    assert found and found[0]["evidence"]["offsets"][0] == len(blob) - len(b"AFTER-ENDARC")


def test_rar_without_parsed_endarc_does_not_emit_overlay(tmp_path):
    # A main header with no ENDARC: no genuine end offset is known.
    blob = b"Rar!\x1a\x07\x00" + _rar4_block(0x73) + b"trailing"
    p = tmp_path / "noend.rar"
    p.write_bytes(blob)
    rep = analyze(p)
    assert not findings_for(rep, "RAR-001")
    assert coverage_for(rep, "RAR-STRUCT")[0]["details"]["end_marker_offset"] is None


# ---------------------------------------------------------------------------
# R-10 / F-10 — PDF streams/filters and EML binary parts
# ---------------------------------------------------------------------------

def test_pdf_filter_chain_decodes_ascii85_flate_and_stream_count(tmp_path):
    png_magic = b"\x89PNG\r\n\x1a\n" + b"payload-data" * 8
    encoded = base64.a85encode(zlib.compress(png_magic)) + b"~>"
    pdf = (b"%PDF-1.7\n1 0 obj\n<< /Length " + str(len(encoded)).encode()
           + b" /Filter [/ASCII85Decode /FlateDecode] >>\nstream\n"
           + encoded + b"\nendstream\nendobj\n%%EOF\n")
    p = tmp_path / "filtered.pdf"
    p.write_bytes(pdf)
    rep = analyze(p)
    cov = coverage_for(rep, "PDF-STREAMS")[0]
    assert cov["details"]["streams_seen"] == 1, cov
    assert cov["details"]["streams_decoded"] == 1, cov
    assert findings_for(rep, "PDF-EMBED-001"), "decoded filter chain must expose PNG magic"


def test_pdf_endstream_does_not_look_like_stream_start(tmp_path):
    # Two plain streams: regex must not count the "stream" inside "endstream"
    # as a third stream start.
    pdf = (b"%PDF-1.7\n1 0 obj\n<< /Length 4 >>\nstream\nAAAA\nendstream\nendobj\n"
           b"2 0 obj\n<< /Length 4 >>\nstream\nBBBB\nendstream\nendobj\n%%EOF\n")
    p = tmp_path / "two.pdf"
    p.write_bytes(pdf)
    rep = analyze(p)
    cov = coverage_for(rep, "PDF-STREAMS")[0]
    assert cov["details"]["streams_seen"] == 2, cov
    assert cov["details"]["streams_decoded"] == 2, cov
    assert not any(a.get("kind") == "pdf-stream" for a in rep.get("artifacts", []))


def test_pdf_js_in_object_dictionary_detected(tmp_path):
    pdf = (b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R "
           b"/JS (app.alert('x')) >>\nendobj\n%%EOF\n")
    p = tmp_path / "jsdict.pdf"
    p.write_bytes(pdf)
    rep = analyze(p)
    assert findings_for(rep, "PDF-JS-001")


def test_email_binary_cte_attachment_stgs_is_verified(tmp_path):
    payload = b"eml-binary-attachment-payload"
    container = (utils.STGS_MAGIC + struct.pack("<I", len(payload))
                 + hashlib.sha256(payload).digest() + payload)
    eml = (b"From: a@example.test\r\nTo: b@example.test\r\nSubject: fixture\r\n"
           b"MIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\r\n\r\n"
           b"--BOUNDARY\r\nContent-Type: application/octet-stream\r\n"
           b"Content-Disposition: attachment; filename=\"hidden.bin\"\r\n"
           b"Content-Transfer-Encoding: binary\r\n\r\n"
           + container + b"\r\n--BOUNDARY--\r\n")
    p = tmp_path / "binary.eml"
    p.write_bytes(eml)
    rep = analyze(p)
    found = [f for f in findings_for(rep, "EMAIL-004")
             if (f.get("details") or {}).get("tier") == "verified-container"]
    assert found, [f["title"] for f in rep.get("findings", [])]
    assert found[0]["evidence"]["payload_sha256"] == hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# R-11 / F-11 — PE certificate-table offset and ELF string NUL handling
# ---------------------------------------------------------------------------

def _pe_with_certificate(cert_va: int = 0x600, cert_size: int = 0x100,
                         overlay: bytes = b"") -> bytes:
    b = bytearray(0x200)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x40)
    b[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", b, 0x44, 0x14C, 1, 0, 0, 0, 224, 0x102)
    opt = 0x58
    struct.pack_into("<H", b, opt, 0x10B)
    struct.pack_into("<I", b, opt + 92, 16)
    dirs = opt + 96
    struct.pack_into("<II", b, dirs + 4 * 8, cert_va, cert_size)
    sec = opt + 224
    b[sec:sec + 5] = b".text"
    struct.pack_into("<IIII", b, sec + 8, 0x100, 0x1000, 0x200, 0x200)
    b += bytes(0x200)  # section raw data: 0x200..0x400
    if cert_va > len(b):
        b += bytes(cert_va - len(b))
    b += bytes(cert_size)
    b += overlay
    return bytes(b)


def test_pe_padded_certificate_table_is_not_an_overlay(tmp_path):
    p = tmp_path / "signed_padded.exe"
    p.write_bytes(_pe_with_certificate())
    rep = analyze(p)
    assert not findings_for(rep, "PE-005"), [f["title"] for f in rep["findings"]]
    assert not findings_for(rep, "TRIAGE-003"), [f["title"] for f in rep["findings"]]


def test_pe_overlay_after_certificate_table_detected(tmp_path):
    overlay = b"POST-CERTIFICATE-OVERLAY" * 2
    p = tmp_path / "signed_overlay.exe"
    p.write_bytes(_pe_with_certificate(overlay=overlay))
    rep = analyze(p)
    found = findings_for(rep, "PE-005")
    assert found, [f["title"] for f in rep["findings"]]
    assert found[0]["evidence"]["offsets"][0] == 0x700
    assert findings_for(rep, "TRIAGE-003")


def test_pe_certificate_table_out_of_bounds_flagged(tmp_path):
    p = tmp_path / "bad_cert.exe"
    p.write_bytes(_pe_with_certificate(cert_va=0x700, cert_size=0x100)[:0x700])
    rep = analyze(p)
    assert findings_for(rep, "PE-002"), [f["title"] for f in rep["findings"]]


def test_elf_section_name_at_string_table_start_is_empty(tmp_path):
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    ehdr = ident + struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, 0, 0, 52, 0,
                               52, 0, 0, 40, 3, 1)
    assert len(ehdr) == 52
    tables = []
    # section 0: null
    tables.append(bytes(40))
    # section 1: SHT_STRTAB at offset 172, length 7
    tables.append(struct.pack("<IIIIIIIIII", 0, 3, 0, 0, 172, 7, 0, 0, 1, 0))
    # section 2: SHT_PROGBITS, name offset 0 (empty name via leading NUL)
    tables.append(struct.pack("<IIIIIIIIII", 0, 1, 0, 0, 179, 4, 0, 0, 1, 0))
    blob = ehdr + b"".join(tables) + b"\x00.text\x00" + b"\x90\x90\x90\x90"
    assert len(blob) == 183
    p = tmp_path / "names.elf"
    p.write_bytes(blob)
    rep = analyze(p)
    cov = coverage_for(rep, "ELF-SECTIONS")[0]
    assert cov["status"] == "ran", cov
    assert all(s["name"] == "" for s in cov["details"]["sections"][:3]), \
        [s["name"] for s in cov["details"]["sections"][:3]]


# ---------------------------------------------------------------------------
# R-12 / F-12 — pcap/pcapng caps/complete and linktype dispatch
# ---------------------------------------------------------------------------

def test_pcap_packet_cap_is_partial_not_trailing(tmp_path):
    packets = [(0, i, b"") for i in range(20005)]
    blob = build_pcap(packets, linktype=1)
    p = tmp_path / "many.pcap"
    p.write_bytes(blob)
    rep = analyze(p)
    cov = coverage_for(rep, "PCAP-STRUCT")[0]
    assert cov["details"]["packets"] == 20000
    assert cov["details"]["capped"] is True
    assert cov["partial"] is True
    assert not findings_for(rep, "PCAP-001")
    assert rep["verdict"] == "CLEAN"


def test_pcap_truncated_final_record_is_low_and_not_carved(tmp_path):
    good = build_pcap([(0, 0, b"\x00" * 20)], linktype=1)
    bad = struct.pack("<IIII", 1, 0, 100, 100) + b"\x00" * 10
    p = tmp_path / "truncated.pcap"
    p.write_bytes(good + bad)
    rep = analyze(p)
    found = findings_for(rep, "PCAP-001")
    assert found and all(f["severity"] == "LOW" for f in found), found
    cov = coverage_for(rep, "PCAP-STRUCT")[0]
    assert cov["details"]["truncated_record"] is True
    assert cov["details"]["trailing_bytes"] == 0
    assert not any(a.get("kind") == "trailing-data" and "pcap" in str(a.get("name", ""))
                   for a in rep.get("artifacts", []))


def test_pcap_raw_ip_linktype_dispatches_payload(tmp_path):
    png_magic = b"\x89PNG\r\n\x1a\n" + b"Z" * 32
    b64 = base64.b64encode(png_magic)
    payload = b"GET / " + b64 + b" HTTP/1.1\r\n\r\n"
    ip_pkt = ethernet_ipv4_packet(payload, proto=6, sport=12345, dport=80)[14:]
    blob = build_pcap([(1, 0, ip_pkt)], linktype=101)
    p = tmp_path / "rawip.pcap"
    p.write_bytes(blob)
    rep = analyze(p)
    assert findings_for(rep, "PCAP-PAYLOAD-001"), [f["title"] for f in rep["findings"]]
    cov = coverage_for(rep, "PCAP-PAYLOAD")[0]
    assert cov["details"]["protocols"].get("6") == 1


def test_pcapng_per_section_bom_and_block_length_validation(tmp_path):
    def shb(endian: str) -> bytes:
        bom = b"\x4d\x3c\x2b\x1a" if endian == "<" else b"\x1a\x2b\x3c\x4d"
        return (struct.pack(endian + "II", 0x0A0D0D0A, 28) + bom
                + struct.pack(endian + "HH", 1, 0)
                + struct.pack(endian + "Q", 0xFFFFFFFFFFFFFFFF)
                + struct.pack(endian + "I", 28))

    good = shb("<") + shb(">")
    p = tmp_path / "sections.pcapng"
    p.write_bytes(good)
    rep = analyze(p)
    cov = coverage_for(rep, "PCAP-STRUCT")[0]
    assert cov["details"]["blocks"] == 2
    assert cov["details"]["complete"] is True
    assert not findings_for(rep, "PCAP-001")

    # trailing total length must equal the leading total length
    bad = shb("<")[:-4] + struct.pack("<I", 24)
    p2 = tmp_path / "badlen.pcapng"
    p2.write_bytes(bad)
    rep2 = analyze(p2)
    cov2 = coverage_for(rep2, "PCAP-STRUCT")[0]
    assert cov2["details"]["malformed"] is True
    found = findings_for(rep2, "PCAP-001")
    assert found and found[0]["severity"] == "LOW"


# ---------------------------------------------------------------------------
# R-13 / F-13 — MP4 / fMP4 layout and FullBox flags
# ---------------------------------------------------------------------------

def _box(btype: bytes, body: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(body), btype) + body


def test_mp4_tfhd_trun_fullbox_flags_decode_sample_data():
    tfhd = _box(b"tfhd", b"\x00\x02\x00\x00" + struct.pack(">I", 1))
    trun = _box(b"trun", b"\x00\x00\x02\x01" + struct.pack(">I", 1)
                + struct.pack(">i", 56) + struct.pack(">I", 5))
    moof = _box(b"moof", _box(b"traf", tfhd + trun))
    moov = _box(b"moov", b"")
    data = moov + moof + b"HELLO"
    boxes, _errs = mp4.parse_boxes(data, 0, len(data))
    moov_box, moof_box = boxes[0], boxes[1]
    frag = mp4._extract_fragmented(data, moov_box, [moof_box])
    assert frag.get(1) and frag[1][0]["data"] == b"HELLO", frag


def test_mp4_tkhd_dimensions_use_correct_offsets():
    body = bytearray(84)
    struct.pack_into(">I", body, 76, 320 << 16)
    struct.pack_into(">I", body, 80, 240 << 16)
    data = _box(b"tkhd", bytes(body))
    boxes, _errs = mp4.parse_boxes(data, 0, len(data))
    dims = mp4._parse_tkhd_dims(data, boxes[0])
    assert dims == {"width": 320, "height": 240}


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="ffmpeg not installed")
def test_mp4_fragmented_empty_moov_extracts_samples(tmp_path):
    p = tmp_path / "frag.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
                    "testsrc2=duration=0.4:size=64x64:rate=5", "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", "-movflags", "frag_keyframe+empty_moov",
                    str(p)], check=True, timeout=60)
    rep = analyze(p)
    cov = coverage_for(rep, "MP4-SAMPLES")
    assert cov and cov[0]["status"] == "ran", cov
    assert not cov[0].get("details", {}).get("error"), cov
    parse_cov = coverage_for(rep, "H264-SEI-PARSE")
    assert parse_cov and parse_cov[0]["status"] == "ran", parse_cov


# ---------------------------------------------------------------------------
# R-14 / F-14 — H.264 / HEVC SEI framing and offsets
# ---------------------------------------------------------------------------

def _hevc_nal(ntype: int, payload: bytes = b"") -> bytes:
    assert 0 <= ntype < 64
    return bytes([(ntype << 1) & 0x7E, 0x01]) + payload


def test_hevc_suffix_sei_attaches_to_current_picture():
    vcl = {"data": _hevc_nal(1, b"\x80"), "offset": 0}
    suffix = {"data": _hevc_nal(40, b"\x05\x00\x00\x00"), "offset": 10}
    scan = H._scan_pictures([vcl, suffix], hevc=True)
    assert len(scan["pictures"]) == 1
    assert scan["pictures"][0]["suffix_sei"] == [suffix]


def test_sei_message_offset_is_raw_nal_offset_after_epb():
    # NAL header is at offset 0; the second message starts at raw NAL byte 7
    # (header + 1 + raw offset 6).  RBSP's index alone would be 6.
    raw_after_header = b"\x01\x03\x00\x00\x03\x41\x01\x02OK\x80"
    rbsp, raw_offsets = H.unescape_rbsp_with_map(raw_after_header)
    msgs = H.parse_sei_rbsp(rbsp, base_offset=1, raw_offsets=raw_offsets)
    assert len(msgs) == 2
    assert msgs[0]["payload"] == b"\x00\x00\x41"
    assert msgs[1]["payload"] == b"OK"
    assert msgs[1]["offset"] == 7


class _BitWriter:
    def __init__(self):
        self.bits = []

    def put(self, n: int, value: int):
        for i in range(n - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def ue(self, value: int):
        code = value + 1
        nbits = code.bit_length()
        self.put(nbits - 1, 0)
        self.put(nbits, code)

    def to_bytes(self) -> bytes:
        while len(self.bits) % 8:
            self.bits.append(0)
        out = bytearray()
        for i in range(0, len(self.bits), 8):
            b = 0
            for bit in self.bits[i:i + 8]:
                b = (b << 1) | bit
            out.append(b)
        return bytes(out)


def test_hevc_sps_ptl_sub_layer_flags_read_in_order():
    bw = _BitWriter()
    bw.put(4, 0)          # sps_video_parameter_set_id
    bw.put(3, 2)          # sps_max_sub_layers_minus1 = 2
    bw.put(1, 1)          # temporal_id_nesting_flag
    bw.put(8, 0)          # general profile space/tier/profile_idc
    bw.put(32, 0)         # constraint flags
    bw.put(48, 0)         # more constraint flags
    bw.put(8, 0)          # level_idc
    # interleaved sub-layer flags: p0=1 l0=0 p1=1 l1=0
    for profile_present, level_present in ((1, 0), (1, 0)):
        bw.put(1, profile_present)
        bw.put(1, level_present)
    bw.put(12, 0)         # reserved_zero_2bits for layers 2..7
    bw.put(88, 0)         # profile payload for sub-layer 0
    bw.put(88, 0)         # profile payload for sub-layer 1
    bw.ue(0)              # sps_seq_parameter_set_id
    bw.ue(1)              # chroma_format_idc
    bw.ue(16)             # pic_width_in_luma_samples
    bw.ue(8)              # pic_height_in_luma_samples
    nal = _hevc_nal(33, bw.to_bytes())
    parsed = H.parse_sps(nal, hevc=True)
    assert parsed and parsed["width"] == 16 and parsed["height"] == 8, parsed


# ---------------------------------------------------------------------------
# R-15 / F-15 — audio codec decoding
# ---------------------------------------------------------------------------

def test_wav_junk_chunk_at_eof_does_not_abort_audio_module(tmp_path):
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
    wav = (b"RIFF" + struct.pack("<I", 36) + b"WAVE"
           + b"fmt " + struct.pack("<I", 16) + fmt
           + b"JUNK" + struct.pack("<I", 1024))
    p = tmp_path / "junk_eof.wav"
    p.write_bytes(wav)
    rep = analyze(p)
    cov = coverage_for(rep, "AUD-WAV-STRUCT")
    assert cov and cov[0]["status"] != "unavailable", cov
    assert not rep.get("errors"), rep.get("errors")


def test_decode_pcm_endian_and_signed8_helpers():
    mono, _st, _low, _rails = audio._decode_pcm_bytes(
        struct.pack(">hh", 0x1234, -0x0100), 16, 1, 1, endian=">")
    assert mono is not None
    assert abs(float(mono[0]) - 0x1234 / 32768.0) < 1e-6
    assert abs(float(mono[1]) + 0x0100 / 32768.0) < 1e-6
    mono8, _st, _low, _rails = audio._decode_pcm_bytes(
        b"\x80\x7f", 8, 1, 1, signed8=True)
    assert float(mono8[0]) == -1.0
    assert abs(float(mono8[1]) - 127 / 128.0) < 1e-6
    raw24 = (0x123456).to_bytes(3, "big") + (-2 & 0xFFFFFF).to_bytes(3, "big")
    mono24, _st, _low, _rails = audio._decode_pcm_bytes(raw24, 24, 1, 1, endian=">")
    assert abs(float(mono24[0]) - 0x123456 / 8388608.0) < 1e-7
    assert abs(float(mono24[1]) + 2 / 8388608.0) < 1e-9


def _aiff_with_24bit(tmp_path):
    exp, mant = 0x400B, 8000 << 51  # 8000 Hz as an 80-bit extended float
    comm_body = (struct.pack(">hIh", 1, 2, 24)
                 + struct.pack(">HQ", exp, mant))
    assert len(comm_body) == 18
    samples = (0x123456).to_bytes(3, "big") + (-2 & 0xFFFFFF).to_bytes(3, "big")
    ssnd_body = struct.pack(">II", 0, 0) + samples
    chunks = (b"COMM" + struct.pack(">I", len(comm_body)) + comm_body
              + b"SSND" + struct.pack(">I", len(ssnd_body)) + ssnd_body)
    form = b"FORM" + struct.pack(">I", 4 + len(chunks)) + b"AIFF" + chunks
    p = tmp_path / "s24.aiff"
    p.write_bytes(form)
    return p


def test_aiff_24bit_samples_decode_big_endian(tmp_path):
    p = _aiff_with_24bit(tmp_path)
    rep = analyze(p)
    cov = coverage_for(rep, "AUD-AIFF-STRUCT")
    assert cov and cov[0]["status"] == "ran", cov
    assert cov[0]["details"]["fmt"]["bits"] == 24
    assert not rep.get("errors"), rep.get("errors")


def test_au_pcm16_big_endian_decodes(tmp_path):
    pcm = struct.pack(">hh", 0x1234, -0x100)
    au = b".snd" + struct.pack(">IIIII", 24, len(pcm), 3, 8000, 1) + pcm
    p = tmp_path / "s16.au"
    p.write_bytes(au)
    rep = analyze(p)
    cov = coverage_for(rep, "AUD-AIFF-STRUCT")
    assert cov and cov[0]["status"] == "ran", cov
    assert cov[0]["details"]["encoding"] == 3
    assert not rep.get("errors"), rep.get("errors")


def test_mp3_mpeg1_layer1_frame_length(tmp_path):
    # Layer I, MPEG1, 128 kbps @ 44.1 kHz -> (12*128000//44100)*4 = 136 B.
    frame = b"\xff\xff\x40\x00" + bytes(132)
    p = tmp_path / "layer1.mp3"
    p.write_bytes(frame * 2)
    rep = analyze(p)
    cov = coverage_for(rep, "AUD-MP3-STRUCT")[0]
    assert cov["details"]["mpeg_frames"] == 2, cov["details"]
    assert cov["details"]["last_frame_end"] == 272, cov["details"]
    assert not findings_for(rep, "AUD-MP3-003")


def test_mp3_mpeg2_layer3_frame_length(tmp_path):
    # MPEG2 Layer III, 64 kbps @ 22.05 kHz -> 72*64000//22050 = 208 B.
    frame = b"\xff\xf3\x80\x00" + bytes(204)
    p = tmp_path / "layer3_mpeg2.mp3"
    p.write_bytes(frame * 2)
    rep = analyze(p)
    cov = coverage_for(rep, "AUD-MP3-STRUCT")[0]
    assert cov["details"]["mpeg_frames"] == 2, cov["details"]
    assert cov["details"]["last_frame_end"] == 416, cov["details"]
    assert not findings_for(rep, "AUD-MP3-003")


# ---------------------------------------------------------------------------
# R-16 / F-16 — audio battery thresholds, features, and RIFF bounds
# ---------------------------------------------------------------------------

def test_logmel_spec_sizes_to_short_input_and_handles_tiny():
    assert audio._logmel_spec(np.zeros(32), 8000) is None
    mel = audio._logmel_spec(np.random.default_rng(0).normal(size=128), 8000)
    assert mel is not None
    log_mel, freqs, P = mel
    assert log_mel.shape[0] == 40
    assert log_mel.shape[1] >= 1
    assert freqs[-1] == 4000.0
    assert P.shape[0] == len(freqs)


def test_mel_centers_are_monotonic_in_band():
    cs = audio._mel_centers(8000, 40)
    assert len(cs) == 40
    assert cs[0] >= 50
    assert cs[-1] <= 4000
    assert np.all(np.diff(cs) > 0)


def test_full_band_nyquist_signal_does_not_trip_hard_edge(tmp_path):
    sr = 44100
    x = np.tile(np.array([12000, -12000], dtype=np.int16), 2048)
    p = tmp_path / "nyquist.wav"
    p.write_bytes(build_wav(x, sr=sr))
    rep = analyze(p)
    assert not findings_for(rep, "AUD-GEN-003"), \
        [f["title"] for f in findings_for(rep, "AUD-GEN-003")]


def test_single_rail_sample_is_not_a_generative_rail_finding(tmp_path):
    sr = 8000
    x = np.zeros(4000, dtype=np.int16)
    x[10] = 32767
    p = tmp_path / "one_rail.wav"
    p.write_bytes(build_wav(x, sr=sr))
    rep = analyze(p)
    assert not findings_for(rep, "AUD-GEN-001")


def test_wav_declared_riff_size_longer_than_file_is_truncated(tmp_path):
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
    data = b"\x00\x00" * 100
    wav = (b"RIFF" + struct.pack("<I", 4000) + b"WAVE"
           + b"fmt " + struct.pack("<I", 16) + fmt
           + b"data" + struct.pack("<I", len(data)) + data)
    p = tmp_path / "truncated_riff.wav"
    p.write_bytes(wav)
    rep = analyze(p)
    found = findings_for(rep, "AUD-WAV-002")
    assert any("truncated" in f["title"] for f in found), [f["title"] for f in found]


# ---------------------------------------------------------------------------
# R-17 / F-17 — AI-artifact bounds, ranks, NPY, NPCAP
# ---------------------------------------------------------------------------

def test_gguf_006_reversed_1600_keys_json_serialises(tmp_path):
    kv = [(b"k%05d" % i, i) for i in range(1605)][::-1]
    p = tmp_path / "big_order.gguf"
    p.write_bytes(_build_gguf_ordered(kv, []))
    rep = analyze(p)
    json.dumps(rep)
    cov = coverage_for(rep, "GGUF-006")[0]
    assert cov["details"]["kv_order_canonical"] is False
    assert cov["details"]["kv_rank_hex"].startswith("0x")


def test_gguf_out_of_bounds_tensor_flagged(tmp_path):
    blob = _build_gguf_ordered([], [(b"t", (16,), b"")])
    p = tmp_path / "oob.gguf"
    p.write_bytes(blob)
    rep = analyze(p)
    found = findings_for(rep, "GGUF-001")
    assert any("extends beyond end of file" in f["title"] for f in found), \
        [f["title"] for f in rep["findings"]]


def test_gguf_more_than_eight_dimensions_consumed_and_flagged(tmp_path):
    data = struct.pack("<4f", 1.0, 2.0, 3.0, 4.0)
    blob = _build_gguf_ordered([], [(b"t9", (1, 1, 1, 1, 1, 1, 1, 1, 4), data)])
    p = tmp_path / "dims9.gguf"
    p.write_bytes(blob)
    rep = analyze(p)
    assert any("dimensions" in f["title"] for f in findings_for(rep, "GGUF-001"))
    assert coverage_for(rep, "GGUF-STRUCT")[0]["status"] == "ran"


def test_safetensors_shape_span_mismatch_flagged(tmp_path):
    hdr = json.dumps({"weight": {"dtype": "F32", "shape": [4],
                                 "data_offsets": [0, 8]}}).encode()
    blob = struct.pack("<Q", len(hdr)) + hdr + bytes(8)
    p = tmp_path / "bad.safetensors"
    p.write_bytes(blob)
    rep = analyze(p)
    found = findings_for(rep, "SAFETENSORS-001")
    assert any("shape/dtype imply" in f["title"] for f in found), \
        [f["title"] for f in rep["findings"]]


def test_npy_big_endian_dtype_trailing_detected(tmp_path):
    header = b"{'descr': '>f4', 'fortran_order': False, 'shape': (64,), }"
    pad = (16 - ((10 + len(header) + 1) % 16)) % 16
    header = header + b" " * pad + b"\n"
    arr = np.arange(64, dtype=">f4").tobytes()
    blob = (b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header
            + arr + b"NPY-TRAILING")
    p = tmp_path / "be.npy"
    p.write_bytes(blob)
    rep = analyze(p)
    assert findings_for(rep, "LATENT-002"), [f["title"] for f in rep["findings"]]
    cov = coverage_for(rep, "LATENT-ENTROPY")[0]
    assert cov["details"]["tensor_table"]["dtype"] == ">f4"


def test_npcap_zero_variance_rmt_unavailable_not_crash(tmp_path):
    blob = build_npcap(np.zeros((16, 8), dtype="<f4"), cutoff_r=4)
    p = tmp_path / "zero.npcap"
    p.write_bytes(blob)
    rep = analyze(p)
    cov = coverage_for(rep, "NPCAP-RMT")
    assert cov and cov[0]["status"] in ("unavailable", "skipped"), cov
    assert not rep.get("errors"), rep.get("errors")


# ---------------------------------------------------------------------------
# R-18 / F-18 — pickle STACK_GLOBAL and ONNX bounds
# ---------------------------------------------------------------------------

def _pickle_stack_global(module: bytes, name: bytes) -> bytes:
    return (b"\x80\x04" + b"\x8c" + bytes([len(module)]) + module
            + b"\x8c" + bytes([len(name)]) + name + b"\x93" + b".")


def test_pickle_stack_global_os_system_flagged(tmp_path):
    p = tmp_path / "evil.pkl"
    p.write_bytes(_pickle_stack_global(b"os", b"system"))
    rep = analyze(p)
    found = findings_for(rep, "PICKLE-001")
    assert found and "STACK_GLOBAL" in found[0]["title"], [f["title"] for f in rep["findings"]]


def test_pickle_stack_global_prefix_boundary(tmp_path):
    # "requests.sessions" must not be whitelisted by the "re" prefix.
    p = tmp_path / "requests.pkl"
    p.write_bytes(_pickle_stack_global(b"requests", b"sessions"))
    rep = analyze(p)
    assert findings_for(rep, "PICKLE-001")
    # "os.path" is allowed by the "os" prefix.
    q = tmp_path / "ospath.pkl"
    q.write_bytes(_pickle_stack_global(b"os", b"path"))
    rep2 = analyze(q)
    assert not findings_for(rep2, "PICKLE-001")


def test_onnx_truncated_protobuf_is_finding_not_crash(tmp_path):
    p = tmp_path / "trunc.onnx"
    # >= 8 bytes so ONNX identification runs; the varint never terminates.
    p.write_bytes(b"\x08" + b"\x80" * 7)
    rep = analyze(p)
    assert findings_for(rep, "ONNX-001")
    assert not rep.get("errors"), rep.get("errors")
    assert AI._onnx_tensor_table(b"\x0a\x05abc") == []


# ---------------------------------------------------------------------------
# R-19 / F-19 — bitplane robustness
# ---------------------------------------------------------------------------

def test_bitplane_invalid_magic_candidates_do_not_consume_cap():
    plane = b"BZx" * 12 + b"BZh9" + bytes(4)
    hits = list(bitplane._magic_hits(plane, lambda: None))
    assert (36, "bzip2") in hits, hits


def test_bitplane_t1_accepts_one_byte_container_and_t2_knows_stgs():
    payload = b"x"
    cont = (utils.STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)
    hits = list(bitplane._verified_containers(cont, lambda: None))
    assert hits == [(0, len(payload))], hits
    magic_hits = list(bitplane._magic_hits(cont, lambda: None))
    assert any(name == "stgs" for _off, name in magic_hits), magic_hits


# ---------------------------------------------------------------------------
# R-20 / F-20 — NTFS ADS scan uses boot-sector MFT location
# ---------------------------------------------------------------------------

def test_ntfs_ads_scans_from_mft_lcn_cluster_offset(tmp_path):
    boot = bytearray(512)
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 0x0B, 512)
    boot[0x0D] = 1
    struct.pack_into("<Q", boot, 0x28, 100)
    struct.pack_into("<Q", boot, 0x30, 1)  # mft_lcn=1, cluster=512 -> 512
    rec = bytearray(1024)
    rec[0:4] = b"FILE"
    attr_off = 0x38
    struct.pack_into("<H", rec, 0x14, attr_off)
    struct.pack_into("<I", rec, 0x18, attr_off + 0x40)
    nm = "hiddenstream".encode("utf-16-le")
    a = bytearray(0x40)
    struct.pack_into("<II", a, 0, 0x80, 0x40)
    a[8] = 0
    a[9] = len(nm) // 2
    struct.pack_into("<H", a, 10, 0x18)
    struct.pack_into("<I", a, 16, 777)
    a[0x18:0x18 + len(nm)] = nm
    rec[attr_off:attr_off + 0x40] = a
    p = tmp_path / "vol.img"
    p.write_bytes(bytes(boot) + bytes(rec))
    rep = analyze(p)
    found = findings_for(rep, "NTFS-ADS-001")
    assert found and found[0]["evidence"]["stream_name"] == "hiddenstream"
    cov = coverage_for(rep, "NTFS-ADS")[0]
    assert cov["details"]["mft_offset"] == 512
    assert cov["details"]["scan_start"] == 512
    assert cov["details"]["fallback_scan_from_zero"] is False


# ---------------------------------------------------------------------------
# R-22 / F-22 — silent caps become visible coverage/gaps
# ---------------------------------------------------------------------------

def test_max_findings_cap_records_findings_cap_coverage():
    rep = analyze("demo/samples/png-lsb-stego.png", max_findings=1)
    cov = coverage_for(rep, "FINDINGS-CAP")
    assert cov and cov[0]["partial"] is True, cov
    assert any("max_findings" in c.get("reason", "") for c in cov)
    strict = analyze("demo/samples/png-lsb-stego.png", max_findings=1, strict_coverage=True)
    assert strict["verdict"] == "ERROR-INCOMPLETE"


def test_zip_entry_cap_marks_entries_check_partial(tmp_path):
    from util import build_zip
    blob = build_zip({f"f{i:02d}.txt": b"x" for i in range(40)})
    p = tmp_path / "many.zip"
    p.write_bytes(blob)
    rep = analyze(p)
    cov = coverage_for(rep, "ZIP-ENTRIES")[0]
    assert cov["partial"] is True
    assert "capped" in cov.get("reason", "")
