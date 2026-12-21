import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import analyze, findings_for, coverage_for, rule_ids
from util import (UNKNOWN_UUID, X264_UUID, PPS_NAL, IDR_SLICE, NONIDR_SLICE,
                  sei_nal, h264_stream, youtube_uuid, build_zip, sps_nal)


def _sei_uuid(uuid: bytes, rem: bytes, trailer_empty_128: bool = False) -> bytes:
    return sei_nal([(5, uuid + rem)], trailer_empty_128=trailer_empty_128)


def test_x264_real_stream_is_benign(tmp_path):
    h264 = shutil.which("ffmpeg")
    if not h264:
        pytest.skip("ffmpeg not installed")
    p = tmp_path / "x264.h264"
    subprocess.run([h264, "-v", "error", "-y", "-f", "lavfi", "-i",
                    "testsrc2=duration=1:size=160x90:rate=10", "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", "-f", "h264", str(p)], check=True, timeout=60)
    rep = analyze(p)
    assert rep["verdict"] == "BENIGN-MARKERS"
    assert rep["exit_code"] == 0
    f = findings_for(rep, "H264-SEI-001")
    assert f and f[0]["severity"] == "INFO"
    assert f[0]["registry_match"]["entry_id"] == "sei-x264-real-encoder"
    assert coverage_for(rep, "H264-SEI-PARSE")[0]["status"] == "ran"
    assert coverage_for(rep, "H264-SEI-HEURISTICS")[0]["status"] == "ran"
    ai = [c for c in rep["coverage"] if c["check_id"].startswith("AI-")]
    assert ai and ai[0]["status"] in ("attempted", "negative", "positive")
    # full x264 signature is a real encoder SEI, not a fabricated stub
    sig = [x for x in rep["findings"] if x["rule_id"] == "H264-SEI-003"]
    assert sig and sig[0]["severity"] == "INFO"
    assert sig[0]["evidence"]["full_x264_signature"] is True


def test_youtube_stamp_fixture_classifies_benign(tmp_path):
    stamp = _sei_uuid(youtube_uuid("bdab"), b"10940707075372865514\x00",
                      trailer_empty_128=True)
    stub = _sei_uuid(X264_UUID, b"x264 - core 165\x00")
    stream = h264_stream([(0, stamp), (1, stub), (2, stamp), (2, stub),
                          (4, stamp), (4, stub)], n_idr=3, n_nonidr=2)
    p = tmp_path / "youtube.h264"
    p.write_bytes(stream)
    rep = analyze(p)
    assert rep["verdict"] == "BENIGN-MARKERS"
    assert rep["exit_code"] == 0
    assert not [f for f in rep["findings"] if f["severity"] in ("LOW", "MEDIUM", "HIGH")]
    marker = findings_for(rep, "H264-SEI-001")
    assert marker and marker[0]["severity"] == "INFO"
    assert marker[0]["registry_match"]["entry_id"] == "sei-youtube-stamp-known-tail"
    assert "10940707075372865514" in marker[0]["title"]
    # cadence: once per IDR
    assert marker[0]["details"]["cadence"]["once_per_idr"] is True
    stub_f = findings_for(rep, "H264-SEI-003")
    assert stub_f and stub_f[0]["severity"] == "INFO"
    assert stub_f[0]["registry_match"]["entry_id"] == "sei-x264-stub-165-youtube"


def test_youtube_unknown_tail_capped_low(tmp_path):
    stamp = _sei_uuid(youtube_uuid("ffff"), b"12345678901234567890\x00",
                      trailer_empty_128=True)
    stream = h264_stream([(0, stamp)], n_idr=2, n_nonidr=0)
    p = tmp_path / "yt_new.h264"
    p.write_bytes(stream)
    rep = analyze(p)
    f = findings_for(rep, "H264-SEI-001")[0]
    assert f["severity"] == "LOW"
    assert f["registry_match"]["entry_id"] == "sei-youtube-stamp-unknown-tail"
    assert rep["verdict"] == "ANOMALOUS"
    assert rep["exit_code"] == 1


def test_unknown_structured_uuid_is_anomalous(tmp_path):
    marker = _sei_uuid(UNKNOWN_UUID, b"98765432109876543210\x00")
    stream = h264_stream([(0, marker), (2, marker)], n_idr=2, n_nonidr=1)
    p = tmp_path / "unknown.h264"
    p.write_bytes(stream)
    rep = analyze(p)
    f = findings_for(rep, "H264-SEI-001")
    assert f and f[0]["severity"] == "MEDIUM"
    assert f[0]["evidence"]["uuid_forensics"]["version"] == 2
    assert f[0]["evidence"]["uuid_forensics"]["dce_version_with_rfc_variant"] is True
    ev = f[0]["evidence"]
    assert ev.get("serial") == "98765432109876543210"
    assert "serial_forensics" in ev
    assert rep["verdict"] == "ANOMALOUS"
    assert rep["exit_code"] == 2


def test_unknown_uuid_text_payload_is_high(tmp_path):
    msg = b"meet at midnight near the old pier"
    marker = _sei_uuid(UNKNOWN_UUID, msg)
    stream = h264_stream([(0, marker)], n_idr=2, n_nonidr=0)
    p = tmp_path / "payload.h264"
    p.write_bytes(stream)
    rep = analyze(p, workdir=str(tmp_path / "wd"))
    f = findings_for(rep, "H264-SEI-008")
    assert f and f[0]["severity"] == "HIGH"
    assert rep["verdict"] == "SUSPECTED-STEGO"
    assert rep["exit_code"] == 3
    assert any(a["kind"] == "sei-payload-text" for a in rep["artifacts"])
    # marker regex escalates
    rep2 = analyze(p, markers=[__import__("re").compile(r"midnight")])
    assert any(x["rule_id"] == "TRIAGE-USER-MARKER" and x["severity"] == "HIGH"
               for x in rep2["findings"])


def test_sei_payload_with_embedded_zip_is_high_and_recursed(tmp_path):
    z = build_zip({"secret.txt": b"flag{inside_sei}"})
    marker = _sei_uuid(UNKNOWN_UUID, z)
    stream = h264_stream([(0, marker)], n_idr=2, n_nonidr=0)
    p = tmp_path / "zip_in_sei.h264"
    p.write_bytes(stream)
    rep = analyze(p)
    f = findings_for(rep, "H264-SEI-008")
    assert f and f[0]["severity"] == "HIGH"
    assert rep["children"], "embedded ZIP should be recursed into"
    assert any("zip" in [i["format_id"] for i in ch["identifications"]]
               for ch in rep["children"])
    assert rep["exit_code"] == 3


def test_fabricated_stub_alone_is_low_not_high(tmp_path):
    stub = _sei_uuid(X264_UUID, b"x264 - core 155 r2901 7d0ff22\x00")
    stream = h264_stream([(0, stub)], n_idr=2, n_nonidr=0)
    p = tmp_path / "stub_alone.h264"
    p.write_bytes(stream)
    rep = analyze(p)
    sig = findings_for(rep, "H264-SEI-003")
    assert sig and sig[0]["severity"] == "LOW"
    assert sig[0]["evidence"]["platform_evidence"] is False
    assert rep["verdict"] in ("ANOMALOUS", "BENIGN-MARKERS")
    assert rep["exit_code"] <= 1
    assert not any(f["severity"] == "HIGH" for f in rep["findings"])


def test_marker_cadence_mid_gop(tmp_path):
    marker = _sei_uuid(UNKNOWN_UUID, b"12345678901234567890\x00")
    # pictures: 0=IDR, 1=non-IDR, 2=IDR, 3=non-IDR, 4=IDR, 5=non-IDR
    stream = h264_stream([(0, marker), (1, marker), (2, marker), (3, marker),
                          (4, marker)], n_idr=3, n_nonidr=3)
    p = tmp_path / "cadence.h264"
    p.write_bytes(stream)
    rep = analyze(p)
    cad = [f for f in rep["findings"] if f["rule_id"] == "H264-SEI-005"]
    assert cad and any("mid-GOP" in f["title"] for f in cad)
    assert rep["exit_code"] >= 1


def test_length_prefixed_avcc_stream(tmp_path):
    from util import escape_rbsp
    stream = h264_stream([(0, _sei_uuid(X264_UUID, b"x264 - core 165\x00"))],
                         n_idr=1, n_nonidr=1)
    # split Annex-B into NALs and length-prefix them (AVCC framing)
    parts = stream.split(b"\x00\x00\x00\x01")[1:]
    avcc = b"".join(len(p).to_bytes(4, "big") + p for p in parts if p)
    p = tmp_path / "stream.avcc"
    p.write_bytes(avcc)
    rep = analyze(p)
    idents = [i["format_id"] for i in rep["identifications"]]
    assert "h264-avcc" in idents
    assert findings_for(rep, "H264-SEI-001"), "SEI in AVCC stream should be found"


def test_truncated_sei_is_tolerated(tmp_path):
    # SEI NAL with a declared payload size larger than the data present
    raw = b"\x00\x00\x00\x01\x06" + bytes([5, 100]) + b"\x01\x02\x03"
    p = tmp_path / "trunc.h264"
    p.write_bytes(sps_nal() + PPS_NAL + raw + IDR_SLICE)
    rep = analyze(p)
    assert findings_for(rep, "H264-SEI-006"), "truncated SEI should be reported"
    assert rep["exit_code"] <= 4
    assert "H264-SEI-PARSE" in [c["check_id"] for c in rep["coverage"]]


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="ffmpeg not installed")
def test_mp4_real_avc_sei_extraction(tmp_path):
    p = tmp_path / "test.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
                    "testsrc2=duration=1:size=160x90:rate=10", "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", "-an", str(p)], check=True, timeout=60)
    rep = analyze(p)
    assert rep["verdict"] == "BENIGN-MARKERS"
    assert rep["exit_code"] == 0
    ident_ids = [i["format_id"] for i in rep["identifications"]]
    assert "mp4" in ident_ids
    assert findings_for(rep, "H264-SEI-001")
    assert coverage_for(rep, "MP4-SAMPLES")[0]["status"] == "ran"
    assert coverage_for(rep, "H264-SEI-PARSE")[0]["status"] == "ran"
    assert not rep["errors"]


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="ffmpeg not installed")
def test_mp4_trailing_overlay_is_detected_and_recursed(tmp_path):
    p = tmp_path / "test.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
                    "testsrc2=duration=0.5:size=160x90:rate=10", "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", str(p)], check=True, timeout=60)
    z = build_zip({"hidden.txt": b"payload"})
    p2 = tmp_path / "overlay.mp4"
    p2.write_bytes(p.read_bytes() + z)
    rep = analyze(p2)
    f = findings_for(rep, "MP4-009") or findings_for(rep, "TRIAGE-003")
    assert f and f[0]["severity"] == "MEDIUM"
    assert rep["verdict"] == "SUSPECTED-STEGO"
    assert rep["children"], "appended ZIP should be recursed into"


def test_mp4_truncated_no_crash(tmp_path):
    p = tmp_path / "test.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
                    "testsrc2=duration=0.5:size=160x90:rate=10", "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", str(p)], check=True, timeout=60) if shutil.which("ffmpeg") else pytest.skip("no ffmpeg")
    data = p.read_bytes()
    p2 = tmp_path / "trunc.mp4"
    p2.write_bytes(data[: len(data) // 2])
    rep = analyze(p2)
    assert rep["verdict"] in ("CLEAN", "BENIGN-MARKERS", "ANOMALOUS", "SUSPECTED-STEGO", "ERROR-INCOMPLETE")
    assert rep["coverage"]
    assert 0 <= rep["exit_code"] <= 4


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="ffmpeg not installed")
def test_hevc_x265_real_streams_are_benign(tmp_path):
    # libx265 present? try encoding; skip cleanly if encoder missing
    p = tmp_path / "x265.hevc"
    res = subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
                          "testsrc2=duration=1:size=160x90:rate=10", "-c:v", "libx265",
                          "-pix_fmt", "yuv420p", "-f", "hevc", str(p)],
                         capture_output=True, timeout=90)
    if res.returncode != 0 or not p.exists():
        pytest.skip("libx265 encoder not available")
    rep = analyze(p)
    assert rep["verdict"] == "BENIGN-MARKERS", [f["title"] for f in rep["findings"]]
    assert rep["exit_code"] == 0
    assert coverage_for(rep, "HEVC-SEI-PARSE")[0]["status"] == "ran"
    f = findings_for(rep, "HEVC-SEI-001") or findings_for(rep, "H264-SEI-001")
    assert f and f[0]["severity"] == "INFO"
    assert f[0]["registry_match"]["entry_id"] == "sei-x265-real-encoder"
    # MP4 with HEVC: hvcC arrays are parsed and the x265 SEI is recognised
    mp4 = tmp_path / "x265.mp4"
    res2 = subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
                           "testsrc2=duration=1:size=160x90:rate=10", "-c:v", "libx265",
                           "-pix_fmt", "yuv420p", "-an", str(mp4)],
                          capture_output=True, timeout=90)
    if res2.returncode == 0 and mp4.exists():
        rep2 = analyze(mp4)
        assert rep2["verdict"] == "BENIGN-MARKERS"
        f2 = findings_for(rep2, "HEVC-SEI-001") or findings_for(rep2, "H264-SEI-001")
        assert f2 and f2[0]["registry_match"]["entry_id"] == "sei-x265-real-encoder"
