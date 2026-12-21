import json
import struct
import zipfile

import numpy as np
import pytest

from conftest import analyze, findings_for, coverage_for, all_coverage
from util import build_npcap, build_regf, build_safetensors, build_zip


# ---------------------------------------------------------------------------
# AI artifacts
# ---------------------------------------------------------------------------

def test_safetensors_clean_and_ai_coverage(tmp_path):
    rng = np.random.default_rng(0)
    w = rng.normal(0, 0.02, (256, 64)).astype(np.float32)
    p = tmp_path / "model.safetensors"
    p.write_bytes(build_safetensors({"weight": w}, metadata={"format": "pt"}))
    rep = analyze(p)
    assert rep["verdict"] == "CLEAN", [f["title"] for f in rep["findings"]]
    ai = coverage_for(rep, "AI-TENSOR-PROBE")
    assert ai and ai[0]["status"] in ("negative", "positive") and ai[0]["partial"] is True
    for cid in ("SAFETENSORS-STRUCT", "TENSOR-SPECTRAL-TAIL", "TENSOR-QIM-LATTICE", "TENSOR-RMT-BULK"):
        assert coverage_for(rep, cid), f"missing coverage for {cid}"


def test_safetensors_qim_lattice_detected(tmp_path):
    rng = np.random.default_rng(1)
    w = (np.round(rng.normal(0, 0.02, (512, 64)) / 0.001) * 0.001).astype(np.float32)
    p = tmp_path / "lattice.safetensors"
    p.write_bytes(build_safetensors({"weight": w}))
    rep = analyze(p)
    f = findings_for(rep, "AI-TENSOR-002")
    assert f and f[0]["severity"] in ("LOW", "MEDIUM")
    assert coverage_for(rep, "AI-TENSOR-PROBE")[0]["status"] == "positive"
    # experimental rules are capped at MEDIUM
    assert all(x["severity"] in ("LOW", "MEDIUM") for x in rep["findings"])


def test_safetensors_trailing_zip_polyglot(tmp_path):
    rng = np.random.default_rng(2)
    w = rng.normal(0, 0.02, (64, 64)).astype(np.float32)
    z = build_zip({"payload.txt": b"hidden in safetensors overlay"})
    p = tmp_path / "poly.safetensors"
    p.write_bytes(build_safetensors({"w": w}, trailing=z))
    rep = analyze(p)
    f = findings_for(rep, "SAFETENSORS-005")
    assert f and f[0]["severity"] == "MEDIUM"
    assert rep["children"] and any("zip" in [i["format_id"] for i in ch["identifications"]]
                                   for ch in rep["children"])


def test_safetensors_metadata_blob(tmp_path):
    import base64
    inner = build_zip({"x.txt": b"x"})
    p = tmp_path / "meta.safetensors"
    p.write_bytes(build_safetensors({"w": np.zeros((16, 16), dtype=np.float32)},
                                    metadata={"note": base64.b64encode(inner).decode() * 2}))
    rep = analyze(p)
    assert findings_for(rep, "SAFETENSORS-004")


def test_npcap_clean_vs_injected_tail(tmp_path):
    rng = np.random.default_rng(3)
    n_pkt, dim, cutoff = 256, 64, 28
    clean = rng.normal(0, 0.05, (n_pkt, dim)).astype(np.float32)
    p = tmp_path / "clean.npcap"
    p.write_bytes(build_npcap(clean, cutoff))
    rep = analyze(p)
    assert rep["verdict"] == "CLEAN"
    assert coverage_for(rep, "AI-TENSOR-PROBE")[0]["status"] == "negative"
    steg = clean.copy()
    d = dim - cutoff
    v = rng.normal(0, 1, d)
    u = rng.normal(0, 1, n_pkt)
    steg[:, cutoff:] += (np.outer(u, v) * 0.15).astype(np.float32)
    p2 = tmp_path / "steg.npcap"
    p2.write_bytes(build_npcap(steg, cutoff))
    rep2 = analyze(p2)
    f = findings_for(rep2, "NPCAP-002")
    assert f and f[0]["severity"] in ("LOW", "MEDIUM")
    assert coverage_for(rep2, "AI-TENSOR-PROBE")[0]["status"] == "positive"
    # cap: experimental rules never HIGH
    assert all(x["severity"] in ("LOW", "MEDIUM") for x in rep2["findings"])


def test_npcap_crc_mismatch_and_truncated(tmp_path):
    rng = np.random.default_rng(4)
    raw = bytearray(build_npcap(rng.normal(0, 0.05, (32, 16)).astype(np.float32), 8))
    raw[-1] ^= 0xFF
    p = tmp_path / "badcrc.npcap"
    p.write_bytes(bytes(raw))
    rep = analyze(p)
    assert findings_for(rep, "NPCAP-001")
    p2 = tmp_path / "trunc.npcap"
    p2.write_bytes(bytes(raw[:20]))
    rep2 = analyze(p2)
    assert rep2["exit_code"] in (0, 1, 2, 4)
    assert rep2["coverage"]


def test_npy_trailing_data(tmp_path):
    arr = np.arange(1000, dtype=np.float32)
    raw = b"\x93NUMPY\x01\x00" + struct.pack("<H", len("{'descr': '<f4', 'fortran_order': False, 'shape': (1000,), }")) + \
          b"{'descr': '<f4', 'fortran_order': False, 'shape': (1000,), }" + arr.tobytes()
    p = tmp_path / "latent.npy"
    p.write_bytes(raw + b"LATENT-TRAILING-DATA-0123456789")
    rep = analyze(p)
    assert findings_for(rep, "LATENT-002")
    assert "npy" in [i["format_id"] for i in rep["identifications"]]


def test_gguf_metadata_and_trailing(tmp_path):
    # GGUF v3, 0 tensors, 1 string KV (general.name = "demo"), then trailing data
    def gstr(s):
        b = s.encode()
        return struct.pack("<Q", len(b)) + b
    kv = gstr("general.name") + struct.pack("<I", 8) + gstr("demo")
    data = b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + kv + b"GGUF-TRAILING-PAYLOAD-0123456789"
    p = tmp_path / "model.gguf"
    p.write_bytes(data)
    rep = analyze(p)
    assert coverage_for(rep, "GGUF-STRUCT")[0]["status"] == "ran"
    assert findings_for(rep, "GGUF-002")
    assert rep["children"], "trailing data should be recursed into"


def test_onnx_protobuf_strings(tmp_path):
    def varint(n):
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    def field(num, payload: bytes):
        return varint((num << 3) | 2) + varint(len(payload)) + payload
    import base64
    doc = base64.b64encode(build_zip({"a.txt": b"a"})).decode()
    data = field(2, b"demo-producer") + field(6, doc.encode())
    p = tmp_path / "model.onnx"
    p.write_bytes(data)
    rep = analyze(p)
    # extension-assisted ONNX identification
    assert "onnx" in [i["format_id"] for i in rep["identifications"]]
    assert coverage_for(rep, "ONNX-STRUCT")[0]["status"] in ("ran", "skipped", "unavailable")


# ---------------------------------------------------------------------------
# Registry hives
# ---------------------------------------------------------------------------

def test_regf_large_ace_payload_escalated(tmp_path):
    payload = b"SK-STASH-" + b"B" * 5000
    p = tmp_path / "skstash.hiv"
    p.write_bytes(build_regf([{"payload": payload}], bins_size=0x2000))
    rep = analyze(p)
    f = findings_for(rep, "REGF-ACE-001")
    assert f and f[0]["severity"] == "HIGH"
    assert f[0]["registry_match"]["entry_id"] == "sk-stash-ace-large"
    assert f[0]["evidence"]["ace_type"] == "0x12"
    assert rep["verdict"] == "SUSPECTED-STEGO"
    assert rep["exit_code"] == 3
    assert coverage_for(rep, "REGF-ACE")[0]["status"] == "ran"


def test_regf_small_ace_payload_is_low(tmp_path):
    p = tmp_path / "small.hiv"
    p.write_bytes(build_regf([{"payload": b"tiny"}], bins_size=0x1000))
    rep = analyze(p)
    f = findings_for(rep, "REGF-ACE-001")
    assert f and f[0]["severity"] == "LOW"
    assert rep["exit_code"] == 1


def test_regf_dedup_defeat_pattern(tmp_path):
    payload = b"C" * 1500
    p = tmp_path / "dedup.hiv"
    p.write_bytes(build_regf([{"payload": payload, "same_sd_trailer": 1},
                              {"payload": payload, "same_sd_trailer": 2},
                              {"payload": payload, "same_sd_trailer": 3}],
                             bins_size=0x4000))
    rep = analyze(p)
    f = findings_for(rep, "REGF-DEDUP-001")
    assert f and f[0]["severity"] == "HIGH"
    assert f[0]["registry_match"]["entry_id"] == "sk-stash-dedup-defeat-trailer"
    assert rep["verdict"] == "SUSPECTED-STEGO"


def test_regf_clean_and_integrity_checks(tmp_path):
    p = tmp_path / "empty.hiv"
    p.write_bytes(build_regf([], bins_size=0x1000))
    rep = analyze(p)
    assert rep["verdict"] == "CLEAN"
    p2 = tmp_path / "badck.hiv"
    p2.write_bytes(build_regf([], bins_size=0x1000, checksum_ok=False, seq_mismatch=True))
    rep2 = analyze(p2)
    assert findings_for(rep2, "REGF-001")
    assert rep2["exit_code"] >= 1


def test_regf_ace_payload_recursed(tmp_path):
    inner = build_zip({"flag.txt": b"flag{in_ace}"})
    payload = b"X" * 4000 + inner
    p = tmp_path / "acezip.hiv"
    p.write_bytes(build_regf([{"payload": payload}], bins_size=0x2000))
    rep = analyze(p)
    assert rep["children"], "ACE payload should be recursed into"
    assert any("zip" in [i["format_id"] for i in ch["identifications"]] for ch in rep["children"])


def test_ntfs_raw_volume_named_data_attribute(tmp_path):
    # minimal NTFS boot sector + one MFT record with a named $DATA attribute
    boot = bytearray(512)
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 0x0B, 512)
    boot[0x0D] = 8
    struct.pack_into("<Q", boot, 0x28, 128)
    struct.pack_into("<Q", boot, 0x30, 4)
    img = bytearray(boot) + bytearray(1024 * 8)
    rec_off = 0x400  # MFT record at 1024-aligned offset
    rec = bytearray(1024)
    rec[0:4] = b"FILE"
    attr_off = 0x38
    struct.pack_into("<H", rec, 0x14, attr_off)
    struct.pack_into("<I", rec, 0x18, attr_off + 0x40)
    nm = "secret".encode("utf-16-le")
    a = bytearray(0x40)
    struct.pack_into("<II", a, 0, 0x80, 0x40)
    a[8] = 0
    a[9] = len(nm) // 2
    struct.pack_into("<H", a, 10, 0x18)
    struct.pack_into("<I", a, 16, 1234)
    a[0x18:0x18 + len(nm)] = nm
    rec[attr_off:attr_off + 0x40] = a
    img[rec_off:rec_off + 1024] = rec
    p = tmp_path / "vol.img"
    p.write_bytes(bytes(img))
    rep = analyze(p)
    assert "ntfs" in [i["format_id"] for i in rep["identifications"]]
    f = findings_for(rep, "NTFS-ADS-001")
    assert f and f[0]["evidence"]["stream_name"] == "secret"
    assert coverage_for(rep, "NTFS-ADS")[0]["status"] == "ran"


# ---------------------------------------------------------------------------
# Mandatory AI coverage presence (reviewed-plan §9 test requirement)
# ---------------------------------------------------------------------------

def test_ai_coverage_record_for_every_carrier_class(tmp_path):
    from util import build_png, cover_rgb, build_wav
    rng = np.random.default_rng(5)
    samples = {
        "image": ("img.png", build_png(cover_rgb(32, 32, seed=6))),
        "audio": ("snd.wav", build_wav((np.sin(np.linspace(0, 50, 4000)) * 5000).astype(np.int16), sr=8000)),
        "tensor": ("m.safetensors", build_safetensors({"w": rng.normal(0, 0.02, (32, 32)).astype(np.float32)})),
        "text": ("note.txt", b"plain text file"),
        "archive": ("a.zip", build_zip({"x.txt": b"x"})),
    }
    for carrier, (name, data) in samples.items():
        p = tmp_path / name
        p.write_bytes(data)
        rep = analyze(p)
        cov = all_coverage(rep)
        ai = [c for c in cov if c["check_id"].startswith("AI-")]
        assert ai, f"{carrier}: no AI coverage record emitted"
        for c in ai:
            assert c["status"] in ("attempted", "positive", "negative", "n/a", "unavailable")
            assert "partial" in c
        if carrier in ("image", "audio", "tensor"):
            cid = {"image": "AI-IMAGE-PROBE", "audio": "AI-AUDIO-PROBE", "tensor": "AI-TENSOR-PROBE"}[carrier]
            assert any(c["check_id"] == cid for c in ai), f"{carrier}: missing {cid}"
            assert any(c["check_id"] == cid and c["partial"] is True for c in ai)
        else:
            assert any(c["status"] == "n/a" for c in ai), f"{carrier}: expected explicit n/a state"
        json.dumps(rep)  # must be serialisable
