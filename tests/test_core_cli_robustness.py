import base64
import hashlib
import json
import os
import struct
import zlib

import numpy as np
import pytest

from conftest import analyze, run_cli, findings_for, coverage_for, all_coverage, rule_ids
from util import (build_png, build_zip, build_safetensors, cover_rgb, embed_lsb_text,
                  sei_nal, h264_stream, UNKNOWN_UUID, X264_UUID)


REQUIRED_REPORT_KEYS = {
    "schema_version", "tool_version", "ruleset_version", "registry_version",
    "registry_sha256", "generated_at", "input", "options", "identifications",
    "findings", "coverage", "artifacts", "verdict", "exit_code",
}


# ---------------------------------------------------------------------------
# Verdict / exit-code semantics
# ---------------------------------------------------------------------------

def test_verdict_precedence_unit():
    from stegosaurus_rex.model import compute_verdict, compute_exit_code
    f_low = {"severity": "LOW", "category": "structure"}
    f_med_stego = {"severity": "MEDIUM", "category": "stego"}
    f_med_struct = {"severity": "MEDIUM", "category": "structure"}
    f_high = {"severity": "HIGH", "category": "stego"}
    f_info_marker = {"severity": "INFO", "category": "marker", "registry_match": {"action": "demote"}}
    assert compute_verdict([], [], [], False) == "CLEAN"
    assert compute_verdict([f_info_marker], [], [], False) == "BENIGN-MARKERS"
    assert compute_verdict([f_low], [], [], False) == "ANOMALOUS"
    assert compute_verdict([f_med_struct], [], [], False) == "ANOMALOUS"
    assert compute_verdict([f_med_stego], [], [], False) == "SUSPECTED-STEGO"
    assert compute_verdict([f_high], [], [], False) == "SUSPECTED-STEGO"
    assert compute_verdict([f_info_marker, f_high], [], [], False) == "SUSPECTED-STEGO"
    assert compute_verdict([f_high], [{"x": 1}], [], False) == "ERROR-INCOMPLETE"
    assert compute_verdict([], [], [{"x": 1}], True) == "ERROR-INCOMPLETE"
    assert compute_verdict([], [], [{"x": 1}], False) == "CLEAN"
    # exit codes: highest triggered severity wins; 4 wins over findings
    assert compute_exit_code("CLEAN", [], False) == 0
    assert compute_exit_code("ANOMALOUS", [f_low], False) == 1
    assert compute_exit_code("ANOMALOUS", [f_med_struct], False) == 2
    assert compute_exit_code("SUSPECTED-STEGO", [f_high], False) == 3
    assert compute_exit_code("ERROR-INCOMPLETE", [f_high], False) == 4
    assert compute_exit_code("SUSPECTED-STEGO", [f_high], True) == 4


def test_report_schema_and_coverage_mandatory(tmp_path):
    p = tmp_path / "hello.txt"
    p.write_bytes(b"just a plain text file\n")
    rep = analyze(p)
    assert REQUIRED_REPORT_KEYS <= set(rep)
    assert rep["verdict"] == "CLEAN" and rep["exit_code"] == 0
    assert rep["coverage"], "coverage is mandatory"
    assert rep["registry_version"] and len(rep["registry_sha256"]) == 64
    assert rep["input"]["hashes"]["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    json.dumps(rep)


def test_read_only_target_hygiene(tmp_path):
    p = tmp_path / "target.png"
    p.write_bytes(build_png(cover_rgb(48, 48, seed=1)))
    p.chmod(0o444)
    before = hashlib.sha256(p.read_bytes()).hexdigest()
    mtime = p.stat().st_mtime_ns
    rep = analyze(p)
    after = hashlib.sha256(p.read_bytes()).hexdigest()
    assert before == after
    assert p.stat().st_mtime_ns == mtime
    assert os.access(p, os.R_OK)
    assert rep["input"]["hashes"]["sha256"] == before


def test_user_marker_regex_escalates(tmp_path):
    p = tmp_path / "challenge.txt"
    p.write_bytes(b"some text with ANU{example_flag_123} inside\n")
    rep = analyze(p, markers=[__import__("re").compile(r"ANU\{[^}]+\}")])
    f = findings_for(rep, "TRIAGE-USER-MARKER")
    assert f and f[0]["severity"] == "HIGH"
    assert f[0]["category"] == "user-marker"
    assert rep["verdict"] == "SUSPECTED-STEGO" and rep["exit_code"] == 3


# ---------------------------------------------------------------------------
# Registry behaviour
# ---------------------------------------------------------------------------

def test_bundled_registry_schema():
    from stegosaurus_rex.registry import load_registry, BUNDLED_REGISTRY
    with open(BUNDLED_REGISTRY) as fh:
        doc = json.load(fh)
    for e in doc["entries"]:
        for key in ("id", "family", "match", "action", "severity_effect", "provenance",
                    "confidence", "added"):
            assert key in e, f"registry entry {e.get('id')} missing {key}"
        assert e["action"] in ("demote", "escalate", "cap-severity")
        assert e["severity_effect"] in ("INFO", "LOW", "MEDIUM", "HIGH")
        preds = e["match"].get("all")
        assert isinstance(preds, list) and preds
        for pred in preds:
            assert {"field", "op", "value"} <= set(pred)
    reg = load_registry()
    assert reg.version == "1.0.0"
    assert len(reg.entries) >= 20
    assert reg.by_id.get("sei-youtube-stamp-known-tail")


def test_user_registry_extension_and_override(tmp_path):
    from stegosaurus_rex.registry import load_registry
    extra = {
        "registry_version": "test-extra",
        "entries": [{
            "id": "test-demote-unknown", "family": "test",
            "match": {"all": [{"field": "uuid_prefix", "op": "equals",
                               "value": UNKNOWN_UUID.hex()[:28]}]},
            "action": "demote", "severity_effect": "INFO",
            "provenance": {"source": "unit test"}, "confidence": "LOW", "added": "2026-12-21",
        }]
    }
    p = tmp_path / "extra.json"
    p.write_text(json.dumps(extra))
    reg = load_registry(extra_paths=[str(p)])
    assert "test-demote-unknown" in reg.user_entry_ids
    # registry analysis turns the unknown UUID marker into a benign INFO marker
    h264 = h264_stream([(0, sei_nal([(5, UNKNOWN_UUID + b"12345678901234567890\x00")]))],
                       n_idr=1, n_nonidr=0)
    fpath = tmp_path / "unknown.h264"
    fpath.write_bytes(h264)
    rep = analyze(fpath, registry_extra=[str(p)])
    f = findings_for(rep, "H264-SEI-001")[0]
    assert f["severity"] == "INFO"
    assert f["registry_match"]["entry_id"] == "test-demote-unknown"
    assert f["registry_match"]["source"] == "user"
    assert rep["verdict"] == "BENIGN-MARKERS"


def test_registry_signed_update_fail_closed(tmp_path):
    from stegosaurus_rex.registry import load_registry
    # unreachable update URL must never block analysis; bundled registry stays
    reg = load_registry(update_url="http://127.0.0.1:9/registry.json")
    assert reg.version == "1.0.0"
    assert any("registry update" in n for n in reg.notes)


def test_registry_ed25519_verify_unit():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from stegosaurus_rex.registry import _verify_detached, load_registry
    from stegosaurus_rex.utils import canonical_json_bytes
    with open(__import__("stegosaurus_rex.registry", fromlist=["BUNDLED_REGISTRY"]).BUNDLED_REGISTRY) as fh:
        doc = json.load(fh)
    key = Ed25519PrivateKey.generate()
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    sig = base64.b64encode(key.sign(canonical_json_bytes(doc))).decode()
    assert _verify_detached(doc, sig, pem) is True
    tampered = json.loads(json.dumps(doc))
    tampered["entries"][0]["severity_effect"] = "HIGH"
    assert _verify_detached(tampered, sig, pem) is False


# ---------------------------------------------------------------------------
# CLI behaviour
# ---------------------------------------------------------------------------

def test_cli_exit_codes(tmp_path):
    clean = tmp_path / "clean.txt"
    clean.write_text("nothing hidden here\n")
    r = run_cli(["--json", "-", str(clean)])
    assert r.returncode == 0
    d = json.loads(r.stdout)
    assert d["verdict"] == "CLEAN"

    low = tmp_path / "stub.h264"
    low.write_bytes(h264_stream([(0, sei_nal([(5, X264_UUID + b"x264 - core 155 r2901 7d0ff22\x00")]))],
                                n_idr=2, n_nonidr=0))
    r = run_cli(["--json", "-", str(low)])
    assert r.returncode == 1

    med = tmp_path / "unknown.h264"
    med.write_bytes(h264_stream([(0, sei_nal([(5, UNKNOWN_UUID + b"12345678901234567890\x00")]))],
                                n_idr=2, n_nonidr=0))
    r = run_cli(["--json", "-", str(med)])
    assert r.returncode == 2

    high = tmp_path / "payload.h264"
    high.write_bytes(h264_stream([(0, sei_nal([(5, UNKNOWN_UUID + b"this is a hidden textual payload")]))],
                                 n_idr=2, n_nonidr=0))
    r = run_cli(["--json", "-", str(high)])
    assert r.returncode == 3

    r = run_cli(["--json", "-", str(tmp_path / "does-not-exist.bin")])
    assert r.returncode == 4
    d = json.loads(r.stdout)
    assert d["verdict"] == "ERROR-INCOMPLETE"
    assert d["errors"]


def test_cli_reports_sarif_and_golden_normalisation(tmp_path):
    p = tmp_path / "payload.h264"
    p.write_bytes(h264_stream([(0, sei_nal([(5, UNKNOWN_UUID + b"payload text here!" )]))],
                              n_idr=1, n_nonidr=0))
    json_path = tmp_path / "out.json"
    sarif_path = tmp_path / "out.sarif"
    r = run_cli(["--json", str(json_path), "--sarif", str(sarif_path), "--quiet", str(p)])
    assert r.returncode == 3
    d = json.loads(json_path.read_text())
    s = json.loads(sarif_path.read_text())
    assert s["version"] == "2.1.0"
    assert s["runs"][0]["results"]
    assert any(res["ruleId"].startswith("H264-SEI") for res in s["runs"][0]["results"])
    # golden normalisation: two runs compare equal after normalisation
    from stegosaurus_rex.model import normalize_for_golden
    d2 = analyze(p)
    assert normalize_for_golden(d) == normalize_for_golden(d2)
    # CLI --normalize-golden still emits JSON
    r2 = run_cli(["--json", "-", "--normalize-golden", str(p)])
    norm = json.loads(r2.stdout)
    assert "generated_at" not in norm
    assert norm["verdict"] == d["verdict"]


def test_cli_batch_mode(tmp_path):
    d = tmp_path / "batch"
    d.mkdir()
    (d / "clean.txt").write_text("hello\n")
    (d / "stego.png").write_bytes(build_png(embed_lsb_text(cover_rgb(64, 64, seed=2),
                                                           b"batch payload text!")))
    (d / "sub").mkdir()
    (d / "sub" / "clean2.txt").write_text("more text\n")
    out = tmp_path / "batch.json"
    r = run_cli(["--json", str(out), "--quiet", str(d)])
    batch = json.loads(out.read_text())
    assert batch["mode"] == "batch"
    assert batch["aggregate"]["files"] == 3
    assert len(batch["files"]) == 3
    assert batch["aggregate"]["verdicts"].get("SUSPECTED-STEGO") == 1
    assert batch["verdict"] == "SUSPECTED-STEGO"
    assert r.returncode == 2


def test_cli_strict_coverage_and_module_disable(tmp_path):
    p = tmp_path / "doc.txt"
    p.write_text("plain text\n")
    r = run_cli(["--json", "-", "--strict-coverage", "--skip-modules", "textdoc", str(p)])
    d = json.loads(r.stdout)
    assert d["verdict"] == "ERROR-INCOMPLETE"
    assert r.returncode == 4
    r2 = run_cli(["--json", "-", "--skip-modules", "textdoc", str(p)])
    d2 = json.loads(r2.stdout)
    assert d2["verdict"] == "CLEAN"
    assert r2.returncode == 0


def test_cli_list_checks_and_version():
    r = run_cli(["--list-checks"])
    assert r.returncode == 0
    text = r.stdout.decode()
    for cid in ("H264-SEI-PARSE", "TRIAGE-ENTROPY", "IMG-LSB-STATS", "AI-TENSOR-PROBE",
                "REGF-ACE", "PCAP-IPID"):
        assert cid in text
    r = run_cli(["--version"])
    assert r.returncode == 0 and b"stegosaurus-rex" in r.stdout.lower()


def test_cli_workdir_and_artifacts(tmp_path):
    png = build_png(cover_rgb(64, 64, seed=3))
    z = build_zip({"secret.txt": b"flag{artifact}"})
    p = tmp_path / "poly.png"
    p.write_bytes(png + z)
    wd = tmp_path / "wd"
    out = tmp_path / "out.json"
    r = run_cli(["--json", str(out), "--workdir", str(wd), "--no-text", str(p)])
    d = json.loads(out.read_text())
    assert d["artifacts"], "artifacts should be recorded"
    assert wd.is_dir()
    assert list(wd.rglob("artifacts/*")), "artifact files should be persisted under the workdir"
    # target untouched
    assert p.read_bytes() == png + z
    assert r.returncode >= 2


# ---------------------------------------------------------------------------
# Robustness corpus
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,data", [
    ("empty.bin", b""),
    ("random.bin", os.urandom(4096)),
    ("zeros.bin", b"\x00" * 200000),
    ("trunc.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00"),
    ("trunc.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"),
    ("trunc.zip", b"PK\x03\x04\x14\x00\x00\x00"),
    ("trunc.pdf", b"%PDF-1.4\n1 0 obj\n<< /Length 999 >>\nstream\nabc"),
    ("trunc.mp4", b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08moov"),
    ("trunc.h264", b"\x00\x00\x00\x01\x67\x64\x00\x0a\x00\x00\x00\x01\x06\x05"),
    ("trunc.wav", b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00"),
    ("trunc.hiv", b"regf" + b"\x00" * 100),
    ("trunc.tar", b"x" * 513),
    ("trunc.safetensors", struct.pack("<Q", 100) + b'{"a":'),
    ("trunc.npcap", b"NPCP\x01\x00" + b"\x00" * 10),
    ("trunc.gif", b"GIF89a"),
    ("trunc.bmp", b"BM\x00\x00"),
    ("trunc.ttf", b"\x00\x01\x00\x00\x00\x02"),
    ("trunc.7z", b"7z\xbc\xaf\x27\x1c"),
])
def test_malformed_inputs_never_crash(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    rep = analyze(p)
    assert set(rep["verdict"] for _ in [0]) <= {"CLEAN", "BENIGN-MARKERS", "ANOMALOUS",
                                               "SUSPECTED-STEGO", "ERROR-INCOMPLETE"}
    assert 0 <= rep["exit_code"] <= 4
    assert rep["coverage"], "coverage must always be emitted"
    json.dumps(rep)


def test_deep_polyglot_recursion_bounded(tmp_path):
    png = build_png(cover_rgb(32, 32, seed=4))
    inner = build_zip({"x.txt": b"innermost"})
    mid_png = png + build_zip({"inner.png": png + inner})
    p = tmp_path / "deep.png"
    p.write_bytes(mid_png)
    rep = analyze(p, recursion_depth=2)
    assert rep["children"]
    # loop-guard / depth cap keeps the tree bounded
    def count(node):
        return 1 + sum(count(ch) for ch in node.get("children", []))
    assert count(rep) <= 12
    assert rep["exit_code"] >= 2


def test_symlink_and_unreadable_target(tmp_path):
    src = tmp_path / "real.txt"
    src.write_text("hello\n")
    link = tmp_path / "link.txt"
    link.symlink_to(src)
    rep = analyze(link)
    assert rep["verdict"] == "CLEAN"
    unreadable = tmp_path / "secret.txt"
    unreadable.write_text("data\n")
    unreadable.chmod(0o000)
    try:
        if os.geteuid() != 0:
            rep2 = analyze(unreadable)
            assert rep2["verdict"] == "ERROR-INCOMPLETE"
            assert rep2["exit_code"] == 4
            assert rep2["errors"]
    finally:
        unreadable.chmod(0o644)


def test_ai_probe_learned_model_hook(tmp_path):
    # supply a learned probe (.npz with w,b) — coverage becomes non-partial
    import numpy as np
    rng = np.random.default_rng(0)
    model = tmp_path / "probe.npz"
    np.savez(model, w=rng.normal(0, 0.01, 9), b=np.array([-1.0]))
    p = tmp_path / "img.png"
    p.write_bytes(build_png(cover_rgb(64, 64, seed=5)))
    rep = analyze(p, ai_probe_model=str(model))
    ai = coverage_for(rep, "AI-IMAGE-PROBE")[0]
    assert ai["partial"] is False
    assert ai["status"] in ("negative", "positive")
    assert (ai.get("details") or {}).get("learned_probe_score") is not None
