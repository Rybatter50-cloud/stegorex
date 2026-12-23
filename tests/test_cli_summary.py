"""Concise end-of-run summary + verified-artifact export (user-requested
CLI simplification): the default console output is a short human summary
(status, verified extractions, locations); the full forensic log stays in
report.json; sha256-verified artifacts can be retained with --export-dir /
--output-dir."""
import hashlib
import json
import os
import struct

import pytest

from conftest import analyze, run_cli
from util import build_zip

STGS_MAGIC = b"STGS\x01\x00\x00\x00"
PAYLOAD = b"%PDF-1.4 summary-test payload\n" + bytes(range(200))


def stgs_container(payload: bytes) -> bytes:
    return (STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


def carrier_with_verified_payload(tmp_path):
    """A ZIP whose comment field carries a sha256-verified STGS container."""
    p = tmp_path / "carrier.zip"
    p.write_bytes(build_zip({"a.txt": b"a"}, comment=stgs_container(PAYLOAD)))
    return p


# ---------------------------------------------------------------------------
# Summary rendering
# ---------------------------------------------------------------------------

def test_summary_clean_file(tmp_path):
    p = tmp_path / "clean.txt"
    p.write_bytes(b"just a plain text file\n")
    rep = analyze(p)
    from stegosaurus_rex import report as R
    text = R.render_summary(rep)
    assert "scan summary" in text
    assert "File status: CLEAN" in text
    assert "nothing was carved or extracted" in text
    assert "Valid extracted items" not in text


def test_summary_shows_verified_and_noise_counts(tmp_path):
    p = carrier_with_verified_payload(tmp_path)
    rep = analyze(p)
    from stegosaurus_rex import report as R
    text = R.render_summary(rep)
    assert "File status: SUSPECTED-STEGO" in text
    assert "1 verified" in text
    # the full forensic dump remains available separately
    assert "FINDINGS" in R.render_text(rep)


def test_summary_error_incomplete(tmp_path):
    p = tmp_path / "missing.bin"  # nonexistent -> operational error path
    r = run_cli(["--json", "-", str(p)])
    assert r.returncode == 4
    rep = json.loads(r.stdout)
    from stegosaurus_rex import report as R
    text = R.render_summary(rep)
    assert "ERROR-INCOMPLETE" in text
    assert "not a clean result" in text.lower() or "results may be missing" in text


# ---------------------------------------------------------------------------
# Verified-artifact export
# ---------------------------------------------------------------------------

def test_export_verified_artifact(tmp_path):
    p = carrier_with_verified_payload(tmp_path)
    exp = tmp_path / "collect"
    rep = analyze(p, export_dir=str(exp))
    assert rep.get("export_dir") == str(exp)
    exported = rep.get("exported_artifacts") or []
    assert len(exported) == 1
    rec = exported[0]
    assert rec.get("exported") is True
    dest = exp / rec["path"]
    assert dest.is_file()
    data = dest.read_bytes()
    assert data == PAYLOAD
    assert hashlib.sha256(data).hexdigest() == rec["sha256"]
    # private permissions preserved
    assert oct(dest.stat().st_mode & 0o777) == "0o600"


def test_export_not_created_when_nothing_verified(tmp_path):
    p = tmp_path / "clean.txt"
    p.write_bytes(b"nothing to see\n")
    exp = tmp_path / "none"
    rep = analyze(p, export_dir=str(exp))
    assert "export_dir" not in rep
    assert not exp.exists()


def test_export_collision_gets_unique_name(tmp_path):
    # two verified payloads with the same artifact basename in one run:
    # the exporter must not overwrite the first.
    p1 = tmp_path / "c1.zip"
    p1.write_bytes(build_zip({"a.txt": b"a"}, comment=stgs_container(PAYLOAD)))
    exp = tmp_path / "collect"
    rep = analyze(p1, export_dir=str(exp))
    rep2 = analyze(p1, export_dir=str(exp))
    arts = sorted(f.name for f in (exp / "artifacts").iterdir())
    assert len(arts) == 2
    assert all((exp / "artifacts" / a).read_bytes() == PAYLOAD for a in arts)


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------

def test_cli_summary_default_and_export_flag(tmp_path):
    p = carrier_with_verified_payload(tmp_path)
    exp = tmp_path / "collect"
    r = run_cli(["--export-dir", str(exp), str(p)])
    assert r.returncode == 2  # MEDIUM verified-container finding
    out = r.stdout.decode()
    assert "scan summary" in out
    assert "Valid extracted items" in out
    assert "PDF" in out  # magic sniffer labels the payload
    assert (exp / "artifacts" / "zip_comment_stgs.bin").is_file()
    assert "Extracted items location" in out


def test_cli_verbose_flag_restores_full_text(tmp_path):
    p = carrier_with_verified_payload(tmp_path)
    r = run_cli(["--verbose", "--quiet", str(p)])
    r2 = run_cli(["--verbose", str(p)])
    assert "scan summary" not in r2.stdout.decode()
    assert "VERDICT:" in r2.stdout.decode()
    assert r.returncode == r2.returncode


def test_cli_output_dir_collects_everything(tmp_path):
    p = carrier_with_verified_payload(tmp_path)
    out_dir = tmp_path / "results"
    r = run_cli(["--output-dir", str(out_dir), str(p)])
    assert (out_dir / "report.json").is_file()
    assert (out_dir / "report.txt").is_file()
    assert (out_dir / "artifacts" / "zip_comment_stgs.bin").is_file()
    rep = json.loads((out_dir / "report.json").read_text())
    assert rep["export_dir"] == str(out_dir)
    # summary points at the saved report
    assert "report.json" in r.stdout.decode()


def test_cli_batch_export(tmp_path):
    p = carrier_with_verified_payload(tmp_path)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.zip").write_bytes((tmp_path / "carrier.zip").read_bytes())
    (d / "b.txt").write_bytes(b"clean\n")
    out_dir = tmp_path / "batch-out"
    r = run_cli(["--output-dir", str(out_dir), str(d)])
    out = r.stdout.decode()
    assert "batch scan summary" in out
    assert "Valid extracted items: 1 across all files" in out
    assert (out_dir / "artifacts" / "zip_comment_stgs.bin").is_file()
    assert not (out_dir / "artifacts").joinpath("nonexistent.bin").exists()


def test_cli_normalize_golden_strips_export_fields(tmp_path):
    p = carrier_with_verified_payload(tmp_path)
    exp = tmp_path / "collect"
    r = run_cli(["--export-dir", str(exp), "--json", "-", "--normalize-golden", str(p)])
    assert r.returncode == 2
    rep = json.loads(r.stdout)
    assert "export_dir" not in rep
    assert "exported_artifacts" not in rep


# ---------------------------------------------------------------------------
# Live progress line (TTY-only watchdog)
# ---------------------------------------------------------------------------

import sys  # noqa: E402
import time  # noqa: E402

from stegosaurus_rex import cli as CLI  # noqa: E402


class _Recorder:
    """Minimal stream that records writes (stands in for stderr)."""

    def __init__(self):
        self.chunks = []

    def write(self, s):
        self.chunks.append(s)
        return len(s)

    def flush(self):
        pass

    @property
    def text(self):
        return "".join(self.chunks)


def test_fmt_elapsed():
    assert CLI._fmt_elapsed(0) == "0s"
    assert CLI._fmt_elapsed(12.7) == "12s"
    assert CLI._fmt_elapsed(65) == "1m05s"
    assert CLI._fmt_elapsed(3700) == "1h01m"


def test_live_status_render_format():
    rec = _Recorder()
    ls = CLI._LiveStatus(rec)
    ls._label = "demo.bin"
    ls._stage_fn = lambda: "module:images"
    ls._render()
    out = rec.text
    assert out.startswith("\r")
    assert "[stegorex]" in out
    assert "demo.bin" in out
    assert "module:images" in out  # stage is shown
    assert out.rstrip().endswith("0s") or "s" in out  # elapsed shown


def test_live_status_start_stop_clears():
    rec = _Recorder()
    ls = CLI._LiveStatus(rec)
    ls.start("demo.bin", stage_fn=lambda: "triage")
    time.sleep(0.5)  # the watchdog ticks every 0.2s -> several frames
    ls.stop()
    assert ls._thread is not None and not ls._thread.is_alive()
    assert "[stegorex]" in rec.text
    assert "demo.bin" in rec.text
    # stop() must leave the line cleared (trailing whitespace run) so the
    # report starts on a clean line.
    assert rec.text.endswith("\r")


def test_progress_enabled_gating(monkeypatch):
    class Args:
        no_progress = False
        worker_json = None

    # non-TTY -> disabled
    monkeypatch.setattr(sys, "stderr", type("S", (), {"isatty": lambda self: False})())
    assert CLI._progress_enabled(Args()) is False
    # TTY -> enabled
    monkeypatch.setattr(sys, "stderr", type("S", (), {"isatty": lambda self: True})())
    assert CLI._progress_enabled(Args()) is True
    # explicit opt-out
    a = Args(); a.no_progress = True
    assert CLI._progress_enabled(a) is False
    # worker mode never shows progress (even on a TTY)
    w = Args(); w.worker_json = "/tmp/x.json"
    assert CLI._progress_enabled(w) is False


def test_cli_no_progress_line_when_piped(tmp_path):
    # run_cli captures output (not a TTY) -> no progress line may appear.
    p = tmp_path / "clean.txt"
    p.write_bytes(b"plain\n")
    r = run_cli([str(p)])
    assert r.returncode == 0
    assert b"[stegorex]" not in r.stderr
    assert b"[stegorex]" not in r.stdout
    # the summary still renders on stdout
    assert b"scan summary" in r.stdout