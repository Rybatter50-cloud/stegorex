"""Artifact-retention tests (tui-note-artifact-retention.md).

Covers: verified-artifact export to <output-dir>/artifacts/ (0600, relative
paths preserved, unverified excluded, collision suffix+record patch), the
keep-workdir semantics (retain vs drop + workdir key), the worker-argv parity
guard extension, and an end-to-end Pilot run on a ZIP whose comment carries a
sha256-verified STGS container.  Skips gracefully when Textual is absent.
"""
import asyncio
import hashlib
import io
import os
import stat
import struct
import zipfile

import pytest

from stegosaurus_rex.tui.app import StegorexApp
from stegosaurus_rex.tui.options import TuiOptions, parse_tui_args
from stegosaurus_rex.tui.progress import Job, JobState


def _stgs(payload: bytes) -> bytes:
    """8B magic + u32 LE length + 32B sha256 + payload (verified container)."""
    digest = hashlib.sha256(payload).hexdigest()
    return (b"STGS\x01\x00\x00\x00" + struct.pack("<I", len(payload))
            + bytes.fromhex(digest) + payload)


def _zip_with_stgs_comment(comment_payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("inner.txt", b"hello world")
    z = buf.getvalue()
    comment = b"note:" + _stgs(comment_payload)
    eocd = z.rfind(b"PK\x05\x06")
    return (z[:eocd + 20] + struct.pack("<H", len(comment))
            + z[eocd + 22:] + comment)


def _verified_report(workdir: str, sha: str, rel: str = "artifacts/x.bin"):
    """Report dict: one verified-container finding + matching artifact record
    (+ one unverified artifact record that must NOT be exported)."""
    return {
        "verdict": "SUSPECTED-STEGO",
        "workdir": workdir,
        "findings": [{
            "rule_id": "ZIP-008", "confidence": "HIGH",
            "details": {"tier": "verified-container"},
            "evidence": {"payload_sha256": sha},
        }],
        "artifacts": [
            {"path": rel, "kind": "stego-payload", "sha256": sha,
             "description": "verified"},
            {"path": "artifacts/unverified.bin", "kind": "zip-entry",
             "sha256": "0" * 64, "description": "not verified"},
        ],
        "children": [],
    }


def _make_workdir(tmp_path, sha: str, rel: str = "artifacts/x.bin",
                  data: bytes = b"VERIFIED-BYTES"):
    wd = tmp_path / "jobwork"
    (wd / "artifacts").mkdir(parents=True)
    (wd / rel).write_bytes(data)
    (wd / "artifacts" / "unverified.bin").write_bytes(b"NOPE")
    return str(wd)


# -- option 1: verified-artifact export ------------------------------------

def test_export_verified_artifacts(tmp_path):
    pytest.importorskip("textual")
    sha = hashlib.sha256(b"VERIFIED-BYTES").hexdigest()
    wd = _make_workdir(tmp_path, sha)
    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir)))
    job = Job(path="f.bin", state=JobState.DONE, report=_verified_report(wd, sha))

    n = app.export_verified_artifacts(job)
    assert n == 1
    dest = outdir / "artifacts" / "x.bin"
    assert dest.read_bytes() == b"VERIFIED-BYTES"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600   # privacy
    assert not (outdir / "artifacts" / "unverified.bin").exists()
    # record path preserved (no collision -> verbatim resolvable)
    assert job.report["artifacts"][0]["path"] == "artifacts/x.bin"


def test_export_no_verified_findings(tmp_path):
    pytest.importorskip("textual")
    wd = _make_workdir(tmp_path, "0" * 64)
    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir)))
    # a verified-container finding whose hash matches no artifact record
    rep = {
        "verdict": "CLEAN", "workdir": wd,
        "findings": [{"details": {"tier": "verified-container"},
                      "evidence": {"payload_sha256": "f" * 64}}],
        "artifacts": [{"path": "artifacts/x.bin", "kind": "zip-entry",
                       "sha256": "0" * 64, "description": "plain"}],
        "children": [],
    }
    job = Job(path="f.bin", state=JobState.DONE, report=rep)
    assert app.export_verified_artifacts(job) == 0
    assert not any((outdir / "artifacts").glob("*"))


def test_export_all_artifacts_setting(tmp_path):
    """Note item 3 (optional): --export-all-artifacts exports unverified
    records too (volume bounded by the worker's caps)."""
    pytest.importorskip("textual")
    sha = hashlib.sha256(b"VERIFIED-BYTES").hexdigest()
    wd = _make_workdir(tmp_path, sha)
    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir),
                                export_all_artifacts=True))
    job = Job(path="f.bin", state=JobState.DONE, report=_verified_report(wd, sha))
    assert app.export_verified_artifacts(job) == 2  # verified + unverified
    assert (outdir / "artifacts" / "x.bin").read_bytes() == b"VERIFIED-BYTES"
    assert (outdir / "artifacts" / "unverified.bin").read_bytes() == b"NOPE"
    assert stat.S_IMODE((outdir / "artifacts" / "unverified.bin").stat().st_mode) == 0o600


def test_export_all_without_verified_findings(tmp_path):
    """export-all does not need any verified finding at all."""
    pytest.importorskip("textual")
    wd = tmp_path / "w"
    (wd / "artifacts").mkdir(parents=True)
    (wd / "artifacts" / "plain.bin").write_bytes(b"PLAIN")
    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir),
                                export_all_artifacts=True))
    rep = {"verdict": "CLEAN", "workdir": str(wd), "findings": [],
           "artifacts": [{"path": "artifacts/plain.bin", "sha256": "a" * 64}],
           "children": []}
    job = Job(path="f.bin", state=JobState.DONE, report=rep)
    assert app.export_verified_artifacts(job) == 1
    assert (outdir / "artifacts" / "plain.bin").read_bytes() == b"PLAIN"


def test_export_collision_suffix_and_patch(tmp_path):
    """Same record path from two files with different bytes: the second export
    is suffixed and its record path patched so JSON stays resolvable."""
    pytest.importorskip("textual")
    sha1 = hashlib.sha256(b"ONE").hexdigest()
    sha2 = hashlib.sha256(b"TWO").hexdigest()
    wd1 = tmp_path / "w1"; (wd1 / "artifacts").mkdir(parents=True)
    (wd1 / "artifacts" / "same.bin").write_bytes(b"ONE")
    wd2 = tmp_path / "w2"; (wd2 / "artifacts").mkdir(parents=True)
    (wd2 / "artifacts" / "same.bin").write_bytes(b"TWO")
    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir)))
    j1 = Job(path="a.bin", state=JobState.DONE, report=_verified_report(str(wd1), sha1, rel="artifacts/same.bin"))
    j2 = Job(path="b.bin", state=JobState.DONE, report=_verified_report(str(wd2), sha2, rel="artifacts/same.bin"))
    assert app.export_verified_artifacts(j1) == 1
    assert app.export_verified_artifacts(j2) == 1
    assert (outdir / "artifacts" / "same.bin").read_bytes() == b"ONE"
    patched = outdir / "artifacts" / f"same__{sha2[:8]}.bin"
    assert patched.read_bytes() == b"TWO"
    assert stat.S_IMODE(patched.stat().st_mode) == 0o600
    assert j2.report["artifacts"][0]["path"] == \
        f"artifacts/same__{sha2[:8]}.bin"
    # identical bytes re-exported are skipped (no duplicate, no patch)
    j3 = Job(path="c.bin", state=JobState.DONE,
             report=_verified_report(str(wd1), sha1, rel="artifacts/same.bin"))
    assert app.export_verified_artifacts(j3) == 0


# -- option 2: keep-workdir semantics ---------------------------------------

def test_post_job_cleanup_drops_workdir_by_default(tmp_path):
    pytest.importorskip("textual")
    sha = hashlib.sha256(b"VERIFIED-BYTES").hexdigest()
    job_root = tmp_path / "job_1"
    wd = _make_workdir(tmp_path, sha)
    # restructure: workdir lives under job_root like the supervisor layout
    (job_root / "case_1").mkdir(parents=True)
    os.replace(wd, job_root / "case_1")
    wd = str(job_root / "case_1")
    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir)))
    app._job_workdirs["f.bin"] = str(job_root)
    job = Job(path="f.bin", state=JobState.DONE, report=_verified_report(wd, sha))

    app._post_job_cleanup(job)
    assert (outdir / "artifacts" / "x.bin").read_bytes() == b"VERIFIED-BYTES"
    assert not job_root.exists(), "job workdir should be dropped by default"
    assert "workdir" not in job.report, "stale workdir key must be popped"


def test_post_job_cleanup_keeps_workdir_when_flagged(tmp_path):
    pytest.importorskip("textual")
    sha = hashlib.sha256(b"VERIFIED-BYTES").hexdigest()
    job_root = tmp_path / "job_1"
    (job_root / "case_1" / "artifacts").mkdir(parents=True)
    (job_root / "case_1" / "artifacts" / "x.bin").write_bytes(b"VERIFIED-BYTES")
    wd = str(job_root / "case_1")
    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir), keep_workdir=True))
    app._job_workdirs["f.bin"] = str(job_root)
    job = Job(path="f.bin", state=JobState.DONE, report=_verified_report(wd, sha))

    app._post_job_cleanup(job)
    assert (outdir / "artifacts" / "x.bin").exists()          # still exported
    assert job_root.exists(), "keep-workdir must retain the job dir"
    assert job.report["workdir"] == wd, "workdir key stays valid when kept"


# -- option 2: flag + drawer toggle -----------------------------------------

def test_keep_workdir_flag_parses():
    opts = parse_tui_args(["--keep-workdir", "a.bin"])
    assert opts.keep_workdir is True
    assert parse_tui_args(["a.bin"]).keep_workdir is False
    opts2 = parse_tui_args(["--export-all-artifacts", "--keep-workdir", "a.bin"])
    assert opts2.export_all_artifacts is True
    assert opts2.keep_workdir is True
    assert parse_tui_args(["a.bin"]).export_all_artifacts is False


def test_settings_drawer_toggles_keep_workdir():
    pytest.importorskip("textual")

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("o")
            await pilot.pause()
            body = app.screen.query_one("#settings-body")
            assert "keep-workdir:   False" in body.content
            assert "export-all:     False" in body.content
            await pilot.press("k")
            await pilot.pause()
            assert app.opts.keep_workdir is True
            assert "keep-workdir:   True" in body.content
            await pilot.press("k")
            await pilot.pause()
            assert app.opts.keep_workdir is False
            await pilot.press("a")
            await pilot.pause()
            assert app.opts.export_all_artifacts is True
            assert "export-all:     True" in body.content

    asyncio.run(run())


# -- worker argv parity guard (tui-plan §7, extended) ------------------------

def test_worker_argv_parity_with_retention_flags():
    """Retention flags map identically through the shared helper: TUI
    worker_argv == cli._worker_cmd for equivalent option sets."""
    import argparse
    from stegosaurus_rex.cli import _worker_cmd
    from stegosaurus_rex.tui.worker import worker_argv

    base = dict(max_bytes=256 << 20, timeout=300.0, recursion_depth=3,
                max_carved_bytes=64 << 20, threshold=0.10, strict_coverage=False,
                marker=[], modules=None, skip_modules="", disable_check=[],
                registry=None, registry_extra=[], registry_update=None,
                registry_pubkey=None, reference_corpus=None, cover=None,
                gpu=False, ai_probe_model=None)

    # --workdir equivalence (the TUI always passes a workdir via workdir_root)
    tui = worker_argv(TuiOptions(), "/t.bin", "/j.json", workdir="/P")
    cli = _worker_cmd(argparse.Namespace(**base, workdir="/P",
                                          keep_workdir=False), "/t.bin", "/j.json", "/P")
    assert tui == cli
    assert tui[-4:-2] == ["--workdir", "/P"]
    assert tui[-2:] == ["--", "/t.bin"]

    # --keep-workdir equivalence (no explicit workdir)
    tui2 = worker_argv(TuiOptions(keep_workdir=True), "/t.bin", "/j.json", None)
    cli2 = _worker_cmd(argparse.Namespace(**base, workdir=None,
                                          keep_workdir=True), "/t.bin", "/j.json", None)
    assert tui2 == cli2
    assert tui2[-3] == "--keep-workdir"   # target is appended after flags
    assert tui2[-2:] == ["--", "/t.bin"]


# -- end-to-end Pilot run -----------------------------------------------------

def test_pilot_run_exports_verified_artifacts(tmp_path):
    """A real TUI run on a ZIP carrying a sha256-verified STGS container
    exports the verified payload to <output-dir>/artifacts/ (0600), skips the
    unverified artifact, and drops the job workdir afterwards."""
    pytest.importorskip("textual")
    payload = b"OPERATOR-PAYLOAD-" * 20
    target = tmp_path / "stgs-comment.zip"
    target.write_bytes(_zip_with_stgs_comment(payload))
    outdir = tmp_path / "out"

    async def run():
        app = StegorexApp(TuiOptions(targets=[str(target)],
                                     output_dir=str(outdir)))
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("a")
            await pilot.press("enter")
            await pilot.pause()
            for _ in range(600):
                if app._run_finished and app.all_terminal():
                    break
                await asyncio.sleep(0.05)
            assert app._run_finished and app.all_terminal()
            job = app.jobs[0]
            assert job.state.value == "done", job.state.value
            assert job.verdict == "SUSPECTED-STEGO"

            exported = outdir / "artifacts" / "zip_comment_stgs.bin"
            assert exported.read_bytes() == payload
            assert stat.S_IMODE(exported.stat().st_mode) == 0o600
            assert not (outdir / "artifacts" / "zip_1_inner.txt").exists()

            # job workdir dropped; report carries no stale workdir key
            job_dir = app._job_workdirs.get(job.path)
            assert job_dir and not os.path.exists(job_dir)
            assert "workdir" not in (job.report or {})
            assert any("exported" in l and "verified artifact" in l
                       for l in app.log_lines)

    asyncio.run(run())


def test_pilot_run_keeps_workdir_when_flagged(tmp_path):
    """--keep-workdir: the job dir is retained and the report's workdir key
    stays valid (CLI --keep-workdir semantics)."""
    pytest.importorskip("textual")
    payload = b"KEEP-ME-" * 20
    target = tmp_path / "stgs-comment.zip"
    target.write_bytes(_zip_with_stgs_comment(payload))
    outdir = tmp_path / "out"

    async def run():
        app = StegorexApp(TuiOptions(targets=[str(target)],
                                     output_dir=str(outdir), keep_workdir=True))
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("a")
            await pilot.press("enter")
            await pilot.pause()
            for _ in range(600):
                if app._run_finished and app.all_terminal():
                    break
                await asyncio.sleep(0.05)
            assert app._run_finished and app.all_terminal()
            job = app.jobs[0]
            assert (outdir / "artifacts" / "zip_comment_stgs.bin").exists()
            wd = job.report.get("workdir")
            assert wd and os.path.isdir(wd), "workdir key must stay valid"
            assert os.path.isdir(os.path.join(wd, "artifacts"))

    asyncio.run(run())
