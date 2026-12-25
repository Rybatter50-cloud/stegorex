"""Regression tests for the v1.4.0 TUI findings (F-30/F-31/F-32 + F-29 TUI).

Covers one-run-at-a-time replacement, queued cancellation, factory failures,
child-artifact export, run-table refreshes, cached/private output dirs,
duplicate-target handling, batch error shape, filter selection, and targets
whose names start with ``-``.
"""
import asyncio
import json
import os
import stat
import sys

import pytest

from stegosaurus_rex.context import AnalysisOptions
from stegosaurus_rex.pipeline import Analyzer
from stegosaurus_rex.report import synth_error_report
from stegosaurus_rex.tui.options import TuiOptions
from stegosaurus_rex.tui.picker import expand_targets
from stegosaurus_rex.tui.progress import Job, JobState
from stegosaurus_rex.tui.supervisor import Supervisor


def _run(coro):
    return asyncio.run(coro)


# -- F-31: supervisor lifecycle --------------------------------------------

def test_cancel_queued_job_is_never_spawned():
    jobs = [Job("a.bin"), Job("b.bin")]
    spawned = []

    def factory(job, json_path, workdir):
        spawned.append(job.path)
        if job.path == "a.bin":
            script = "import time; time.sleep(30)"
        else:
            script = (f"import json;open({json_path!r},'w').write("
                      "json.dumps({'verdict':'CLEAN','exit_code':0}))")
        return [sys.executable, "-c", script]

    async def scenario():
        sup = Supervisor(jobs, cmd_factory=factory, concurrency=1,
                         file_timeout=30)
        task = asyncio.ensure_future(sup.run())
        for _ in range(500):
            if jobs[0].state == JobState.RUNNING:
                break
            await asyncio.sleep(0.01)
        assert jobs[0].state == JobState.RUNNING
        await sup.cancel(jobs[1])          # queued behind the slow first job
        assert jobs[1].state == JobState.CANCELLED
        await sup.cancel(jobs[0])
        sup.stop()
        await asyncio.wait_for(task, timeout=5)

    _run(scenario())
    assert jobs[1].state == JobState.CANCELLED
    assert spawned == ["a.bin"], "a queued-cancelled job was still spawned"


def test_factory_exception_marks_job_failed_and_cleans_temp_json(tmp_path):
    json_paths = []

    def bad_factory(job, json_path, workdir):
        json_paths.append(json_path)
        assert os.path.isfile(json_path)
        raise RuntimeError("bad factory")

    jobs = [Job("x.bin")]
    sup = Supervisor(jobs, cmd_factory=bad_factory, file_timeout=5,
                     workdir_root=str(tmp_path / "root"))
    _run(asyncio.wait_for(sup.run(), timeout=5))
    job = jobs[0]
    assert job.state == JobState.FAILED
    assert "bad factory" in job.error
    assert job.report["verdict"] == "ERROR-INCOMPLETE"
    assert job.report["errors"][0]["check_id"] == "BATCH"
    assert not os.path.exists(json_paths[0]), "temp JSON leaked"
    assert sup._tasks == {}


def test_shutdown_awaits_cancelled_worker_tasks():
    jobs = [Job("slow.bin")]

    def factory(job, json_path, workdir):
        return [sys.executable, "-c", "import time; time.sleep(30)"]

    async def scenario():
        sup = Supervisor(jobs, cmd_factory=factory, file_timeout=30)
        task = asyncio.ensure_future(sup.run())
        for _ in range(500):
            if jobs[0].state == JobState.RUNNING:
                break
            await asyncio.sleep(0.01)
        assert jobs[0].state == JobState.RUNNING
        await sup.shutdown()
        assert jobs[0].state == JobState.CANCELLED
        assert not sup._procs
        assert all(t.done() for t in sup._tasks.values())
        await asyncio.wait_for(task, timeout=5)

    _run(scenario())


# -- F-32: picker/filter/argv ----------------------------------------------

def test_expand_targets_deduplicates_file_and_parent(tmp_path):
    p = tmp_path / "one.txt"
    p.write_text("x")
    assert expand_targets([str(p), str(p)]) == [str(p)]
    assert expand_targets([str(p), str(tmp_path)]) == [str(p)]


def test_duplicate_targets_open_in_picker_without_duplicate_key(tmp_path):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import StegorexApp
    from stegosaurus_rex.tui.screens import QueueScreen

    p = tmp_path / "dup.txt"
    p.write_text("hello world\n")

    async def scenario():
        app = StegorexApp(TuiOptions(targets=[str(p), str(p), str(tmp_path)]))
        assert app.candidates == [str(p)]
        async with app.run_test() as pilot:
            await pilot.pause()
            assert isinstance(app.screen, QueueScreen)
            table = app.screen.query_one("#picker-table")
            assert table.row_count == 1
            await pilot.press("a")
            await pilot.press("enter")
            await pilot.pause()
            for _ in range(600):
                if app._run_finished and app.all_terminal():
                    break
                await asyncio.sleep(0.05)
            assert app.jobs[0].state == JobState.DONE
            assert app.jobs[0].verdict == "CLEAN"

    _run(scenario())


def test_picker_filter_preserves_selection(tmp_path):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import StegorexApp

    a = tmp_path / "alpha.txt"
    b = tmp_path / "beta.txt"
    a.write_text("a")
    b.write_text("b")

    async def scenario():
        app = StegorexApp(TuiOptions(targets=[str(a), str(b)]))
        async with app.run_test() as pilot:
            await pilot.pause()
            qs = app.screen
            await pilot.press("a")
            await pilot.pause()
            table = qs.query_one("#picker-table")
            assert [table.get_row(k)[0] for k in table.rows] == ["[x]", "[x]"]
            qs.apply_filter("alpha")
            await pilot.pause()
            assert table.row_count == 1
            assert table.get_row(next(iter(table.rows)))[0] == "[x]"
            qs.apply_filter("")
            await pilot.pause()
            assert [table.get_row(k)[0] for k in table.rows] == ["[x]", "[x]"]

    _run(scenario())


def test_worker_target_starting_with_dash_runs(tmp_path, monkeypatch):
    pytest.importorskip("textual")
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "-dash.txt"
    target.write_text("hello world\n")
    from stegosaurus_rex.tui.worker import worker_argv
    argv = worker_argv(TuiOptions(), "-dash.txt", str(tmp_path / "j.json"))
    assert argv[-2:] == ["--", "-dash.txt"]

    from stegosaurus_rex.tui.app import StegorexApp

    async def scenario():
        app = StegorexApp(TuiOptions(targets=["-dash.txt"]))
        assert app.candidates == ["-dash.txt"]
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
            assert app.jobs[0].state == JobState.DONE
            assert app.jobs[0].verdict == "CLEAN"

    _run(scenario())


# -- F-32: output dirs, names, batch shape ---------------------------------

def test_output_dir_cached_private_and_report_names_disambiguated(
        tmp_path, monkeypatch):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import StegorexApp
    monkeypatch.chdir(tmp_path)
    app = StegorexApp(TuiOptions())
    d1 = app._resolve_output_dir()
    d2 = app._resolve_output_dir()
    assert d1 == d2
    assert os.path.isdir(d1)
    assert stat.S_IMODE(os.stat(d1).st_mode) == 0o700

    a = tmp_path / "one" / "same.txt"
    b = tmp_path / "two" / "same.txt"
    a.parent.mkdir()
    b.parent.mkdir()
    a.write_text("a")
    b.write_text("b")
    j1 = Job(path=str(a), state=JobState.DONE, report={"verdict": "CLEAN"})
    j2 = Job(path=str(b), state=JobState.DONE, report={"verdict": "CLEAN"})
    app.save_job_report(j1)
    app.save_job_report(j2)
    saved = sorted(f for f in os.listdir(d1) if f.startswith("same.txt"))
    assert len(saved) == 2
    for name in saved:
        assert stat.S_IMODE(os.stat(os.path.join(d1, name)).st_mode) == 0o600

    app.jobs = [j1, j2]
    app.export_batch()
    for name in ("report.json", "report.txt", "report.sarif"):
        path = os.path.join(d1, name)
        assert os.path.isfile(path)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_export_batch_errors_shape_matches_cli_and_skips_empty_active(tmp_path):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import StegorexApp

    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir)))
    app.jobs = [Job(path="active.bin", state=JobState.RUNNING)]
    app.export_batch()
    assert not (outdir / "report.json").exists()
    assert any("export skipped" in line for line in app.log_lines)

    synth = synth_error_report("worker.bin", "worker crashed (rc=1)")
    analyzer_err = {
        "verdict": "ERROR-INCOMPLETE", "exit_code": 4, "findings": [],
        "children": [], "input": {"path": "/analyzer.bin"},
        "errors": [{"check_id": "INTAKE", "error": "cannot stat input"}],
    }
    app.jobs = [
        Job(path="worker.bin", state=JobState.FAILED, report=synth),
        Job(path="analyzer.bin", state=JobState.FAILED, report=analyzer_err),
    ]
    app.export_batch()
    env = json.loads((outdir / "report.json").read_text())
    assert env["errors"] == synth["errors"]
    assert env["files"][1]["errors"] == analyzer_err["errors"]


def test_cleanup_uses_job_owned_workdir_not_path_map(tmp_path):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import StegorexApp

    old_dir = tmp_path / "old_job"
    new_dir = tmp_path / "new_job"
    old_dir.mkdir()
    new_dir.mkdir()
    app = StegorexApp(TuiOptions(output_dir=str(tmp_path / "out")))
    # Simulate a new run overwriting the legacy path-keyed map.
    app._job_workdirs["same.bin"] = str(new_dir)
    old_job = Job(path="same.bin", state=JobState.CANCELLED,
                  workdir=str(old_dir))
    new_job = Job(path="same.bin", state=JobState.RUNNING,
                  workdir=str(new_dir))
    app._post_job_cleanup(old_job)
    assert not old_dir.exists()
    assert new_dir.is_dir()
    assert new_job.workdir == str(new_dir)


# -- F-32: artifact export / UI refresh ------------------------------------

def test_child_artifacts_export_with_child_workdirs(tmp_path):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import StegorexApp
    png = (os.path.dirname(__file__) + "/../../demo/samples/png-lsb-stego.png")
    png = os.path.abspath(png)
    assert os.path.isfile(png)
    work = tmp_path / "job"
    analyzer = Analyzer(AnalysisOptions(keep_workdir=True,
                                        workdir=str(work)))
    rep = analyzer.analyze_path(png)
    analyzer.cleanup()
    assert rep["verdict"] == "SUSPECTED-STEGO"
    assert any(c.get("workdir") for c in rep.get("children", []))

    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir),
                                 export_all_artifacts=True))
    job = Job(path=png, state=JobState.DONE, report=rep, workdir=str(work))
    exported = app.export_verified_artifacts(job)
    assert exported == 5
    assert (outdir / "artifacts" / "carved_44_pdf.bin").is_file()
    assert (outdir / "artifacts" / "overlay_pdf_39857.bin").is_file()


def test_verified_child_artifact_exports_from_child_workdir(tmp_path):
    pytest.importorskip("textual")
    import hashlib
    from stegosaurus_rex.tui.app import StegorexApp

    data = b"CHILD-VERIFIED"
    sha = hashlib.sha256(data).hexdigest()
    root = tmp_path / "job"
    child_wd = root / "carved_2"
    (child_wd / "artifacts").mkdir(parents=True)
    (child_wd / "artifacts" / "child.bin").write_bytes(data)
    art = {"path": "artifacts/child.bin", "kind": "stego-payload",
           "sha256": sha}
    child = {
        "verdict": "SUSPECTED-STEGO", "workdir": str(child_wd),
        "findings": [{"details": {"tier": "verified-container"},
                      "evidence": {"payload_sha256": sha}}],
        "artifacts": [dict(art)], "children": [],
    }
    rep = {
        "verdict": "SUSPECTED-STEGO", "workdir": str(root / "case_1"),
        "findings": [], "artifacts": [dict(art, scope="carved:x")],
        "children": [child],
    }
    outdir = tmp_path / "out"
    app = StegorexApp(TuiOptions(output_dir=str(outdir)))
    job = Job(path="carrier.bin", state=JobState.DONE, report=rep,
              workdir=str(root))
    assert app.export_verified_artifacts(job) == 1
    assert (outdir / "artifacts" / "child.bin").read_bytes() == data


def test_cancel_updates_run_table_immediately(tmp_path):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import StegorexApp

    p = tmp_path / "slow.txt"
    p.write_text("hello\n")

    def slow_factory(job, json_path, workdir):
        return [sys.executable, "-c", "import time; time.sleep(30)"]

    async def scenario():
        app = StegorexApp(TuiOptions(targets=[str(p)]))
        app._cmd_factory = slow_factory
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("a")
            await pilot.press("enter")
            await pilot.pause()
            for _ in range(500):
                if app.jobs and app.jobs[0].state == JobState.RUNNING:
                    break
                await asyncio.sleep(0.01)
            assert app.jobs[0].state == JobState.RUNNING
            await pilot.press("x")
            for _ in range(300):
                if app.jobs[0].state == JobState.CANCELLED:
                    break
                await asyncio.sleep(0.01)
            await pilot.pause()
            assert app.jobs[0].state == JobState.CANCELLED
            progress = app.screen.query_one("#run-progress").content
            assert "0 running" in progress and "1 failed" in progress
            await pilot.press("q")
            await pilot.pause()

    _run(scenario())


def test_run_table_refreshes_on_tick_under_another_screen(tmp_path):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import StegorexApp
    from stegosaurus_rex.tui.screens import LogScreen, RunScreen

    async def scenario():
        app = StegorexApp(TuiOptions())
        app.jobs = [Job(path="job.bin", state=JobState.RUNNING)]
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(RunScreen())
            await pilot.pause()
            run_screen = app.screen
            app.push_screen(LogScreen())
            await pilot.pause()
            assert isinstance(app.screen, LogScreen)
            app.jobs[0].state = JobState.DONE
            app.jobs[0].report = {"verdict": "CLEAN"}
            run_screen._update_telemetry()
            await pilot.pause()
            table = run_screen.query_one("#run-table")
            row = table.get_row(next(iter(table.rows)))
            assert row[1] == "CLEAN"
            await pilot.press("escape")
            await pilot.pause()

    _run(scenario())


# -- F-30: replacing an active run -----------------------------------------

def test_new_run_stops_previous_run_and_preserves_new_workdir(tmp_path):
    pytest.importorskip("textual")
    from stegosaurus_rex.tui.app import ConfirmQuitScreen, StegorexApp

    p = tmp_path / "slow.txt"
    p.write_text("hello\n")
    calls = []

    def slow_factory(job, json_path, workdir):
        calls.append((job, workdir))
        return [sys.executable, "-c", "import time; time.sleep(30)"]

    async def scenario():
        app = StegorexApp(TuiOptions(targets=[str(p)]))
        app._cmd_factory = slow_factory
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("a")
            await pilot.press("enter")
            await pilot.pause()
            for _ in range(500):
                if app.jobs and app.jobs[0].state == JobState.RUNNING:
                    break
                await asyncio.sleep(0.01)
            old_job = app.jobs[0]
            old_proc = app.supervisor._procs[id(old_job)]
            old_workdir = old_job.workdir
            assert old_workdir and os.path.isdir(old_workdir)

            await pilot.press("1")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            new_job = app.jobs[0]
            assert new_job is not old_job
            for _ in range(1000):
                if new_job.state == JobState.RUNNING and new_job.workdir:
                    break
                await asyncio.sleep(0.01)
            assert new_job.state == JobState.RUNNING
            assert new_job.workdir and os.path.isdir(new_job.workdir)
            assert old_job.state == JobState.CANCELLED
            assert old_proc.returncode is not None
            assert not os.path.exists(old_workdir)
            assert os.path.isdir(new_job.workdir)
            assert len(calls) == 2

            await pilot.press("q")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmQuitScreen)
            await pilot.press("y")
            await pilot.pause()
            await pilot.pause()

    _run(scenario())
