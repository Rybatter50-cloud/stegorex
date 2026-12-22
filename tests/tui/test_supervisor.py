"""Supervisor unit tests with a fake worker (tui-plan §7 test_supervisor).

No Textual required — the supervisor is pure asyncio + subprocess.  Covers:
success, timeout→kill+wait, crash-without-JSON synthesis, concurrency cap,
cancel, pause, and zombie-freedom.
"""
import asyncio
import os
import sys
import time

import pytest

from stegosaurus_rex.tui import supervisor as supervisor_mod
from stegosaurus_rex.tui.progress import Job, JobState
from stegosaurus_rex.tui.supervisor import Supervisor, SupervisorEvent


def _run(coro):
    return asyncio.run(coro)


def make_factory(kind):
    """cmd_factory(job, json_path, workdir) -> argv, for fake workers."""
    def factory(job, json_path, workdir):
        if kind == "ok":
            script = (f"import json;open({json_path!r},'w').write("
                      f"json.dumps({{'verdict':'CLEAN','exit_code':0,"
                      f"'input':{{'path':{job.path!r}}}}}))")
        elif kind == "slow":
            script = "import time;time.sleep(30)"
        elif kind == "crash":
            script = "import sys;sys.stderr.write('boom');sys.exit(1)"
        else:
            raise AssertionError(kind)
        return [sys.executable, "-c", script]
    return factory


def _jobs(n):
    return [Job(path=f"file_{i}.bin", size=1000) for i in range(n)]


def test_success_all_done():
    jobs = _jobs(3)
    events = []
    sup = Supervisor(jobs, cmd_factory=make_factory("ok"),
                     on_event=lambda e: events.append(e), concurrency=2,
                     file_timeout=30)
    _run(sup.run())
    assert all(j.state == JobState.DONE for j in jobs)
    assert all(j.verdict == "CLEAN" for j in jobs)
    kinds = [e.kind for e in events]
    assert kinds.count("started") == 3 and kinds.count("finished") == 3


def test_timeout_kills_and_synthesizes():
    jobs = _jobs(1)
    sup = Supervisor(jobs, cmd_factory=make_factory("slow"), file_timeout=0.5)
    _run(sup.run())
    j = jobs[0]
    assert j.state == JobState.TIMED_OUT
    assert j.report["verdict"] == "ERROR-INCOMPLETE"
    assert "timed out" in j.report["errors"][0]["error"]


def test_crash_without_json_synthesizes():
    jobs = _jobs(1)
    sup = Supervisor(jobs, cmd_factory=make_factory("crash"), file_timeout=30)
    _run(sup.run())
    j = jobs[0]
    assert j.state == JobState.FAILED
    assert j.report["verdict"] == "ERROR-INCOMPLETE"
    assert "crashed" in j.report["errors"][0]["error"]


def test_concurrency_cap_respected():
    # 5 jobs, concurrency 2: at most 2 RUNNING at any instant.
    jobs = _jobs(5)
    running = {"now": 0, "max": 0}

    def on_event(e: SupervisorEvent):
        if e.kind == "started":
            e.job.state = JobState.RUNNING
        running["now"] = sum(1 for j in jobs if j.state == JobState.RUNNING)
        running["max"] = max(running["max"], running["now"])
        if e.kind in ("finished", "failed"):
            # state already set by supervisor; recount after
            pass

    sup = Supervisor(jobs, cmd_factory=make_factory("ok"), on_event=on_event,
                     concurrency=2, file_timeout=30)
    _run(sup.run())
    assert running["max"] <= 2
    assert all(j.state == JobState.DONE for j in jobs)


def test_cancel_mid_run():
    jobs = _jobs(1)
    sup = Supervisor(jobs, cmd_factory=make_factory("slow"), concurrency=1,
                     file_timeout=30)

    async def driver():
        task = asyncio.ensure_future(sup.run())
        # wait until the job is running, then cancel it
        for _ in range(200):
            if jobs[0].state == JobState.RUNNING:
                break
            await asyncio.sleep(0.01)
        await sup.cancel(jobs[0])
        sup.stop()
        await task

    _run(driver())
    assert jobs[0].state == JobState.CANCELLED


def test_no_zombies_after_kills():
    """After a run with killed/timed-out workers, no un-reaped child remains
    (tui-plan §6 zombie-proofing)."""
    jobs = _jobs(2)
    sup = Supervisor(jobs, cmd_factory=make_factory("slow"), concurrency=2,
                     file_timeout=0.5)
    _run(sup.run())
    assert all(j.state == JobState.TIMED_OUT for j in jobs)
    # Every spawned child must have been reaped: waitpid must not find a zombie.
    found_zombie = False
    try:
        while True:
            pid, _status = os.waitpid(-1, os.WNOHANG)
            if pid == 0:
                break
            found_zombie = True  # reaped a zombie asyncio had missed
    except ChildProcessError:
        pass  # no children at all — everything reaped
    assert not found_zombie, "a zombie child process remained unreaped"

# -- pause: freeze/thaw live workers (operator feedback: pause must visibly
#    work even with one large file running) ----------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="SIGSTOP is Unix-only")
def test_pause_freezes_live_worker():
    """pause() SIGSTOPs a running worker (OS-level stop, verified via /proc
    on Linux) and resume() SIGCONTs it, closing the frozen-time accounting."""
    jobs = _jobs(1)
    sup = Supervisor(jobs, cmd_factory=make_factory("slow"), concurrency=1,
                     file_timeout=30)

    async def scenario():
        task = asyncio.ensure_future(sup.run())
        for _ in range(500):  # wait until the worker is up
            if jobs[0].state == JobState.RUNNING and sup._procs:
                break
            await asyncio.sleep(0.01)
        assert jobs[0].state == JobState.RUNNING
        proc = sup._procs[jobs[0].path]

        sup.pause()
        for _ in range(500):  # wait for the freeze record
            if jobs[0].suspended_since is not None:
                break
            await asyncio.sleep(0.01)
        assert jobs[0].suspended_since is not None
        assert jobs[0].path in sup.suspended_paths

        if os.path.exists(f"/proc/{proc.pid}"):
            def pstate():
                with open(f"/proc/{proc.pid}/stat") as fh:
                    return fh.read().rsplit(")", 1)[1].split()[0]
            for _ in range(500):
                if pstate() == "T":
                    break
                await asyncio.sleep(0.01)
            assert pstate() == "T", "worker process not stopped by SIGSTOP"

        sup.resume()
        assert jobs[0].suspended_since is None
        assert jobs[0].suspended_total > 0
        assert jobs[0].path not in sup.suspended_paths
        if os.path.exists(f"/proc/{proc.pid}"):
            for _ in range(500):
                if pstate() in ("S", "R", "D"):
                    break
                await asyncio.sleep(0.01)
            assert pstate() in ("S", "R", "D"), "worker process not resumed"

        # quit path (as the app does): stop + shutdown kills the live worker
        sup.stop()
        await sup.shutdown()
        assert jobs[0].state == JobState.CANCELLED
        # the run loop observes _stopping and finishes cleanly
        await asyncio.wait_for(task, timeout=5)

    asyncio.run(scenario())


def test_pause_does_not_eat_timeout():
    """Frozen time never counts against the per-file timeout: a pause longer
    than file_timeout must not cause a timeout-on-resume (tui-plan §6)."""
    jobs = _jobs(1)
    sup = Supervisor(jobs, cmd_factory=make_factory("slow"), concurrency=1,
                     file_timeout=1.0)

    async def scenario():
        task = asyncio.ensure_future(sup.run())
        for _ in range(500):
            if jobs[0].state == JobState.RUNNING and sup._procs:
                break
            await asyncio.sleep(0.01)
        sup.pause()
        await asyncio.sleep(1.6)  # longer than file_timeout — but frozen
        assert jobs[0].state == JobState.RUNNING, "paused worker timed out"
        assert jobs[0].path in sup.suspended_paths
        sup.resume()
        await asyncio.sleep(0.3)
        assert jobs[0].state == JobState.RUNNING, "worker died right after resume"
        await sup.cancel(jobs[0])
        sup.stop()
        await task
        assert jobs[0].state == JobState.CANCELLED

    asyncio.run(scenario())


def test_pause_degrades_without_sigstop(monkeypatch):
    """Without SIGSTOP (e.g. Windows), pause holds new spawns and the live
    worker keeps running — no crash, no freeze accounting."""
    monkeypatch.setattr(supervisor_mod, "_CAN_FREEZE", False)
    jobs = _jobs(1)
    sup = Supervisor(jobs, cmd_factory=make_factory("slow"), concurrency=1,
                     file_timeout=30)

    async def scenario():
        task = asyncio.ensure_future(sup.run())
        for _ in range(500):
            if jobs[0].state == JobState.RUNNING:
                break
            await asyncio.sleep(0.01)
        sup.pause()
        await asyncio.sleep(0.3)
        assert jobs[0].suspended_since is None
        assert not sup.suspended_paths
        sup.resume()
        assert jobs[0].state == JobState.RUNNING
        await sup.cancel(jobs[0])
        sup.stop()
        await task
        assert jobs[0].state == JobState.CANCELLED

    asyncio.run(scenario())
