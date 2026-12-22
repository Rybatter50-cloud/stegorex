"""Asyncio subprocess supervision of --worker-mode jobs (tui-plan §2/§4/§6).

Zombie-proof by construction: every spawned process is tracked, killed with an
explicit ``wait()`` on timeout/cancel/quit, and a final sweep reaps anything
left.  No ``shell=True``.  The worker argv is built by the *shared* ``cli``
helper (``_worker_cmd``) so the CLI batch path and the TUI produce identical
command lines (tui-plan §7 regression guard).

The supervisor is pure asyncio + subprocess — no Textual — so it is unit
testable with a fake worker command factory.  In the app it runs as a task on
Textual's event loop and reports progress through ``on_event`` callbacks.
"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
from collections import deque
from typing import Callable, Optional

from .progress import Job, JobState

#: cmd_factory(job, json_path, workdir) -> argv list
CmdFactory = Callable[[Job, str, Optional[str]], list]
#: on_event(SupervisorEvent)
EventCallback = Callable[["SupervisorEvent"], None]


class SupervisorEvent:
    """Immutable-ish event posted to the UI."""
    __slots__ = ("kind", "job", "report", "error")

    def __init__(self, kind: str, job: Job, report: Optional[dict] = None,
                 error: Optional[str] = None):
        self.kind = kind  # "started" | "finished" | "failed"
        self.job = job
        self.report = report
        self.error = error


def _synth_error_report(path: str, message: str) -> dict:
    """Mirror cli.run_batch's synthetic ERROR-INCOMPLETE report so a crashed
    or timed-out worker never kills the run (tui-plan §6)."""
    from .. import RULESET_VERSION, SCHEMA_VERSION, TOOL_VERSION
    from .. import utils
    return {
        "schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION,
        "ruleset_version": RULESET_VERSION,
        "generated_at": utils.now_iso(),
        "input": {"path": os.path.abspath(path), "size": 0, "hashes": {}},
        "identifications": [], "findings": [], "coverage": [], "artifacts": [],
        "children": [], "verdict": "ERROR-INCOMPLETE", "verdict_summary": "unclear",
        "exit_code": 4,
        "errors": [{"check_id": "TUI", "error": message}],
    }


async def _drain(proc, comm_task):
    """Kill (if live) and fully drain a subprocess so its transport closes
    cleanly — prevents 'Event loop is closed' during GC and reaps zombies."""
    if proc is not None and proc.returncode is None:
        try:
            proc.kill()
        except Exception:
            pass
    if comm_task is not None and not comm_task.done():
        try:
            await asyncio.wait_for(comm_task, timeout=5)
        except Exception:
            try:
                await proc.wait()
            except Exception:
                pass
    elif proc is not None:
        try:
            await proc.wait()
        except Exception:
            pass


class Supervisor:
    """Runs a list of QUEUED jobs with a bounded number of concurrent workers."""

    def __init__(self, jobs, *, cmd_factory: CmdFactory, on_event: Optional[EventCallback] = None,
                 concurrency: int = 4, file_timeout: float = 300.0,
                 workdir_root: Optional[str] = None, env: Optional[dict] = None):
        self.jobs = list(jobs)
        self.cmd_factory = cmd_factory
        self.on_event = on_event
        self.concurrency = max(1, concurrency)
        self.file_timeout = file_timeout
        self.workdir_root = workdir_root
        self.env = env
        self._queue: deque = deque()
        self._procs: dict[str, asyncio.subprocess.Process] = {}  # job.path -> proc
        self._tasks: dict[str, asyncio.Task] = {}                # job.path -> task
        self._paused = False
        self._stopping = False
        self._workdir_counter = 0

    # -- control ---------------------------------------------------------
    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    @property
    def paused(self) -> bool:
        return self._paused

    def stop(self) -> None:
        """Request shutdown (quit): stop spawning; the run loop then reaps."""
        self._stopping = True

    def _active(self):
        return [p for p in self._procs.values() if p.returncode is None]

    def _emit(self, kind, job, report=None, error=None):
        if self.on_event is not None:
            self.on_event(SupervisorEvent(kind, job, report, error))

    # -- per-job worker --------------------------------------------------
    async def _run_job(self, job: Job) -> None:
        fd, json_path = tempfile.mkstemp(prefix="stegorex-tui-", suffix=".json")
        os.close(fd)
        workdir = None
        if self.workdir_root:
            self._workdir_counter += 1
            workdir = os.path.join(self.workdir_root, f"job_{self._workdir_counter}")
            os.makedirs(workdir, exist_ok=True)
        cmd = self.cmd_factory(job, json_path, workdir)
        job.state = JobState.RUNNING
        job.started_at = time.monotonic()
        self._emit("started", job)
        proc = None
        comm_task = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                cwd=os.getcwd(), env=self.env, shell=False)
            self._procs[job.path] = proc
            # Non-cancelling wait: run communicate() as its own task and use
            # asyncio.wait(timeout=...).  On timeout we kill and then let the
            # SAME communicate() task drain — avoid wait_for() cancelling
            # communicate() mid-stream, which leaves the transport half-open
            # and triggers "Event loop is closed" during GC (tui-plan §6).
            comm_task = asyncio.ensure_future(proc.communicate())
            done, _pending = await asyncio.wait([comm_task], timeout=self.file_timeout)
            self._procs.pop(job.path, None)
            if not done:
                proc.kill()
                await _drain(proc, comm_task)
                job.duration = time.monotonic() - (job.started_at or time.monotonic())
                if job.state is not JobState.CANCELLED:
                    job.state = JobState.TIMED_OUT
                    job.report = _synth_error_report(job.path,
                                                    f"worker timed out after {self.file_timeout}s")
                    job.error = "timeout"
                    self._emit("failed", job, error="timeout")
                return
            stdout, stderr = comm_task.result()
            # read the worker's JSON report (mirror run_batch)
            rep = None
            try:
                if os.path.isfile(json_path) and os.path.getsize(json_path) > 0:
                    with open(json_path, "r", encoding="utf-8") as fh:
                        rep = json.load(fh)
            except Exception:
                rep = None
            job.duration = time.monotonic() - (job.started_at or time.monotonic())
            if job.state is JobState.CANCELLED:
                return
            if rep is None:
                job.state = JobState.FAILED
                job.report = _synth_error_report(
                    job.path, f"worker crashed (rc={proc.returncode}): "
                    + (stderr.decode("utf-8", "replace")[-300:] if stderr else ""))
                job.error = "crash"
                self._emit("failed", job, error="crash")
            else:
                job.report = rep
                job.state = JobState.DONE
                self._emit("finished", job, report=rep)
        except asyncio.CancelledError:
            job.state = JobState.CANCELLED
            self._procs.pop(job.path, None)
            if proc is not None:
                await _drain(proc, comm_task)
            raise
        except Exception as exc:  # noqa: BLE001 - one bad file never kills the run
            job.state = JobState.FAILED
            job.error = f"{type(exc).__name__}: {exc}"
            job.report = _synth_error_report(job.path, job.error)
            self._procs.pop(job.path, None)
            if proc is not None:
                await _drain(proc, comm_task)
            self._emit("failed", job, error=job.error)
        finally:
            if comm_task is not None and not comm_task.done():
                comm_task.cancel()
            try:
                os.unlink(json_path)
            except OSError:
                pass
            self._tasks.pop(job.path, None)

    # -- cancel / shutdown ----------------------------------------------
    async def cancel(self, job: Job) -> None:
        """Kill + wait a single running job (tui-plan §3 'x')."""
        if job.state not in (JobState.RUNNING, JobState.QUEUED):
            return  # already terminal — nothing to cancel
        job.state = JobState.CANCELLED
        proc = self._procs.get(job.path)
        if proc is not None and proc.returncode is None:
            proc.kill()
        task = self._tasks.get(job.path)
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    async def shutdown(self) -> None:
        """Kill + reap everything live; final sweep for zombies.  Live jobs are
        marked CANCELLED first so the worker tasks respect that state."""
        self._stopping = True
        for job in self._jobs_running():
            job.state = JobState.CANCELLED
            proc = self._procs.get(job.path)
            if proc is not None and proc.returncode is None:
                proc.kill()
        # let tasks finish their drain (they observe the CANCELLED state)
        tasks = [t for t in self._tasks.values() if not t.done()]
        if tasks:
            await asyncio.wait(tasks, timeout=max(1.0, self.file_timeout))
        # final sweep: ensure no live proc remains unreaped
        for job in self.jobs:
            proc = self._procs.get(job.path)
            if proc is not None and proc.returncode is None:
                await _drain(proc, None)
        for t in list(self._tasks.values()):
            if not t.done():
                t.cancel()

    def _jobs_running(self):
        return [j for j in self.jobs if j.state == JobState.RUNNING]

    # -- main loop -------------------------------------------------------
    async def run(self) -> None:
        self._queue = deque(j for j in self.jobs if j.state == JobState.QUEUED)
        while True:
            if self._stopping:
                break
            # Spawn while under the concurrency cap.  The cap counts in-flight
            # *tasks* (scheduled or running), not just live procs — freshly
            # scheduled tasks have not created their proc yet, so a proc-based
            # count would over-spawn before the loop yields.
            inflight = sum(1 for t in self._tasks.values() if not t.done())
            while (not self._paused and self._queue
                   and inflight < self.concurrency):
                job = self._queue.popleft()
                task = asyncio.ensure_future(self._run_job(job))
                self._tasks[job.path] = task
                inflight += 1
            live = [t for t in self._tasks.values() if not t.done()]
            if not live:
                if not self._queue:
                    break  # everything finished
                # paused (or briefly idle) with nothing running: wait for resume
                await asyncio.sleep(0.05)
                continue
            await asyncio.wait(live, return_when=asyncio.FIRST_COMPLETED)
        await self.shutdown()