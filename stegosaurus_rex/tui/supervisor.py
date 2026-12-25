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
import signal
import sys
import tempfile
import time
from collections import deque
from typing import Callable, Optional

from .progress import Job, JobState

#: cmd_factory(job, json_path, workdir) -> argv list
CmdFactory = Callable[[Job, str, Optional[str]], list]
#: on_event(SupervisorEvent)
EventCallback = Callable[["SupervisorEvent"], None]

#: Can live workers be SIGSTOP/SIGCONT-frozen?  Unix only (Windows lacks
#: SIGSTOP; there, pause holds new spawns and the UI still shows PAUSED).
_CAN_FREEZE = sys.platform != "win32" and hasattr(signal, "SIGSTOP")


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
    or timed-out worker never kills the run (tui-plan §6).  Uses the same
    ``BATCH`` check_id as the CLI batch path so batch envelopes match."""
    from ..report import synth_error_report
    return synth_error_report(path, message)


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


def _freeze_proc(proc) -> bool:
    """SIGSTOP the worker.  Workers are spawned with start_new_session on
    posix, so the whole process group (worker + external tools it launched)
    freezes; fall back to signaling just the worker if the group call fails.
    Returns True when the stop signal was delivered."""
    if proc.returncode is not None or not _CAN_FREEZE:
        return False
    try:
        os.killpg(proc.pid, signal.SIGSTOP)
        return True
    except (ProcessLookupError, OSError):
        pass
    try:
        proc.send_signal(signal.SIGSTOP)
        return True
    except (ProcessLookupError, OSError, ValueError):
        pass
    return False


def _thaw_proc(proc) -> None:
    """SIGCONT a frozen worker (no-op if it never froze or already exited)."""
    if proc.returncode is not None or not _CAN_FREEZE:
        return
    try:
        os.killpg(proc.pid, signal.SIGCONT)
    except (ProcessLookupError, OSError):
        try:
            proc.send_signal(signal.SIGCONT)
        except (ProcessLookupError, OSError, ValueError):
            pass


def _kill_group(proc) -> None:
    """SIGKILL the worker — and its whole group when it owns one, so frozen
    grandchildren die with it — falling back to a plain kill."""
    if proc.returncode is not None:
        return
    if _CAN_FREEZE:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, OSError):
            pass
    try:
        proc.kill()
    except (ProcessLookupError, OSError):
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
        # Keyed by id(job), not path: duplicate targets (or the same path
        # re-queued in a later run) must not share or clobber process/task
        # state.
        self._procs: dict[int, asyncio.subprocess.Process] = {}
        self._tasks: dict[int, asyncio.Task] = {}
        self._paused = False
        self._stopping = False
        self._workdir_counter = 0
        self._suspended: set[int] = set()  # id(job) of SIGSTOP-frozen workers

    # -- control ---------------------------------------------------------
    def pause(self) -> None:
        """Hold new spawns AND freeze live workers (SIGSTOP on Unix, via the
        worker's own process group so external-tool children freeze too).
        On Windows only new spawns are held; the UI still shows PAUSED."""
        self._paused = True
        for job in self._jobs_running():
            if job.suspended_since is not None:
                continue
            proc = self._procs.get(id(job))
            if proc is not None and _freeze_proc(proc):
                job.suspended_since = time.monotonic()
                self._suspended.add(id(job))

    def resume(self) -> None:
        """Un-freeze every suspended worker and close its frozen-time
        accounting (so the per-file timeout budget stays honest)."""
        self._paused = False
        for jid in list(self._suspended):
            job = next((j for j in self.jobs if id(j) == jid), None)
            if job is not None and job.suspended_since is not None:
                job.suspended_total += time.monotonic() - job.suspended_since
                job.suspended_since = None
            self._suspended.discard(jid)
            proc = self._procs.get(jid)
            if proc is not None:
                _thaw_proc(proc)

    @property
    def paused(self) -> bool:
        return self._paused

    @property
    def stopping(self) -> bool:
        return self._stopping

    @property
    def suspended_paths(self) -> set:
        """Copy of the job paths whose workers are currently frozen."""
        return {j.path for j in self.jobs if id(j) in self._suspended}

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
        proc = None
        comm_task = None
        jid = id(job)
        try:
            if self.workdir_root:
                self._workdir_counter += 1
                workdir = os.path.join(self.workdir_root,
                                       f"job_{self._workdir_counter}")
                job.workdir = workdir
                os.makedirs(workdir, exist_ok=True)
            # Factory setup is inside the try so a bad option/argv can never
            # leave a job QUEUED forever or leak the temp JSON.
            cmd = self.cmd_factory(job, json_path, workdir)
            job.state = JobState.RUNNING
            job.started_at = time.monotonic()
            self._emit("started", job)
            # start_new_session gives the worker its own process group on
            # posix, so pause can SIGSTOP the whole tree (worker + external
            # tools it spawned) and kills can reap the group (tui-plan §6).
            spawn_kw = {"start_new_session": True} if _CAN_FREEZE else {}
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                cwd=os.getcwd(), env=self.env, shell=False, **spawn_kw)
            self._procs[jid] = proc
            # Close the pause/spawn race: if pause() landed between the job
            # being scheduled and the proc existing, freeze it right away.
            if self._paused and job.suspended_since is None and _freeze_proc(proc):
                job.suspended_since = time.monotonic()
                self._suspended.add(jid)
            # Non-cancelling wait: run communicate() as its own task and use
            # asyncio.wait(timeout=...).  On timeout we kill and then let the
            # SAME communicate() task drain — avoid wait_for() cancelling
            # communicate() mid-stream, which leaves the transport half-open
            # and triggers "Event loop is closed" during GC (tui-plan §6).
            comm_task = asyncio.ensure_future(proc.communicate())
            finished = await self._wait_active(job, comm_task)
            self._procs.pop(jid, None)
            self._suspended.discard(jid)
            if not finished:
                job.suspended_since = None
                _kill_group(proc)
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
            self._procs.pop(jid, None)
            self._suspended.discard(jid)
            if proc is not None:
                await _drain(proc, comm_task)
            raise
        except Exception as exc:  # noqa: BLE001 - one bad file never kills the run
            job.state = JobState.FAILED
            job.error = f"{type(exc).__name__}: {exc}"
            job.report = _synth_error_report(job.path, job.error)
            self._procs.pop(jid, None)
            self._suspended.discard(jid)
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
            self._tasks.pop(jid, None)

    async def _wait_active(self, job: Job, comm_task) -> bool:
        """Wait for the worker to finish, enforcing file_timeout in *active*
        time: SIGSTOP-frozen (paused) seconds don't count against the
        per-file budget, so a long pause can never cause a timeout-on-resume
        (tui-plan §6).  Returns True when the worker finished, False on
        timeout.  Waits in short chunks so freeze/resume state is re-read
        between sleeps."""
        started = job.started_at or time.monotonic()
        while True:
            done, _pending = await asyncio.wait(
                [comm_task], timeout=max(0.05, min(0.5, self.file_timeout)))
            if done:
                return True
            now = time.monotonic()
            frozen = job.suspended_total
            if job.suspended_since is not None:
                frozen += now - job.suspended_since
            if (now - started) - frozen >= self.file_timeout:
                return False

    # -- cancel / shutdown ----------------------------------------------
    async def cancel(self, job: Job) -> None:
        """Kill + wait a single running job (tui-plan §3 'x')."""
        if job.state not in (JobState.RUNNING, JobState.QUEUED):
            return  # already terminal — nothing to cancel
        jid = id(job)
        # A queued job may still be sitting in the run loop's deque; remove
        # it so the spawn loop cannot pick it up after cancellation.
        for idx, queued in enumerate(self._queue):
            if queued is job:
                del self._queue[idx]
                break
        job.state = JobState.CANCELLED
        self._suspended.discard(jid)
        job.suspended_since = None
        proc = self._procs.get(jid)
        if proc is not None and proc.returncode is None:
            _kill_group(proc)
        task = self._tasks.get(jid)
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass

    async def shutdown(self) -> None:
        """Kill + reap everything live; final sweep for zombies.  Live jobs are
        marked CANCELLED first so the worker tasks respect that state."""
        self._stopping = True
        self._queue.clear()
        for job in self.jobs:
            if job.state not in (JobState.RUNNING, JobState.QUEUED):
                continue
            job.state = JobState.CANCELLED
            self._suspended.discard(id(job))
            job.suspended_since = None
            proc = self._procs.get(id(job))
            if proc is not None and proc.returncode is None:
                _kill_group(proc)
        # let tasks finish their drain (they observe the CANCELLED state)
        tasks = [t for t in self._tasks.values() if not t.done()]
        if tasks:
            await asyncio.wait(tasks, timeout=max(1.0, self.file_timeout))
        # Cancel any task still pending and ALWAYS await them so workers are
        # reaped before the event loop closes.
        leftover = [t for t in tasks if not t.done()]
        for t in leftover:
            t.cancel()
        if leftover:
            await asyncio.gather(*leftover, return_exceptions=True)
        # final sweep: ensure no live proc remains unreaped
        for proc in list(self._procs.values()):
            if proc is not None and proc.returncode is None:
                await _drain(proc, None)
        self._procs.clear()
        self._suspended.clear()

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
                if job.state is not JobState.QUEUED:
                    continue  # cancelled between seeding the queue and spawn
                task = asyncio.ensure_future(self._run_job(job))
                self._tasks[id(job)] = task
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
