"""Job state machine + ETA math (tui-plan §4).  Pure logic — no Textual, no
asyncio — so it is unit-testable in isolation (tests/tui/test_eta.py)."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Optional


class JobState(enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    TIMED_OUT = "timed-out"
    CANCELLED = "cancelled"


#: states that still occupy a worker or will
ACTIVE = (JobState.QUEUED, JobState.RUNNING)
#: terminal states
TERMINAL = (JobState.DONE, JobState.FAILED, JobState.TIMED_OUT, JobState.CANCELLED)


@dataclass(eq=False)
class Job:
    """One file's job.  `report` is the worker's JSON report once finished."""
    path: str
    size: int = 0
    state: JobState = JobState.QUEUED
    #: Identifies the run that owns this job (set by the app; avoids
    #: cross-run state collisions when the same path is queued again).
    run_id: int = 0
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    duration: Optional[float] = None
    report: Optional[dict] = None
    error: Optional[str] = None
    #: Supervisor-created per-job workdir (owned by this job; cleanup uses
    #: this instead of a path-keyed lookup so a re-queued path cannot delete
    #: the new run's workdir).
    workdir: Optional[str] = None
    #: Cleanup is terminal-state idempotent.
    cleaned: bool = False
    #: monotonic timestamp when the worker was SIGSTOP-frozen by a pause,
    #: None while active; `suspended_total` accumulates frozen seconds so the
    #: per-file timeout never counts paused time (tui-plan §6).
    suspended_since: Optional[float] = None
    suspended_total: float = 0.0

    @property
    def suspended(self) -> bool:
        return self.suspended_since is not None

    @property
    def verdict(self) -> Optional[str]:
        if self.report is None:
            return None
        return self.report.get("verdict")

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL


@dataclass
class RunSummary:
    """Aggregate progress tallies for the Run screen."""
    total: int = 0
    done: int = 0
    queued: int = 0
    running: int = 0
    failed: int = 0

    @staticmethod
    def from_jobs(jobs) -> "RunSummary":
        s = RunSummary(total=len(jobs))
        for j in jobs:
            if j.state == JobState.DONE:
                s.done += 1
            elif j.state == JobState.QUEUED:
                s.queued += 1
            elif j.state == JobState.RUNNING:
                s.running += 1
            elif j.state in (JobState.FAILED, JobState.TIMED_OUT, JobState.CANCELLED):
                s.failed += 1
        return s


def eta_seconds(jobs, file_timeout: Optional[float] = None) -> Optional[float]:
    """Estimated seconds until the queue drains, or None when unknown.

    Method (tui-plan §4): EMA of per-byte throughput from completed jobs,
    applied to the remaining bytes; clamped to [0, active_jobs × file_timeout].
    Returns None until ≥2 jobs have completed (avoids overconfident early
    estimates).  Size-weighted implicitly via the bytes/sec rate.
    """
    done = [j for j in jobs
            if j.state == JobState.DONE and j.duration and j.duration > 0 and j.size]
    if len(done) < 2:
        return None
    rates = sorted(j.size / j.duration for j in done)
    # EMA over completion-ordered rates (alpha 0.3); use the sorted-median
    # fallback if ordering info is unavailable.
    ema = rates[0]
    for r in rates[1:]:
        ema = 0.3 * r + 0.7 * ema
    if ema <= 0:
        return None
    remaining_bytes = sum(j.size for j in jobs if j.state in ACTIVE and j.size)
    if remaining_bytes <= 0:
        return 0.0
    eta = remaining_bytes / ema
    if file_timeout:
        active = sum(1 for j in jobs if j.state in ACTIVE)
        eta = min(eta, active * file_timeout)
    return max(0.0, eta)


def format_eta(seconds: Optional[float]) -> str:
    """Human ETA string: '~12m left' / '~5s left' / 'unknown'."""
    if seconds is None:
        return "unknown"
    s = int(max(0, round(seconds)))
    if s < 60:
        return f"~{s}s left"
    m, s = divmod(s, 60)
    if m < 60:
        return f"~{m}m{s:02d}s left" if s else f"~{m}m left"
    h, m = divmod(m, 60)
    return f"~{h}h{m:02d}m left"


def throughput_bar(fraction: float, width: int, glyphs) -> str:
    """█░ progress bar (Strata style).  `fraction` in [0,1]."""
    fraction = max(0.0, min(1.0, fraction))
    filled = int(round(fraction * width))
    return glyphs.block * filled + glyphs.shade * (width - filled)
