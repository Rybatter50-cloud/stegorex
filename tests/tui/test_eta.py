"""ETA + progress unit tests (tui-plan §7 test_eta): synthetic duration
sequences — empty, one sample, oscillating, huge-file outlier."""
import pytest

from stegosaurus_rex.tui.progress import (Job, JobState, RunSummary, eta_seconds,
                                          format_eta, throughput_bar)
from stegosaurus_rex.tui.widgets import Glyphs


def _done(size, duration):
    j = Job(path="x", size=size)
    j.state = JobState.DONE
    j.duration = duration
    return j


def _queued(size):
    return Job(path="y", size=size)


def test_eta_empty_is_none():
    assert eta_seconds([]) is None


def test_eta_one_sample_is_none():
    # <2 completions -> unknown (avoids overconfident early estimates)
    assert eta_seconds([_done(1000, 10)]) is None


def test_eta_two_samples_gives_number():
    jobs = [_done(1000, 10), _done(2000, 20), _queued(4000)]
    eta = eta_seconds(jobs)
    assert eta is not None and eta > 0


def test_eta_no_remaining_is_zero():
    jobs = [_done(1000, 10), _done(2000, 20)]
    assert eta_seconds(jobs) == 0.0


def test_eta_clamped_by_file_timeout():
    # tiny observed throughput but a hard cap: eta must not exceed active*timeout
    jobs = [_done(10, 1000), _done(10, 1000), _queued(10_000_000)]
    eta = eta_seconds(jobs, file_timeout=5)
    assert eta is not None
    assert eta <= 1 * 5 + 1e-6  # one queued job * 5s cap


def test_eta_huge_file_outlier_does_not_dominate():
    # one huge completed file shouldn't make the EMA absurdly fast/slow
    jobs = [_done(1_000_000, 100), _done(10, 1), _queued(1000)]
    eta = eta_seconds(jobs)
    assert eta is not None and 0 < eta < 1000


def test_format_eta():
    assert format_eta(None) == "unknown"
    assert format_eta(5) == "~5s left"
    assert format_eta(125) == "~2m05s left"
    assert format_eta(120) == "~2m left"
    assert format_eta(3700) == "~1h01m left"


def test_throughput_bar():
    g = Glyphs.unicode_glyphs()
    assert throughput_bar(0.0, 10, g) == g.shade * 10
    assert throughput_bar(1.0, 10, g) == g.block * 10
    assert throughput_bar(0.5, 10, g) == g.block * 5 + g.shade * 5
    # clamped
    assert throughput_bar(1.5, 4, g) == g.block * 4
    assert throughput_bar(-1, 4, g) == g.shade * 4


def test_run_summary_tallies():
    done1, done2 = _done(1, 1), _done(1, 1)
    queued = Job(path="a")                       # QUEUED (default)
    running = Job(path="b"); running.state = JobState.RUNNING
    failed = Job(path="c"); failed.state = JobState.FAILED
    s = RunSummary.from_jobs([done1, done2, queued, running, failed])
    assert (s.total, s.done, s.queued, s.running, s.failed) == (5, 2, 1, 1, 1)