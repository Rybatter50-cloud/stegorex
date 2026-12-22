"""Phase 4 hardening tests (tui-plan §7/§8): log-cap bound, rendering across
terminal sizes (incl. a small terminal), quit-during-run zombie reaping, and
resize-event robustness."""
import asyncio
import os
import sys

import pytest

from stegosaurus_rex.tui.app import StegorexApp, ConfirmQuitScreen
from stegosaurus_rex.tui.options import TuiOptions
from stegosaurus_rex.tui.screens import QueueScreen, LogScreen


def _drain_zombies():
    """Return True if any un-reaped child (zombie) was found."""
    found = False
    try:
        while True:
            pid, _ = os.waitpid(-1, os.WNOHANG)
            if pid == 0:
                break
            found = True
    except ChildProcessError:
        pass
    return found


def test_log_cap_enforced():
    """add_log trims the ring buffer to MAX_LINES (drop-oldest)."""
    app = StegorexApp(TuiOptions())
    n = LogScreen.MAX_LINES + 250
    for i in range(n):
        app.add_log(f"line {i}")
    assert len(app.log_lines) == LogScreen.MAX_LINES
    # oldest were dropped; newest retained
    assert app.log_lines[-1] == f"line {n - 1}"
    assert app.log_lines[0] == f"line {n - LogScreen.MAX_LINES}"


@pytest.mark.parametrize("size", [(80, 24), (40, 12), (120, 40), (100, 30)])
def test_renders_at_terminal_sizes(size):
    """The app launches and renders its picker across terminal sizes,
    including a small (40x12) one, without crashing."""
    pytest.importorskip("textual")

    async def run():
        app = StegorexApp(TuiOptions(targets=["/tmp/tui-smoke.txt"]))
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            assert isinstance(app.screen, QueueScreen)
            table = app.screen.query_one("#picker-table")
            assert table.row_count == 1

    asyncio.run(run())


def test_quit_during_run_reaps_workers(benign_corpus):
    """Quitting mid-run (confirm modal) kills + reaps live workers, leaving no
    zombie children (tui-plan §6 zombie-proofing at the app level)."""
    pytest.importorskip("textual")

    def slow_factory(job, json_path, workdir):
        return [sys.executable, "-c", "import time; time.sleep(30)"]

    async def run():
        app = StegorexApp(TuiOptions(targets=benign_corpus[:1]))
        app._cmd_factory = slow_factory  # inject a slow fake worker
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("a")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            # wait until the job is actually running
            for _ in range(300):
                if app.jobs and app.jobs[0].state.value == "running":
                    break
                await asyncio.sleep(0.01)
            assert app.jobs[0].state.value == "running"
            # quit -> confirm modal (run is active)
            await pilot.press("q")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmQuitScreen)
            await pilot.press("y")  # confirm -> stop workers & quit
            await pilot.pause()
            await pilot.pause()
        # app exited; the killed worker must have been reaped
        assert not _drain_zombies(), "a zombie worker outlived the TUI"

    asyncio.run(run())


def test_resize_events_do_not_crash():
    """Posting a burst of Resize events (a 'resize storm') must not crash the
    app or corrupt state (tui-plan §6 resize guards)."""
    pytest.importorskip("textual")
    from textual import events
    from textual.geometry import Size

    async def run():
        app = StegorexApp(TuiOptions(targets=["/tmp/tui-smoke.txt"]))
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            for w, h in [(40, 12), (100, 30), (60, 20), (120, 40), (80, 24)] * 8:
                app.post_message(events.Resize(size=Size(w, h),
                                               virtual_size=Size(w, h)))
            await pilot.pause()
            await pilot.pause()
            # still alive and on the picker
            assert isinstance(app.screen, QueueScreen)

    asyncio.run(run())