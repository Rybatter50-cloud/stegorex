"""TUI screens (tui-plan §3).  QueueScreen (picker), RunScreen (monitor),
LogScreen, SettingsScreen.  HelpScreen lives in app.py (modal overlay).

Textual 8.x: Vertical/Horizontal come from textual.containers (compat import
in app.py); DataTable/RichLog/Static/Label/Input/Footer/Header from
textual.widgets.
"""
from __future__ import annotations

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Label, RichLog, Static
from textual.binding import Binding

try:
    from textual.containers import Vertical, Horizontal
except ImportError:  # pragma: no cover - older Textual
    from textual.widgets import Vertical, Horizontal

from .progress import RunSummary, eta_seconds, format_eta, throughput_bar
from .widgets import GLYPHS, PALETTE


class QueueScreen(Screen):
    """Picker: candidate files with a selection column (tui-plan §3.1)."""

    BINDINGS = [
        Binding("a", "select_all", "select all"),
        Binding("i", "invert", "invert"),
        Binding("f", "add_file", "add file"),
        Binding("d", "add_dir", "add folder"),
        Binding("L", "add_list", "add list"),
        Binding("slash", "filter", "filter"),
        # priority so it wins over the focused DataTable's enter->select_cursor
        Binding("enter", "queue_run", "queue + run", priority=True),
        Binding("escape", "quit_app", "quit"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("stegorex — target picker", id="queue-title")
        yield DataTable(id="picker-table", cursor_type="row")
        yield Static("", id="queue-hint")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#picker-table", DataTable)
        table.add_column(" ", key="sel", width=3)
        table.add_column("Size", key="size", width=12)
        table.add_column("File", key="file")
        app = self.app
        for path in getattr(app, "candidates", []):
            from .picker import file_size
            table.add_row("[ ]", _human_size(file_size(path)), path, key=path)
        self._refresh_hint()

    def _refresh_hint(self) -> None:
        table = self.query_one("#picker-table", DataTable)
        n = table.row_count
        self.query_one("#queue-hint", Static).update(
            f"{n} candidate(s) — a: select all, i: invert, space: toggle, "
            f"enter: queue + run, q/esc: quit")

    def action_select_all(self) -> None:
        self._set_all("[x]")

    def action_invert(self) -> None:
        table = self.query_one("#picker-table", DataTable)
        for row_key in table.rows:
            cur = table.get_row(row_key)[0]
            table.update_cell(row_key, "sel", "[ ]" if cur == "[x]" else "[x]")
        self._refresh_hint()

    def _set_all(self, mark: str) -> None:
        table = self.query_one("#picker-table", DataTable)
        for row_key in list(table.rows):
            table.update_cell(row_key, "sel", mark)
        self._refresh_hint()

    def action_queue_run(self) -> None:
        self.app.queue_selected_and_run()

    def action_quit_app(self) -> None:
        self.app.action_quit()

    def action_add_file(self) -> None:
        self.app.prompt_add("file")

    def action_add_dir(self) -> None:
        self.app.prompt_add("dir")

    def action_add_list(self) -> None:
        self.app.prompt_add("list")

    def action_filter(self) -> None:
        self.app.prompt_filter()

    # -- add sources / filter (tui-plan §3.1) ---------------------------
    def _passes_filter(self, path: str) -> bool:
        f = getattr(self.app, "filter_text", "")
        if not f:
            return True
        return f.lower() in path.lower()

    def _row_values(self, path: str):
        from .picker import file_size
        return ["[ ]", _human_size(file_size(path)), path]

    def add_candidate(self, path: str) -> None:
        """Append a newly-added target; respects the active filter."""
        if path in getattr(self.app, "candidates", []):
            return
        self.app.candidates.append(path)
        if self._passes_filter(path):
            table = self.query_one("#picker-table", DataTable)
            table.add_row(*self._row_values(path), key=path)
            self._refresh_hint()

    def apply_filter(self, text: str) -> None:
        """Re-render the picker showing only candidates matching `text`."""
        self.app.filter_text = text
        table = self.query_one("#picker-table", DataTable)
        table.clear()
        for path in self.app.candidates:
            if self._passes_filter(path):
                table.add_row(*self._row_values(path), key=path)
        self._refresh_hint()


class RunScreen(Screen):
    """Run/monitor: progress + per-file verdict table (tui-plan §3.3)."""

    BINDINGS = [
        Binding("space", "pause_resume", "pause/resume"),
        Binding("x", "cancel_job", "cancel job"),
        # priority so it wins over the focused DataTable's enter->select_cursor
        Binding("enter", "detail", "details", priority=True),
        Binding("e", "export_batch", "export"),
        Binding("q", "quit_app", "quit"),
        Binding("escape", "back", "back"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("", id="run-progress")
        yield DataTable(id="run-table", cursor_type="row")
        yield Static("", id="run-eta")
        yield Static("", id="run-telemetry")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#run-table", DataTable)
        table.add_column("St", width=4)
        table.add_column("Verdict", width=18)
        table.add_column("File")
        self.refresh_table()
        # telemetry strip at ~1 Hz (tui-plan §3.3); degrades to "—" without psutil
        from .telemetry import Telemetry
        self._telemetry = Telemetry()
        self.set_interval(1.0, self._update_telemetry)
        self._update_telemetry()

    def _update_telemetry(self) -> None:
        from .telemetry import format_telemetry
        try:
            t = self._telemetry.sample()
            running = sum(1 for j in self.app.jobs
                          if j.state.value in ("running", "queued"))
            self.query_one("#run-telemetry", Static).update(format_telemetry(t, running))
        except Exception:
            self.query_one("#run-telemetry", Static).update("telemetry: —")

    def refresh_table(self) -> None:
        table = self.query_one("#run-table", DataTable)
        app = self.app
        table.clear()
        glyphs = GLYPHS
        glyph_for = {
            "queued": glyphs.dot, "running": "»", "done": glyphs.check,
            "failed": glyphs.cross, "timed-out": glyphs.cross,
            "cancelled": glyphs.dot,
        }
        for job in app.jobs:
            st = glyph_for.get(job.state.value, "?")
            verdict = job.verdict or "—"
            table.add_row(st, verdict, job.path, key=job.path)
        self.refresh_progress()

    def refresh_progress(self) -> None:
        app = self.app
        s = RunSummary.from_jobs(app.jobs)
        frac = (s.done + s.failed) / s.total if s.total else 0.0
        bar = throughput_bar(frac, 30, GLYPHS)
        self.query_one("#run-progress", Static).update(
            f"{bar}  {s.done} done / {s.queued} queued / {s.running} running / "
            f"{s.failed} failed  (of {s.total})")
        eta = eta_seconds(app.jobs, app.opts.timeout)
        self.query_one("#run-eta", Static).update(
            f"ETA: {format_eta(eta)}   output: {app.opts.output_dir or '(default)'}")

    def action_pause_resume(self) -> None:
        self.app.toggle_pause()

    def _row_key_at_cursor(self, table):
        """RowKey of the row under the cursor, or None (table.rows is a dict,
        not integer-indexable; use the coordinate API)."""
        try:
            return table.coordinate_to_cell_key(table.cursor_coordinate).row_key
        except Exception:
            return None

    def action_cancel_job(self) -> None:
        table = self.query_one("#run-table", DataTable)
        row_key = self._row_key_at_cursor(table)
        if row_key is None:
            return
        path = getattr(row_key, "value", None) or str(row_key)
        self.app.cancel_job_by_path(path)

    def action_detail(self) -> None:
        """Open the report detail modal for the row under the cursor."""
        table = self.query_one("#run-table", DataTable)
        row_key = self._row_key_at_cursor(table)
        if row_key is None:
            return
        path = getattr(row_key, "value", None) or str(row_key)
        job = next((j for j in self.app.jobs if j.path == path), None)
        if job is None:
            return
        from .app import ReportDetailScreen
        self.app.push_screen(ReportDetailScreen(job))

    def action_export_batch(self) -> None:
        self.app.export_batch()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_quit_app(self) -> None:
        self.app.action_quit()


class LogScreen(Screen):
    """Ring buffer of supervisor events (tui-plan §3.5, §6 log floods).

    Capped at MAX_LINES (drop-oldest, enforced in app.add_log). Auto-scroll
    follows new lines only while the view is already at the bottom; scrolling
    up pauses it (a hint shows), and 'g' resumes. This keeps the view stable
    under log floods without unbounded growth.
    """

    MAX_LINES = 5000

    BINDINGS = [
        Binding("q", "quit_app", "quit"),
        Binding("escape", "back", "back"),
        Binding("g", "resume", "resume scroll"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield RichLog(id="log-view", markup=False, highlight=False, wrap=False)
        yield Static("", id="log-hint")
        yield Footer()

    def on_mount(self) -> None:
        view = self.query_one("#log-view", RichLog)
        for line in getattr(self.app, "log_lines", [])[-self.MAX_LINES:]:
            view.write(line)
        view.scroll_end(animate=False)
        self._update_hint()

    def _at_bottom(self) -> bool:
        view = self.query_one("#log-view", RichLog)
        try:
            return view.scroll_offset.y >= view.max_scroll_y - 2
        except Exception:
            return True

    def _update_hint(self) -> None:
        paused = not self._at_bottom()
        self.query_one("#log-hint", Static).update(
            "— scroll paused; press g to resume —" if paused else "")

    def append_line(self, msg: str) -> None:
        """Live-append a new log line, following only if already at bottom."""
        try:
            view = self.query_one("#log-view", RichLog)
            at_bottom = self._at_bottom()
            view.write(msg, scroll_end=at_bottom)
            self._update_hint()
        except Exception:
            pass

    def action_resume(self) -> None:
        try:
            self.query_one("#log-view", RichLog).scroll_end(animate=False)
        except Exception:
            pass
        self._update_hint()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_quit_app(self) -> None:
        self.app.action_quit()


class SettingsScreen(Screen):
    """Options drawer bound to AnalysisOptions (tui-plan §3.2).

    Minimal v1: shows the effective options and a reset-to-defaults hint.
    Editing individual fields is a refinement; the values here mirror the
    CLI defaults and the TuiOptions the run uses.
    """

    BINDINGS = [Binding("q", "quit_app", "quit"), Binding("escape", "back", "back")]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("stegorex — options (CLI-default bound)", id="settings-title")
        yield Static("", id="settings-body")
        yield Footer()

    def on_mount(self) -> None:
        o = self.app.opts
        body = (f"max-bytes:      {o.max_bytes}\n"
                f"timeout:        {o.timeout}\n"
                f"recursion-depth:{o.recursion_depth}\n"
                f"threshold:      {o.threshold}\n"
                f"strict-coverage:{o.strict_coverage}\n"
                f"modules:        {sorted(o.modules) if o.modules else '(all)'}\n"
                f"skip-modules:   {sorted(o.skip_modules) or '(none)'}\n"
                f"disable-check:  {o.disable_check or '(none)'}\n"
                f"markers:        {o.markers or '(none)'}\n"
                f"concurrency:    {self.app.concurrency}")
        self.query_one("#settings-body", Static).update(body)

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_quit_app(self) -> None:
        self.app.action_quit()


def _human_size(n: int) -> str:
    n = float(n)
    for unit in ("B", "K", "M", "G"):
        if n < 1024:
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}T"