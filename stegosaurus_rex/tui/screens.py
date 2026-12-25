"""TUI screens (tui-plan §3).  QueueScreen (picker), RunScreen (monitor),
LogScreen, SettingsScreen.  HelpScreen lives in app.py (modal overlay).

Textual 8.x: Vertical/Horizontal come from textual.containers (compat import
in app.py); DataTable/RichLog/Static/Label/Input/Footer/Header from
textual.widgets.
"""
from __future__ import annotations

import os
import time

from textual.app import ComposeResult
from textual.screen import Screen, ModalScreen
from textual.widgets import DataTable, Footer, Header, Label, RichLog, Static
from textual.binding import Binding

try:
    from textual.containers import Vertical, Horizontal
except ImportError:  # pragma: no cover - older Textual
    from textual.widgets import Vertical, Horizontal

from .progress import JobState, RunSummary, eta_seconds, format_eta, throughput_bar
from .widgets import GLYPHS, PALETTE


class QueueScreen(Screen):
    """Picker: candidate files with a selection column (tui-plan §3.1)."""

    BINDINGS = [
        Binding("a", "select_all", "select all"),
        Binding("i", "invert", "invert"),
        Binding("f", "add_file", "add file"),
        Binding("d", "add_dir", "add folder"),
        Binding("L", "add_list", "add list"),
        Binding("b", "browse", "browse files"),
        Binding("slash", "filter", "filter"),
        Binding("x", "delete_candidate", "remove"),
        # priority so it wins over the focused DataTable's enter->select_cursor
        Binding("enter", "queue_run", "queue + run", priority=True),
        Binding("escape", "quit_app", "quit"),
    ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Selection is kept by path so filtering/re-rendering never silently
        # clears it (and hidden-but-selected candidates stay selected).
        self._selected: set = set()

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("stegorex — target picker", id="queue-title")
        yield DataTable(id="picker-table", cursor_type="row")
        yield Static("", id="queue-hint")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#picker-table", DataTable)
        table.add_column(" ", key="sel", width=3)
        table.add_column("Size", key="size", width=10)
        table.add_column("Modified", key="modified", width=10)
        table.add_column("File", key="file")
        for idx, path in enumerate(getattr(self.app, "candidates", [])):
            table.add_row(*self._row_values(path), key=f"{idx}:{path}")
        self._refresh_hint()

    def _refresh_hint(self) -> None:
        table = self.query_one("#picker-table", DataTable)
        n = table.row_count
        # Active filter is always visible (verification checklist: "active
        # sort/filter is visible") so a narrowed list is never mistaken for
        # the full candidate set.
        filt = getattr(self.app, "filter_text", "")
        filt_s = f"  [filter: {filt}]" if filt else ""
        self.query_one("#queue-hint", Static).update(
            f"{n} candidate(s){filt_s} — b: browse, f/d/L: add, /: filter, "
            f"a/i: select, x: remove, enter: queue + run, q/esc: quit")

    def action_select_all(self) -> None:
        self._set_all("[x]")

    def action_invert(self) -> None:
        table = self.query_one("#picker-table", DataTable)
        for row_key in table.rows:
            path = str(table.get_row(row_key)[3])
            if path in self._selected:
                self._selected.discard(path)
                mark = "[ ]"
            else:
                self._selected.add(path)
                mark = "[x]"
            table.update_cell(row_key, "sel", mark)
        self._refresh_hint()

    def _set_all(self, mark: str) -> None:
        table = self.query_one("#picker-table", DataTable)
        for row_key in list(table.rows):
            path = str(table.get_row(row_key)[3])
            if mark == "[x]":
                self._selected.add(path)
            else:
                self._selected.discard(path)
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

    def action_browse(self) -> None:
        self.app.open_browser()

    def action_delete_candidate(self) -> None:
        """Remove the candidate under the cursor from the picker (usability
        request: delete an added file before queueing)."""
        table = self.query_one("#picker-table", DataTable)
        try:
            row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
        except Exception:
            return
        try:
            path = str(table.get_row(row_key)[3])
        except Exception:
            path = getattr(row_key, "value", None) or str(row_key)
        self._selected.discard(path)
        if path in self.app.candidates:
            self.app.candidates.remove(path)
        try:
            table.remove_row(row_key)
        except Exception:
            pass
        self._refresh_hint()

    # -- add sources / filter (tui-plan §3.1) ---------------------------
    def _passes_filter(self, path: str) -> bool:
        f = getattr(self.app, "filter_text", "")
        if not f:
            return True
        return f.lower() in path.lower()

    def _row_values(self, path: str):
        from .picker import file_size
        mark = "[x]" if path in self._selected else "[ ]"
        return [mark, _human_size(file_size(path)), _last_modified(path), path]

    def add_candidate(self, path: str) -> None:
        """Append a newly-added target; respects the active filter."""
        if path in getattr(self.app, "candidates", []):
            return
        self.app.candidates.append(path)
        if self._passes_filter(path):
            table = self.query_one("#picker-table", DataTable)
            idx = len(self.app.candidates) - 1
            table.add_row(*self._row_values(path), key=f"{idx}:{path}")
            self._refresh_hint()

    def apply_filter(self, text: str) -> None:
        """Re-render the picker showing only candidates matching `text`."""
        self.app.filter_text = text
        table = self.query_one("#picker-table", DataTable)
        table.clear()
        for idx, path in enumerate(self.app.candidates):
            if self._passes_filter(path):
                table.add_row(*self._row_values(path), key=f"{idx}:{path}")
        self._refresh_hint()


class RunScreen(Screen):
    """Run/monitor: progress + per-file verdict table (tui-plan §3.3)."""

    BINDINGS = [
        Binding("space", "pause_resume", "pause/resume"),
        Binding("x", "cancel_job", "cancel job"),
        # priority so it wins over the focused DataTable's enter->select_cursor
        Binding("enter", "detail", "details", priority=True),
        Binding("e", "export_batch", "export"),
        Binding("r", "refresh_telemetry", "refresh telemetry"),
        Binding("q", "quit_app", "quit"),
        Binding("escape", "back", "back"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("", id="run-progress")
        yield DataTable(id="run-table", cursor_type="row")
        yield Static("", id="run-eta")
        yield Static("", id="run-telemetry")
        yield Static("", id="run-explain")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#run-table", DataTable)
        table.add_column("St", width=4)
        table.add_column("Verdict", width=18)
        table.add_column("File")
        self.refresh_table()
        table.focus()  # arrows move the cursor straight away
        # telemetry strip at ~1 Hz (tui-plan §3.3); degrades to "—" without psutil
        from .telemetry import Telemetry
        self._telemetry = Telemetry()
        self.set_interval(1.0, self._update_telemetry)
        self._update_telemetry()

    def _update_telemetry(self) -> None:
        from .telemetry import format_telemetry
        # The 1 Hz tick also reconciles the table/progress state, so a
        # cancelled job (which emits no supervisor event) or a completion
        # that happened while another screen was on top never leaves the
        # view stuck.
        try:
            self.refresh_table()
        except Exception:
            pass
        try:
            t = self._telemetry.sample()
            running = sum(1 for j in self.app.jobs
                          if j.state.value in ("running", "queued"))
            self.query_one("#run-telemetry", Static).update(format_telemetry(t, running))
        except Exception:
            self.query_one("#run-telemetry", Static).update("telemetry: —")
        # The running-worker elapsed counter lives in the explain panel and is
        # only recomputed inside _explain_text; without this refresh the "Ns
        # elapsed" line froze at 0 during a long job (operator report).  The
        # telemetry tick is already 1 Hz, so it doubles as the clock tick.
        self._refresh_explain()

    def action_refresh_telemetry(self) -> None:
        """'r' — sample telemetry immediately (tui-plan §3 keybindings)."""
        self._update_telemetry()

    def refresh_table(self) -> None:
        table = self.query_one("#run-table", DataTable)
        app = self.app
        # Preserve the user's row across refreshes: rows follow app.jobs order
        # (stable identity), so the previous row index still points at the same
        # job after the rebuild.  Without this every supervisor event yanked the
        # cursor back to row 0 (verification checklist: "refresh does not reset
        # focus, scroll, or selection"), which also made the explanation panel
        # jump around as it follows the cursor.
        try:
            prev_row = table.cursor_coordinate.row
        except Exception:
            prev_row = 0
        table.clear()
        glyphs = GLYPHS
        glyph_for = {
            "queued": glyphs.dot, "running": "»", "done": glyphs.check,
            "failed": glyphs.cross, "timed-out": glyphs.cross,
            "cancelled": glyphs.dot,
        }
        for idx, job in enumerate(app.jobs):
            if job.state == JobState.RUNNING and job.suspended:
                st = glyphs.pause  # frozen by a pause (SIGSTOP)
            else:
                st = glyph_for.get(job.state.value, "?")
            verdict = job.verdict or "—"
            table.add_row(st, verdict, job.path, key=f"{idx}:{job.path}")
        if app.jobs:
            try:
                table.move_cursor(row=min(prev_row, len(app.jobs) - 1))
            except Exception:
                pass
        self.refresh_progress()
        self._refresh_explain()

    def refresh_progress(self) -> None:
        app = self.app
        s = RunSummary.from_jobs(app.jobs)
        frac = (s.done + s.failed) / s.total if s.total else 0.0
        paused = app.supervisor is not None and app.supervisor.paused
        # prominent paused marker so space-press state is never ambiguous
        marker = (f"[bold {PALETTE.warn}]{GLYPHS.pause} PAUSED[/]  "
                  if paused else "")
        counts = (f"{s.done} done / {s.queued} queued / {s.running} running / "
                  f"{s.failed} failed  (of {s.total})")
        # Adaptive bar width: reserve room for the counts text (and the paused
        # marker) inside the widget's actual content area — the CSS padding
        # (0 1) shrinks it below the terminal width, which is what clipped
        # "(of N)" at 80x24 (layout inspection).  content_region is the honest
        # source; pre-layout it falls back to terminal width minus padding.
        marker_len = (len(GLYPHS.pause) + 1 + len("PAUSED") + 2) if paused else 0
        st = self.query_one("#run-progress", Static)
        try:
            content_w = st.content_region.width
        except Exception:
            content_w = 0
        if content_w <= 0:
            content_w = app.size.width - 2
        avail = content_w - len(counts) - 2 - marker_len
        bar_width = max(8, min(30, avail))
        bar = throughput_bar(frac, bar_width, GLYPHS)
        st.update(f"{marker}{bar}  {counts}")
        eta = eta_seconds(app.jobs, app.opts.timeout)
        eta_txt = "paused" if paused else format_eta(eta)
        self.query_one("#run-eta", Static).update(
            f"ETA: {eta_txt}   output: {app.opts.output_dir or '(default)'}")

    # -- selected-row explanation + next-action hint (operator request) ----
    def on_data_table_row_highlighted(self, event) -> None:
        """Follow the cursor: the explanation tracks the highlighted row."""
        self._refresh_explain()

    def _cursor_job(self):
        table = self.query_one("#run-table", DataTable)
        row_key = self._row_key_at_cursor(table)
        if row_key is None:
            return None
        path = self._row_path(table, row_key)
        return next((j for j in self.app.jobs if j.path == path), None)

    @staticmethod
    def _row_path(table, row_key) -> str:
        try:
            row = table.get_row(row_key)
            if len(row) >= 3:
                return str(row[2])
        except Exception:
            pass
        return getattr(row_key, "value", None) or str(row_key)

    def _explain_text(self, job) -> str:
        """Short verdict explanation + next-action hint for the selected row.

        Fills the space below the telemetry strip so the operator always sees
        *what* the selected file's verdict means and *what to do next*."""
        if job is None:
            return ""
        st = job.state.value
        paused = self.app.supervisor is not None and self.app.supervisor.paused
        if job.report is not None:
            rep = job.report
            verdict = rep.get("verdict") or "?"
            color = PALETTE.verdict_colour(verdict)
            findings = rep.get("findings") or []
            errors = rep.get("errors") or []
            if findings:
                top = findings[0]
                title = str(top.get("title") or top.get("rule_id") or "?")
                if len(title) > 78:
                    title = title[:78] + "..."
                more = f"  (+{len(findings) - 1} more)" if len(findings) > 1 else ""
                body = f"{verdict} — {len(findings)} finding(s) · {title}{more}"
            elif errors:
                emsg = str(errors[0].get("error") or errors[0].get("check_id") or "?")
                if len(emsg) > 88:
                    emsg = emsg[:88] + "..."
                body = f"{verdict} — {emsg}"
            else:
                n_checks = len(rep.get("coverage") or [])
                body = f"{verdict} — no findings ({n_checks} checks ran)"
            hint = "Enter: findings report   s: save report   e: export batch"
        elif st == "running":
            if paused:
                body = "worker frozen (paused)"
                hint = "space: resume   x: cancel job"
            else:
                el = int(time.monotonic() - (job.started_at or time.monotonic()))
                body = f"worker running — {el}s elapsed"
                hint = "space: pause   x: cancel job"
        elif st == "queued":
            body = "queued — waiting for a worker slot"
            hint = "space: pause   x: cancel job"
        elif st == "cancelled":
            body = "cancelled"
            hint = "e: export batch   1: back to picker"
        else:  # failed / timed-out without a usable report
            body = f"{st} — no report"
            hint = "e: export batch   1: back to picker"
        return (f"[bold {color if job.report is not None else PALETTE.warn}]{body}[/]\n"
                f"[{PALETTE.muted}]{hint}[/]")

    def _refresh_explain(self) -> None:
        try:
            self.query_one("#run-explain", Static).update(
                self._explain_text(self._cursor_job()))
        except Exception:
            pass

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
        path = self._row_path(table, row_key)
        self.app.cancel_job_by_path(path)

    def action_detail(self) -> None:
        """Open the report detail modal for the row under the cursor."""
        table = self.query_one("#run-table", DataTable)
        row_key = self._row_key_at_cursor(table)
        if row_key is None:
            return
        path = self._row_path(table, row_key)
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
    CLI defaults and the TuiOptions the run uses.  ``keep-workdir`` is
    togglable with 'k' (tui-note-artifact-retention.md option 2): it controls
    whether each job's full workdir is retained after the verified-artifact
    export; verified artifacts are exported to <output-dir>/artifacts/ either
    way.
    """

    BINDINGS = [Binding("q", "quit_app", "quit"), Binding("escape", "back", "back"),
                Binding("k", "toggle_keep", "keep workdir"),
                Binding("a", "toggle_export_all", "export all artifacts")]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("stegorex — options (CLI-default bound)", id="settings-title")
        yield Static("", id="settings-body")
        yield Footer()

    def _body_text(self) -> str:
        o = self.app.opts
        return (f"max-bytes:      {o.max_bytes}\n"
                f"timeout:        {o.timeout}\n"
                f"recursion-depth:{o.recursion_depth}\n"
                f"threshold:      {o.threshold}\n"
                f"strict-coverage:{o.strict_coverage}\n"
                f"modules:        {sorted(o.modules) if o.modules else '(all)'}\n"
                f"skip-modules:   {sorted(o.skip_modules) or '(none)'}\n"
                f"disable-check:  {o.disable_check or '(none)'}\n"
                f"markers:        {o.markers or '(none)'}\n"
                f"concurrency:    {self.app.concurrency}\n"
                f"keep-workdir:   {o.keep_workdir}   (k: toggle)\n"
                f"export-all:     {o.export_all_artifacts}   (a: toggle)")

    def on_mount(self) -> None:
        self.query_one("#settings-body", Static).update(self._body_text())

    def action_toggle_keep(self) -> None:
        self.app.opts.keep_workdir = not self.app.opts.keep_workdir
        self.app.add_log(
            f"keep-workdir: {self.app.opts.keep_workdir} "
            "(applies to jobs not yet started)")
        self.query_one("#settings-body", Static).update(self._body_text())

    def action_toggle_export_all(self) -> None:
        self.app.opts.export_all_artifacts = not self.app.opts.export_all_artifacts
        self.app.add_log(
            f"export-all-artifacts: {self.app.opts.export_all_artifacts} "
            "(applies to jobs not yet finished)")
        self.query_one("#settings-body", Static).update(self._body_text())

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_quit_app(self) -> None:
        self.app.action_quit()


class FileBrowserScreen(ModalScreen):
    """Directory browser for picking files/folders without typing long paths
    (usability request).  Arrow keys move the cursor; Enter opens a directory
    or selects a file; 'd' selects a folder; 'h'/Backspace goes to the parent;
    Esc/q cancels.  Selecting hands the path back to the app, which adds it to
    the picker (folders expand with the same walk semantics as the CLI)."""

    BINDINGS = [
        # priority so Enter wins over the focused DataTable's select_cursor
        Binding("enter", "open_selected", "open/select", priority=True),
        Binding("h", "parent_dir", "parent dir"),
        Binding("backspace", "parent_dir", "parent dir"),
        Binding("d", "select_folder", "select folder"),
        Binding("escape", "cancel", "cancel"),
        Binding("q", "cancel", "cancel"),
    ]

    def __init__(self, start_dir: str = ""):
        super().__init__()
        self.current_dir = os.path.abspath(start_dir) if start_dir else os.getcwd()
        self.filter_text = ""

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("", id="browse-path")
        yield DataTable(id="browse-table", cursor_type="row")
        yield Static("", id="browse-hint")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#browse-table", DataTable)
        table.add_column("Type", key="type", width=5)
        table.add_column("Name", key="name")
        table.add_column("Size", key="size", width=10)
        self._repaint()
        table.focus()

    def _entries(self):
        try:
            names = os.listdir(self.current_dir)
        except OSError:
            names = []
        entries = []
        for name in names:
            if self.filter_text and self.filter_text.lower() not in name.lower():
                continue
            full = os.path.join(self.current_dir, name)
            try:
                is_dir = os.path.isdir(full)
            except OSError:
                is_dir = False
            size = 0
            if not is_dir:
                try:
                    size = os.path.getsize(full)
                except OSError:
                    size = 0
            entries.append((is_dir, name, full, size))
        entries.sort(key=lambda e: (not e[0], e[1].lower()))
        return entries

    def _repaint(self) -> None:
        table = self.query_one("#browse-table", DataTable)
        table.clear()
        for is_dir, name, full, size in self._entries():
            table.add_row("dir" if is_dir else "file", name,
                          "—" if is_dir else _human_size(size), key=full)
        self.query_one("#browse-path", Static).update(self.current_dir)
        self.query_one("#browse-hint", Static).update(
            "enter: open dir / select file   d: select folder   "
            "h/bs: parent   esc/q: cancel")

    def _row_path(self):
        table = self.query_one("#browse-table", DataTable)
        try:
            row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
        except Exception:
            return None
        return getattr(row_key, "value", None) or str(row_key)

    def action_open_selected(self) -> None:
        path = self._row_path()
        if path is None:
            return
        if os.path.isdir(path):
            self.current_dir = path
            self._repaint()
        else:
            self.app.add_browsed_target(path, is_dir=False)
            self.app.pop_screen()

    def action_parent_dir(self) -> None:
        parent = os.path.dirname(self.current_dir)
        if parent and parent != self.current_dir:
            self.current_dir = parent
            self._repaint()

    def action_select_folder(self) -> None:
        path = self._row_path()
        target = path if (path and os.path.isdir(path)) else self.current_dir
        self.app.add_browsed_target(target, is_dir=True)
        self.app.pop_screen()

    def action_cancel(self) -> None:
        self.app.pop_screen()


def _human_size(n: int) -> str:
    n = float(n)
    for unit in ("B", "K", "M", "G"):
        if n < 1024:
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}T"


def _last_modified(path: str) -> str:
    """Compact human relative mtime for the picker's Modified column."""
    import os
    import time
    try:
        mt = os.path.getmtime(path)
    except OSError:
        return "—"
    age = time.time() - mt
    if age < 0:
        age = 0
    if age < 3600:
        return f"{max(1, int(age // 60))}m ago"
    if age < 86400:
        return f"{int(age // 3600)}h ago"
    if age < 86400 * 30:
        return f"{int(age // 86400)}d ago"
    return time.strftime("%Y-%m-%d", time.localtime(mt))
