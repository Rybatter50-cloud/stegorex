"""StegorexApp — the TUI application (tui-plan §2/§3).

Owns the job list and supervisor, hosts the screens (QueueScreen picker →
RunScreen monitor), and bridges supervisor events to the UI.  Textual is
imported at module level; this module is only imported by ``tui.run_tui``
after the dependency check, so the package import never hard-requires Textual.
"""
from __future__ import annotations

import asyncio
from typing import Optional

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Footer, Header, Input, RichLog, Static
from textual.containers import Vertical

from .options import TuiOptions, default_concurrency
from .picker import expand_targets, file_size
from .progress import Job
from .screens import LogScreen, QueueScreen, RunScreen, SettingsScreen
from .widgets import GLYPHS, PALETTE


class HelpScreen(ModalScreen):
    """Key-hint / about overlay (tui-plan §3 keybindings)."""

    BINDINGS = [
        Binding("escape", "dismiss", "close"),
        Binding("q", "dismiss", "close"),
        Binding("question_mark", "dismiss", "close"),
        Binding("f1", "dismiss", "close"),
    ]

    def compose(self) -> ComposeResult:
        yield Vertical(
            Static("stegorex TUI — key hints", id="help-title"),
            Static("  1..5   jump between screens", classes="help-line"),
            Static("  space  pause/resume queue     x  cancel selected job", classes="help-line"),
            Static("  l      log screen             o  options", classes="help-line"),
            Static("  ? / f1 help                   q  quit", classes="help-line"),
            id="help-body",
        )

    def action_dismiss(self) -> None:
        self.app.pop_screen()


class ConfirmQuitScreen(ModalScreen):
    """Confirm stopping live workers on quit (tui-plan §9.2: always stop)."""

    BINDINGS = [
        Binding("y", "confirm", "stop & quit"),
        Binding("n", "cancel", "keep running"),
        Binding("escape", "cancel", "keep running"),
        Binding("q", "confirm", "stop & quit"),
    ]

    def __init__(self, running: int):
        super().__init__()
        self.running = running

    def compose(self) -> ComposeResult:
        yield Vertical(
            Static(f"Quit and stop {self.running} running worker(s)?", id="help-title"),
            Static("  y / q : stop workers & quit    n / esc : keep running",
                   classes="help-line"),
            id="help-body",
        )

    def action_confirm(self) -> None:
        self.app.pop_screen()
        self.app.shutdown_and_exit()

    def action_cancel(self) -> None:
        self.app.pop_screen()


class PromptScreen(ModalScreen):
    """Single-line text prompt (add file/folder/list path, or filter)."""

    BINDINGS = [
        Binding("enter", "submit", "submit", priority=True),
        Binding("escape", "cancel", "cancel"),
    ]

    def __init__(self, title: str, callback):
        super().__init__()
        self.title_text = title
        self.callback = callback

    def compose(self) -> ComposeResult:
        from textual.widgets import Input
        yield Vertical(
            Static(self.title_text, id="help-title"),
            Input(placeholder="type a path or filter, then Enter", id="prompt-input"),
            Static("enter: submit   esc: cancel", classes="help-line"),
            id="prompt-body",
        )

    def on_mount(self) -> None:
        self.query_one("#prompt-input").focus()

    def action_submit(self) -> None:
        value = self.query_one("#prompt-input").value.strip()
        cb = self.callback
        self.app.pop_screen()
        if cb is not None:
            cb(value)  # callbacks decide how to treat an empty value

    def action_cancel(self) -> None:
        self.app.pop_screen()


class ReportDetailScreen(ModalScreen):
    """Scrollable per-file report view (tui-plan §3.4 detail overlay)."""

    BINDINGS = [
        Binding("s", "save", "save report"),
        Binding("escape", "close", "close"),
        Binding("q", "close", "close"),
    ]

    def __init__(self, job):
        super().__init__()
        self.job = job

    def compose(self) -> ComposeResult:
        from textual.widgets import RichLog
        yield Vertical(
            Static(f"report: {self.job.path}  ->  {self.job.verdict or 'n/a'}",
                   id="help-title"),
            RichLog(id="detail-log", markup=False, highlight=False, wrap=False),
            Static("s: save report   esc/q: close", classes="help-line"),
            id="help-body",
        )

    def on_mount(self) -> None:
        from .. import report as R
        log = self.query_one("#detail-log", RichLog)
        if self.job.report is not None:
            try:
                log.write(R.render_file_text(self.job.report))
            except Exception as exc:  # noqa: BLE001
                log.write(f"(render failed: {type(exc).__name__}: {exc})")
        else:
            log.write("(no report — job may still be running or was cancelled)")

    def action_save(self) -> None:
        self.app.save_job_report(self.job)

    def action_close(self) -> None:
        self.app.pop_screen()


class StegorexApp(App):
    """stegorex interactive UI."""

    TITLE = "stegorex"
    SUB_TITLE = "interactive analysis"
    CSS = f"""
    Screen {{ background: {PALETTE.bg}; }}
    #queue-title, #run-progress, #run-eta, #settings-title {{
        color: {PALETTE.accent}; padding: 0 1; }}
    #queue-hint {{ color: {PALETTE.muted}; padding: 0 1; }}
    /* min-width/min-height keep panes usable on narrow terminals rather than
       collapsing to nothing (tui-plan §6 resize guards); Textual handles
       extremes (<'terminal too small'») natively. */
    #run-table, #picker-table {{ background: {PALETTE.panel}; color: {PALETTE.text};
                                 min-width: 30; min-height: 3; }}
    #run-progress, #run-eta, #run-telemetry {{ min-width: 20; height: 1; }}
    #help-body, #prompt-body {{ background: {PALETTE.panel}; color: {PALETTE.text};
                  border: round {PALETTE.accent}; padding: 1 2;
                  min-width: 40; min-height: 5; }}
    #help-title {{ color: {PALETTE.accent}; text-style: bold; }}
    .help-line {{ color: {PALETTE.text}; }}
    """
    BINDINGS = [
        Binding("q", "quit", "quit"),
        Binding("question_mark", "help", "help"),
        Binding("f1", "help", "help"),
        Binding("l", "log", "log"),
        Binding("o", "settings", "options"),
    ]

    def __init__(self, opts: TuiOptions):
        super().__init__()
        self.opts = opts
        self.concurrency = default_concurrency(opts.concurrency)
        self.candidates = expand_targets(opts.targets)
        self.jobs: list[Job] = []
        self.supervisor = None
        self.log_lines: list[str] = []
        self.run_task = None
        self._run_finished = False
        self.filter_text = ""
        # optional override for testing: a cmd_factory(job, json_path, workdir)
        # -> argv.  None means "use the real stegorex worker".
        self._cmd_factory = None

    # -- lifecycle -------------------------------------------------------
    def on_mount(self) -> None:
        self.push_screen(QueueScreen())

    def compose(self) -> ComposeResult:
        # The default screen is empty; QueueScreen is pushed in on_mount.
        return iter([])

    # -- logging ---------------------------------------------------------
    def add_log(self, msg: str) -> None:
        self.log_lines.append(msg)
        if len(self.log_lines) > LogScreen.MAX_LINES:
            del self.log_lines[: len(self.log_lines) - LogScreen.MAX_LINES]
        # live-update an open LogScreen (follows only if it is at the bottom);
        # guarded because self.screen raises before the app is mounted.
        try:
            if isinstance(self.screen, LogScreen):
                self.screen.append_line(msg)
        except Exception:
            pass

    # -- run control -----------------------------------------------------
    def queue_selected_and_run(self) -> None:
        """Queue the picker's selected rows and start the run."""
        screen = self.screen
        try:
            table = screen.query_one("#picker-table")
        except Exception:
            return
        selected = []
        for row_key in list(table.rows):
            row = table.get_row(row_key)
            if row and str(row[0]).strip() == "[x]":
                # rows are added with key=path; RowKey.value carries the path
                selected.append(getattr(row_key, "value", None) or str(row_key))
        if not selected:
            self.add_log("queue: nothing selected")
            return
        self.jobs = [Job(path=p, size=file_size(p)) for p in selected]
        self._run_finished = False
        self.push_screen(RunScreen())
        self._start_run()

    def _start_run(self) -> None:
        from .supervisor import Supervisor
        from .worker import make_cmd_factory, worker_env
        factory = self._cmd_factory or make_cmd_factory(self.opts)
        self.supervisor = Supervisor(
            self.jobs,
            cmd_factory=factory,
            on_event=self._on_supervisor_event,
            concurrency=self.concurrency,
            file_timeout=self.opts.timeout,
            env=worker_env(),
        )
        self.run_task = self.run_worker(self._run_wrapper(), exclusive=False)

    async def _run_wrapper(self) -> None:
        try:
            await self.supervisor.run()
        finally:
            self._run_finished = True

    def _on_supervisor_event(self, ev) -> None:
        verdict = f" -> {ev.job.verdict}" if ev.kind == "finished" and ev.job.verdict else ""
        err = f" ({ev.error})" if ev.error else ""
        self.add_log(f"[{ev.job.path}] {ev.kind}{err}{verdict}")
        screen = self.screen
        if isinstance(screen, RunScreen):
            try:
                screen.refresh_table()
            except Exception:
                pass

    def all_terminal(self) -> bool:
        return bool(self.jobs) and all(j.is_terminal for j in self.jobs)

    def toggle_pause(self) -> None:
        if self.supervisor is None:
            return
        if self.supervisor.paused:
            self.supervisor.resume()
            self.add_log("queue resumed")
        else:
            self.supervisor.pause()
            self.add_log("queue paused")
        screen = self.screen
        if isinstance(screen, RunScreen):
            try:
                screen.refresh_progress()
            except Exception:
                pass

    def cancel_job_by_path(self, path: str) -> None:
        job = next((j for j in self.jobs if j.path == path), None)
        if job is None or self.supervisor is None:
            return
        self.add_log(f"cancel requested: {path}")
        asyncio.ensure_future(self.supervisor.cancel(job))

    # -- add sources / filter (tui-plan §3.1) ---------------------------
    def prompt_add(self, kind: str) -> None:
        """Push a prompt for a file/folder/list path; add the expanded targets."""
        qs = self.screen  # QueueScreen (the picker) is beneath the modal
        from .picker import expand_targets, load_batch_list

        def callback(value: str) -> None:
            if not value:
                return  # empty add prompt -> no-op
            if kind == "list":
                try:
                    targets = load_batch_list(value)
                except OSError as exc:
                    self.add_log(f"add list failed: {exc}")
                    return
            else:
                targets = [value]
            added = 0
            for p in expand_targets(targets):
                before = len(self.candidates)
                qs.add_candidate(p)
                if len(self.candidates) > before:
                    added += 1
            self.add_log(f"added {added} target(s) from {kind}: {value}")

        titles = {"file": "add file path:", "dir": "add folder path:",
                  "list": "add batch-list path:"}
        self.push_screen(PromptScreen(titles.get(kind, "path:"), callback))

    def prompt_filter(self) -> None:
        qs = self.screen

        def callback(value: str) -> None:
            qs.apply_filter(value)
            self.add_log(f"filter: {value!r}")

        self.push_screen(PromptScreen("filter by substring (empty = show all):",
                                      callback))

    # -- output / export (tui-plan §5) ----------------------------------
    def _resolve_output_dir(self) -> str:
        import os
        import time
        outdir = self.opts.output_dir
        if not outdir:
            outdir = os.path.join("stegorex-tui-reports",
                                  time.strftime("%Y%m%d-%H%M%S"))
        os.makedirs(outdir, exist_ok=True)
        return outdir

    def save_job_report(self, job) -> None:
        """Save one file's report JSON to the output dir (detail modal 's')."""
        import os
        if job.report is None:
            self.add_log(f"save skipped (no report): {job.path}")
            return
        outdir = self._resolve_output_dir()
        base = os.path.basename(os.path.abspath(job.path)) or "report"
        dest = os.path.join(outdir, f"{base}.json")
        from .. import report as R
        with open(dest, "w", encoding="utf-8") as fh:
            fh.write(R.dumps_json(job.report) + "\n")
        self.add_log(f"saved report: {dest}")

    def export_batch(self) -> None:
        """Export the aggregated batch report in the CLI's --output-dir shape."""
        import os
        from .. import cli as C
        from .. import report as R
        outdir = self._resolve_output_dir()
        reports = [j.report for j in self.jobs if j.report is not None]
        errors = []
        for j in self.jobs:
            rep = j.report
            if rep and rep.get("verdict") == "ERROR-INCOMPLETE":
                errors.extend(rep.get("errors", []))
        envelope = C.batch_envelope(
            reports,
            strict_coverage=self.opts.strict_coverage,
            threshold=self.opts.threshold,
            recursion_depth=self.opts.recursion_depth,
            max_bytes=self.opts.max_bytes,
            errors=errors,
        )
        with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as fh:
            fh.write(R.dumps_json(envelope) + "\n")
        with open(os.path.join(outdir, "report.txt"), "w", encoding="utf-8") as fh:
            fh.write(R.render_batch_text(envelope))
        try:
            with open(os.path.join(outdir, "report.sarif"), "w", encoding="utf-8") as fh:
                fh.write(R.dumps_json(R.render_sarif(envelope)) + "\n")
        except Exception as exc:  # noqa: BLE001 - sarif is best-effort
            self.add_log(f"sarif export skipped: {type(exc).__name__}: {exc}")
        self.add_log(f"exported batch report ({len(reports)} file(s)) to {outdir}")

    # -- quit ------------------------------------------------------------
    def action_quit(self) -> None:
        running = sum(1 for j in self.jobs
                      if j.state.value == "running" or j.state.value == "queued")
        if self.jobs and not self._run_finished and running:
            self.push_screen(ConfirmQuitScreen(running))
        else:
            self.shutdown_and_exit()

    def shutdown_and_exit(self) -> None:
        if self.supervisor is not None:
            self.supervisor.stop()
            # Reap live workers (kill + wait) before the loop closes, so no
            # zombie subprocesses outlive the TUI (tui-plan §6).
            self.run_worker(self._reap_then_exit())
        else:
            self.exit()

    async def _reap_then_exit(self) -> None:
        if self.supervisor is not None:
            try:
                await self.supervisor.shutdown()
            except Exception:
                pass
        self.exit()

    # -- navigation ------------------------------------------------------
    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_log(self) -> None:
        self.push_screen(LogScreen())

    def action_settings(self) -> None:
        self.push_screen(SettingsScreen())