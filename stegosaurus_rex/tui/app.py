"""StegorexApp — the TUI application (tui-plan §2/§3).

Owns the job list and supervisor, hosts the screens (QueueScreen picker →
RunScreen monitor), and bridges supervisor events to the UI.  Textual is
imported at module level; this module is only imported by ``tui.run_tui``
after the dependency check, so the package import never hard-requires Textual.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import shutil
import tempfile
import time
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
            Static("  picker:  b browse   f/d/L add   / filter   x remove",
                   classes="help-line"),
            Static("  run:     space pause   x cancel   enter detail   s save",
                   classes="help-line"),
            Static("           e export   r refresh telemetry", classes="help-line"),
            Static("  1..5     jump: picker / options / run / results / log",
                   classes="help-line"),
            Static("  l log    o options   ? / f1 help   q quit",
                   classes="help-line"),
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
            Input(placeholder="type or paste a path, then Enter", id="prompt-input"),
            Static("enter: submit   esc: cancel   ctrl+v or right-click: paste",
                   classes="help-line"),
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
            RichLog(id="detail-log", markup=False, highlight=False, wrap=False,
                    auto_scroll=False),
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
        # Open at the top: the verdict/findings sit near the top of the
        # rendered report, and arrow-down works immediately from there
        # (a bottom-start made 'down' look dead — operator feedback).
        log.scroll_home(animate=False)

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
    #run-explain {{ min-width: 20; padding: 1 0 0 0; color: {PALETTE.text}; }}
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
        # 1..5 jump between screens (tui-plan §3 keybindings)
        Binding("1", "goto_picker", "picker"),
        Binding("2", "goto_options", "options"),
        Binding("3", "goto_run", "run"),
        Binding("4", "goto_results", "results"),
        Binding("5", "goto_log", "log"),
    ]

    def render(self):
        """Defensive app background renderable.

        ``Screen.render`` defers to ``App.render`` when a screen's background
        is transparent (e.g. modal screens during teardown); the base
        ``Widget.render`` returns ``None`` and Textual's compositor then
        crashes on the ``None`` visual ("'NoneType' object has no attribute
        'render_strips'").  Returning a solid Blank avoids that.
        """
        from textual.renderables.blank import Blank
        return Blank(PALETTE.bg)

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
        self._run_seq = 0
        self._supervisors: list = []
        self._sup_roots: dict = {}
        self._run_tasks: dict = {}
        self._bg_tasks: set = set()
        self._replacing: set = set()
        self._exiting = False
        self._resolved_outdir: Optional[str] = None
        self.filter_text = ""
        # optional override for testing: a cmd_factory(job, json_path, workdir)
        # -> argv.  None means "use the real stegorex worker".
        self._cmd_factory = None
        # artifact retention (tui-note-artifact-retention.md): per-run private
        # work roots handed to the supervisor as workdir_root, and the
        # job.path -> workdir map recorded via the wrapped cmd factory.
        self._work_roots: list = []
        self._job_workdirs: dict = {}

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
                # The File cell is authoritative (row keys are unique/indexed
                # in the picker); fall back to the key for older table shapes.
                if len(row) >= 4:
                    selected.append(str(row[3]))
                else:
                    selected.append(getattr(row_key, "value", None) or str(row_key))
        # Deduplicate (picker keys/paths must stay unique).
        selected = list(dict.fromkeys(selected))
        if not selected:
            self.add_log("queue: nothing selected")
            return
        new_jobs = [Job(path=p, size=file_size(p)) for p in selected]
        self.push_screen(RunScreen())
        self._start_run(new_jobs)

    def _start_run(self, jobs=None) -> None:
        from .supervisor import Supervisor
        from .worker import make_cmd_factory, worker_env
        if jobs is None:
            jobs = list(self.jobs)
        base_factory = self._cmd_factory or make_cmd_factory(self.opts)
        self._run_seq += 1
        for job in jobs:
            job.run_id = self._run_seq
        previous_supervisor = self.supervisor
        previous_jobs = list(previous_supervisor.jobs) if previous_supervisor is not None else []
        previous_active = (previous_supervisor is not None
                           and any(not j.is_terminal for j in previous_jobs))
        # The current-jobs map is kept for compatibility/tests; per-job
        # ownership lives on Job.workdir so an old run's cleanup can never
        # pick up a new run's directory for the same path.
        self._job_workdirs = {}
        self.jobs = jobs
        self._run_finished = False

        def factory(job, json_path, workdir):
            # Record the supervisor-created workdir so post-job cleanup can
            # remove it even for jobs that die without a report (crash/timeout).
            if workdir:
                job.workdir = workdir
                self._job_workdirs[job.path] = workdir
            return base_factory(job, json_path, workdir)

        # Fresh private work root per run (tui-note-artifact-retention.md):
        # workers retain their case dirs here long enough for the TUI to
        # export verified artifacts, then the dirs are dropped (unless
        # --keep-workdir).  Per-run roots avoid name collisions across runs.
        root = tempfile.mkdtemp(prefix="stegorex-tui-work-")
        self._work_roots.append(root)
        sup = Supervisor(
            jobs,
            cmd_factory=factory,
            on_event=self._on_supervisor_event,
            concurrency=self.concurrency,
            file_timeout=self.opts.timeout,
            env=worker_env(),
            workdir_root=root,
        )
        self._supervisors.append(sup)
        self._sup_roots[sup] = root
        self.supervisor = sup
        if (previous_supervisor is not None and previous_supervisor is not sup
                and previous_active and previous_supervisor in self._supervisors):
            # One run at a time: stop and reap the previous run before the new
            # supervisor starts, then drop only the old run's workdirs.
            self.add_log("stopping previous run before starting a new one")
            previous_supervisor.stop()
            self._schedule_replacement(previous_supervisor, previous_jobs, sup)
        else:
            self._launch_supervisor(sup)

    def _launch_supervisor(self, sup) -> None:
        if (sup not in self._supervisors or self._exiting
                or getattr(sup, "stopping", False)):
            return
        existing = self._run_tasks.get(sup)
        if existing is not None and not existing.done():
            return
        task = asyncio.ensure_future(self._run_wrapper(sup))
        self._run_tasks[sup] = task
        self.run_task = task

    def _schedule_replacement(self, previous_supervisor, previous_jobs, new_supervisor) -> None:
        self._replacing.add(previous_supervisor)
        prior_replacements = [t for t in self._bg_tasks if not t.done()]

        async def _replace():
            try:
                try:
                    await previous_supervisor.shutdown()
                except Exception:
                    pass
                for job in previous_jobs:
                    try:
                        self._post_job_cleanup(job)
                    except Exception:
                        pass
                root = self._sup_roots.pop(previous_supervisor, None)
                self._drop_work_root(root)
                # If several runs were started in quick succession, wait for
                # earlier replacements too before launching (one run at a
                # time, no overlap).
                others = [t for t in prior_replacements if not t.done()]
                if others:
                    try:
                        await asyncio.wait(others, timeout=10)
                    except Exception:
                        pass
                if (self.supervisor is new_supervisor and not self._exiting
                        and not getattr(new_supervisor, "stopping", False)):
                    self._launch_supervisor(new_supervisor)
            finally:
                self._replacing.discard(previous_supervisor)
                self._refresh_run_screens()
        task = asyncio.ensure_future(_replace())
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _run_wrapper(self, sup) -> None:
        try:
            await sup.run()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self.add_log(f"supervisor error: {type(exc).__name__}: {exc}")
        finally:
            if self.supervisor is sup:
                self._run_finished = True
            self._supervisors = [s for s in self._supervisors if s is not sup]
            self._run_tasks.pop(sup, None)
            if sup not in self._replacing:
                root = self._sup_roots.pop(sup, None)
                self._drop_work_root(root)
            self._refresh_run_screens()

    def _on_supervisor_event(self, ev) -> None:
        verdict = f" -> {ev.job.verdict}" if ev.kind == "finished" and ev.job.verdict else ""
        err = f" ({ev.error})" if ev.error else ""
        self.add_log(f"[{ev.job.path}] {ev.kind}{err}{verdict}")
        if ev.kind in ("finished", "failed"):
            # artifact retention (tui-note-artifact-retention.md): export
            # verified artifacts, then drop the workdir unless kept.
            self._post_job_cleanup(ev.job)
        self._refresh_run_screens()

    def _refresh_run_screens(self) -> None:
        """Refresh every RunScreen in the stack, even when a modal/log/options
        screen is currently on top (otherwise the table stays stuck)."""
        for screen in list(self.screen_stack):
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
            n = len(self.supervisor.suspended_paths)
            self.supervisor.resume()
            self.add_log(
                f"run resumed — {n} worker(s) continuing" if n else "run resumed")
        else:
            self.supervisor.pause()
            n = len(self.supervisor.suspended_paths)
            self.add_log(
                f"run paused — {n} worker(s) frozen" if n
                else "run paused — no live workers; new spawns held")
        self._refresh_run_screens()

    def cancel_job_by_path(self, path: str) -> None:
        job = next((j for j in self.jobs if j.path == path), None)
        if job is None or self.supervisor is None:
            return
        sup = self.supervisor
        self.add_log(f"cancel requested: {path}")

        async def _cancel_then_cleanup():
            try:
                await sup.cancel(job)
            finally:
                # cancelled jobs emit no event; clean up here instead
                self._post_job_cleanup(job)
                self._refresh_run_screens()

        task = asyncio.ensure_future(_cancel_then_cleanup())
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        self._refresh_run_screens()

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

    def open_browser(self, start_dir: str = "") -> None:
        """Open the directory browser (usability: pick files/folders without
        typing long paths).  Defaults to the working directory."""
        from .screens import FileBrowserScreen
        self.push_screen(FileBrowserScreen(start_dir or os.getcwd()))

    def add_browsed_target(self, path: str, is_dir: bool) -> None:
        """Add a path chosen in the FileBrowserScreen to the picker.  Folders
        expand with the same walk semantics as the CLI (_collect_targets)."""
        from .picker import expand_targets
        targets = expand_targets([path]) if is_dir else [path]
        qs = next((s for s in self.screen_stack if isinstance(s, QueueScreen)), None)
        added = 0
        for p in targets:
            if qs is not None:
                before = len(self.candidates)
                qs.add_candidate(p)
                if len(self.candidates) > before:
                    added += 1
            else:
                self.candidates.append(p)
                added += 1
        self.add_log(f"added {added} target(s) from browser: {path}")

    # -- output / export (tui-plan §5) ----------------------------------
    def _resolve_output_dir(self) -> str:
        """Resolve (once per app) and create the private output directory."""
        if self._resolved_outdir is None:
            outdir = self.opts.output_dir
            if not outdir:
                outdir = os.path.join("stegorex-tui-reports",
                                      time.strftime("%Y%m%d-%H%M%S"))
            from .. import utils
            self._resolved_outdir = utils.ensure_private_dir(outdir)
        return self._resolved_outdir

    def save_job_report(self, job) -> None:
        """Save one file's report JSON to the output dir (detail modal 's')."""
        if job.report is None:
            self.add_log(f"save skipped (no report): {job.path}")
            return
        outdir = self._resolve_output_dir()
        base = os.path.basename(os.path.abspath(job.path)) or "report"
        # Disambiguate same-basename targets so one report cannot overwrite
        # another (short hash of the absolute path).
        digest = hashlib.sha256(
            os.path.abspath(job.path).encode("utf-8")).hexdigest()[:8]
        dest = os.path.join(outdir, f"{base}-{digest}.json")
        from .. import report as R
        from .. import utils
        with utils.open_private(dest, "w") as fh:
            fh.write(R.dumps_json(job.report) + "\n")
        self.add_log(f"saved report: {dest}")

    def export_batch(self) -> None:
        """Export the aggregated batch report in the CLI's --output-dir shape."""
        from .. import cli as C
        from .. import report as R
        from .. import utils
        reports = [j.report for j in self.jobs if j.report is not None]
        active = [j for j in self.jobs if not j.is_terminal]
        if not reports:
            if active:
                self.add_log(
                    f"export skipped: no completed jobs yet "
                    f"({len(active)} still running/queued)")
            else:
                self.add_log("export skipped: no job reports yet")
            return
        # Only synthetic worker-level errors belong in the batch `errors`
        # list (matching cli.run_batch); analyzer errors stay in files[].errors.
        errors = []
        for j in self.jobs:
            rep = j.report
            if rep and rep.get("verdict") == "ERROR-INCOMPLETE":
                for err in rep.get("errors") or []:
                    if isinstance(err, dict) and err.get("check_id") == "BATCH":
                        errors.append(err)
        outdir = self._resolve_output_dir()
        envelope = C.batch_envelope(
            reports,
            strict_coverage=self.opts.strict_coverage,
            threshold=self.opts.threshold,
            recursion_depth=self.opts.recursion_depth,
            max_bytes=self.opts.max_bytes,
            errors=errors,
        )
        with utils.open_private(os.path.join(outdir, "report.json"), "w") as fh:
            fh.write(R.dumps_json(envelope) + "\n")
        with utils.open_private(os.path.join(outdir, "report.txt"), "w") as fh:
            fh.write(R.render_batch_text(envelope))
        try:
            with utils.open_private(os.path.join(outdir, "report.sarif"), "w") as fh:
                fh.write(R.dumps_json(R.render_sarif(envelope)) + "\n")
        except Exception as exc:  # noqa: BLE001 - sarif is best-effort
            self.add_log(f"sarif export skipped: {type(exc).__name__}: {exc}")
        if active:
            self.add_log(
                f"note: batch export is partial — {len(active)} job(s) still active")
        self.add_log(f"exported batch report ({len(reports)} file(s)) to {outdir}")

    # -- artifact retention (tui-note-artifact-retention.md) --------------
    def export_verified_artifacts(self, job) -> int:
        """Copy cryptographically-verified artifacts out of the job's retained
        workdir into ``<output-dir>/artifacts/``.

        "Verified" = a finding in this report (or a child) whose
        ``details.tier == "verified-container"`` — the sha256-checked STGS
        containers / registry-matched payloads (~2^-256 FP rate) — matched
        against artifact records by ``evidence.payload_sha256`` == record
        ``sha256``.  Export layout mirrors the report's relative paths
        (``artifacts/<name>``) so the JSON records stay resolvable against the
        output dir; copies are written 0600 (privacy, like the worker).  A
        same-path/different-bytes collision across files is suffixed with the
        record's sha256 prefix and the record's path is patched so the saved
        JSON still resolves.  With ``export_all_artifacts`` (note item 3,
        optional) ALL artifact records are exported instead of only the
        verified ones — volume stays bounded by the worker's max_artifacts /
        max_carved_bytes caps.  Returns the number of files exported.
        """
        rep = getattr(job, "report", None)
        if not rep:
            return 0
        verified = set()

        def collect_findings(r):
            for f in r.get("findings") or []:
                det = f.get("details")
                if isinstance(det, dict) and det.get("tier") == "verified-container":
                    ev = f.get("evidence")
                    h = ev.get("payload_sha256") if isinstance(ev, dict) else None
                    if h:
                        verified.add(h)
            for c in r.get("children") or []:
                collect_findings(c)

        collect_findings(rep)
        export_all = self.opts.export_all_artifacts
        if not export_all and not verified:
            return 0
        from .. import utils
        outdir = self._resolve_output_dir()
        utils.ensure_private_dir(os.path.join(outdir, "artifacts"))
        exported = 0
        remap = {}

        def collect_artifacts(r, inherited_workdir):
            nonlocal exported
            workdir = r.get("workdir") or inherited_workdir
            for a in r.get("artifacts") or []:
                # Child artifacts are flattened into the parent's artifacts
                # list (marked with `scope`), but their paths are relative to
                # the CHILD's workdir.  Skip the flattened copy here and let
                # the recursive child walk export it with its own workdir.
                if a.get("scope"):
                    continue
                h = a.get("sha256")
                rel = a.get("path")
                if not h or not rel:
                    continue
                if not export_all and h not in verified:
                    continue  # verified-only mode: skip unverified records
                if not workdir:
                    continue
                src = os.path.join(workdir, rel)
                if not os.path.isfile(src):
                    continue
                dest = os.path.join(outdir, rel)
                if os.path.exists(dest):
                    try:
                        with open(dest, "rb") as fh:
                            existing = hashlib.sha256(fh.read()).hexdigest()
                    except OSError:
                        existing = None
                    if existing == h:
                        continue  # identical bytes already exported
                    # collision across files: suffix + patch this record so
                    # the saved JSON stays resolvable
                    stem, ext = os.path.splitext(rel)
                    new_rel = f"{stem}__{h[:8]}{ext}"
                    remap[(h, rel)] = new_rel
                    a["path"] = new_rel
                    rel = new_rel
                    dest = os.path.join(outdir, rel)
                try:
                    with open(src, "rb") as fh:
                        data = fh.read()
                    utils.write_private(dest, data)  # 0600
                    exported += 1
                except OSError as exc:
                    self.add_log(f"artifact export failed ({rel}): {exc}")
            for c in r.get("children") or []:
                collect_artifacts(c, workdir)

        collect_artifacts(rep, None)
        if remap:
            # The parent report carries flattened copies of child artifact
            # records; keep those resolvable too when a collision renamed one.
            def patch_flattened(r):
                for a in r.get("artifacts") or []:
                    key = (a.get("sha256"), a.get("path"))
                    if key in remap:
                        a["path"] = remap[key]
                for c in r.get("children") or []:
                    patch_flattened(c)
            patch_flattened(rep)
        return exported

    def _post_job_cleanup(self, job) -> None:
        """Export verified artifacts for a terminal job, then drop its workdir
        unless ``--keep-workdir`` was set (options 1+2 of the task note)."""
        if job is None or not job.is_terminal or job.cleaned:
            return
        job.cleaned = True
        exported = 0
        try:
            exported = self.export_verified_artifacts(job)
        except Exception as exc:  # noqa: BLE001 - export must never kill the run
            self.add_log(f"artifact export error for {job.path}: "
                         f"{type(exc).__name__}: {exc}")
        if exported:
            outdir = self._resolve_output_dir()
            kind = "artifact" if self.opts.export_all_artifacts else "verified artifact"
            self.add_log(f"exported {exported} {kind}(s) for "
                         f"{job.path} -> {outdir}/artifacts/")
        report = job.report or {}
        report_workdir = report.get("workdir")
        # Job-owned workdir wins over the legacy path-keyed map: re-queueing
        # the same path in a new run cannot make old cleanup delete the new
        # run's workdir.
        job_dir = job.workdir or self._job_workdirs.get(job.path)
        if job_dir is None and report_workdir:
            job_dir = os.path.dirname(report_workdir)
        if self.opts.keep_workdir:
            if report_workdir:
                self.add_log(f"workdir retained (--keep-workdir): {report_workdir}")
            return
        # Drop the job workdir.  Popping the now-stale 'workdir' key matches
        # the analyzer's own discard semantics (pipeline.analyze_path pops it
        # when the workdir is removed).
        for d in filter(None, (job_dir, report_workdir)):
            shutil.rmtree(d, ignore_errors=True)
        if job.report is not None:
            job.report.pop("workdir", None)

    def _drop_work_root(self, root) -> None:
        if not root or self.opts.keep_workdir:
            return
        try:
            self._work_roots.remove(root)
        except ValueError:
            pass
        shutil.rmtree(root, ignore_errors=True)

    def _sweep_work_roots(self) -> None:
        """On exit: remove per-run work roots (or keep them when
        --keep-workdir retained job dirs inside them)."""
        for root in list(self._work_roots):
            if not os.path.isdir(root):
                continue
            if self.opts.keep_workdir:
                self.add_log(f"workdirs retained under {root} (--keep-workdir)")
                continue
            shutil.rmtree(root, ignore_errors=True)
        if not self.opts.keep_workdir:
            self._work_roots.clear()

    # -- quit ------------------------------------------------------------
    def action_quit(self) -> None:
        running = sum(1 for j in self.jobs
                      if j.state.value == "running" or j.state.value == "queued")
        if self.jobs and not self._run_finished and running:
            self.push_screen(ConfirmQuitScreen(running))
        else:
            self.shutdown_and_exit()

    def shutdown_and_exit(self) -> None:
        self._exiting = True
        if self.supervisor is not None or self._supervisors or self._bg_tasks:
            for sup in list(self._supervisors):
                try:
                    sup.stop()
                except Exception:
                    pass
            # Reap live workers (kill + wait) before the loop closes, so no
            # zombie subprocesses outlive the TUI (tui-plan §6).
            task = asyncio.ensure_future(self._reap_then_exit())
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)
        else:
            self._sweep_work_roots()
            self.exit()

    async def _reap_then_exit(self) -> None:
        current = asyncio.current_task()
        for sup in list(self._supervisors):
            try:
                sup.stop()
            except Exception:
                pass
        # Let in-flight replacement/cancel tasks finish first (they await the
        # old supervisor and clean its workdirs; _exiting stops a new launch).
        bg = [t for t in self._bg_tasks if t is not current and not t.done()]
        if bg:
            try:
                await asyncio.wait(bg, timeout=10)
            except Exception:
                pass
        sups = list(self._supervisors)
        for sup in sups:
            try:
                sup.stop()
            except Exception:
                pass
        if sups:
            await asyncio.gather(*(sup.shutdown() for sup in sups),
                                 return_exceptions=True)
        run_tasks = [t for t in self._run_tasks.values() if not t.done()]
        if run_tasks:
            try:
                await asyncio.wait(run_tasks, timeout=10)
            except Exception:
                pass
        pending = [t for t in list(self._bg_tasks) + list(self._run_tasks.values())
                   if t is not current and not t.done()]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._sweep_work_roots()
        self.exit()

    # -- navigation ------------------------------------------------------
    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_log(self) -> None:
        self.push_screen(LogScreen())

    def action_settings(self) -> None:
        self.push_screen(SettingsScreen())

    def _pop_to(self, cls) -> bool:
        """Pop screens until one of type *cls* is on top.  The picker lives
        at the stack bottom, so this always terminates; the last screen is
        never popped."""
        while len(self.screen_stack) > 1 and not isinstance(self.screen, cls):
            self.pop_screen()
        return isinstance(self.screen, cls)

    def _show_screen(self, cls) -> None:
        """Bring up *cls*: pop to an existing instance if one is already on
        the stack, otherwise push a fresh one (pressing the jump key twice
        must not stack duplicates)."""
        if not any(isinstance(s, cls) for s in self.screen_stack):
            self.push_screen(cls())
        else:
            self._pop_to(cls)

    def action_goto_picker(self) -> None:
        """'1' — back to the queue/picker screen."""
        self._show_screen(QueueScreen)

    def action_goto_options(self) -> None:
        """'2' — the options drawer."""
        self._show_screen(SettingsScreen)

    def action_goto_run(self) -> None:
        """'3' — the run/monitor screen."""
        if not self.jobs:
            self.add_log("no jobs yet — queue targets from the picker first (1)")
            return
        self._show_screen(RunScreen)

    def action_goto_results(self) -> None:
        """'4' — the detail/results view for the selected job."""
        if isinstance(self.screen, RunScreen):
            self.screen.action_detail()
        else:
            self.add_log("results: open the run view first (3)")

    def action_goto_log(self) -> None:
        """'5' — the log screen."""
        self._show_screen(LogScreen)
