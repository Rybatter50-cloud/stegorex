"""Command-line interface for Stegosaurus Rex (`stegorex`)."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Optional

from . import RULESET_VERSION, SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION
from . import checks as C
from . import report as R
from . import utils
from .context import AnalysisOptions
from .pipeline import Analyzer, aggregate_reports
from .registry import load_registry

KNOWN_MODULES = {"triage", "h264", "mp4", "images", "audio", "textdoc", "archives",
                 "pcap", "binaries", "aiartifacts", "reghive"}


def _fmt_elapsed(seconds: float) -> str:
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    m, sec = divmod(s, 60)
    if m < 60:
        return f"{m}m{sec:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


class _LiveStatus:
    """Single-line live progress rendered to a stream (stderr) from a daemon
    thread while the synchronous scan runs on the main thread.

    The analysis is CPU-bound on the calling thread, so the renderer must run
    elsewhere: this thread samples a caller-supplied ``stage_fn`` (the
    pipeline's coarse current stage) and its own monotonic clock, and redraws
    in place with ``\\r``.  It only ever writes when the stream is a TTY, so
    pipes, CI, captured subprocesses and tests see nothing.  ``stop()`` clears
    the line so subsequent output starts clean.
    """

    _FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")

    def __init__(self, stream):
        self._stream = stream
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._t0 = time.monotonic()
        self._label = ""
        self._stage_fn = None
        self._last_width = 0

    def start(self, label: str, stage_fn=None) -> None:
        self._label = label
        self._stage_fn = stage_fn
        self._t0 = time.monotonic()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="stegorex-progress")
        self._thread.start()

    def update(self, label: str) -> None:
        """Change the label (used by batch mode to show 'file i/N')."""
        self._label = label
        self._t0 = time.monotonic()  # restart the per-item elapsed clock

    def _render(self) -> None:
        elapsed = time.monotonic() - self._t0
        try:
            stage = self._stage_fn() if self._stage_fn else ""
        except Exception:  # noqa: BLE001 - never let progress kill the scan
            stage = ""
        frame = self._FRAMES[int(elapsed * 5) % len(self._FRAMES)]
        label = self._label
        # Keep the line within the terminal so it never wraps.
        try:
            width = __import__("shutil").get_terminal_size().columns
        except Exception:  # noqa: BLE001
            width = 80
        budget = max(20, width - len(f" — {stage} — {_fmt_elapsed(elapsed)}") - 4)
        if len(label) > budget:
            label = "…" + label[-(budget - 1):]
        line = f"\r{frame} [stegorex] {label}"
        if stage:
            line += f" — {stage}"
        line += f" — {_fmt_elapsed(elapsed)}"
        pad = max(0, self._last_width - len(line))
        try:
            self._stream.write(line + " " * pad)
            self._stream.flush()
        except Exception:  # noqa: BLE001
            pass
        self._last_width = len(line)

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._render()
            self._stop.wait(0.2)
        self._clear()

    def _clear(self) -> None:
        try:
            self._stream.write("\r" + " " * self._last_width + "\r")
            self._stream.flush()
        except Exception:  # noqa: BLE001
            pass

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)


def _progress_enabled(args) -> bool:
    """Live progress only on an interactive terminal, never in worker mode."""
    if getattr(args, "no_progress", False):
        return False
    if args.worker_json:
        return False
    try:
        return sys.stderr.isatty()
    except Exception:  # noqa: BLE001
        return False


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="stegorex",
        description="Stegosaurus Rex — exhaustive steganographic analysis of any file.",
        epilog="Exit codes: 0 clean/INFO-only, 1 any LOW+, 2 any MEDIUM+, 3 any HIGH, "
               "4 operational error / ERROR-INCOMPLETE.",
    )
    p.add_argument("targets", nargs="*",
                   help="file(s), directory(ies), or URL(s) (http/https/file) to analyse")
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {TOOL_VERSION}")
    p.add_argument("--list-checks", action="store_true",
                   help="list all registered coverage check IDs and exit")
    out = p.add_argument_group("output")
    out.add_argument("--json", metavar="PATH", help="write machine JSON report (use '-' for stdout)")
    out.add_argument("--sarif", metavar="PATH", help="write SARIF 2.1.0 report")
    out.add_argument("--no-text", action="store_true", help="suppress the human text report")
    out.add_argument("--quiet", action="store_true", help="suppress stdout text (same as --no-text)")
    out.add_argument("--output-dir", metavar="DIR", help="write report.json/report.sarif/report.txt here")
    out.add_argument("--export-dir", metavar="DIR",
                     help="copy sha256-verified extracted items to DIR/artifacts/ (defaults to --output-dir)")
    out.add_argument("--verbose", action="store_true",
                     help="print the full detailed text report instead of the concise summary")
    out.add_argument("--no-progress", action="store_true",
                     help="disable the live progress line (shown by default on a terminal)")
    out.add_argument("--normalize-golden", action="store_true",
                     help="normalise volatile fields (timestamps/elapsed time) in "
                          "JSON output; paths are not normalised yet")
    budget = p.add_argument_group("budgets & coverage")
    budget.add_argument("--max-bytes", type=int, default=256 << 20,
                        help="maximum bytes analysed from one file (default 256 MiB)")
    budget.add_argument("--timeout", type=float, default=300.0,
                        help="per-file analysis time budget in seconds (default 300)")
    budget.add_argument("--file-timeout", type=float, default=None,
                        help="batch mode per-file subprocess timeout (default: --timeout)")
    budget.add_argument("--recursion-depth", type=int, default=3,
                        help="maximum recursion depth for carved/embedded artifacts (default 3)")
    budget.add_argument("--max-carved-bytes", type=int, default=64 << 20,
                        help="total carved bytes cap for recursion (default 64 MiB)")
    budget.add_argument("--strict-coverage", action="store_true",
                        help="any coverage gap upgrades the verdict to ERROR-INCOMPLETE (exit 4)")
    budget.add_argument("--threshold", type=float, default=0.10,
                        help="statistical fusion threshold (default 0.10, calibrated on a "
                             "labelled corpus; 0.25 FP-priority, 0.05 FN-priority)")
    sel = p.add_argument_group("module selection & hints")
    sel.add_argument("--modules", default=None,
                     help="comma-separated list of modules to run (default: all)")
    sel.add_argument("--skip-modules", default="",
                     help="comma-separated list of modules to skip")
    sel.add_argument("--disable-check", action="append", default=[],
                     help="disable a coverage check ID (repeatable)")
    sel.add_argument("--marker", action="append", default=[],
                     help="user marker regex to highlight/escalate (repeatable)")
    sel.add_argument("--cover", default=None,
                     help="claimed-clean original/cover for differential comparison")
    sel.add_argument("--reference-corpus", default=None,
                     help="directory of benign reference samples (negative control / MFCC matching)")
    sel.add_argument("--gpu", action="store_true", help="allow GPU-accelerated decoding (optional)")
    sel.add_argument("--ai-probe-model", default=None,
                     metavar="NPZ",
                     help="optional learned probe weights (.npz with w,b) for the image AI battery")
    reg = p.add_argument_group("registry")
    reg.add_argument("--registry", default=None, help="override bundled registry JSON path")
    reg.add_argument("--registry-extra", action="append", default=[],
                     help="unsigned user registry extension JSON (repeatable)")
    reg.add_argument("--registry-update", default=None, metavar="URL",
                     help="opt-in signed registry update URL (Ed25519, fail-closed)")
    reg.add_argument("--registry-pubkey", default=None, metavar="PEM",
                     help="pinned Ed25519 public key (default: bundled key if present)")
    work = p.add_argument_group("workdir")
    work.add_argument("--workdir", default=None, help="keep workdir at this path (0700)")
    work.add_argument("--keep-workdir", action="store_true", help="keep the temporary workdir")
    internal = p.add_argument_group("internal")
    internal.add_argument("--worker-json", default=None, help=argparse.SUPPRESS)
    internal.add_argument("--worker-mode", action="store_true", help=argparse.SUPPRESS)
    return p


def _compile_markers(patterns: list) -> list:
    out = []
    for pat in patterns:
        try:
            out.append(re.compile(pat))
        except re.error as exc:
            raise ValueError(f"invalid --marker regex {pat!r}: {exc}")
    return out


def _options_from_args(args, markers, worker=False) -> AnalysisOptions:
    modules = None
    if args.modules:
        modules = {m.strip() for m in args.modules.split(",") if m.strip()}
        bad = modules - KNOWN_MODULES
        if bad:
            raise ValueError(f"unknown module(s): {', '.join(sorted(bad))}")
    skip = {m.strip() for m in (args.skip_modules or "").split(",") if m.strip()}
    bad = skip - KNOWN_MODULES
    if bad:
        raise ValueError(f"unknown module(s) in --skip-modules: {', '.join(sorted(bad))}")
    return AnalysisOptions(
        max_bytes=args.max_bytes,
        timeout=args.timeout if not worker else args.timeout,
        file_timeout=args.file_timeout or args.timeout,
        recursion_depth=args.recursion_depth,
        max_carved_bytes=args.max_carved_bytes,
        stat_threshold=args.threshold,
        strict_coverage=args.strict_coverage,
        markers=markers,
        modules=modules,
        skip_modules=skip,
        disabled_checks=set(args.disable_check or []),
        keep_workdir=bool(args.keep_workdir or args.workdir),
        workdir=args.workdir,
        export_dir=getattr(args, "export_dir", None) or getattr(args, "output_dir", None),
        cover=args.cover,
        reference_corpus=args.reference_corpus,
        gpu=args.gpu,
        registry_path=args.registry,
        registry_extra=list(args.registry_extra or []),
        registry_update=args.registry_update,
        registry_pubkey=args.registry_pubkey,
        ai_probe_model=args.ai_probe_model,
    )


def _print_checks():
    specs = C.all_checks()
    print(f"{'CHECK_ID':32} {'CARRIER':10} {'MODULE':12} {'MAND':5} DESCRIPTION")
    for cid in sorted(specs):
        s = specs[cid]
        print(f"{cid:32} {s.carrier:10} {s.module:12} {'yes' if s.mandatory else '':5} {s.description}")


def _write_outputs(args, report_obj: dict) -> None:
    out_dir = args.output_dir
    if out_dir:
        utils.ensure_private_dir(out_dir)
    json_written = False
    if args.json:
        payload = R.dumps_json(report_obj)
        if args.normalize_golden:
            payload = R.dumps_json(utils_normalize(report_obj))
        if args.json == "-":
            sys.stdout.write(payload + "\n")
            json_written = True
        else:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(payload + "\n")
    if out_dir:
        with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
            fh.write(R.dumps_json(report_obj) + "\n")
    if args.sarif:
        sarif = R.render_sarif(report_obj)
        if args.sarif == "-":
            sys.stdout.write(json.dumps(sarif, indent=2) + "\n")
        else:
            with open(args.sarif, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(sarif, indent=2) + "\n")
    if out_dir:
        with open(os.path.join(out_dir, "report.sarif"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(R.render_sarif(report_obj), indent=2) + "\n")
    if not args.no_text and not args.quiet and args.json != "-":
        if getattr(args, "verbose", False):
            text = R.render_text(report_obj)
        else:
            text = R.render_summary(report_obj,
                                    report_location=_report_location(args))
        sys.stdout.write(text + "\n")
        if out_dir:
            with open(os.path.join(out_dir, "report.txt"), "w", encoding="utf-8") as fh:
                fh.write(text + "\n")


def _report_location(args) -> Optional[str]:
    """Human-facing path to the full report, for the summary's pointer."""
    if args.output_dir:
        return os.path.join(args.output_dir, "report.json")
    if args.json and args.json != "-":
        return args.json
    if args.json == "-":
        return "stdout (machine JSON above)"
    return None


def utils_normalize(obj):
    from .model import normalize_for_golden
    return normalize_for_golden(obj)


def _collect_targets(targets: list) -> list:
    files = []
    for t in targets:
        if os.path.isdir(t) and not os.path.islink(t):
            for root, dirs, fnames in os.walk(t, followlinks=False):
                dirs.sort()
                for fn in sorted(fnames):
                    files.append(os.path.join(root, fn))
        else:
            files.append(t)
    return files


def _worker_cmd(args, target: str, json_path: str, workdir: Optional[str]) -> list:
    cmd = [sys.executable, "-m", "stegosaurus_rex", "--worker-mode", "--worker-json", json_path,
           "--no-text", "--quiet",
           "--max-bytes", str(args.max_bytes), "--timeout", str(args.timeout),
           "--recursion-depth", str(args.recursion_depth),
           "--max-carved-bytes", str(args.max_carved_bytes),
           "--threshold", str(args.threshold)]
    if args.strict_coverage:
        cmd.append("--strict-coverage")
    for m in args.marker or []:
        cmd += ["--marker", m]
    if args.modules:
        cmd += ["--modules", args.modules]
    if args.skip_modules:
        cmd += ["--skip-modules", args.skip_modules]
    for d in args.disable_check or []:
        cmd += ["--disable-check", d]
    if args.registry:
        cmd += ["--registry", args.registry]
    for r in args.registry_extra or []:
        cmd += ["--registry-extra", r]
    if args.registry_update:
        cmd += ["--registry-update", args.registry_update]
    if args.registry_pubkey:
        cmd += ["--registry-pubkey", args.registry_pubkey]
    if args.reference_corpus:
        cmd += ["--reference-corpus", args.reference_corpus]
    if args.cover:
        cmd += ["--cover", args.cover]
    if args.gpu:
        cmd.append("--gpu")
    if args.ai_probe_model:
        cmd += ["--ai-probe-model", args.ai_probe_model]
    # Export verified artifacts (batch workers).  getattr guards keep the TUI's
    # namespace (which lacks export_dir/output_dir) producing identical argv.
    export_dir = getattr(args, "export_dir", None) or getattr(args, "output_dir", None)
    if export_dir:
        cmd += ["--export-dir", export_dir]
    if workdir:
        cmd += ["--workdir", workdir]
    elif args.keep_workdir:
        cmd.append("--keep-workdir")
    cmd.append(target)
    return cmd


def batch_envelope(reports: list, *, strict_coverage: bool, threshold: float,
                   recursion_depth: int, max_bytes: int, errors: list) -> dict:
    """Assemble the batch report dict.  Shared by the CLI batch path and the
    TUI's batch export so downstream tooling sees an identical shape
    (tui-plan §5).  `reports` are per-file reports; `errors` are the synthetic
    worker-level errors (timeout/crash) collected during the run."""
    agg = aggregate_reports(reports)
    return {
        "mode": "batch",
        "schema_version": SCHEMA_VERSION,
        "tool_version": TOOL_VERSION,
        "ruleset_version": RULESET_VERSION,
        "registry_version": reports[0].get("registry_version", "") if reports else "",
        "registry_sha256": reports[0].get("registry_sha256", "") if reports else "",
        "generated_at": utils.now_iso(),
        "options": {
            "strict_coverage": strict_coverage,
            "threshold": threshold,
            "recursion_depth": recursion_depth,
            "max_bytes": max_bytes,
        },
        "files": reports,
        "aggregate": agg,
        "verdict": agg["verdict"],
        "verdict_summary": {"CLEAN": "not-found", "BENIGN-MARKERS": "not-found",
                            "ANOMALOUS": "unclear", "SUSPECTED-STEGO": "found",
                            "ERROR-INCOMPLETE": "unclear"}[agg["verdict"]],
        "exit_code": agg["exit_code"],
        "errors": errors,
    }


def run_batch(args, targets: list, markers: list) -> dict:
    files = _collect_targets(targets)
    env = dict(os.environ)
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env["PYTHONPATH"] = pkg_parent + os.pathsep + env.get("PYTHONPATH", "")
    file_timeout = args.file_timeout or args.timeout
    reports = []
    errors = []
    batch_workdir = args.workdir
    if batch_workdir:
        utils.ensure_private_dir(batch_workdir)
    live = _LiveStatus(sys.stderr) if _progress_enabled(args) else None
    if live is not None:
        live.start(f"file 1/{len(files)}")
    try:
        for idx, target in enumerate(files):
            if live is not None:
                live.update(f"file {idx + 1}/{len(files)} — {os.path.basename(target)}")
            wd = None
            if batch_workdir:
                wd = utils.ensure_private_dir(os.path.join(batch_workdir, f"file_{idx}"))
            with tempfile.NamedTemporaryFile(prefix="stegorex-batch-", suffix=".json", delete=False) as tf:
                json_path = tf.name
            try:
                cmd = _worker_cmd(args, os.path.abspath(target), json_path, wd)
                try:
                    proc = subprocess.run(cmd, capture_output=True, timeout=file_timeout,
                                          cwd=os.getcwd(), env=env, shell=False)
                except subprocess.TimeoutExpired:
                    rep = {
                        "schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION,
                        "ruleset_version": RULESET_VERSION,
                        "generated_at": utils.now_iso(),
                        "input": {"path": os.path.abspath(target), "size": 0, "hashes": {}},
                        "identifications": [], "findings": [], "coverage": [], "artifacts": [],
                        "children": [], "verdict": "ERROR-INCOMPLETE", "verdict_summary": "unclear",
                        "exit_code": 4,
                        "errors": [{"check_id": "BATCH",
                                    "error": f"worker timed out after {file_timeout}s"}],
                    }
                    reports.append(rep)
                    errors.append(rep["errors"][0])
                    continue
                rep = None
                try:
                    if os.path.isfile(json_path) and os.path.getsize(json_path) > 0:
                        with open(json_path, "r", encoding="utf-8") as fh:
                            rep = json.load(fh)
                except Exception:
                    rep = None
                if rep is None:
                    rep = {
                        "schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION,
                        "ruleset_version": RULESET_VERSION,
                        "generated_at": utils.now_iso(),
                        "input": {"path": os.path.abspath(target), "size": 0, "hashes": {}},
                        "identifications": [], "findings": [], "coverage": [], "artifacts": [],
                        "children": [], "verdict": "ERROR-INCOMPLETE", "verdict_summary": "unclear",
                        "exit_code": 4,
                        "errors": [{"check_id": "BATCH",
                                    "error": f"worker crashed (rc={proc.returncode}): "
                                             + proc.stderr.decode('utf-8', 'replace')[-300:]}],
                    }
                    errors.append(rep["errors"][0])
                reports.append(rep)
            finally:
                try:
                    os.unlink(json_path)
                except OSError:
                    pass
    finally:
        if live is not None:
            live.stop()
    return batch_envelope(reports,
                          strict_coverage=args.strict_coverage,
                          threshold=args.threshold,
                          recursion_depth=args.recursion_depth,
                          max_bytes=args.max_bytes,
                          errors=errors)


def main(argv: Optional[list] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    # `tui` subcommand: handled BEFORE the main parser so the literal token
    # "tui" is not swallowed as a target (tui-plan §2).  Textual/psutil are an
    # optional extra; run_tui degrades gracefully when they are absent.
    if argv and argv[0] == "tui":
        from . import tui as _tui
        return _tui.run_tui(argv[1:])
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_checks:
        _print_checks()
        return 0
    if not args.targets:
        parser.print_help()
        return 0
    try:
        markers = _compile_markers(args.marker or [])
        options = _options_from_args(args, markers)
    except ValueError as exc:
        print(f"stegorex: error: {exc}", file=sys.stderr)
        return 4

    # Internal worker mode: analyse exactly one file, write JSON, no text.
    if args.worker_json:
        try:
            analyzer = Analyzer(options)
            rep = analyzer.analyze_path(args.targets[0])
            with open(args.worker_json, "w", encoding="utf-8") as fh:
                fh.write(R.dumps_json(rep) + "\n")
            analyzer.cleanup()
            return int(rep.get("exit_code", 4))
        except Exception as exc:  # noqa: BLE001
            print(f"stegorex worker error: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 4

    # Batch mode: multiple targets or a directory target
    targets = args.targets
    single_file = (len(targets) == 1 and os.path.isfile(targets[0])) or \
                  (len(targets) == 1 and not os.path.exists(targets[0]))
    if not single_file:
        batch = run_batch(args, targets, markers)
        _write_outputs(args, batch)
        return int(batch.get("exit_code", 4))

    try:
        analyzer = Analyzer(options)
    except Exception as exc:  # noqa: BLE001
        print(f"stegorex: failed to initialise analyzer: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4
    live = None
    if _progress_enabled(args):
        live = _LiveStatus(sys.stderr)
        live.start(os.path.basename(targets[0]), stage_fn=lambda: analyzer.stage)
    try:
        report = analyzer.analyze_path(targets[0])
    finally:
        # Clear the progress line before any report text is printed.
        if live is not None:
            live.stop()
    try:
        _write_outputs(args, report)
    finally:
        analyzer.cleanup()
    return int(report.get("exit_code", 4))


def entrypoint():
    sys.exit(main())


if __name__ == "__main__":
    sys.exit(main())
