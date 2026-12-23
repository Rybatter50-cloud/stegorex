"""TUI configuration parsing — deliberately Textual-free so it (and the glyph
fallbacks) are importable and testable without the optional ``tui`` extra.
"""
from __future__ import annotations

import argparse
import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class TuiOptions:
    """Parsed TUI configuration (subset of the CLI's AnalysisOptions plus
    TUI-specific knobs).  Defaults mirror the CLI defaults (tui-plan §3.2).

    The analysis fields (max_bytes/timeout/recursion_depth/threshold) plus the
    Phase 2 options-drawer fields (modules/skip_modules/disable_check/markers/
    strict_coverage) are forwarded to workers verbatim via the shared
    ``cli._worker_cmd`` helper, so TUI runs and CLI batch runs produce
    identical worker argv (tui-plan §7).
    """
    targets: list = field(default_factory=list)
    output_dir: Optional[str] = None
    concurrency: Optional[int] = None
    max_bytes: int = 256 << 20
    timeout: float = 300.0
    recursion_depth: int = 3
    threshold: float = 0.10
    # Phase 2 options drawer (bound to AnalysisOptions):
    modules: Optional[set] = None          # None = all modules
    skip_modules: set = field(default_factory=set)
    disable_check: list = field(default_factory=list)
    markers: list = field(default_factory=list)
    strict_coverage: bool = False
    # Artifact retention (tui-note-artifact-retention.md): verified artifacts
    # are always exported to <output-dir>/artifacts/ after each job; with
    # keep_workdir the full per-job workdir is also retained (the report's
    # `workdir` key stays valid), mirroring the CLI's --keep-workdir.
    keep_workdir: bool = False
    # Optional extension (note item 3): export ALL artifact records instead
    # of only the cryptographically verified ones.  Volume stays bounded —
    # the worker's max_artifacts / max_carved_bytes caps already limit the
    # total carved bytes per file.
    export_all_artifacts: bool = False


def parse_tui_args(argv: list) -> TuiOptions:
    """Parse the arguments after the ``tui`` subcommand.

    Positional targets seed the picker (tui-plan §3.1); ``--output-dir`` and
    ``--tui-concurrency`` configure the run.  Kept deliberately small — the
    full AnalysisOptions drawer is a Phase 2 concern.
    """
    p = argparse.ArgumentParser(prog="stegorex tui", add_help=True,
                                description="Interactive stegorex UI")
    p.add_argument("targets", nargs="*", help="files/folders to seed the picker")
    p.add_argument("--output-dir", default=None, help="where reports are written")
    p.add_argument("--tui-concurrency", type=int, default=None,
                   help="max concurrent workers (default min(4, cpu_count))")
    p.add_argument("--max-bytes", type=int, default=256 << 20)
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--recursion-depth", type=int, default=3)
    p.add_argument("--threshold", type=float, default=0.10)
    p.add_argument("--keep-workdir", action="store_true",
                   help="retain each job's full workdir (report 'workdir' key "
                        "stays valid); verified artifacts are exported to "
                        "<output-dir>/artifacts/ either way")
    p.add_argument("--export-all-artifacts", action="store_true",
                   help="export ALL artifact records, not only the "
                        "cryptographically verified ones (volume bounded by "
                        "the worker's max-artifacts / max-carved-bytes caps)")
    args = p.parse_args(argv)
    return TuiOptions(targets=list(args.targets), output_dir=args.output_dir,
                      concurrency=args.tui_concurrency, max_bytes=args.max_bytes,
                      timeout=args.timeout, recursion_depth=args.recursion_depth,
                      threshold=args.threshold, keep_workdir=args.keep_workdir,
                      export_all_artifacts=args.export_all_artifacts)


def default_concurrency(concurrency: Optional[int]) -> int:
    """min(4, cpu_count) cap, per tui-plan §9.1 (workers spawn external tools)."""
    if concurrency:
        return max(1, concurrency)
    try:
        cpus = os.cpu_count() or 1
    except Exception:
        cpus = 1
    return max(1, min(4, cpus))