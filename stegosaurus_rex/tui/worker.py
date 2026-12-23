"""Worker argv/env construction — reuses the SHARED ``cli._worker_cmd`` helper
so the TUI and the CLI batch path build identical command lines (tui-plan §2,
§7 regression guard).  Importing this module pulls in ``cli``; it is only
imported from the app/run flow (after the Textual dependency check), never at
package-import time.
"""
from __future__ import annotations

import argparse
import os
from typing import Optional

from .options import TuiOptions
from .progress import Job


def _repo_root() -> str:
    import stegosaurus_rex
    # <repo>/stegosaurus_rex/__init__.py -> <repo>
    return os.path.dirname(os.path.dirname(os.path.abspath(stegosaurus_rex.__file__)))


def worker_env() -> dict:
    """Environment for spawned workers — mirrors cli.run_batch's PYTHONPATH
    setup so ``python -m stegosaurus_rex`` resolves the package."""
    env = dict(os.environ)
    pkg_parent = _repo_root()
    env["PYTHONPATH"] = pkg_parent + os.pathsep + env.get("PYTHONPATH", "")
    return env


def worker_argv(opts: TuiOptions, target: str, json_path: str,
                workdir: Optional[str] = None) -> list:
    """Build the worker argv from TuiOptions via the shared cli helper."""
    from ..cli import _worker_cmd
    ns = argparse.Namespace(
        max_bytes=opts.max_bytes,
        timeout=opts.timeout,
        recursion_depth=opts.recursion_depth,
        max_carved_bytes=64 << 20,          # CLI default
        threshold=opts.threshold,
        strict_coverage=opts.strict_coverage,
        marker=list(opts.markers or []),
        modules=(",".join(sorted(opts.modules)) if opts.modules else None),
        skip_modules=(",".join(sorted(opts.skip_modules)) if opts.skip_modules else ""),
        disable_check=list(opts.disable_check or []),
        registry=None, registry_extra=[], registry_update=None,
        registry_pubkey=None, reference_corpus=None, cover=None,
        gpu=False, ai_probe_model=None,
        workdir=workdir, keep_workdir=opts.keep_workdir,
    )
    return _worker_cmd(ns, target, json_path, workdir)


def make_cmd_factory(opts: TuiOptions):
    """Return a Supervisor cmd_factory bound to `opts`."""
    def factory(job: Job, json_path: str, workdir: Optional[str]) -> list:
        return worker_argv(opts, job.path, json_path, workdir)
    return factory