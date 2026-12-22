import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from stegosaurus_rex.context import AnalysisOptions  # noqa: E402
from stegosaurus_rex.pipeline import Analyzer  # noqa: E402


def analyze(path, **kwargs):
    """Run the analyzer in-process and return the report dict."""
    opts = AnalysisOptions(**kwargs)
    a = Analyzer(opts)
    try:
        return a.analyze_path(str(path))
    finally:
        a.cleanup()


def run_cli(args, timeout=150):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, "-m", "stegosaurus_rex", *map(str, args)],
                          cwd=str(ROOT), capture_output=True, timeout=timeout, env=env)


def rule_ids(report, min_severity=None):
    order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
    out = []
    for f in report.get("findings", []):
        if min_severity is None or order[f["severity"]] >= order[min_severity]:
            out.append(f["rule_id"])
    return out


def findings_for(report, rule_id):
    return [f for f in report.get("findings", []) if f["rule_id"] == rule_id]


def coverage_for(report, check_id):
    return [c for c in report.get("coverage", []) if c["check_id"] == check_id]


def all_coverage(report):
    cov = list(report.get("coverage", []))
    for ch in report.get("children", []):
        cov.extend(all_coverage(ch))
    return cov


@pytest.fixture
def write_tmp(tmp_path):
    def _write(name, data):
        p = tmp_path / name
        p.write_bytes(data)
        return p
    return _write


@pytest.fixture
def benign_corpus(tmp_path):
    """Three small, clearly-benign files -> deterministic CLEAN verdicts.

    Shared by the TUI tests (self-contained; no external corpus dependency).
    Defined here so it propagates to tests/tui/ without a second conftest.py
    (two conftest modules would collide on the bare name 'conftest').
    """
    paths = []
    for i, content in enumerate([
        "hello world\n",
        "the quick brown fox jumps over the lazy dog\n",
        "plain text with no embedded structure whatsoever\n",
    ]):
        p = tmp_path / f"benign_{i}.txt"
        p.write_text(content)
        paths.append(str(p))
    return paths
