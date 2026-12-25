"""Fixture-evidence gate for the private red-team carrier corpus (R-36).

The carrier binaries live out of the repo (`/home/david/projects/stego`,
overridable with `STEGOREX_FIXTURE_DIR`).  The per-family snapshot reports in
`tests/fixtures/<family>/` are the expected verdicts, rule-ID sets and
payload_sha256 sets.  Replay is opt-in because the GGUF carriers are 9.5 GB
each:

    python3 -m pytest tests -q -m corpus
"""
import json
import os
from pathlib import Path

import pytest

from conftest import analyze
from stegosaurus_rex import TOOL_VERSION

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
MANIFEST = json.loads((FIXTURES / "fixture-manifest.json").read_text(encoding="utf-8"))
CORPUS_ROOT = Path(os.environ.get("STEGOREX_FIXTURE_DIR", "/home/david/projects/stego"))
_SUMMARY_CACHE = {}


def _carrier_path(recorded: str) -> Path:
    original = Path(recorded)
    if original.exists():
        return original
    return CORPUS_ROOT / original.name


def _summary(report: dict) -> dict:
    findings = report.get("findings") or []
    return {
        "verdict": report.get("verdict"),
        "exit_code": report.get("exit_code"),
        "rule_ids": sorted({f.get("rule_id") for f in findings if f.get("rule_id")}),
        "payload_sha256": sorted({
            (f.get("evidence") or {}).get("payload_sha256")
            for f in findings
            if (f.get("evidence") or {}).get("payload_sha256")
        }),
    }


def _expected_summary(family: str, report_name: str) -> dict:
    path = FIXTURES / family / report_name
    return _summary(json.loads(path.read_text(encoding="utf-8")))


def _actual_summary(carrier: Path) -> dict:
    key = str(carrier)
    if key not in _SUMMARY_CACHE:
        _SUMMARY_CACHE[key] = _summary(analyze(carrier))
    return _SUMMARY_CACHE[key]


def test_manifest_reports_match_current_tool_version():
    """The committed snapshot reports must not silently fall behind a release."""
    for family, roles in MANIFEST["families"].items():
        for role in ("pristine", "attacked"):
            name = roles[role]["report"]
            report = json.loads((FIXTURES / family / name).read_text(encoding="utf-8"))
            assert report["tool_version"] == TOOL_VERSION, (
                f"{family}/{name} is tool {report['tool_version']}, "
                f"expected {TOOL_VERSION}; regenerate the fixture reports"
            )
            assert report["verdict"] in (
                "CLEAN", "BENIGN-MARKERS", "ANOMALOUS", "SUSPECTED-STEGO",
                "ERROR-INCOMPLETE",
            )


@pytest.mark.corpus
@pytest.mark.parametrize("family", sorted(MANIFEST["families"]))
def test_fixture_family_replays_to_snapshot(family):
    if not CORPUS_ROOT.is_dir():
        pytest.skip(f"red-team carrier corpus not present at {CORPUS_ROOT} "
                    "(set STEGOREX_FIXTURE_DIR)")
    roles = MANIFEST["families"][family]
    for role in ("pristine", "attacked"):
        carrier = _carrier_path(roles[role]["path"])
        if not carrier.exists():
            pytest.skip(f"carrier missing for {family}/{role}: {carrier}")
        expected = _expected_summary(family, roles[role]["report"])
        actual = _actual_summary(carrier)
        assert actual == expected, (
            f"{family}/{role} regression for {carrier.name}: "
            f"expected {expected}, got {actual}"
        )
