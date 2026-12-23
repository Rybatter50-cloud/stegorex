"""Core data model: findings, coverage, identifications, artefacts, reports.

Severity, verdict and exit-code semantics follow reviewed-plan.md §3.2, §10.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from . import SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION, RULESET_VERSION

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CONFIDENCES = ("LOW", "MEDIUM", "HIGH")
CONF_RANK = {c: i for i, c in enumerate(CONFIDENCES)}

# Verdict precedence, highest wins (reviewed-plan §10).
VERDICTS = ("CLEAN", "BENIGN-MARKERS", "ANOMALOUS", "SUSPECTED-STEGO", "ERROR-INCOMPLETE")
VERDICT_RANK = {v: i for i, v in enumerate(VERDICTS)}
VERDICT_SUMMARY = {
    "CLEAN": "not-found",
    "BENIGN-MARKERS": "not-found",
    "ANOMALOUS": "unclear",
    "SUSPECTED-STEGO": "found",
    "ERROR-INCOMPLETE": "unclear",
}

# Finding categories.  Used by the adjudicator to compute the verdict.
#   marker      known-benign platform marker (registry-demoted)
#   structure   unexplained structure / anomaly
#   stego       statistical or payload evidence
#   known-tool  high-confidence identification of a known embedding tool
#   decoded     decoded/embedded payload
#   user-marker user-supplied marker pattern matched
CATEGORIES = ("marker", "structure", "stego", "known-tool", "decoded", "user-marker")


def max_sev(a: str, b: str) -> str:
    return a if SEV_RANK.get(a, 0) >= SEV_RANK.get(b, 0) else b


def min_sev(a: str, b: str) -> str:
    return a if SEV_RANK.get(a, 3) <= SEV_RANK.get(b, 3) else b


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    confidence: str = "MEDIUM"
    category: str = "structure"
    evidence: dict = field(default_factory=dict)
    registry_match: Optional[dict] = None
    method_attribution: Optional[dict] = None
    carrier: Optional[str] = None
    details: dict = field(default_factory=dict)
    # Internal candidate descriptors handed to the registry matcher.
    _registry_candidates: list = field(default_factory=list, repr=False)

    def as_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "confidence": self.confidence,
            "title": self.title,
            "category": self.category,
            "evidence": self.evidence or {},
        }
        if self.registry_match is not None:
            d["registry_match"] = self.registry_match
        if self.method_attribution is not None:
            d["method_attribution"] = self.method_attribution
        if self.carrier:
            d["carrier"] = self.carrier
        if self.details:
            d["details"] = self.details
        return d


@dataclass
class CoverageEntry:
    """One coverage record.

    status values:
      * regular checks: ran | skipped | unavailable | n/a
      * AI-encoding probes (Principle 7):
          attempted | positive | negative | n/a | unavailable
    `partial` is True when AI detection was statistical/fingerprint-only.
    """
    check_id: str
    carrier: str
    status: str
    partial: bool = False
    reason: str = ""
    details: Optional[dict] = None
    mandatory: bool = False

    def as_dict(self) -> dict:
        d = {
            "check_id": self.check_id,
            "carrier": self.carrier,
            "status": self.status,
            "partial": bool(self.partial),
        }
        if self.reason:
            d["reason"] = self.reason
        if self.mandatory:
            d["mandatory"] = True
        if self.details:
            d["details"] = self.details
        return d


@dataclass
class Identification:
    format_id: str
    description: str
    confidence: str = "HIGH"
    offsets: list = field(default_factory=list)
    mime: Optional[str] = None
    details: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        d = {
            "format_id": self.format_id,
            "description": self.description,
            "confidence": self.confidence,
            "offsets": list(self.offsets),
        }
        if self.mime:
            d["mime"] = self.mime
        if self.details:
            d["details"] = self.details
        return d


@dataclass
class Artifact:
    path: str
    kind: str
    size: int
    sha256: str
    description: str = ""
    source_offset: Optional[int] = None

    def as_dict(self) -> dict:
        d = {
            "path": self.path,
            "kind": self.kind,
            "size": self.size,
            "sha256": self.sha256,
        }
        if self.description:
            d["description"] = self.description
        if self.source_offset is not None:
            d["source_offset"] = self.source_offset
        return d


@dataclass
class Elapsed:
    seconds: float = 0.0


@dataclass
class FileReport:
    """One analysed file (or carved blob / batch child)."""
    input_path: str
    input_size: int
    hashes: dict
    options: dict = field(default_factory=dict)
    identifications: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    coverage: list = field(default_factory=list)
    artifacts: list = field(default_factory=list)
    children: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    verdict: str = "CLEAN"
    verdict_summary: str = "not-found"
    exit_code: int = 0
    registry_version: str = ""
    registry_sha256: str = ""
    generated_at: str = ""
    hashes_after: dict = field(default_factory=dict)
    workdir: str = ""
    elapsed_seconds: float = 0.0

    def as_dict(self) -> dict:
        d = {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "ruleset_version": RULESET_VERSION,
            "registry_version": self.registry_version,
            "registry_sha256": self.registry_sha256,
            "generated_at": self.generated_at,
            "input": {
                "path": self.input_path,
                "size": self.input_size,
                "hashes": self.hashes,
            },
            "options": self.options,
            "identifications": self.identifications,
            "findings": self.findings,
            "coverage": self.coverage,
            "artifacts": self.artifacts,
            "children": self.children,
            "verdict": self.verdict,
            "verdict_summary": self.verdict_summary,
            "exit_code": self.exit_code,
            "errors": self.errors,
        }
        if self.hashes_after and self.hashes_after != self.hashes:
            d["input"]["hashes_after"] = self.hashes_after
        if self.workdir:
            d["workdir"] = self.workdir
        d["elapsed_seconds"] = round(self.elapsed_seconds, 3)
        return d


def compute_verdict(findings: list, mandatory_gaps: list, optional_gaps: list,
                    strict_coverage: bool, operational_error: bool = False) -> str:
    """Deterministic verdict, highest wins (reviewed-plan §10).

    CLEAN            no evidence among checks that ran
    BENIGN-MARKERS   only registry-demoted platform stamps / benign markers
    ANOMALOUS        unexplained structures (LOW/MEDIUM structure findings)
    SUSPECTED-STEGO  statistical or payload evidence (MEDIUM+ stego/known-tool/decoded,
                     or any HIGH finding)
    ERROR-INCOMPLETE missing mandatory coverage / operational error; also any coverage
                     gap under --strict-coverage
    """
    if operational_error or mandatory_gaps or (strict_coverage and optional_gaps):
        return "ERROR-INCOMPLETE"

    has_suspected = False
    has_anomaly = False
    has_benign_marker = False
    for f in findings:
        sev = f.get("severity", "INFO") if isinstance(f, dict) else f.severity
        cat = f.get("category", "structure") if isinstance(f, dict) else f.category
        if sev == "HIGH":
            has_suspected = True
        elif sev == "MEDIUM":
            if cat in ("stego", "known-tool", "decoded", "user-marker"):
                has_suspected = True
            else:
                has_anomaly = True
        elif sev == "LOW":
            has_anomaly = True
        elif sev == "INFO":
            if cat == "marker":
                has_benign_marker = True

    if has_suspected:
        return "SUSPECTED-STEGO"
    if has_anomaly:
        return "ANOMALOUS"
    if has_benign_marker:
        return "BENIGN-MARKERS"
    return "CLEAN"


def compute_exit_code(verdict: str, findings: list, operational_error: bool = False) -> int:
    """Exit code precedence (reviewed-plan §3.2 + §10).

    0 = no finding at LOW+ ; 1 = any LOW+ ; 2 = any MEDIUM+ ; 3 = any HIGH ;
    4 = operational error or ERROR-INCOMPLETE.
    """
    if operational_error or verdict == "ERROR-INCOMPLETE":
        return 4
    best = 0
    for f in findings:
        sev = f.get("severity", "INFO") if isinstance(f, dict) else f.severity
        rank = SEV_RANK.get(sev, 0)
        code = {0: 0, 1: 1, 2: 2, 3: 3}.get(rank, 0)
        best = max(best, code)
    return best


def normalize_for_golden(obj: Any, *, base: str = "") -> Any:
    """Normalise volatile fields (timestamps, absolute paths, elapsed) for golden diffing."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in ("generated_at", "elapsed_seconds", "workdir",
                     "export_dir", "exported_artifacts"):
                continue
            if k in ("registry_sha256",):
                out[k] = v
                continue
            if k == "path" and isinstance(v, str):
                out[k] = v.replace(base, "") if base else v
                continue
            out[k] = normalize_for_golden(v, base=base)
        return out
    if isinstance(obj, list):
        return [normalize_for_golden(x, base=base) for x in obj]
    if isinstance(obj, str) and base and obj.startswith(base):
        return obj[len(base):].lstrip("/")
    return obj
