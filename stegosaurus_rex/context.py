"""Per-file analysis context: findings, coverage, artifacts, recursion, budget."""
from __future__ import annotations

import hashlib
import os
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import checks as C
from .model import (Artifact, CoverageEntry, Finding, Identification, SEV_RANK)
from .utils import (ensure_private_dir, run_cmd, safe_join, sha256_hex,
                    tool_path, write_private)


class BudgetExceeded(Exception):
    pass


@dataclass
class AnalysisOptions:
    max_bytes: int = 256 << 20
    timeout: float = 300.0
    file_timeout: float = 300.0
    recursion_depth: int = 3
    max_carved_bytes: int = 64 << 20
    max_artifacts: int = 64
    max_children: int = 64
    stat_threshold: float = 0.10
    strict_coverage: bool = False
    markers: list = field(default_factory=list)
    modules: Optional[set] = None  # None = all
    skip_modules: set = field(default_factory=set)
    disabled_checks: set = field(default_factory=set)
    keep_workdir: bool = False
    workdir: Optional[str] = None
    # Directory where sha256-verified artifacts are exported after the run
    # (the CLI summary feature).  None = no export.  Created lazily only when
    # there is at least one verified artifact to copy.
    export_dir: Optional[str] = None
    cover: Optional[str] = None
    reference_corpus: Optional[str] = None
    gpu: bool = False
    registry_path: Optional[str] = None
    registry_extra: list = field(default_factory=list)
    registry_update: Optional[str] = None
    registry_pubkey: Optional[str] = None
    ai_probe_model: Optional[str] = None
    max_strings: int = 4000
    max_findings: int = 500

    def public_dict(self) -> dict:
        return {
            "max_bytes": self.max_bytes,
            "timeout": self.timeout,
            "recursion_depth": self.recursion_depth,
            "max_carved_bytes": self.max_carved_bytes,
            "stat_threshold": self.stat_threshold,
            "strict_coverage": self.strict_coverage,
            "markers": [m if isinstance(m, str) else getattr(m, "pattern", str(m)) for m in self.markers],
            "modules": sorted(self.modules) if self.modules else None,
            "skip_modules": sorted(self.skip_modules),
            "disabled_checks": sorted(self.disabled_checks),
            "cover": self.cover,
            "reference_corpus": self.reference_corpus,
            "gpu": self.gpu,
            "ai_probe_model": self.ai_probe_model,
        }

    def module_enabled(self, name: str) -> bool:
        if self.modules is not None and name not in self.modules:
            return False
        if name in self.skip_modules:
            return False
        return True


class _CheckHandle:
    def __init__(self):
        self.status = None
        self.reason = ""
        self.partial = False
        self.details = None

    def skip(self, reason: str):
        self.status = "skipped"
        self.reason = reason

    def unavailable(self, reason: str):
        self.status = "unavailable"
        self.reason = reason

    def na(self, reason: str = ""):
        self.status = "n/a"
        self.reason = reason


class AnalysisContext:
    def __init__(self, analyzer, path_label: str, data, size: int, hashes: dict,
                 options: AnalysisOptions, workdir: str, depth: int = 0,
                 origin: Optional[str] = None, chain: Optional[list] = None,
                 declared_name: Optional[str] = None):
        self.analyzer = analyzer
        self.path = path_label
        self.data = data
        self.size = size
        self.hashes = hashes
        self.options = options
        self.depth = depth
        self.origin = origin or "input"
        self.chain = list(chain or [])
        self.declared_name = declared_name or os.path.basename(path_label)
        self.workdir = workdir
        self.artifacts_dir = ensure_private_dir(os.path.join(workdir, "artifacts"))
        self.deadline = time.monotonic() + options.timeout
        self.start_time = time.monotonic()
        self.findings: list = []
        self.coverage: list = []
        self.artifacts: list = []
        self.children: list = []
        self.errors: list = []
        self.identifications: list = []
        self.mandatory_gaps: list = []
        self.optional_gaps: list = []
        self._ai_recorded: dict = {}
        self._artifact_bytes = 0
        self._seen_finding_keys = set()
        self._dropped_findings = 0
        self._cap_notes = set()
        # Tensor-data regions of a structurally valid model carrier, stashed
        # by the aiartifacts module for carve adjudication (plan §7):
        # {"carrier", "valid", "base", "regions": [(start, end, name), ...]}
        self._tensor_regions: Optional[dict] = None
        self.truncated = size > options.max_bytes if size else False
        if isinstance(data, (bytes, bytearray)) and len(data) > options.max_bytes:
            self.data = bytes(data[:options.max_bytes])
        if self.truncated:
            self.add_coverage("TRIAGE-IDENTITY", "any", "skipped",
                              reason=f"file larger than --max-bytes ({options.max_bytes}); analysis limited to first {options.max_bytes} bytes")
            self.optional_gaps.append("max-bytes truncation")

    # -- time budget ------------------------------------------------------
    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def check_budget(self):
        if self.remaining() <= 0:
            raise BudgetExceeded("per-file time budget exhausted")

    # -- findings / coverage ---------------------------------------------
    def note_cap(self, kind: str, dropped: int, check_id: str = "COVERAGE-CAP",
                 carrier: str = "any", reason: str = ""):
        key = (kind, check_id)
        if key in self._cap_notes:
            return
        self._cap_notes.add(key)
        self.optional_gaps.append({
            "check_id": check_id, "carrier": carrier,
            "reason": reason or f"{kind} cap reached; {dropped} item(s) dropped or limited",
        })

    def mark_partial(self, check_id: str, reason: str):
        for c in reversed(self.coverage):
            if c.check_id == check_id:
                c.partial = True
                c.reason = (c.reason + "; " if c.reason else "") + reason
                return

    def add_finding(self, finding: Finding) -> Finding:
        if len(self.findings) >= self.options.max_findings:
            self._dropped_findings += 1
            return finding
        key = (finding.rule_id, finding.title, str(finding.evidence.get("offsets", "")))
        if key in self._seen_finding_keys:
            return finding
        self._seen_finding_keys.add(key)
        self.findings.append(finding)
        return finding

    def finding(self, rule_id: str, severity: str, title: str, *, confidence="MEDIUM",
                category="structure", evidence=None, carrier=None, details=None,
                method_attribution=None, registry_candidates=None) -> Finding:
        f = Finding(rule_id=rule_id, severity=severity, title=title, confidence=confidence,
                    category=category, evidence=evidence or {}, carrier=carrier,
                    details=details or {}, method_attribution=method_attribution)
        if registry_candidates:
            f._registry_candidates = list(registry_candidates)
        return self.add_finding(f)

    def add_coverage(self, check_id: str, carrier: str, status: str, *,
                     partial: bool = False, reason: str = "", details=None,
                     mandatory: bool = False):
        self.coverage.append(CoverageEntry(check_id, carrier, status, partial, reason,
                                           details, mandatory))

    @contextmanager
    def check(self, check_id: str, carrier: Optional[str] = None, *, mandatory: Optional[bool] = None):
        spec = C.get(check_id)
        carrier = carrier or (spec.carrier if spec else "unknown")
        if mandatory is None:
            mandatory = bool(spec.mandatory) if spec else False
        handle = _CheckHandle()
        if check_id in self.options.disabled_checks:
            # A context manager cannot skip the `with` body, so the check code
            # still runs; roll back everything it produced and record the
            # check as skipped.  Findings/artifacts/children/coverage/gaps
            # created inside the block must not affect the report.
            snap = {
                "findings": list(self.findings),
                "artifacts": list(self.artifacts),
                "children": list(self.children),
                "errors": list(self.errors),
                "coverage": list(self.coverage),
                "mandatory_gaps": list(self.mandatory_gaps),
                "optional_gaps": list(self.optional_gaps),
                "seen_keys": set(self._seen_finding_keys),
                "ai_recorded": dict(self._ai_recorded),
                "artifact_bytes": self._artifact_bytes,
                "tensor_regions": self._tensor_regions,
                "analyzer_seen": (dict(self.analyzer.seen_hashes)
                                  if hasattr(self.analyzer, "seen_hashes") else None),
                "analyzer_carved": getattr(self.analyzer, "carved_bytes", None),
            }
            try:
                yield handle
            finally:
                self.findings[:] = snap["findings"]
                self.artifacts[:] = snap["artifacts"]
                self.children[:] = snap["children"]
                self.errors[:] = snap["errors"]
                self.coverage[:] = snap["coverage"]
                self.mandatory_gaps[:] = snap["mandatory_gaps"]
                self.optional_gaps[:] = snap["optional_gaps"]
                self._seen_finding_keys = snap["seen_keys"]
                self._ai_recorded.clear()
                self._ai_recorded.update(snap["ai_recorded"])
                self._artifact_bytes = snap["artifact_bytes"]
                self._tensor_regions = snap["tensor_regions"]
                if snap["analyzer_seen"] is not None:
                    self.analyzer.seen_hashes.clear()
                    self.analyzer.seen_hashes.update(snap["analyzer_seen"])
                if snap["analyzer_carved"] is not None:
                    self.analyzer.carved_bytes = snap["analyzer_carved"]
                self.add_coverage(check_id, carrier, "skipped",
                                  reason="disabled by user", mandatory=mandatory)
            return
        if self.remaining() <= 0:
            self.add_coverage(check_id, carrier, "skipped", reason="time budget exhausted",
                              mandatory=mandatory)
            self._gap(check_id, carrier, "time budget exhausted", mandatory)
            yield handle
            return
        try:
            yield handle
        except BudgetExceeded as exc:
            self.add_coverage(check_id, carrier, "skipped", reason=str(exc), mandatory=mandatory)
            self._gap(check_id, carrier, str(exc), mandatory)
        except Exception as exc:  # noqa: BLE001 - malformed inputs must never crash the tool
            reason = f"{type(exc).__name__}: {str(exc)[:200]}"
            self.add_coverage(check_id, carrier, "unavailable", reason=reason, mandatory=mandatory)
            self.errors.append({"check_id": check_id, "error": reason})
            self._gap(check_id, carrier, reason, mandatory)
        else:
            status = handle.status or "ran"
            self.add_coverage(check_id, carrier, status, partial=handle.partial,
                              reason=handle.reason, details=handle.details, mandatory=mandatory)
            if status != "ran":
                self._gap(check_id, carrier, handle.reason or status, mandatory)

    def _gap(self, check_id, carrier, reason, mandatory):
        entry = {"check_id": check_id, "carrier": carrier, "reason": reason}
        if mandatory:
            self.mandatory_gaps.append(entry)
        else:
            self.optional_gaps.append(entry)

    def skip_check(self, check_id: str, carrier: str, reason: str, mandatory: Optional[bool] = None):
        spec = C.get(check_id)
        if mandatory is None:
            mandatory = bool(spec.mandatory) if spec else False
        self.add_coverage(check_id, carrier, "skipped", reason=reason, mandatory=mandatory)
        self._gap(check_id, carrier, reason, mandatory)

    def unavailable_check(self, check_id: str, carrier: str, reason: str, mandatory: Optional[bool] = None):
        spec = C.get(check_id)
        if mandatory is None:
            mandatory = bool(spec.mandatory) if spec else False
        self.add_coverage(check_id, carrier, "unavailable", reason=reason, mandatory=mandatory)
        self._gap(check_id, carrier, reason, mandatory)

    def report_na(self, check_id: str, carrier: str, reason: str = ""):
        self.add_coverage(check_id, carrier, "n/a", reason=reason)

    # -- AI coverage (Principle 7) ---------------------------------------
    _AI_CHECK = {
        "image": "AI-IMAGE-PROBE",
        "audio": "AI-AUDIO-PROBE",
        "tensor": "AI-TENSOR-PROBE",
        "video": "AI-VIDEO-PROBE",
    }
    _AI_MANDATORY = {"image", "audio", "tensor"}

    def record_ai_coverage(self, carrier: str, status: str, *, partial: bool = False,
                           reason: str = "", details=None):
        """Record the mandatory AI-encoding attempt state.

        status: attempted | positive | negative | n/a | unavailable
        """
        check_id = self._AI_CHECK.get(carrier, "AI-CARRIER-NA")
        mandatory = carrier in self._AI_MANDATORY
        prev = self._ai_recorded.get(carrier)
        if prev is not None:
            # Upgrade precedence: positive > negative > attempted > unavailable > n/a
            order = {"n/a": 0, "unavailable": 1, "attempted": 2, "negative": 3, "positive": 4}
            if order.get(status, 0) <= order.get(prev.status, 0):
                if details and prev.details:
                    prev.details.update(details)
                return
        entry = CoverageEntry(check_id, carrier, status, bool(partial), reason, details,
                              mandatory=mandatory and check_id != "AI-CARRIER-NA")
        self._ai_recorded[carrier] = entry
        # Replace previous entry for the same check/carrier
        self.coverage = [c for c in self.coverage
                         if not (c.check_id == entry.check_id and c.carrier == carrier)]
        self.coverage.append(entry)
        # A status upgrade supersedes gap entries recorded for an earlier
        # (lower) status: drop stale gaps for this check/carrier before
        # (re)recording the gap for the current status.  Without this, an
        # "unavailable" that is later upgraded to attempted/negative/positive
        # leaves a stale mandatory gap and forces ERROR-INCOMPLETE.
        self.mandatory_gaps = [
            g for g in self.mandatory_gaps
            if not (isinstance(g, dict) and g.get("check_id") == check_id
                    and g.get("carrier") == carrier)]
        self.optional_gaps = [
            g for g in self.optional_gaps
            if not (isinstance(g, dict) and g.get("check_id") == check_id
                    and g.get("carrier") == carrier)]
        if status == "unavailable" and entry.mandatory:
            self.mandatory_gaps.append({"check_id": check_id, "carrier": carrier, "reason": reason})

    def record_ai_na(self, carrier: str, reason: str = "no known AI encoder class for this carrier"):
        self.record_ai_coverage(carrier, "n/a", partial=False, reason=reason)

    # -- user configurable marker patterns --------------------------------
    def scan_user_markers(self, text: str, origin: str = "", offset: Optional[int] = None):
        if not text or not self.options.markers:
            return
        for pat in self.options.markers:
            try:
                m = pat.search(text)
            except Exception:
                continue
            if m:
                self.finding(
                    "TRIAGE-USER-MARKER", "HIGH",
                    f"User marker pattern matched ({pat.pattern[:60]})",
                    confidence="HIGH", category="user-marker", carrier="any",
                    evidence={"offsets": [offset] if offset is not None else [],
                              "match": m.group(0)[:200], "origin": origin,
                              "pattern": pat.pattern[:120]},
                )

    # -- artifacts --------------------------------------------------------
    def save_artifact(self, name: str, data: bytes, kind: str, description: str = "",
                      source_offset: Optional[int] = None) -> Optional[str]:
        if len(self.artifacts) >= self.options.max_artifacts:
            self.note_cap("artifacts", 1, "ARTIFACTS-CAP",
                          reason=f"max_artifacts cap ({self.options.max_artifacts}) reached")
            return None
        if self._artifact_bytes + len(data) > self.options.max_carved_bytes:
            self.note_cap("carved_bytes", len(data), "CARVED-BYTES-CAP",
                          reason=f"max_carved_bytes cap ({self.options.max_carved_bytes}) reached")
            return None
        dest = safe_join(self.artifacts_dir, name)
        write_private(dest, data)
        self._artifact_bytes += len(data)
        rel = os.path.relpath(dest, self.workdir).replace(os.sep, "/")
        self.artifacts.append(Artifact(rel, kind, len(data), sha256_hex(data),
                                       description, source_offset))
        return dest

    # -- recursion --------------------------------------------------------
    def recurse(self, data: bytes, label: str, edge: str, source_offset: Optional[int] = None,
                declared_name: Optional[str] = None) -> Optional[dict]:
        if self.depth >= self.options.recursion_depth:
            self.add_coverage("TRIAGE-CARVE", "any", "skipped",
                              reason=f"recursion depth {self.options.recursion_depth} reached for {label}")
            self.optional_gaps.append({"check_id": "TRIAGE-CARVE", "carrier": "any",
                                       "reason": "recursion depth reached"})
            return None
        if not data:
            return None
        child = self.analyzer.analyze_blob(
            data, label=label, depth=self.depth + 1,
            chain=self.chain + [edge], origin=self.path,
            source_offset=source_offset, declared_name=declared_name,
        )
        if child is not None:
            if len(self.children) < self.options.max_children:
                self.children.append(child)
            else:
                self.optional_gaps.append({"check_id": "TRIAGE-CARVE", "carrier": "any",
                                           "reason": "max children reached"})
        return child

    # -- external tools ---------------------------------------------------
    def tool(self, name: str) -> Optional[str]:
        return tool_path(name)

    def run_tool(self, cmd: list, timeout: float = 60.0):
        t = min(timeout, max(1.0, self.remaining()))
        return run_cmd(cmd, timeout=t, cwd=self.workdir)
