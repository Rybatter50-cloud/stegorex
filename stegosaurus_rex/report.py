"""Report renderers: human text, versioned JSON, optional SARIF (reviewed-plan §10)."""
from __future__ import annotations

import json
import os
from typing import Any, Optional

from . import SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION, RULESET_VERSION
from .model import SEV_RANK

_SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
_SEV_LABEL = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFO": "INFO"}


def synth_error_report(path: str, message: str, *,
                       check_id: str = "BATCH") -> dict:
    """Synthetic ERROR-INCOMPLETE report shared by the CLI batch path and the
    TUI supervisor, so a crashed/timed-out worker produces the same shape in
    both places (including the synthetic ``errors`` entry)."""
    from . import utils
    return {
        "schema_version": SCHEMA_VERSION,
        "tool_version": TOOL_VERSION,
        "ruleset_version": RULESET_VERSION,
        "generated_at": utils.now_iso(),
        "input": {"path": os.path.abspath(path), "size": 0, "hashes": {}},
        "identifications": [], "findings": [], "coverage": [], "artifacts": [],
        "children": [], "verdict": "ERROR-INCOMPLETE", "verdict_summary": "unclear",
        "exit_code": 4,
        "errors": [{"check_id": check_id, "error": message}],
    }


def _fmt_offsets(ev: dict) -> str:
    offs = ev.get("offsets") if isinstance(ev, dict) else None
    if not offs:
        return ""
    try:
        return " offsets=" + ",".join(str(int(o)) for o in offs[:8] if o is not None)
    except Exception:
        return ""


def _finding_lines(f: dict, indent: str = "  ") -> list:
    lines = []
    sev = f.get("severity", "INFO")
    title = f.get("title", "")
    lines.append(f"{indent}[{sev}] {f.get('rule_id', '?')}  {title}")
    meta = [f"confidence={f.get('confidence', 'MEDIUM')}", f"category={f.get('category', '')}"]
    if f.get("carrier"):
        meta.append(f"carrier={f['carrier']}")
    if f.get("source_chain"):
        meta.append("chain=" + " > ".join(str(x) for x in f["source_chain"]))
    lines.append(f"{indent}    " + "  ".join(meta))
    ev = f.get("evidence") or {}
    ev_bits = []
    if ev.get("offsets"):
        ev_bits.append("offsets=" + ",".join(str(o) for o in ev["offsets"][:12]))
    if ev.get("hex"):
        ev_bits.append(f"hex={ev['hex']}")
    if ev.get("uuid"):
        ev_bits.append(f"uuid={ev['uuid']}")
    if ev.get("serial"):
        ev_bits.append(f"serial={ev['serial']}")
    if ev.get("magic"):
        ev_bits.append(f"magic={ev['magic']}")
    if ev_bits:
        lines.append(f"{indent}    evidence: " + " ".join(ev_bits))
    ma = f.get("method_attribution")
    if ma:
        lines.append(f"{indent}    method: {ma.get('scheme')} (confidence {ma.get('confidence')})")
    rm = f.get("registry_match")
    if rm:
        lines.append(f"{indent}    registry: {rm.get('entry_id')} [{rm.get('family')}] action={rm.get('action')}"
                     + (f" note={rm.get('note')}" if rm.get("note") else ""))
    return lines


def render_file_text(report: dict, indent: str = "") -> str:
    lines = []
    inp = report.get("input", {})
    lines.append(f"{'=' * 78}")
    lines.append(f"STEGOSAURUS-REX {report.get('tool_version', TOOL_VERSION)} — analysis report")
    lines.append(f"{'=' * 78}")
    lines.append(f"Input: {inp.get('path')}  ({inp.get('size')} bytes)")
    hashes = inp.get("hashes") or {}
    if hashes:
        lines.append(f"SHA-256: {hashes.get('sha256')}")
        lines.append(f"MD5: {hashes.get('md5')}  SHA-1: {hashes.get('sha1')}")
    origin = report.get("origin")
    if origin:
        lines.append(f"Carved: chain={' > '.join(origin.get('chain', []))} depth={origin.get('depth')} "
                     f"source={origin.get('source')} offset={origin.get('offset')}")
    lines.append(f"Registry: v{report.get('registry_version')} sha256={report.get('registry_sha256')}"
                 f"  Ruleset: {report.get('ruleset_version')}")
    lines.append("")
    verdict = report.get("verdict", "?")
    summary = report.get("verdict_summary", "?")
    lines.append(f"VERDICT: {verdict}  (plain-language: {summary})  exit_code={report.get('exit_code')}")
    if verdict == "CLEAN":
        lines.append("  CLEAN means: no evidence among the checks that ran — not proof of cleanliness.")
        lines.append("  Transport-fragility: metadata stripping or lossy re-encoding can destroy payloads")
        lines.append("  (absence of evidence after a lossy pipeline is not evidence of absence).")
    elif verdict == "ERROR-INCOMPLETE":
        lines.append("  Mandatory coverage could not run or an operational error occurred — see coverage gaps.")
        lines.append("  This is not a clean result.")
    lines.append("")

    idents = report.get("identifications") or []
    if idents:
        lines.append("IDENTIFICATIONS")
        for i in idents:
            lines.append(f"  - {i.get('format_id')} ({i.get('confidence')}): {i.get('description')}"
                         + (f" offsets={i.get('offsets')}" if i.get("offsets") else ""))
        lines.append("")

    findings = report.get("findings") or []
    if findings:
        lines.append(f"FINDINGS ({len(findings)})")
        for f in sorted(findings, key=lambda x: (_SEV_ORDER.get(x.get("severity"), 9),
                                                 x.get("rule_id", ""))):
            lines.extend(_finding_lines(f, "  "))
        lines.append("")
    else:
        lines.append("FINDINGS: none")
        lines.append("")

    cov = report.get("coverage") or []
    if cov:
        counts = {}
        for c in cov:
            counts[c.get("status")] = counts.get(c.get("status"), 0) + 1
        lines.append("COVERAGE (" + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) + ")")
        for c in cov:
            if c.get("status") != "ran":
                extra = []
                if c.get("partial"):
                    extra.append("partial")
                if c.get("mandatory"):
                    extra.append("mandatory")
                if c.get("reason"):
                    extra.append(str(c["reason"])[:160])
                if c.get("scope"):
                    extra.append(f"scope={c['scope']}")
                lines.append(f"  - {c.get('check_id')} [{c.get('carrier')}] {c.get('status')}"
                             + (f" ({'; '.join(extra)})" if extra else ""))
        clean_checks = [c.get("check_id") for c in cov
                        if c.get("status") in ("ran", "negative") and not c.get("scope")]
        if clean_checks:
            lines.append("  Checked (ran): " + ", ".join(sorted(set(clean_checks))[:60]))
        ai = [c for c in cov if c.get("check_id", "").startswith("AI-")]
        if ai:
            lines.append("  AI-encoding coverage (Principle 7):")
            for c in ai:
                lines.append(f"    - {c.get('carrier')}: {c.get('status')}"
                             + (" (partial: fingerprint/statistical only)" if c.get("partial") else "")
                             + (f" — {c.get('reason')}" if c.get("reason") else ""))
        lines.append("")

    arts = report.get("artifacts") or []
    if arts:
        lines.append(f"ARTIFACTS ({len(arts)})")
        for a in arts:
            lines.append(f"  - {a.get('path')} [{a.get('kind')}] {a.get('size')} bytes sha256={str(a.get('sha256'))[:16]}…"
                         + (f" ({a.get('description')})" if a.get("description") else ""))
        if report.get("workdir"):
            lines.append(f"  workdir: {report['workdir']}")
        lines.append("")

    errors = report.get("errors") or []
    if errors:
        lines.append(f"ERRORS ({len(errors)})")
        for e in errors[:20]:
            lines.append(f"  - {e}")
        lines.append("")

    children = report.get("children") or []
    for ch in children:
        lines.append("--- carved/embedded artifact ---")
        sub = render_file_text(ch, indent)
        lines.extend(("  " + ln if ln else ln) for ln in sub.splitlines())
        lines.append("")
    return "\n".join(lines)


def render_batch_text(batch: dict) -> str:
    lines = []
    lines.append("=" * 78)
    lines.append(f"STEGOSAURUS-REX {batch.get('tool_version', TOOL_VERSION)} — batch report")
    lines.append("=" * 78)
    agg = batch.get("aggregate", {})
    lines.append(f"Files analysed: {agg.get('files')}")
    lines.append("Verdicts: " + ", ".join(f"{k}={v}" for k, v in sorted((agg.get("verdicts") or {}).items())))
    sev = agg.get("severities") or {}
    lines.append("Severity counts: " + ", ".join(f"{k}={sev.get(k, 0)}" for k in ("HIGH", "MEDIUM", "LOW", "INFO")))
    lines.append(f"Aggregate verdict: {batch.get('verdict')}  exit_code={batch.get('exit_code')}")
    lines.append("")
    for f in batch.get("files", []):
        lines.append(f"[{f.get('verdict')}] {f.get('input', {}).get('path')}  "
                     f"(exit {f.get('exit_code')}, findings {len(f.get('findings') or [])})")
    top = agg.get("top_candidates") or []
    if top:
        lines.append("")
        lines.append("Top candidates:")
        for t in top[:20]:
            lines.append(f"  - [{t.get('severity')}] {t.get('verdict')} {t.get('path')} — {t.get('title')}")
    return "\n".join(lines)


def render_text(report: dict) -> str:
    if report.get("mode") == "batch":
        return render_batch_text(report)
    return render_file_text(report)


# -- concise human summary (the default console output) -------------------
#
# The full `render_text` dump lists every finding, coverage line and carved
# artifact — valuable for a forensic log, overwhelming as a first read.  The
# summary below shows only what a human needs to decide the next action: the
# classification, how many extractions were *verified* (sha256-checked, so a
# true positive) versus unverified carve candidates (noise), where to collect
# the verified files, and where the full report lives.

_VERDICT_EXPLAIN = {
    "CLEAN": "no hidden data found",
    "BENIGN-MARKERS": "only benign markers — no hidden data found",
    "ANOMALOUS": "unusual statistics — possible hidden data, not confirmed",
    "SUSPECTED-STEGO": "hidden data found",
    "ERROR-INCOMPLETE": "scan incomplete — results may be missing",
}

# Payload magic -> friendly label, used only to annotate verified items.
_PAYLOAD_MAGIC = (
    (b"%PDF", "PDF"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x89PNG", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"RIFF", "RIFF/WAV"),
    (b"7z\xbc\xaf", "7z"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ", "xz"),
    (b"ustar", "tar"),
    (b"GIF8", "GIF"),
    (b"ID3", "MP3"),
    (b"\x1f\x8b", "gzip"),
)


def _human_size(n) -> str:
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "?"
    if n < 1024:
        return f"{n} B"
    if n < 1024 ** 2:
        return f"{n / 1024:.1f} KiB"
    if n < 1024 ** 3:
        return f"{n / 1024 ** 2:.1f} MiB"
    return f"{n / 1024 ** 3:.2f} GiB"


def _payload_label(artifact: dict, export_dir: Optional[str]) -> str:
    """Best-effort friendly type label for a verified payload (sniffs the
    exported file's magic; falls back to the artifact's description/kind)."""
    if export_dir:
        rel = artifact.get("path") or ""
        try:
            with open(os.path.join(export_dir, rel), "rb") as fh:
                head = fh.read(8)
            for magic, label in _PAYLOAD_MAGIC:
                if head.startswith(magic):
                    return label
        except OSError:
            pass
    kind = artifact.get("kind") or ""
    if kind:
        return kind
    return "data"


def _verified_split(report: dict):
    """Return (total_artifacts, verified_artifacts) from the flattened
    top-level lists.  _finalize already merges child findings/artifacts into
    the parent report, so the top-level findings/artifacts are the whole tree
    (no double-counting).  An artifact counts as *verified* when its kind is a
    verified container or its sha256 matches a finding's payload_sha256."""
    arts = report.get("artifacts") or []
    shas = set()
    for f in report.get("findings") or []:
        ev = f.get("evidence") if isinstance(f, dict) else None
        if isinstance(ev, dict) and ev.get("payload_sha256"):
            shas.add(ev["payload_sha256"])
    verified = [a for a in arts
                if isinstance(a, dict) and (
                    a.get("kind") in {"stego-payload"}
                    or (a.get("sha256") and a["sha256"] in shas))]
    return len(arts), verified


def render_summary(report: dict, *, report_location: Optional[str] = None) -> str:
    """Concise, human-first end-of-run summary.  `report_location` is an
    optional human path to the full report (report.json/report.txt)."""
    if report.get("mode") == "batch":
        return render_batch_summary(report, report_location=report_location)

    W = 78
    lines = ["=" * W, "STEGOSAURUS REX — scan summary", "=" * W]
    inp = report.get("input", {})
    verdict = report.get("verdict", "?")
    explain = _VERDICT_EXPLAIN.get(verdict, report.get("verdict_summary", ""))
    lines.append(f"File:        {inp.get('path', '?')}  ({_human_size(inp.get('size'))})")
    sha = (inp.get("hashes") or {}).get("sha256")
    if sha:
        lines.append(f"SHA-256:     {sha}")
    lines.append(f"File status: {verdict} — {explain}")
    elapsed = report.get("elapsed_seconds")
    if elapsed is not None:
        lines.append(f"Scan time:   {elapsed:.1f} s        exit code: {report.get('exit_code')}")
    lines.append("")

    total, verified = _verified_split(report)
    export_dir = report.get("export_dir")
    exported = report.get("exported_artifacts") or []
    exported_by_sha = {a.get("sha256"): a for a in exported if a.get("sha256")}

    if total == 0:
        lines.append("Extracted items:    none — nothing was carved or extracted.")
    else:
        lines.append(f"Extracted items:    {total} total — {len(verified)} verified, "
                     f"{total - len(verified)} unverified (noise)")

    if verified:
        lines.append("")
        lines.append("Valid extracted items (sha256-verified — safe to use):")
        for i, a in enumerate(verified, 1):
            sha_a = str(a.get("sha256") or "")[:16]
            label = _payload_label(a, export_dir)
            lines.append(f"  {i}. {_human_size(a.get('size'))} — {label} — sha256 {sha_a}…")
            desc = a.get("description")
            if desc:
                lines.append(f"     {desc}")
        lines.append("")
        if export_dir and exported:
            lines.append(f"Extracted items location:")
            lines.append(f"  {os.path.join(export_dir, 'artifacts')}  ({len(exported)} file(s) retained)")
        else:
            lines.append("Extracted items location:")
            lines.append("  (bytes discarded — re-run with --keep-workdir, --export-dir DIR,")
            lines.append("   or --output-dir DIR to retain the verified files)")
    lines.append("")

    lines.append("Full report location:")
    if report_location:
        lines.append(f"  {report_location}")
    else:
        lines.append("  (not saved — re-run with --output-dir DIR or --json PATH)")
    wd = report.get("workdir")
    if wd:
        lines.append(f"  full workdir retained at: {wd}")
    lines.append("=" * W)
    return "\n".join(lines)


def render_batch_summary(batch: dict, *, report_location: Optional[str] = None) -> str:
    W = 78
    lines = ["=" * W, "STEGOSAURUS REX — batch scan summary", "=" * W]
    agg = batch.get("aggregate", {})
    lines.append(f"Files scanned: {agg.get('files', len(batch.get('files') or []))}")
    lines.append(f"Aggregate status: {batch.get('verdict', '?')} — "
                 f"{_VERDICT_EXPLAIN.get(batch.get('verdict', ''), '')}")
    sev = agg.get("severities") or {}
    lines.append("Findings: " + ", ".join(f"{k}={sev.get(k, 0)}" for k in ("HIGH", "MEDIUM", "LOW", "INFO")))
    lines.append("")
    lines.append("Per-file status:")
    total_verified = 0
    export_dirs = []
    for f in batch.get("files", []):
        p = f.get("input", {}).get("path", "?")
        v = f.get("verdict", "?")
        _, ver = _verified_split(f)
        total_verified += len(ver)
        if f.get("export_dir"):
            export_dirs.append(f["export_dir"])
        lines.append(f"  [{v}] {p}  ({len(ver)} verified)")
    lines.append("")
    lines.append(f"Valid extracted items: {total_verified} across all files")
    if export_dirs:
        lines.append("Extracted items location:")
        for d in export_dirs:
            lines.append(f"  {os.path.join(d, 'artifacts')}")
    lines.append("")
    lines.append("Full report location:")
    lines.append(f"  {report_location}" if report_location else "  (not saved)")
    lines.append("=" * W)
    return "\n".join(lines)


def render_sarif(report: dict) -> dict:
    """Minimal SARIF 2.1.0 rendering (one run per input/batch)."""
    reports = report.get("files") if report.get("mode") == "batch" else [report]
    rules = {}
    results = []
    for rep in reports:
        path = rep.get("input", {}).get("path") or ""
        for f in rep.get("findings") or []:
            rid = f.get("rule_id", "UNKNOWN")
            if rid not in rules:
                rules[rid] = {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": f.get("title", rid)[:200]},
                    "properties": {"category": f.get("category", ""),
                                   "defaultSeverity": f.get("severity", "INFO")},
                }
            level = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}.get(
                f.get("severity"), "note")
            ev = f.get("evidence") or {}
            results.append({
                "ruleId": rid,
                "level": level,
                "message": {"text": f.get("title", "")},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": path},
                        "properties": {"byteOffsets": ev.get("offsets") or []},
                    }
                }],
                "properties": {
                    "confidence": f.get("confidence"),
                    "severity": f.get("severity"),
                    "category": f.get("category"),
                    "registryMatch": f.get("registry_match"),
                },
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/Rybatter50-cloud/stegosaurus-rex",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }


def dumps_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False)
