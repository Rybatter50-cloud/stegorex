"""Analysis pipeline: intake -> identify -> triage -> dispatch -> recurse ->
adjudicate -> report (reviewed-plan §3.1)."""
from __future__ import annotations

import hashlib
import json
import mmap
import os
import re
import shutil
import stat
import tempfile
import time
from typing import Optional

from . import TOOL_VERSION, SCHEMA_VERSION, RULESET_VERSION, checks as C
from . import fetch
from . import identify as I
from . import utils
from . import triage as T
from .context import AnalysisContext, AnalysisOptions
from .model import (SCHEMA_VERSION, SEV_RANK, compute_exit_code, compute_verdict,
                    normalize_for_golden, VERDICT_SUMMARY)
from .registry import Registry, load_registry

_IMAGE_IDS = {"png", "jpeg", "gif", "bmp", "tiff", "webp", "heic", "avif", "psd", "ico"}
_AUDIO_IDS = {"wav", "flac", "mp3", "ogg", "aiff", "au", "midi"}
_TEXTDOC_IDS = {"text", "html", "xml", "svg", "json", "pdf", "eml", "mbox", "ooxml", "epub",
                "ole", "rtf", "ttf", "otf", "woff", "woff2"}
_ARCHIVE_IDS = {"zip", "tar", "7z", "rar", "gzip", "bzip2", "xz", "zstd", "cab", "lz4"}
_CONTAINER_IDS = {"mp4", "mov", "heic", "avif"}
_AI_IDS = {"safetensors", "gguf", "onnx", "npcap", "npy"}
_REG_IDS = {"regf", "ntfs"}

# Above this size the intake working copy is a hardlink, not a byte copy
# (plan §2 0.2): multi-GB model carriers must not be duplicated on disk.
_LARGE_FILE_LINK_THRESHOLD = 1 << 30  # 1 GiB

# Artifact kinds that are cryptographically verified by construction (the
# producer only writes them after a sha256 check passes).  Used to decide
# which extracted bytes are "high value" enough to retain for the user.
_VERIFIED_ARTIFACT_KINDS = {"stego-payload"}


def _verified_payload_shas(report: dict) -> set:
    """Every payload_sha256 claimed by a finding anywhere in the report tree.

    A finding that carries a payload_sha256 has cryptographically verified the
    bytes it points at (~2^-256 false-positive rate), so any artifact whose
    sha256 matches is a true extraction and worth keeping.
    """
    out = set()

    def walk(rep):
        for f in rep.get("findings") or []:
            ev = f.get("evidence") if isinstance(f, dict) else None
            if isinstance(ev, dict) and ev.get("payload_sha256"):
                out.add(ev["payload_sha256"])
        for ch in rep.get("children") or []:
            walk(ch)

    walk(report)
    return out


def _is_verified_artifact(a: dict, verified_shas: set) -> bool:
    if not isinstance(a, dict):
        return False
    if a.get("kind") in _VERIFIED_ARTIFACT_KINDS:
        return True
    sha = a.get("sha256")
    return bool(sha) and sha in verified_shas


class Analyzer:
    def __init__(self, options: Optional[AnalysisOptions] = None,
                 registry: Optional[Registry] = None):
        self.options = options or AnalysisOptions()
        self.registry = registry or load_registry(
            extra_paths=self.options.registry_extra,
            bundled_path=self.options.registry_path,
            update_url=self.options.registry_update,
            pubkey_path=self.options.registry_pubkey,
        )
        self.keep_workdir = bool(self.options.keep_workdir or self.options.workdir)
        if self.options.workdir:
            self.work_root = utils.ensure_private_dir(os.path.abspath(self.options.workdir))
            self._owns_work_root = False
        else:
            self.work_root = tempfile.mkdtemp(prefix="stegosaurus-rex-")
            self._owns_work_root = True
        self._counter = 0
        self.seen_hashes = {}
        self.carved_bytes = 0
        self.baseline_cache = {}
        self.workfile_path = None
        self._pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        # Coarse live-scan stage, published for the CLI's progress line.  The
        # scan runs synchronously on this thread; a CLI watchdog thread reads
        # `stage` to show what the scan is currently doing.  Attribute reads
        # are atomic under the GIL, so no lock is needed for display.
        self.stage = "starting"

    def _set_stage(self, stage: str) -> None:
        self.stage = stage

    # -- tools ------------------------------------------------------------
    def find_extra_tool(self, name: str) -> Optional[str]:
        p = shutil.which(name)
        if p:
            return p
        for candidate in (
            os.path.join(self._pkg_root, "tools", "mp4ff", name),
            os.path.join(self._pkg_root, "tools", name),
            os.path.join(os.getcwd(), "tools", "mp4ff", name),
            os.path.join(os.getcwd(), "tools", name),
        ):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        return None

    # -- workdirs ---------------------------------------------------------
    def _new_workdir(self, prefix: str = "case") -> str:
        self._counter += 1
        d = os.path.join(self.work_root, f"{prefix}_{self._counter}")
        return utils.ensure_private_dir(d)

    def cleanup(self):
        if self.keep_workdir:
            return
        try:
            if os.path.isdir(self.work_root):
                shutil.rmtree(self.work_root, ignore_errors=True)
        except Exception:
            pass

    # -- verified-artifact export ----------------------------------------
    def _maybe_export(self, report: dict, workdir: Optional[str]) -> None:
        """Copy the sha256-verified artifacts out of a (about-to-be-deleted)
        workdir into ``options.export_dir/artifacts/`` so the user can collect
        them.  Best-effort: never fails the scan.  On success, records
        ``report["export_dir"]`` and ``report["exported_artifacts"]`` (the
        retained records, with paths rewritten to be export-dir-relative).

        Only cryptographically-verified artifacts are exported (kind
        ``stego-payload`` or a sha256 matching a finding's payload_sha256);
        the unverified carve candidates stay in the workdir and are dropped.
        This keeps the default export tiny (plan §7 size discipline).
        """
        export_dir = self.options.export_dir
        if not export_dir or not workdir:
            return
        try:
            export_dir = os.path.abspath(export_dir)
            verified = _verified_payload_shas(report)
            arts_dir = os.path.join(export_dir, "artifacts")
            exported = []
            for a in report.get("artifacts") or []:
                if not _is_verified_artifact(a, verified):
                    continue
                rel = a.get("path") or ""
                src = os.path.join(workdir, rel)
                if not os.path.isfile(src):
                    continue  # child artifact already exported at its own level
                utils.ensure_private_dir(arts_dir)
                base = os.path.basename(rel) or f"artifact_{len(exported)}"
                stem, ext = os.path.splitext(base)
                dest = os.path.join(arts_dir, base)
                n = 2
                while os.path.exists(dest):
                    dest = os.path.join(arts_dir, f"{stem}_{n}{ext}")
                    n += 1
                shutil.copyfile(src, dest)
                try:
                    os.chmod(dest, 0o600)
                except OSError:
                    pass
                rec = dict(a)
                rec["path"] = os.path.relpath(dest, export_dir).replace(os.sep, "/")
                rec["exported"] = True
                exported.append(rec)
            if exported:
                report["export_dir"] = export_dir
                report["exported_artifacts"] = exported
        except Exception:  # noqa: BLE001 - export is best-effort
            pass

    # -- public entry points ---------------------------------------------
    def analyze_path(self, path: str) -> dict:
        t0 = time.monotonic()
        generated_at = utils.now_iso()
        target = path
        url_meta = None
        if fetch.is_url(path):
            try:
                path, url_meta = fetch.resolve(path, self.options.timeout)
            except Exception as exc:  # noqa: BLE001 - download failure => operational error
                return self._error_report(target,
                                          f"download failed ({type(exc).__name__}: {exc})",
                                          t0, generated_at)
        path = os.path.abspath(path)
        display_path = target if url_meta else path
        errors = []
        report = None
        workdir = None
        data = None
        try:
            try:
                st = os.stat(path)
            except OSError as exc:
                return self._error_report(path, f"cannot stat input: {exc}", t0, generated_at)
            if not stat.S_ISREG(st.st_mode):
                return self._error_report(path, "input is not a regular file", t0, generated_at)
            # Intake: hash the original before doing anything else (streaming).
            self._set_stage("hashing")
            try:
                before = utils.hash_file_stream(path)
            except OSError as exc:
                return self._error_report(path, f"cannot read input: {exc}", t0, generated_at)
            workdir = self._new_workdir()
            workfile = os.path.join(workdir, "target.bin")
            # Large models (plan §2 0.2): above the threshold, avoid
            # duplicating multi-GB files on disk — hardlink instead of copy.
            # The workfile is read-only for the whole scan (no check writes
            # in place; repairs go to artifacts), so the link is safe.
            # Falls back to a full copy across filesystems or when linking
            # is not permitted.  chmod is only applied to real copies: chmod
            # on a hardlink would touch the original's inode permissions.
            workfile_mode = "copy"
            try:
                if st.st_size > _LARGE_FILE_LINK_THRESHOLD:
                    try:
                        os.link(path, workfile)
                        workfile_mode = "hardlink"
                    except OSError:
                        shutil.copyfile(path, workfile)
                else:
                    shutil.copyfile(path, workfile)
                if workfile_mode == "copy":
                    os.chmod(workfile, 0o444)
            except Exception as exc:  # noqa: BLE001
                return self._error_report(path, f"workdir copy failed: {exc}", t0, generated_at)
            self.workfile_path = workfile
            size = os.path.getsize(workfile)
            # Load an analysis view (bounded by --max-bytes; mmap for larger files).
            if size <= self.options.max_bytes:
                if size <= (32 << 20):
                    with open(workfile, "rb") as fh:
                        data = fh.read()
                else:
                    fd = os.open(workfile, os.O_RDONLY)
                    data = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
                    os.close(fd)
            else:
                with open(workfile, "rb") as fh:
                    data = fh.read(self.options.max_bytes)
            ctx = AnalysisContext(self, display_path, data, size, before, self.options,
                                  workdir, depth=0, chain=[], origin="input",
                                  declared_name=fetch.display_name(target))
            self._run(ctx)
            report = self._finalize(ctx, operational_error=False, generated_at=generated_at)
            report["input"]["path"] = display_path
            report["input"]["workfile_mode"] = workfile_mode
            if url_meta:
                report["input"]["source_url"] = url_meta["source_url"]
                if url_meta.get("http_status") is not None:
                    report["input"]["http_status"] = url_meta["http_status"]
                report["input"]["downloaded_bytes"] = url_meta["bytes"]
            # Forensic hygiene: hash the original again; never mutated by us.
            after = utils.hash_file_stream(path)
            if after["sha256"] != before["sha256"]:
                report["errors"].append({
                    "check_id": "INTAKE", "error": "target file changed during analysis (hash before/after mismatch)"})
                report["input"]["hashes_after"] = after
                report = self._recompute_after_error(report)
            elif self.keep_workdir:
                report["workdir"] = workdir
            if not self.keep_workdir:
                report["artifacts"] = [
                    a for a in report.get("artifacts", [])
                ]
            # Retain the sha256-verified extractions before the workdir dies.
            self._maybe_export(report, workdir)
            # Fold nested exports into one flat list so consumers (the CLI
            # summary) see every retained item in one place.
            for ch in report.get("children") or []:
                for r in ch.get("exported_artifacts") or []:
                    existing = {x.get("path") for x in report.get("exported_artifacts", [])}
                    if r.get("path") not in existing:
                        report.setdefault("exported_artifacts", []).append(r)
                if not report.get("export_dir") and ch.get("export_dir"):
                    report["export_dir"] = ch["export_dir"]
        except Exception as exc:  # noqa: BLE001 - internal crash => operational error (exit 4)
            report = self._error_report(path, f"internal error: {type(exc).__name__}: {exc}",
                                        t0, generated_at)
            if workdir:
                try:
                    report["workdir"] = workdir if self.keep_workdir else ""
                except Exception:
                    pass
        finally:
            try:
                if data is not None and hasattr(data, "close"):
                    data.close()
            except Exception:
                pass
            self.workfile_path = None
            if workdir and not self.keep_workdir:
                shutil.rmtree(workdir, ignore_errors=True)
            if url_meta and url_meta.get("temp"):
                try:
                    os.unlink(path)
                except OSError:
                    pass
        report["elapsed_seconds"] = round(time.monotonic() - t0, 3)
        if not self.keep_workdir:
            report.pop("workdir", None)
        return report

    def analyze_blob(self, data: bytes, label: str, depth: int, chain: list, origin: str,
                     source_offset: Optional[int] = None,
                     declared_name: Optional[str] = None) -> Optional[dict]:
        """Re-enter the pipeline at [1] for an embedded/carved artifact."""
        h = hashlib.sha256(data).hexdigest()
        if h in self.seen_hashes and self.seen_hashes[h] <= depth:
            return None
        self.seen_hashes[h] = depth
        if self.carved_bytes + len(data) > self.options.max_carved_bytes:
            return None
        self.carved_bytes += len(data)
        t0 = time.monotonic()
        generated_at = utils.now_iso()
        workdir = self._new_workdir("carved")
        prev_workfile = self.workfile_path
        prev_stage = self.stage
        self._set_stage(f"carve:{label}")
        try:
            # Persist the carved bytes in the private workdir (0700).
            wf = os.path.join(workdir, "target.bin")
            utils.write_private(wf, data)
            self.workfile_path = wf
            hashes = utils.hash_bytes(data)
            ctx = AnalysisContext(self, f"carved:{label}", data, len(data), hashes,
                                  self.options, workdir, depth=depth, chain=chain,
                                  origin=origin, declared_name=declared_name or label)
            self._run(ctx)
            report = self._finalize(ctx, operational_error=False, generated_at=generated_at)
            report["origin"] = {"source": origin, "chain": list(chain), "offset": source_offset,
                                "depth": depth, "label": label}
            if self.keep_workdir:
                report["workdir"] = workdir
            report["elapsed_seconds"] = round(time.monotonic() - t0, 3)
            # Retain nested sha256-verified extractions before this workdir dies.
            self._maybe_export(report, workdir)
            return report
        except Exception as exc:  # noqa: BLE001
            return {
                "schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION,
                "ruleset_version": RULESET_VERSION,
                "registry_version": self.registry.version,
                "registry_sha256": self.registry.sha256,
                "generated_at": generated_at,
                "input": {"path": f"carved:{label}", "size": len(data),
                          "hashes": utils.hash_bytes(data)},
                "options": self.options.public_dict(),
                "identifications": [], "findings": [], "coverage": [], "artifacts": [],
                "children": [], "verdict": "ERROR-INCOMPLETE", "verdict_summary": "unclear",
                "exit_code": 4,
                "errors": [{"check_id": "RECURSE",
                            "error": f"carved artifact analysis failed: {type(exc).__name__}: {exc}"}],
                "origin": {"source": origin, "chain": list(chain), "offset": source_offset,
                           "depth": depth, "label": label},
                "elapsed_seconds": round(time.monotonic() - t0, 3),
            }
        finally:
            self.workfile_path = prev_workfile
            self.stage = prev_stage
            if not self.keep_workdir:
                shutil.rmtree(workdir, ignore_errors=True)

    # -- internals --------------------------------------------------------
    def _error_report(self, path: str, message: str, t0: float, generated_at: str) -> dict:
        hashes = {}
        try:
            if os.path.isfile(path):
                hashes = utils.hash_file_stream(path)
        except Exception:
            pass
        return {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "ruleset_version": RULESET_VERSION,
            "registry_version": self.registry.version,
            "registry_sha256": self.registry.sha256,
            "generated_at": generated_at,
            "input": {"path": path, "size": os.path.getsize(path) if os.path.isfile(path) else 0,
                      "hashes": hashes},
            "options": self.options.public_dict(),
            "identifications": [], "findings": [], "coverage": [], "artifacts": [],
            "children": [], "verdict": "ERROR-INCOMPLETE", "verdict_summary": "unclear",
            "exit_code": 4,
            "errors": [{"check_id": "INTAKE", "error": message}],
            "elapsed_seconds": round(time.monotonic() - t0, 3),
        }

    def _recompute_after_error(self, report: dict) -> dict:
        findings = report.get("findings", [])
        verdict = compute_verdict(findings, [], [], self.options.strict_coverage,
                                  operational_error=True)
        report["verdict"] = verdict
        report["verdict_summary"] = VERDICT_SUMMARY[verdict]
        report["exit_code"] = 4
        return report

    def _run(self, ctx: AnalysisContext):
        """Identify -> triage -> dispatch (multiple modules for polyglots)."""
        opts = self.options
        # Identification (bounded view; magic never needs the whole file)
        self._set_stage("identify")
        sample = ctx.data[: min(ctx.size, 32 << 20)]
        idents = I.identify(sample, filename=ctx.declared_name)
        ctx.identifications = [i.as_dict() for i in idents]
        ident_ids = {i.format_id for i in idents}
        ctx.ident_ids = ident_ids

        def run_module(name: str, fn, *args, **kwargs):
            if not opts.module_enabled(name):
                _mark_module_disabled(ctx, name)
                return
            self._set_stage(f"module:{name}")
            try:
                fn(ctx, *args, **kwargs)
            except Exception as exc:  # noqa: BLE001
                reason = f"module {name} failed: {type(exc).__name__}: {str(exc)[:200]}"
                ctx.errors.append({"check_id": f"MODULE:{name}", "error": reason})
                ctx.optional_gaps.append({"check_id": f"MODULE:{name}", "carrier": name,
                                          "reason": reason})

        # [2] TRIAGE (file-agnostic checks)
        self._set_stage("triage")
        if opts.module_enabled("triage"):
            try:
                T.analyze(ctx, idents)
            except Exception as exc:  # noqa: BLE001
                reason = f"triage failed: {type(exc).__name__}: {str(exc)[:200]}"
                ctx.errors.append({"check_id": "TRIAGE", "error": reason})
                ctx.optional_gaps.append({"check_id": "TRIAGE", "carrier": "any", "reason": reason})
        else:
            _mark_module_disabled(ctx, "triage")

        # [3]+[4] DISPATCH: format modules (run all that apply — polyglot aware)
        # --- raw bitstreams ---
        self._set_stage("module:h264")
        if "h264-annexb" in ident_ids:
            if opts.module_enabled("h264"):
                try:
                    from .formats import h264 as H
                    H.analyze_annexb(ctx, ctx.data[: min(ctx.size, opts.max_bytes)], "h264", {})
                    _ensure_video_ai(ctx, "container-less H.264 Annex-B stream; no decoded frames")
                except Exception as exc:  # noqa: BLE001
                    _module_error(ctx, "h264", exc)
            else:
                _mark_module_disabled(ctx, "h264")
        if "hevc-annexb" in ident_ids:
            if opts.module_enabled("h264"):
                try:
                    from .formats import h264 as H
                    H.analyze_annexb(ctx, ctx.data[: min(ctx.size, opts.max_bytes)], "hevc", {})
                    _ensure_video_ai(ctx, "container-less HEVC Annex-B stream; no decoded frames")
                except Exception as exc:  # noqa: BLE001
                    _module_error(ctx, "h264", exc)
            else:
                _mark_module_disabled(ctx, "h264")
        for avcc_id, mode in (("h264-avcc", "h264"), ("hevc-avcc", "hevc")):
            if avcc_id in ident_ids:
                if opts.module_enabled("h264"):
                    try:
                        from .formats import h264 as H
                        H.analyze_avcc(ctx, [{"offset": 0, "data": bytes(ctx.data[: min(ctx.size, opts.max_bytes)]),
                                              "index": 0}], mode=mode, length_size=4,
                                       container_info={})
                        _ensure_video_ai(ctx, "container-less AVCC stream; no decoded frames")
                    except Exception as exc:  # noqa: BLE001
                        _module_error(ctx, "h264", exc)
                else:
                    _mark_module_disabled(ctx, "h264")

        # --- containers ---
        if ident_ids & _CONTAINER_IDS:
            run_module("mp4", _call_format, "mp4")

        # --- images ---
        if ident_ids & _IMAGE_IDS:
            run_module("images", _call_format, "images")

        # --- audio ---
        if ident_ids & _AUDIO_IDS:
            run_module("audio", _call_format, "audio")

        # --- text / documents ---
        if ident_ids & _TEXTDOC_IDS:
            run_module("textdoc", _call_format, "textdoc")

        # --- archives ---
        if ident_ids & _ARCHIVE_IDS:
            run_module("archives", _call_format, "archives")

        # --- network captures ---
        if ident_ids & {"pcap", "pcap-le", "pcap-be", "pcap-ns", "pcap-ns-be", "pcapng"}:
            run_module("pcap", _call_format, "pcap")

        # --- executables ---
        if ident_ids & {"elf", "pe", "macho"}:
            run_module("binaries", _call_format, "binaries")

        # --- AI model artifacts / latent channels ---
        if ident_ids & _AI_IDS:
            run_module("aiartifacts", _call_format, "aiartifacts")

        # --- legacy pickle (.pt/.bin/.pth) — static disassembly only ---
        if "pickle" in ident_ids:
            run_module("picklestatic", _call_format, "picklestatic")

        # --- Windows registry artifacts ---
        if ident_ids & _REG_IDS:
            run_module("reghive", _call_format, "reghive")

        # --- opaque files still get explicit coverage ---
        if ident_ids <= {"unknown", "empty"}:
            ctx.add_coverage("UNKNOWN-TRIAGE", "unknown", "ran",
                             details={"note": "opaque content: triage-only coverage"})

        # AI coverage fallback for applicable carriers that somehow were not recorded
        if ident_ids & _IMAGE_IDS and "image" not in ctx._ai_recorded:
            ctx.record_ai_coverage("image", "unavailable",
                                   reason="image module did not record an AI probe result")
        if ident_ids & _AUDIO_IDS and "audio" not in ctx._ai_recorded:
            ctx.record_ai_coverage("audio", "unavailable",
                                   reason="audio module did not record an AI probe result")
        if ident_ids & _AI_IDS and ident_ids & {"safetensors", "gguf", "npcap"} and "tensor" not in ctx._ai_recorded:
            ctx.record_ai_coverage("tensor", "unavailable",
                                   reason="tensor module did not record an AI probe result")
        if ident_ids & {"mp4", "mov"} and "video" not in ctx._ai_recorded:
            # container had no video frames analysed (e.g. no ffmpeg) — record explicit state
            ctx.record_ai_coverage("video", "attempted", partial=True,
                                   reason="container video: no per-frame residual battery ran (no video track or ffmpeg unavailable)")
        # Explicit n/a record when no AI encoder class applies to this carrier.
        if not ctx._ai_recorded:
            ctx.record_ai_na("other", reason="no known AI encoder class in scope for this carrier")

    def _finalize(self, ctx: AnalysisContext, operational_error: bool, generated_at: str) -> dict:
        registry = self.registry
        self._set_stage("adjudicate")
        # [6] ADJUDICATE: registry demotions/escalations in place, dedupe
        for f in ctx.findings:
            try:
                registry.apply_to_finding(f)
            except Exception:
                continue
        own = []
        seen = set()
        for f in sorted(ctx.findings, key=lambda x: (-SEV_RANK.get(x.severity, 0),
                                                    x.rule_id, x.title)):
            d = f.as_dict()
            key = (d["rule_id"], d["title"], json.dumps(d.get("evidence", {}), sort_keys=True, default=str))
            if key in seen:
                continue
            seen.add(key)
            own.append(d)

        children = list(ctx.children)
        # Carve adjudication vs. tensor table (plan §7): down-rank carve
        # findings that land inside tensor-data regions of a structurally
        # valid model file; evidence retained, never suppressed.
        _adjudicate_carve_children(ctx, children)
        all_findings = list(own)
        coverage_all = [c.as_dict() for c in ctx.coverage]
        artifacts_all = [a.as_dict() for a in ctx.artifacts]
        mandatory_gaps = list(ctx.mandatory_gaps)
        optional_gaps = list(ctx.optional_gaps)
        _own_m, _own_o = _gaps_from_coverage(coverage_all)
        mandatory_gaps.extend(_own_m)
        optional_gaps.extend(_own_o)
        for child in children:
            label = child.get("input", {}).get("path", "carved")
            for cf in child.get("findings", []):
                cf2 = dict(cf)
                cf2["source_chain"] = list((child.get("origin") or {}).get("chain", []))
                all_findings.append(cf2)
            for cc in child.get("coverage", []):
                cc2 = dict(cc)
                cc2["scope"] = label
                coverage_all.append(cc2)
            for ca in child.get("artifacts", []):
                ca2 = dict(ca)
                ca2["scope"] = label
                artifacts_all.append(ca2)
            cm, co = _gaps_from_coverage(child.get("coverage", []), label)
            if child.get("carve_adjudication"):
                # Adjudicated carve FP child: its coverage gaps no longer gate
                # the verdict (plan §7 — retires the §0.1 verdict noise).
                for g in cm:
                    g["adjudicated_carve_fp"] = True
                    g["note"] = child["carve_adjudication"]["note"]
                optional_gaps.extend(cm)
            else:
                mandatory_gaps.extend(cm)
            optional_gaps.extend(co)

        verdict = compute_verdict(all_findings, mandatory_gaps, optional_gaps,
                                  self.options.strict_coverage, operational_error=operational_error)
        if getattr(ctx, "_dropped_findings", 0):
            reason = (f"max_findings cap ({ctx.options.max_findings}) reached; "
                      f"{ctx._dropped_findings} finding(s) dropped")
            optional_gaps.append({"check_id": "FINDINGS-CAP", "carrier": "any", "reason": reason})
            if not any(c.get("check_id") == "FINDINGS-CAP" for c in coverage_all):
                coverage_all.append({"check_id": "FINDINGS-CAP", "carrier": "any",
                                     "status": "ran", "partial": True, "reason": reason,
                                     "details": None, "mandatory": False})
            verdict = compute_verdict(all_findings, mandatory_gaps, optional_gaps,
                                      self.options.strict_coverage, operational_error=operational_error)
        exit_code = compute_exit_code(verdict, all_findings, operational_error=operational_error)
        report = {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "ruleset_version": RULESET_VERSION,
            "registry_version": registry.version,
            "registry_sha256": registry.sha256,
            "generated_at": generated_at,
            "input": {"path": ctx.path, "size": ctx.size, "hashes": ctx.hashes},
            "options": self.options.public_dict(),
            "identifications": ctx.identifications,
            "findings": all_findings,
            "coverage": coverage_all,
            "artifacts": artifacts_all,
            "children": children,
            "verdict": verdict,
            "verdict_summary": VERDICT_SUMMARY[verdict],
            "exit_code": exit_code,
            "errors": list(ctx.errors),
            "elapsed_seconds": round(time.monotonic() - ctx.start_time, 3),
        }
        if registry.notes:
            report["registry_notes"] = list(registry.notes)
        if registry.user_entry_ids:
            report["registry_user_entries"] = sorted(registry.user_entry_ids)
        return report


def _call_format(ctx, module_name: str):
    from importlib import import_module
    mod = import_module(f".formats.{module_name}", package=__package__)
    mod.analyze(ctx, ctx.identifications)


def _module_error(ctx, name: str, exc: Exception):
    reason = f"module {name} failed: {type(exc).__name__}: {str(exc)[:200]}"
    ctx.errors.append({"check_id": f"MODULE:{name}", "error": reason})
    ctx.optional_gaps.append({"check_id": f"MODULE:{name}", "carrier": name, "reason": reason})


def _mark_module_disabled(ctx, module_name: str):
    for cid, spec in C.all_checks().items():
        if spec.module == module_name:
            ctx.add_coverage(cid, spec.carrier, "skipped", reason="module disabled by user",
                             mandatory=False)


def _ensure_video_ai(ctx, reason: str):
    if "video" not in ctx._ai_recorded:
        ctx.record_ai_coverage("video", "attempted", partial=True, reason=reason)


_CARVE_EDGE = re.compile(r"^carve:([A-Za-z0-9_.-]+)@(\d+)$")


def _adjudicate_carve_children(ctx: AnalysisContext, children: list):
    """Carve adjudication vs. the tensor table (plan §7, annex A.10).

    When the parent file is a structurally valid model carrier (GGUF /
    safetensors with a complete tensor table), carve children whose carve
    offset falls inside a tensor-data region are almost certainly signature
    collisions in weight data — the measured FP class from §0.1 (14
    MEDIUM/LOW carve findings in one 9.5 GB quantized GGUF).  Their findings
    are down-ranked (evidence retained, never suppressed) and their coverage
    gaps stop gating the verdict.  Bitplane / provenance findings live in the
    parent context and are unaffected, so a camouflaged payload cannot hide
    behind "probably FP".
    """
    info = getattr(ctx, "_tensor_regions", None)
    if not info or not info.get("valid"):
        return
    regions = info.get("regions") or []
    for child in children:
        chain = (child.get("origin") or {}).get("chain") or []
        edge = next((e for e in reversed(chain)
                     if isinstance(e, str) and e.startswith("carve:")), None)
        if edge is None:
            continue
        m = _CARVE_EDGE.match(edge)
        if not m:
            continue
        off = int(m.group(2))
        hit = next(((s, e, name) for s, e, name in regions if s <= off < e), None)
        if hit is None:
            continue
        adj = {"edge": edge, "format": m.group(1), "tensor": hit[2],
               "tensor_region": [hit[0], hit[1]],
               "note": ("carve signature inside a tensor-data region of a "
                        "structurally valid model file; down-ranked to a "
                        "probable signature collision (plan §7 / annex A.10); "
                        "evidence retained, never suppressed")}
        demoted = 0
        for f in child.get("findings", []):
            ev = f.get("evidence") or {}
            verified = ("payload_sha256" in ev
                        or "sha256-verified" in (f.get("title") or ""))
            if verified:
                continue  # cryptographic evidence survives adjudication
            sev = f.get("severity", "INFO")
            new = {"HIGH": "MEDIUM", "MEDIUM": "INFO", "LOW": "INFO"}.get(sev, sev)
            f["evidence"] = dict(ev, carve_adjudication=adj)
            if new != sev:
                f["severity"] = new
                f["carve_adjudicated"] = True
                demoted += 1
        adj["findings_demoted"] = demoted
        child["carve_adjudication"] = adj
        # Recompute the child's own verdict with its gaps no longer gating.
        cm, co = _gaps_from_coverage(child.get("coverage", []), "")
        optional = list(co) + cm  # adjudicated child: gaps are non-blocking
        child["verdict"] = compute_verdict(child.get("findings", []), [], optional,
                                           False)
        child["verdict_summary"] = VERDICT_SUMMARY.get(child["verdict"], "")


def _gaps_from_coverage(coverage: list, scope: str = "") -> tuple:
    mandatory, optional = [], []
    for c in coverage or []:
        status = c.get("status")
        if status not in ("skipped", "unavailable"):
            continue
        entry = {"check_id": c.get("check_id"), "carrier": c.get("carrier"),
                 "reason": c.get("reason", status)}
        if scope:
            entry["scope"] = scope
        if c.get("mandatory"):
            mandatory.append(entry)
        else:
            optional.append(entry)
    return mandatory, optional


def aggregate_reports(reports: list) -> dict:
    """Aggregate per-file reports for batch mode (reviewed-plan §3.2)."""
    verdicts = {}
    severities = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    top = []
    for r in reports:
        v = r.get("verdict", "ERROR-INCOMPLETE")
        verdicts[v] = verdicts.get(v, 0) + 1
        for f in r.get("findings", []):
            s = f.get("severity", "INFO")
            severities[s] = severities.get(s, 0) + 1
            if s in ("HIGH", "MEDIUM"):
                top.append({"path": r.get("input", {}).get("path"), "verdict": v,
                            "severity": s, "rule_id": f.get("rule_id"),
                            "title": f.get("title", "")[:200]})
    top.sort(key=lambda t: (-{"HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(t["severity"], 0),
                            t["path"] or ""))
    exit_code = max([r.get("exit_code", 0) for r in reports] or [0])
    order = ["ERROR-INCOMPLETE", "SUSPECTED-STEGO", "ANOMALOUS", "BENIGN-MARKERS", "CLEAN"]
    agg_verdict = "CLEAN"
    for v in order:
        if verdicts.get(v):
            agg_verdict = v
            break
    return {
        "files": len(reports),
        "verdicts": verdicts,
        "severities": severities,
        "top_candidates": top[:50],
        "exit_code": exit_code,
        "verdict": agg_verdict,
    }
