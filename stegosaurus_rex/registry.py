"""Known-benign / known-attack fingerprint registry (reviewed-plan §6).

Entries are data, not code:

    {
      "id": "...", "family": "...",
      "match": {"all": [{"field": "...", "op": "equals|contains|startswith|regex|in|gte|lte", "value": ...}]},
      "action": "demote" | "escalate" | "cap-severity",
      "severity_effect": "INFO" | "LOW" | "MEDIUM" | "HIGH",
      "provenance": {"source": ..., "date": ..., "control": ..., "notes": ...},
      "confidence": "HIGH" | "MEDIUM" | "LOW",
      "added": "YYYY-MM-DD", "review_by": "YYYY-MM-DD"
    }

A finding carries candidate descriptors ({"field": ..., "value": ...}); an
entry matches when *every* predicate in `match.all` is satisfied by at least
one candidate.  Demotions cap severity, never erase the finding; escalations
raise it.  The registry is bidirectional and fully auditable.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from . import model as M
from .utils import canonical_json_bytes

REGISTRY_DIR = os.path.join(os.path.dirname(__file__), "registry_data")
BUNDLED_REGISTRY = os.path.join(REGISTRY_DIR, "registry.json")
PINNED_PUBKEY = os.path.join(REGISTRY_DIR, "registry_pubkey.pem")

ACTION_PRIORITY = {"escalate": 3, "cap-severity": 2, "demote": 1}


@dataclass
class RegistryEntry:
    id: str
    family: str
    match: dict
    action: str
    severity_effect: str
    provenance: dict = field(default_factory=dict)
    confidence: str = "MEDIUM"
    added: str = ""
    review_by: Optional[str] = None
    effect_note: str = ""
    source: str = "bundled"  # bundled | user | signed-update

    def as_dict(self) -> dict:
        d = {
            "id": self.id,
            "family": self.family,
            "match": self.match,
            "action": self.action,
            "severity_effect": self.severity_effect,
            "provenance": self.provenance,
            "confidence": self.confidence,
            "added": self.added,
        }
        if self.review_by:
            d["review_by"] = self.review_by
        if self.effect_note:
            d["effect_note"] = self.effect_note
        return d

    def public_match(self) -> dict:
        return {
            "entry_id": self.id,
            "family": self.family,
            "action": self.action,
            "severity_effect": self.severity_effect,
            "confidence": self.confidence,
            "source": self.source,
            "provenance": self.provenance,
        }


def _pred_match(candidate: dict, pred: dict) -> bool:
    field_name = pred.get("field")
    op = pred.get("op", "equals")
    want = pred.get("value")
    if field_name is None or field_name not in candidate:
        return False
    actual = candidate.get(field_name)
    if isinstance(actual, list):
        if op == "in":
            return any(a in want for a in actual)
        if op == "contains":
            return any(want in str(a) for a in actual)
        if op == "equals":
            return actual == want
    if op == "equals":
        return actual == want
    if op == "in":
        try:
            return actual in want
        except TypeError:
            return False
    if op == "contains":
        try:
            return str(want) in str(actual)
        except Exception:
            return False
    if op == "startswith":
        return isinstance(actual, str) and actual.startswith(str(want))
    if op == "endswith":
        return isinstance(actual, str) and actual.endswith(str(want))
    if op == "regex":
        try:
            return re.search(str(want), str(actual), re.IGNORECASE) is not None
        except re.error:
            return False
    if op == "gte":
        try:
            return float(actual) >= float(want)
        except (TypeError, ValueError):
            return False
    if op == "lte":
        try:
            return float(actual) <= float(want)
        except (TypeError, ValueError):
            return False
    if op == "not_equals":
        return actual != want
    return False


class Registry:
    def __init__(self, entries: list, version: str = "0", sha256: str = "",
                 notes: Optional[list] = None, user_entry_ids: Optional[set] = None,
                 registry_extra_sha256: str = ""):
        self.entries = entries
        self.version = version
        self.sha256 = sha256
        self.notes = notes or []
        self.user_entry_ids = user_entry_ids or set()
        self.registry_extra_sha256 = registry_extra_sha256
        self.by_id = {e.id: e for e in entries}

    # -- matching ---------------------------------------------------------
    def match_candidates(self, candidates: Iterable) -> list:
        cands = []
        for c in (candidates or []):
            if not isinstance(c, dict):
                continue
            # Modules hand in descriptor dicts {"field": name, "value": v};
            # the matcher works on flat {attribute: value} mappings.
            if "field" in c and "value" in c and set(c.keys()) <= {"field", "value"}:
                cands.append({str(c["field"]): c["value"]})
            else:
                cands.append(c)
        if not cands:
            return []
        out = []
        for entry in self.entries:
            preds = entry.match.get("all") if isinstance(entry.match, dict) else None
            if not preds:
                continue
            ok = True
            for pred in preds:
                if not any(_pred_match(c, pred) for c in cands):
                    ok = False
                    break
            if ok:
                out.append(entry)
        out.sort(key=lambda e: (-ACTION_PRIORITY.get(e.action, 0), e.id))
        return out

    def apply_to_finding(self, finding: M.Finding) -> bool:
        """Apply matching registry entries to a finding (in place).

        Returns True when at least one entry matched.  Demotions cap severity
        (they never delete the finding); escalations raise it.  The original
        severity is preserved in details when changed.
        """
        matches = self.match_candidates(getattr(finding, "_registry_candidates", []))
        if not matches:
            return False
        original = finding.severity
        sev = finding.severity
        applied = []
        # Apply caps/demotions first, then escalations so strong evidence wins.
        for action in ("demote", "cap-severity", "escalate"):
            for e in matches:
                if e.action != action:
                    continue
                effect = e.severity_effect if e.severity_effect in M.SEV_RANK else "INFO"
                if action == "escalate":
                    sev = M.max_sev(sev, effect)
                else:
                    sev = M.min_sev(sev, effect)
                applied.append(e)
        finding.severity = sev
        # Most specific entry (most predicates) is reported as the decisive match;
        # this lets a known-tail demotion outrank the generic unknown-tail cap.
        order = {id(e): i for i, e in enumerate(self.entries)}
        decisive = sorted(applied, key=lambda e: (-len((e.match or {}).get("all", [])),
                                                  -ACTION_PRIORITY.get(e.action, 0),
                                                  order.get(id(e), 1 << 30)))
        top = decisive[0]
        finding.registry_match = top.public_match()
        finding.registry_match["entries"] = [e.id for e in applied]
        finding.registry_match["matched_count"] = len(applied)
        if top.effect_note:
            finding.registry_match["note"] = top.effect_note
        if sev != original:
            finding.details = dict(finding.details)
            finding.details["original_severity"] = original
        if sev == "INFO" and top.action in ("demote", "cap-severity"):
            # benign platform marker: keep it visible as an INFO marker unless
            # the finding was already an informational structural note.
            if top.action == "demote" and finding.category == "structure":
                finding.category = "marker"
        return True

    def decoy_match(self, text: str) -> Optional[RegistryEntry]:
        """Return a false-positive demotion entry matching a text candidate."""
        if not text:
            return None
        for e in self.entries:
            if e.family != "false-positive-decoy":
                continue
            preds = e.match.get("all", [])
            if all(_pred_match({"decoded_text": text}, p) for p in preds):
                return e
        return None

    # -- serialisation ----------------------------------------------------
    def summary(self) -> dict:
        return {
            "registry_version": self.version,
            "registry_sha256": self.sha256,
            "entries": len(self.entries),
            "user_entries": len(self.user_entry_ids),
            "user_registry_sha256": self.registry_extra_sha256,
            "notes": list(self.notes),
        }


def _parse_entries(raw: dict, source: str) -> list:
    entries = []
    for e in raw.get("entries", []):
        if not isinstance(e, dict):
            continue
        try:
            entries.append(RegistryEntry(
                id=str(e["id"]),
                family=str(e.get("family", "unknown")),
                match=e.get("match") or {},
                action=str(e.get("action", "demote")),
                severity_effect=str(e.get("severity_effect", "INFO")),
                provenance=e.get("provenance") or {},
                confidence=str(e.get("confidence", "MEDIUM")),
                added=str(e.get("added", "")),
                review_by=e.get("review_by"),
                effect_note=str(e.get("effect_note", "")),
                source=source,
            ))
        except Exception:
            continue
    return entries


def _verify_detached(registry_doc: dict, signature_b64: str, pubkey_pem: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        pub = load_pem_public_key(pubkey_pem)
        sig = base64.b64decode(signature_b64)
        pub.verify(sig, canonical_json_bytes(registry_doc))
        return True
    except Exception:
        return False


def _try_signed_update(url: str, pubkey_pem: Optional[bytes]) -> tuple:
    """Fetch a signed registry update.  Returns (doc_or_None, note)."""
    if not pubkey_pem:
        return None, "registry update skipped: no pinned public key available (fail closed, bundled registry kept)"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "stegosaurus-rex-registry"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read(16 << 20).decode("utf-8"))
        doc = payload.get("registry")
        sig = payload.get("signature")
        if not isinstance(doc, dict) or not isinstance(sig, str):
            return None, "registry update rejected: malformed signed envelope (bundled registry kept)"
        if not _verify_detached(doc, sig, pubkey_pem):
            return None, "registry update rejected: Ed25519 signature verification failed (bundled registry kept)"
        return doc, "signed registry update verified"
    except Exception as exc:  # noqa: BLE001 - update must never block analysis
        return None, f"registry update failed ({type(exc).__name__}: {exc}); bundled registry kept"


def load_registry(extra_paths: Optional[list] = None, bundled_path: Optional[str] = None,
                  update_url: Optional[str] = None, pubkey_path: Optional[str] = None) -> Registry:
    notes = []
    bundled_path = bundled_path or BUNDLED_REGISTRY
    try:
        with open(bundled_path, "rb") as fh:
            bundled_raw = fh.read()
        bundled_doc = json.loads(bundled_raw.decode("utf-8"))
        entries = _parse_entries(bundled_doc, "bundled")
        version = str(bundled_doc.get("registry_version", "unknown"))
        sha = hashlib.sha256(bundled_raw).hexdigest()
    except Exception as exc:  # noqa: BLE001
        notes.append(f"bundled registry unreadable ({exc}); running with an empty registry")
        entries, version, sha = [], "unknown", ""

    # Optional signed update (opt-in, never blocks).
    if update_url:
        pubkey_pem = None
        p = pubkey_path or PINNED_PUBKEY
        try:
            with open(p, "rb") as fh:
                pubkey_pem = fh.read()
        except OSError:
            pubkey_pem = None
        doc, note = _try_signed_update(update_url, pubkey_pem)
        notes.append(note)
        if doc is not None:
            entries = _parse_entries(doc, "signed-update")
            version = str(doc.get("registry_version", version))
            sha = hashlib.sha256(canonical_json_bytes(doc)).hexdigest()

    # User-local extensions: unsigned, tagged as such, can add or explicitly override.
    user_ids = set()
    extra_sha = ""
    for path in (extra_paths or []):
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            doc = json.loads(raw.decode("utf-8"))
            user_entries = _parse_entries(doc, "user")
            overridden = {e.id for e in user_entries}
            # explicit override by id
            entries = [e for e in entries if e.id not in overridden] + user_entries
            user_ids.update(e.id for e in user_entries)
            extra_sha = hashlib.sha256(raw).hexdigest()
            notes.append(f"user registry extension loaded from {os.path.basename(path)} ({len(user_entries)} entries, unsigned)")
        except Exception as exc:  # noqa: BLE001
            notes.append(f"user registry extension {path!r} ignored ({type(exc).__name__}: {exc})")
    return Registry(entries, version=version, sha256=sha, notes=notes,
                    user_entry_ids=user_ids, registry_extra_sha256=extra_sha)
