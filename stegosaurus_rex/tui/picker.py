"""Target selection logic (tui-plan §2 picker.py): files, folders (recursive),
and saved batch lists.  Folder expansion reuses the CLI's ``_collect_targets``
walk semantics so TUI and CLI see identical file sets.

This module is Textual-free (pure path logic) and unit-testable.
"""
from __future__ import annotations

import json
import os
from typing import List


def expand_targets(targets: List[str]) -> List[str]:
    """Expand files/folders to a flat file list using CLI walk semantics.

    Duplicates (the same file named twice, or a file plus its parent folder)
    are removed preserving first-seen order so picker row keys stay unique.
    """
    from ..cli import _collect_targets
    out = []
    seen = set()
    for path in _collect_targets(list(targets)):
        key = os.path.normcase(os.path.abspath(path))
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def _looks_like_json_batch(first_content_line: str) -> bool:
    return first_content_line.lstrip().startswith("{")


def load_batch_list(path: str) -> List[str]:
    """Load a saved batch list, auto-detecting the format (tui-plan §9.3).

    * JSON stegorex batch report (first non-comment line starts with ``{`` and
      ``mode == "batch"``): pull ``files[].input.path`` and re-queue those.
    * Newline-separated paths: each non-comment, non-blank line is a target;
      ``#`` starts a comment; a line starting with ``@`` is a folder entry
      (expanded later by expand_targets).

    Returns a list of targets (files and/or ``@folder`` entries).
    """
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    lines = raw.splitlines()
    content_lines = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    if not content_lines:
        return []

    if _looks_like_json_batch(content_lines[0]):
        try:
            doc = json.loads(raw)
        except Exception:
            doc = None
        if isinstance(doc, dict) and doc.get("mode") == "batch":
            out = []
            for rep in doc.get("files", []):
                inp = rep.get("input") if isinstance(rep, dict) else None
                if isinstance(inp, dict) and inp.get("path"):
                    out.append(inp["path"])
            if out:
                return out
        # fall through to newline parsing if JSON didn't yield paths

    # newline-separated paths
    out = []
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("@"):
            out.append(s[1:])  # folder entry; expanded by expand_targets
        else:
            out.append(s)
    return out


def file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0
