"""Picker logic + worker-argv regression guard (tui-plan §7).

expand_targets / load_batch_list are pure path logic; the worker_argv test
guards that the TUI and the CLI batch path build IDENTICAL worker command
lines via the shared cli._worker_cmd helper.
"""
import argparse
import json
import os

from stegosaurus_rex.tui import picker
from stegosaurus_rex.tui.options import TuiOptions
from stegosaurus_rex.tui.worker import worker_argv


def test_expand_targets_files_and_dirs(tmp_path):
    (tmp_path / "a.txt").write_text("a")
    (tmp_path / "b.txt").write_text("b")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "c.txt").write_text("c")
    out = picker.expand_targets([str(tmp_path)])
    # recursive, sorted: a.txt, b.txt, sub/c.txt
    names = [os.path.relpath(p, str(tmp_path)) for p in out]
    assert names == ["a.txt", "b.txt", os.path.join("sub", "c.txt")]
    # a bare file passes through
    assert picker.expand_targets([str(tmp_path / "a.txt")]) == [str(tmp_path / "a.txt")]


def test_load_batch_list_newline_with_comments_and_folder(tmp_path):
    p = tmp_path / "list.txt"
    p.write_text("# comment\nfoo.bin\n@some_folder/\nbar.bin\n")
    out = picker.load_batch_list(str(p))
    assert out == ["foo.bin", "some_folder/", "bar.bin"]


def test_load_batch_list_json_batch_report(tmp_path):
    report = {
        "mode": "batch",
        "files": [
            {"input": {"path": "/x/one.bin"}},
            {"input": {"path": "/x/two.bin"}},
        ],
    }
    p = tmp_path / "batch.json"
    p.write_text(json.dumps(report))
    out = picker.load_batch_list(str(p))
    assert out == ["/x/one.bin", "/x/two.bin"]


def test_load_batch_list_empty(tmp_path):
    p = tmp_path / "empty.txt"
    p.write_text("# only comments\n\n")
    assert picker.load_batch_list(str(p)) == []


def test_file_size_missing_is_zero(tmp_path):
    assert picker.file_size(str(tmp_path / "nope.bin")) == 0
    real = tmp_path / "real.bin"
    real.write_bytes(b"12345")
    assert picker.file_size(str(real)) == 5


def test_worker_argv_matches_cli_batch_path():
    """tui-plan §7 regression guard: the TUI's worker argv must be identical
    to what the CLI batch path builds for equivalent options (shared helper)."""
    from stegosaurus_rex.cli import _worker_cmd

    opts = TuiOptions(max_bytes=256 << 20, timeout=300.0, recursion_depth=3,
                      threshold=0.10, strict_coverage=False)
    target = "/some/file.bin"
    json_path = "/tmp/worker.json"

    # TUI side (via the shared helper)
    tui_argv = worker_argv(opts, target, json_path, workdir=None)

    # CLI side: build an args namespace exactly as argparse would with defaults
    cli_ns = argparse.Namespace(
        max_bytes=256 << 20, timeout=300.0, recursion_depth=3,
        max_carved_bytes=64 << 20, threshold=0.10, strict_coverage=False,
        marker=[], modules=None, skip_modules="", disable_check=[],
        registry=None, registry_extra=[], registry_update=None,
        registry_pubkey=None, reference_corpus=None, cover=None, gpu=False,
        ai_probe_model=None, workdir=None, keep_workdir=False,
    )
    cli_argv = _worker_cmd(cli_ns, target, json_path, None)

    assert tui_argv == cli_argv
    # and the argv is a valid worker-mode command
    assert tui_argv[1:5] == ["-m", "stegosaurus_rex", "--worker-mode", "--worker-json"]
    assert tui_argv[-1] == target