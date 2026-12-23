"""Phase 1 (scaffold) tests for the stegorex TUI — tui-plan §7/§8.

Textual-free units (options parsing, glyph fallback) run everywhere; the
app/Pilot tests skip gracefully when Textual is not installed, so the suite
stays green on CI/server hosts without the ``tui`` extra.
"""
import asyncio
import sys

import pytest

from stegosaurus_rex import tui as tui_pkg
from stegosaurus_rex.tui.options import TuiOptions, parse_tui_args, default_concurrency
from stegosaurus_rex.tui.widgets import Glyphs, PALETTE


# ---------------------------------------------------------------------------
# Textual-free units
# ---------------------------------------------------------------------------

def test_parse_tui_args():
    o = parse_tui_args(["a.gguf", "dir/", "--output-dir", "/tmp/x", "--tui-concurrency", "2"])
    assert o.targets == ["a.gguf", "dir/"]
    assert o.output_dir == "/tmp/x"
    assert o.concurrency == 2
    # defaults mirror the CLI
    d = parse_tui_args([])
    assert d.targets == [] and d.max_bytes == 256 << 20 and d.threshold == 0.10


def test_default_concurrency():
    assert default_concurrency(None) == max(1, min(4, __import__("os").cpu_count() or 1))
    assert default_concurrency(8) == 8          # explicit override honoured
    assert default_concurrency(0) == default_concurrency(None)  # 0 -> default


def test_glyphs_ascii_fallback_on_dumb_term():
    g = Glyphs.choose(env={}, term="dumb")
    assert g.arrow_r == ">" and g.block == "#"


def test_glyphs_env_override():
    assert Glyphs.choose(env={"STEGOREX_GLYPHS": "ascii"}).block == "#"
    assert Glyphs.choose(env={"STEGOREX_GLYPHS": "unicode"}).block == "█"


def test_glyphs_auto_unicode_on_utf8():
    # auto + non-dumb TERM + UTF-8 stream -> Unicode
    g = Glyphs.choose(env={"STEGOREX_GLYPHS": "auto"}, term="xterm-256color")
    assert g.block == "█"


def test_palette_verdict_mapping():
    assert PALETTE.verdict_colour("CLEAN") == PALETTE.accent
    assert PALETTE.verdict_colour("ANOMALOUS") == PALETTE.warn
    assert PALETTE.verdict_colour("BENIGN-MARKERS") == PALETTE.warn
    assert PALETTE.verdict_colour("SUSPECTED-STEGO") == PALETTE.bad
    assert PALETTE.verdict_colour("ERROR-INCOMPLETE") == PALETTE.bad


def test_degrades_without_textual(monkeypatch, capsys):
    """run_tui returns 4 + an install hint when Textual is absent."""
    monkeypatch.setattr(tui_pkg, "deps_available", lambda: (False, "pip install textual"))
    rc = tui_pkg.run_tui([])
    assert rc == 4
    assert "pip install textual" in capsys.readouterr().err


def test_cli_routes_tui_subcommand(monkeypatch, capsys):
    """`stegorex tui ...` is routed to the TUI (not parsed as a target), and
    degrades with exit 4 when Textual is missing."""
    from stegosaurus_rex.cli import main
    monkeypatch.setattr(tui_pkg, "deps_available", lambda: (False, "NEED-TEXTUAL"))
    rc = main(["tui", "somefile.gguf"])
    assert rc == 4
    assert "NEED-TEXTUAL" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Textual-dependent (Pilot) tests — skip when Textual is absent
# ---------------------------------------------------------------------------

def _require_textual():
    pytest.importorskip("textual")


def test_app_composes_and_quits():
    _require_textual()
    from stegosaurus_rex.tui.app import StegorexApp
    from stegosaurus_rex.tui.screens import QueueScreen

    async def run():
        app = StegorexApp(TuiOptions(targets=["x.gguf"]))
        async with app.run_test() as pilot:
            await pilot.pause()
            # Phase 2: the app starts on the QueueScreen picker, seeded with
            # the CLI targets.
            assert isinstance(app.screen, QueueScreen)
            table = app.screen.query_one("#picker-table")
            assert table.row_count == 1
            await pilot.press("q")

    asyncio.run(run())


def test_devapp_zero_arg_launcher():
    """The no-arg launcher (used by textual-mcp-server and `python -m`)
    constructs and launches headlessly."""
    _require_textual()
    from stegosaurus_rex.tui.devapp import StegorexDevApp
    from stegosaurus_rex.tui.screens import QueueScreen

    async def run():
        app = StegorexDevApp()  # cls() — no arguments, as MCP loaders do
        async with app.run_test() as pilot:
            await pilot.pause()
            assert isinstance(app.screen, QueueScreen)
            await pilot.press("q")

    asyncio.run(run())


def test_help_overlay_opens_and_closes():
    _require_textual()
    from stegosaurus_rex.tui.app import StegorexApp, HelpScreen

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("question_mark")
            await pilot.pause()
            assert isinstance(app.screen, HelpScreen)
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, HelpScreen)

    asyncio.run(run())


def test_cli_tui_help_with_textual(capsys):
    """With Textual present, `stegorex tui --help` prints the TUI help (exit 0)
    — proving the subcommand is not swallowed as a target."""
    _require_textual()
    from stegosaurus_rex.cli import main
    rc = main(["tui", "--help"])
    assert rc == 0
    assert "Interactive stegorex UI" in capsys.readouterr().out