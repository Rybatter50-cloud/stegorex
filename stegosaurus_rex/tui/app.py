"""StegorexApp — the TUI application shell (tui-plan §2/§3).

Phase 1 scope: a shell that opens, renders the Strata-inspired header/footer,
offers a help overlay and a log panel, and quits cleanly.  Later phases add
the picker (Phase 2), the run/monitor panels (Phase 3) and hardening (Phase 4).

This module imports Textual at module level; it is only imported by
``tui.run_tui`` AFTER the dependency check, so the package import never
hard-requires Textual (tui-plan §2).
"""
from __future__ import annotations

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Footer, Header, RichLog, Static

# Vertical/Horizontal live in textual.containers on modern Textual but were
# re-exported from textual.widgets on older releases — accept either so the
# declared `textual>=0.65` floor is honest (tui-plan §10 fix #2).
try:
    from textual.containers import Vertical
except ImportError:  # pragma: no cover - older Textual
    from textual.widgets import Vertical

from .options import TuiOptions, default_concurrency
from .widgets import GLYPHS, PALETTE


class HelpScreen(ModalScreen):
    """Key-hint / about overlay (tui-plan §3 keybindings)."""

    BINDINGS = [
        Binding("escape", "dismiss", "close"),
        Binding("q", "dismiss", "close"),
        Binding("question_mark", "dismiss", "close"),
        Binding("f1", "dismiss", "close"),
    ]

    def compose(self) -> ComposeResult:
        yield Vertical(
            Static("stegorex TUI — key hints", id="help-title"),
            Static("  1..5   jump between screens", classes="help-line"),
            Static("  space  pause/resume queue     x  cancel selected job", classes="help-line"),
            Static("  l      log screen             r  refresh telemetry", classes="help-line"),
            Static("  ? / f1 help                   q  quit", classes="help-line"),
            id="help-body",
        )

    def action_dismiss(self) -> None:
        self.app.pop_screen()


class StegorexApp(App):
    """stegorex interactive UI shell."""

    TITLE = "stegorex"
    SUB_TITLE = "interactive analysis"
    CSS = f"""
    Screen {{ background: {PALETTE.bg}; }}
    #steg-body {{ background: {PALETTE.panel}; color: {PALETTE.text};
                  border: solid {PALETTE.muted}; height: auto; padding: 1 2; }}
    #steg-log {{ background: {PALETTE.bg}; color: {PALETTE.muted}; height: 1fr; }}
    #help-body {{ background: {PALETTE.panel}; color: {PALETTE.text};
                  border: round {PALETTE.accent}; padding: 1 2; }}
    #help-title {{ color: {PALETTE.accent}; text-style: bold; }}
    .help-line {{ color: {PALETTE.text}; }}
    """
    BINDINGS = [
        Binding("q", "quit", "quit"),
        Binding("question_mark", "help", "help"),
        Binding("f1", "help", "help"),
        Binding("l", "log", "log"),
    ]

    def __init__(self, opts: TuiOptions):
        super().__init__()
        self.opts = opts
        self.concurrency = default_concurrency(opts.concurrency)

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static(self._ready_text(), id="steg-body")
        yield RichLog(id="steg-log", markup=False, highlight=False)
        yield Footer()

    def _ready_text(self) -> str:
        g = GLYPHS
        targets = ", ".join(self.opts.targets) if self.opts.targets else "(none — add targets in the picker)"
        return (f"{g.arrow_r} stegorex TUI ready\n"
                f"{g.rule * 40}\n"
                f" seeded targets: {targets}\n"
                f" concurrency:    {self.concurrency}\n"
                f" output dir:     {self.opts.output_dir or '(default)'}\n"
                f"\n{g.bullet} press ? for help, q to quit")

    def on_mount(self) -> None:
        try:
            log = self.query_one("#steg-log", RichLog)
            log.write(f"{GLYPHS.bullet} stegorex TUI started (shell; picker arrives in Phase 2)")
        except Exception:
            pass

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_log(self) -> None:
        try:
            self.query_one("#steg-log", RichLog).scroll_end(animate=False)
        except Exception:
            pass