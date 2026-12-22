"""TUI shared look-and-feel: palette, glyph fallback, CSS (tui-plan §3).

Strata-inspired conventions, **not** a code dependency on Strata:
  * a fixed dark palette with verdict-colour mapping;
  * a ``Glyphs`` dataclass that probes Unicode encodability and falls back to
    ASCII on dumb terminals / non-UTF8 stdout, with a ``STEGOREX_GLYPHS``
    override (``ascii`` | ``unicode`` | ``auto``);
  * a shared CSS string.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class Palette:
    """Dark palette (tui-plan §3). Verdict colours map onto these."""
    bg: str = "#0e1113"
    panel: str = "#161a1d"
    text: str = "#eef1f3"
    muted: str = "#8e979f"
    accent: str = "#34d399"
    warn: str = "#f5c56b"
    bad: str = "#f28b82"
    sel: str = "#1f2a27"

    def verdict_colour(self, verdict: str) -> str:
        """CLEAN→accent, ANOMALOUS/BENIGN-MARKERS→warn, SUSPECTED-STEGO/ERROR→bad."""
        v = (verdict or "").upper()
        if v in ("CLEAN",):
            return self.accent
        if v in ("ANOMALOUS", "BENIGN-MARKERS"):
            return self.warn
        if v in ("SUSPECTED-STEGO", "ERROR-INCOMPLETE", "ERROR"):
            return self.bad
        return self.text


PALETTE = Palette()


@dataclass(frozen=True)
class Glyphs:
    """Glyph set with ASCII fallback. `block`/`shade` drive the throughput bar."""
    arrow_r: str = "›"
    rule: str = "─"
    up: str = "↑"
    down: str = "↓"
    bullet: str = "•"
    block: str = "█"
    shade: str = "░"
    check: str = "✓"
    cross: str = "✗"
    dot: str = "·"
    pause: str = "‖"

    _ASCII = None  # populated below

    def __post_init__(self):
        pass

    @staticmethod
    def ascii_glyphs() -> "Glyphs":
        return Glyphs(arrow_r=">", rule="-", up="^", down="v", bullet="*",
                      block="#", shade=".", check="+", cross="x", dot=".",
                      pause="||")

    @staticmethod
    def unicode_glyphs() -> "Glyphs":
        return Glyphs()

    @staticmethod
    def choose(env: dict | None = None, term: str | None = None,
               stream=None) -> "Glyphs":
        """Pick a glyph set.

        Precedence:
          1. ``STEGOREX_GLYPHS`` env override: ``ascii`` / ``unicode`` / ``auto``.
          2. ``auto`` (default): ASCII when ``TERM=dumb`` or the output stream
             cannot encode the Unicode probe set; otherwise Unicode.
        """
        env = os.environ if env is None else env
        if term is None:
            term = env.get("TERM", "")
        override = (env.get("STEGOREX_GLYPHS") or "auto").strip().lower()
        if override == "ascii":
            return Glyphs.ascii_glyphs()
        if override == "unicode":
            return Glyphs.unicode_glyphs()
        # auto
        probe = "›─↑↓•█░✓✗·‖"
        if (term or "").lower() == "dumb":
            return Glyphs.ascii_glyphs()
        enc = getattr(stream, "encoding", None) or getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            probe.encode(enc)
        except (UnicodeEncodeError, LookupError):
            return Glyphs.ascii_glyphs()
        return Glyphs.unicode_glyphs()


GLYPHS = Glyphs.choose()


def rule_line(width: int, glyphs: Glyphs | None = None) -> str:
    g = glyphs or GLYPHS
    return g.rule * max(0, width)