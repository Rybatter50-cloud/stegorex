"""Interactive terminal UI for stegorex (tui-plan).

Textual and psutil are OPTIONAL dependencies (the ``tui`` extra).  Importing
this package must not require them at module import time — the CLI checks
availability and degrades gracefully (tui-plan §2).  Import ``StegorexApp``
lazily from inside the functions that need it.
"""
from __future__ import annotations

__all__ = ["run_tui", "deps_available"]


def deps_available() -> tuple[bool, str]:
    """Return (ok, hint). ok=False when Textual is missing (psutil is optional
    and only degrades the telemetry strip)."""
    try:
        import textual  # noqa: F401
    except ImportError:
        return False, ("stegorex tui needs Textual: "
                       "pip install 'stegosaurus-rex[tui]'  (or: pip install textual psutil)")
    return True, ""


def run_tui(argv: list) -> int:
    """Launch the TUI with the given (already 'tui'-stripped) argv.

    Returns a process exit code.  Degrades gracefully when Textual is absent.
    """
    ok, hint = deps_available()
    if not ok:
        import sys
        print(f"stegorex: {hint}", file=sys.stderr)
        return 4
    # Lazy import: textual is only required here, not at package import.
    from .options import parse_tui_args
    from .app import StegorexApp
    try:
        opts = parse_tui_args(argv)
    except SystemExit as exc:  # argparse --help / bad flag
        return int(exc.code or 0)
    app = StegorexApp(opts)
    app.run()
    return 0