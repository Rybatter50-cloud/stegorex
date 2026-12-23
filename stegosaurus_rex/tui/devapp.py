"""No-argument launcher for headless tooling and quick dev runs.

``textual-mcp-server`` (and similar tools) instantiate apps with ``cls()`` —
no constructor arguments — but ``StegorexApp`` requires a ``TuiOptions``.
This module exposes a zero-arg subclass so the app is launchable by MCP
tooling and by ``python -m``:

    textual-mcp-server:  textual_launch("stegosaurus_rex.tui.devapp:StegorexDevApp")
    manual run:          python -m stegosaurus_rex.tui.devapp

The dev app starts with default options (empty picker); files can be added
through the UI (browse / add prompts) once launched.
"""
from __future__ import annotations

from .app import StegorexApp
from .options import TuiOptions


class StegorexDevApp(StegorexApp):
    """StegorexApp with default TuiOptions (no constructor arguments)."""

    def __init__(self):
        super().__init__(TuiOptions())


if __name__ == "__main__":
    StegorexDevApp().run()