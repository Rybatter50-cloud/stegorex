"""System telemetry sampler (tui-plan §3.3 telemetry strip, §6 degradation).

psutil-based CPU / RAM / load sampling.  psutil is OPTIONAL: when it is absent
every field is None and the UI shows "—" rather than stalling (tui-plan §6).

The sampler is a plain class with a ``sample()`` method so it is unit-testable
without a running UI; the RunScreen drives it at ~1 Hz.  psutil's non-blocking
calls (``cpu_percent(interval=None)``, ``virtual_memory()``, ``getloadavg()``)
are cheap enough to run on the event loop — no dedicated thread required.
"""
from __future__ import annotations
from typing import Optional


class Telemetry:
    def __init__(self):
        self.psutil = None
        try:
            import psutil
            self.psutil = psutil
            # prime cpu_percent so the first sample() returns a real delta
            self.psutil.cpu_percent(interval=None)
        except ImportError:
            self.psutil = None

    def available(self) -> bool:
        return self.psutil is not None

    def sample(self) -> dict:
        """Return current telemetry; all-None when psutil is unavailable."""
        if not self.available():
            return {"cpu": None, "ram_used": None, "ram_total": None,
                    "ram_percent": None, "load": None}
        p = self.psutil
        vm = p.virtual_memory()
        load: Optional[tuple] = None
        try:
            load = p.getloadavg()  # Unix only; absent on Windows
        except (AttributeError, OSError):
            load = None
        return {"cpu": p.cpu_percent(interval=None),
                "ram_used": vm.used, "ram_total": vm.total,
                "ram_percent": vm.percent, "load": load}


def format_telemetry(t: dict, workers: Optional[int] = None) -> str:
    """Human-readable telemetry strip; '—' for unavailable fields."""
    dash = "—"
    cpu = dash if t.get("cpu") is None else f"{t['cpu']:.0f}%"
    if t.get("ram_used") is None:
        ram = dash
    else:
        gib = 1024 ** 3
        ram = f"{t['ram_used']/gib:.1f}/{t['ram_total']/gib:.1f}G ({t['ram_percent']:.0f}%)"
    if t.get("load") is None:
        load = dash
    else:
        load = "/".join(f"{x:.1f}" for x in t["load"])
    wk = dash if workers is None else str(workers)
    return f"CPU {cpu}   RAM {ram}   load {load}   workers {wk}"