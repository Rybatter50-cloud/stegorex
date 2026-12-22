"""Telemetry sampler unit tests (tui-plan §3.3/§6): real sampling when psutil
is present, graceful all-None degradation when it is not."""
from stegosaurus_rex.tui.telemetry import Telemetry, format_telemetry


def test_telemetry_sample_structure():
    t = Telemetry()
    s = t.sample()
    assert set(s) >= {"cpu", "ram_used", "ram_total", "ram_percent", "load"}
    if t.available():
        # psutil present -> real values
        assert s["cpu"] is not None
        assert s["ram_total"] and s["ram_total"] > 0


def test_telemetry_degrades_without_psutil():
    t = Telemetry()
    t.psutil = None  # simulate the optional extra being absent
    assert not t.available()
    s = t.sample()
    assert s["cpu"] is None and s["ram_used"] is None
    assert s["ram_total"] is None and s["load"] is None


def test_format_telemetry_dash_when_unavailable():
    out = format_telemetry({"cpu": None, "ram_used": None, "ram_total": None,
                            "ram_percent": None, "load": None})
    assert out.count("—") >= 3  # cpu, ram, load all dash


def test_format_telemetry_values():
    out = format_telemetry({"cpu": 50.0, "ram_used": 2 ** 30, "ram_total": 4 * 2 ** 30,
                            "ram_percent": 25.0, "load": (1.0, 2.0, 3.0)}, workers=2)
    assert "50%" in out
    assert "workers 2" in out
    assert "1.0/2.0/3.0" in out