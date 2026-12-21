import shutil
import subprocess
import wave
from pathlib import Path

import numpy as np
import pytest

from conftest import analyze, findings_for, coverage_for
from util import build_wav

ROOT = Path(__file__).resolve().parents[1]
HIFI = ROOT / "HIFI-Stego" / "Samples"


def _read_wav_int16(path):
    w = wave.open(str(path), "rb")
    sr, ch = w.getframerate(), w.getnchannels()
    x = np.frombuffer(w.readframes(w.getnframes()), dtype="<i2").astype(np.int32)
    w.close()
    return x, sr, ch


def test_hifi_stego_ground_truth(tmp_path):
    if not (HIFI / "ori-1.wav").exists() or not (HIFI / "fake-1.wav").exists():
        pytest.skip("HIFI-Stego samples not present")
    clean = analyze(HIFI / "ori-1.wav")
    assert clean["verdict"] == "CLEAN", [f["title"] for f in clean["findings"]]
    assert coverage_for(clean, "AI-AUDIO-PROBE")[0]["status"] == "negative"
    assert coverage_for(clean, "AI-AUDIO-PROBE")[0]["partial"] is True
    fake = analyze(HIFI / "fake-1.wav")
    assert fake["verdict"] in ("SUSPECTED-STEGO", "ANOMALOUS")
    assert findings_for(fake, "AUD-GEN-001"), "rail samples should trigger the HIFI-Stego fingerprint"
    assert coverage_for(fake, "AI-AUDIO-PROBE")[0]["status"] == "positive"
    # cover differential: low-band boost signature
    fake_cover = analyze(HIFI / "fake-1.wav", cover=str(HIFI / "ori-1.wav"))
    f = findings_for(fake_cover, "AUD-COVER-001")
    assert f and f[0]["severity"] == "MEDIUM"
    assert f[0]["evidence"]["band_gain_db"].get("50-1000Hz", 0) > 0.4


def test_audio_lsb_text_payload(tmp_path):
    base = HIFI / "ori-1.wav"
    if not base.exists():
        pytest.skip("HIFI-Stego samples not present")
    x, sr, ch = _read_wav_int16(base)
    msg = b"Hidden audio LSB payload!"
    bits = np.unpackbits(np.frombuffer(msg, dtype=np.uint8))
    x[: bits.size] = (x[: bits.size] & ~1) | bits
    p = tmp_path / "lsb.wav"
    p.write_bytes(build_wav(x, sr=sr))
    rep = analyze(p)
    f = findings_for(rep, "AUD-LSB-003")
    assert f and f[0]["severity"] == "MEDIUM"
    assert "Hidden audio LSB payload" in f[0]["title"]
    assert rep["verdict"] == "SUSPECTED-STEGO"
    assert coverage_for(rep, "AUD-LSB-STATS")[0]["status"] == "ran"


def test_audio_empty_pcm_and_padding(tmp_path):
    # pure digital silence: 0.5 s, 8000 Hz mono
    p = tmp_path / "silence.wav"
    p.write_bytes(build_wav(np.zeros(4000, dtype=np.int16), sr=8000))
    rep = analyze(p)
    assert coverage_for(rep, "AUD-WAV-STRUCT")[0]["status"] == "ran"
    assert findings_for(rep, "AUD-GEN-002"), "digital silence should trigger the generative fingerprint"
    assert rep["verdict"] in ("SUSPECTED-STEGO", "ANOMALOUS")


def test_dtmf_detection(tmp_path):
    sr = 44100
    dur, gap = 0.08, 0.05
    seq = "1234#"
    rows = [697, 770, 852, 941]
    cols = [1209, 1336, 1477, 1633]
    keymap = {"1": (0, 0), "2": (0, 1), "3": (0, 2), "4": (1, 0), "#": (3, 2)}
    parts = []
    for ch in seq:
        r, c = keymap[ch]
        t = np.arange(int(sr * dur)) / sr
        parts.append(0.4 * np.sin(2 * np.pi * rows[r] * t) + 0.4 * np.sin(2 * np.pi * cols[c] * t))
        parts.append(np.zeros(int(sr * gap)))
    x = np.concatenate(parts)
    p = tmp_path / "dtmf.wav"
    p.write_bytes(build_wav((x * 32767).astype(np.int16), sr=sr))
    rep = analyze(p)
    f = findings_for(rep, "AUD-DTMF-001")
    assert f and f[0]["evidence"]["digits"] == "1234#"
    if shutil.which("multimon-ng"):
        assert findings_for(rep, "AUD-MULTIMON-001")


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="ffmpeg not installed")
def test_compressed_audio_formats_no_crash(tmp_path):
    base = HIFI / "ori-1.wav"
    if not base.exists():
        pytest.skip("HIFI-Stego samples not present")
    for ext, extra in (("flac", []), ("mp3", ["-b:a", "128k"]), ("ogg", ["-c:a", "libvorbis"])):
        out = tmp_path / f"test.{ext}"
        res = subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(base), *extra, str(out)],
                             capture_output=True, timeout=60)
        if res.returncode != 0 or not out.exists():
            continue
        rep = analyze(out)
        assert rep["coverage"], f"{ext}: coverage missing"
        assert rep["verdict"] in ("CLEAN", "BENIGN-MARKERS", "ANOMALOUS", "SUSPECTED-STEGO", "ERROR-INCOMPLETE")
        assert 0 <= rep["exit_code"] <= 4
        assert coverage_for(rep, "AI-AUDIO-PROBE"), f"{ext}: AI audio coverage missing"


def test_wav_unknown_chunk_and_trailing(tmp_path):
    x = np.sin(np.linspace(0, 200, 8000)).astype(np.float64) * 8000
    wav = build_wav(x.astype(np.int16), sr=8000)
    p = tmp_path / "trail.wav"
    p.write_bytes(wav + b"EXTRA-TRAILING-WAV-DATA" + b"\x00" * 8)
    rep = analyze(p)
    assert findings_for(rep, "TRIAGE-003") or findings_for(rep, "AUD-WAV-002")
    assert rep["exit_code"] >= 1
