"""MP4-010 ZIP-in-box polyglot tiers (GAP upgrade for red family
mp4-zip-polyglot-01 / SteganographierGUI mechanism).

The hidden ZIP is wrapped in an MP4 free/skip padding box ([MP4][free
header][padding][ZIP]); the ZIP keeps standard relative offsets (raw
embed).  Unit tests exercise find_zip_in directly; end-to-end tests build
a real (ffmpeg-generated) MP4 with an appended free atom carrying a ZIP
that holds an STGS container — the container is DEFLATE-compressed inside
the archive, so the check must open the archive, not magic-scan.  The red
held-out fixture is acceptance-only; these synthetic fixtures carry the
regression burden.
"""
import hashlib
import io
import shutil
import struct
import subprocess
import zipfile

import pytest

from conftest import analyze, findings_for
from stegosaurus_rex import utils
from stegosaurus_rex.formats import mp4 as mp4mod

STGS_MAGIC = b"STGS\x01\x00\x00\x00"


def _container(payload: bytes) -> bytes:
    return (STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


def _zip_with(container: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("stgs/container.bin", container)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# unit: find_zip_in
# ---------------------------------------------------------------------------

def test_find_zip_in_locates_raw_embed():
    cont = _container(b"polyglot-unit-payload")
    prefix = b"\xff" + bytes(range(200))          # padding, never starts with PK
    data = prefix + _zip_with(cont)
    res = mp4mod.find_zip_in(data)
    assert res is not None
    zblob, zf = res
    assert zf.namelist() == ["stgs/container.bin"]
    assert utils.stgs_container(zf.read("stgs/container.bin")) == b"polyglot-unit-payload"


def test_find_zip_in_absent():
    data = bytes(range(256)) * 4                   # no EOCD anywhere
    assert mp4mod.find_zip_in(data) is None


# ---------------------------------------------------------------------------
# end-to-end: free-atom ZIP with verified container
# ---------------------------------------------------------------------------

def _make_mp4(tmp_path, name="base.mp4", seconds=0.3):
    if shutil.which("ffmpeg") is None:
        pytest.skip("ffmpeg not installed")
    p = tmp_path / name
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
                    f"testsrc2=duration={seconds}:size=160x90:rate=10",
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-an", str(p)],
                   check=True, timeout=60)
    return p


def test_mp4_free_box_zip_verified_container(tmp_path):
    base = _make_mp4(tmp_path)
    payload = b"mp4-polyglot-payload-abc"
    body = b"\xff" + bytes(127) + _zip_with(_container(payload))
    atom = struct.pack(">I", 8 + len(body)) + b"free" + body
    p = tmp_path / "polyglot.mp4"
    p.write_bytes(base.read_bytes() + atom)

    rep = analyze(p)
    f = [x for x in findings_for(rep, "MP4-010")
         if "sha256-verified" in x["title"]]
    assert f, [x["title"] for x in rep["findings"]]
    assert f[0]["severity"] == "MEDIUM" and f[0]["confidence"] == "HIGH"
    assert f[0]["evidence"]["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    assert rep["children"], "verified container should be recursed into"


def test_mp4_free_box_zip_without_container_is_medium(tmp_path):
    base = _make_mp4(tmp_path, name="base2.mp4")
    body = b"\xff" + bytes(127) + _zip_with(b"not-a-container")
    atom = struct.pack(">I", 8 + len(body)) + b"free" + body
    p = tmp_path / "polyglot2.mp4"
    p.write_bytes(base.read_bytes() + atom)

    rep = analyze(p)
    f = [x for x in findings_for(rep, "MP4-010")
         if "ZIP archive structure" in x["title"]]
    assert f, [x["title"] for x in rep["findings"]]
    assert f[0]["severity"] == "MEDIUM"


def test_mp4_free_box_zero_padding_clean(tmp_path):
    base = _make_mp4(tmp_path, name="base3.mp4")
    body = bytes(256)                               # all-zero padding: benign
    atom = struct.pack(">I", 8 + len(body)) + b"free" + body
    p = tmp_path / "clean.mp4"
    p.write_bytes(base.read_bytes() + atom)

    rep = analyze(p)
    f = [x for x in findings_for(rep, "MP4-010")
         if x["severity"] in ("MEDIUM", "HIGH")]
    assert f == [], [x["title"] for x in rep["findings"]]
