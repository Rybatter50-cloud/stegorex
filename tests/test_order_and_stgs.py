"""GGUF-006 (ordering channel, GAP-003) + STGS sha256-verify upgrades
(png-meta / pdf-incr / zip-comment sub-gate paths) tests.

The ordering test embeds an STGS container into a synthetic GGUF's KV and
tensor-table ORDER using the red family gguf-order-01 mechanism (Lehmer
ranks against the canonical sorted order) and asserts the detector
decodes it; a canonically-ordered control file must stay silent.  The
upgrade tests place verified containers in a PNG zTXt chunk, a PDF
appended stream, and a ZIP EOCD comment, and assert the MEDIUM/HIGH
verified-container findings (not just the old LOW notes).
"""
import hashlib
import io
import math
import struct
import zipfile
import zlib

import numpy as np

from conftest import analyze, coverage_for, findings_for
from stegosaurus_rex import utils
from stegosaurus_rex.formats import aiartifacts as ai

STGS_MAGIC = b"STGS\x01\x00\x00\x00"


def _container(payload: bytes) -> bytes:
    return (STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


# ---------------------------------------------------------------------------
# unit: utils.stgs_container
# ---------------------------------------------------------------------------

def test_stgs_container_verify():
    payload = b"hello stego world"
    data = _container(payload)
    assert utils.stgs_container(data) == payload
    assert utils.stgs_container(b"junk" + data, 4) == payload
    bad = bytearray(data)
    bad[-1] ^= 0xFF                      # corrupt payload -> digest fails
    assert utils.stgs_container(bytes(bad)) is None
    assert utils.stgs_container(data[:20]) is None


# ---------------------------------------------------------------------------
# unit: permutation rank against canonical order
# ---------------------------------------------------------------------------

def _unrank(R, N):
    elems = list(range(N))
    perm = []
    for i in range(N, 1, -1):
        d, R = divmod(R, math.factorial(i - 1))
        perm.append(elems.pop(d))
    perm.append(elems[0])
    return perm


def test_perm_rank_roundtrip():
    keys = [b"k%02d" % i for i in range(20)]
    canonical = sorted(range(len(keys)), key=lambda i: keys[i])
    for R in (0, 1, 12345, math.factorial(20) - 1):
        perm = _unrank(R, 20)
        file_keys = [keys[canonical[i]] for i in perm]
        assert ai._perm_canonical_rank(file_keys) == R


# ---------------------------------------------------------------------------
# end-to-end: GGUF-006 decodes a container hidden in entry ordering
# ---------------------------------------------------------------------------

def _gstr(s: bytes) -> bytes:
    return struct.pack("<Q", len(s)) + s


def _build_gguf_ordered(kv_entries, tensor_entries):
    """GGUF with KV and tensor-info entries written in the given order.
    kv_entries: [(key_bytes, u32_value)]; tensor_entries:
    [(name_bytes, dims, data_bytes)] (type F32)."""
    head = b"GGUF" + struct.pack("<IQQ", 3, len(tensor_entries), len(kv_entries))
    kv = b"".join(_gstr(k) + struct.pack("<I", 4) + struct.pack("<I", v)
                  for k, v in kv_entries)
    ti = b"".join(_gstr(n) + struct.pack("<I", len(d))
                  + struct.pack("<" + "Q" * len(d), *d)
                  + struct.pack("<I", 0) + struct.pack("<Q", 0)
                  for n, d, _ in tensor_entries)
    info_end = len(head) + len(kv) + len(ti)
    data_start = info_end + ((-info_end) % 32)
    # offsets: contiguous in the order written
    off = 0
    offsets = []
    for _, d, data in tensor_entries:
        offsets.append(off)
        nb = len(data)
        off += nb
    # rewrite tensor-info with real offsets
    ti = b"".join(_gstr(n) + struct.pack("<I", len(d))
                  + struct.pack("<" + "Q" * len(d), *d)
                  + struct.pack("<I", 0) + struct.pack("<Q", o)
                  for (n, d, _), o in zip(tensor_entries, offsets))
    body = b"".join(data for _, _, data in tensor_entries)
    return head + kv + ti + b"\x00" * (data_start - info_end) + body


def test_gguf_order_container_detected(tmp_path):
    rng = np.random.default_rng(21)
    payload = b"ordering-channel-payload-0123456789"   # 36 B -> 80 B container
    cont = _container(payload)
    container_int = int.from_bytes(cont, "big")

    n_kv, n_ti = 80, 80
    kv_fact = math.factorial(n_kv)
    assert container_int < kv_fact * math.factorial(n_ti)
    kv_rank = container_int % kv_fact
    ti_rank = container_int // kv_fact
    kv_perm = _unrank(kv_rank, n_kv)
    ti_perm = _unrank(ti_rank, n_ti)

    kv_canon = sorted(range(n_kv), key=lambda i: b"k%03d" % i)
    ti_canon = sorted(range(n_ti), key=lambda i: b"t%03d" % i)
    kv_entries = [(b"k%03d" % i, 1000 + i) for i in range(n_kv)]
    ti_entries = [(b"t%03d" % i, (16,),
                   rng.normal(0, 0.02, 16).astype(np.float32).tobytes())
                  for i in range(n_ti)]
    kv_ordered = [kv_entries[kv_canon[i]] for i in kv_perm]
    ti_ordered = [ti_entries[ti_canon[i]] for i in ti_perm]

    p = tmp_path / "order.gguf"
    p.write_bytes(_build_gguf_ordered(kv_ordered, ti_ordered))

    rep = analyze(p)
    f = findings_for(rep, "GGUF-006")
    assert f and "sha256-verified" in f[0]["title"], [x["title"] for x in f]
    assert f[0]["confidence"] == "HIGH"
    assert f[0]["evidence"]["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    assert f[0]["evidence"]["payload_bytes"] == len(payload)
    cov = coverage_for(rep, "GGUF-006")
    assert cov and cov[0]["status"] in ("ran", "positive")
    assert cov[0]["details"]["verified_container"] is True
    assert rep["children"], "decoded payload should be recursed into"


def test_gguf_canonical_order_stays_silent(tmp_path):
    rng = np.random.default_rng(22)
    kv_entries = [(b"k%03d" % i, 1000 + i) for i in range(60)]
    ti_entries = [(b"t%03d" % i, (16,),
                   rng.normal(0, 0.02, 16).astype(np.float32).tobytes())
                  for i in range(60)]
    p = tmp_path / "canonical.gguf"
    p.write_bytes(_build_gguf_ordered(kv_entries, ti_entries))
    rep = analyze(p)
    assert findings_for(rep, "GGUF-006") == [], \
        [x["title"] for x in rep["findings"]]
    cov = coverage_for(rep, "GGUF-006")
    assert cov and cov[0]["status"] in ("ran", "negative")
    assert cov[0]["details"]["kv_order_canonical"] is True


# ---------------------------------------------------------------------------
# STGS sha256-verify upgrades: PNG zTXt / PDF stream / ZIP comment
# ---------------------------------------------------------------------------

def _png_chunk(typ: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + typ + data
            + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF))


def test_png_ztxt_verified_container(tmp_path):
    payload = b"ztxt-channel-payload"
    ztxt = b"Comment\x00\x00" + zlib.compress(_container(payload), 9)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    idat = zlib.compress(b"\x00\x40")   # one gray pixel row
    p = tmp_path / "meta.png"
    p.write_bytes(b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
                 + _png_chunk(b"zTXt", ztxt) + _png_chunk(b"IDAT", idat)
                 + _png_chunk(b"IEND", b""))
    rep = analyze(p)
    f = [x for x in findings_for(rep, "IMG-PNG-005")
         if "sha256-verified" in x["title"]]
    assert f, [x["title"] for x in rep["findings"]]
    assert f[0]["severity"] == "MEDIUM" and f[0]["confidence"] == "HIGH"
    assert f[0]["evidence"]["payload_sha256"] == hashlib.sha256(payload).hexdigest()


def test_pdf_stream_verified_container(tmp_path):
    payload = b"pdf-stream-payload"
    cont = _container(payload)
    base = (b"%PDF-1.4\n"
            b"1 0 obj\n<< /Type /Catalog >>\nendobj\n"
            b"trailer\n<< /Root 1 0 R >>\n%%EOF\n")
    appended = (b"\n2 0 obj\n<< /Type /EmbeddedFile /Length %d >>\nstream\n"
                % len(cont)) + cont + b"\nendstream\nendobj\n%%EOF\n"
    p = tmp_path / "incr.pdf"
    p.write_bytes(base + appended)
    rep = analyze(p)
    f = [x for x in findings_for(rep, "PDF-001")
         if "sha256-verified" in x["title"]]
    assert f, [x["title"] for x in rep["findings"]]
    assert f[0]["severity"] == "MEDIUM" and f[0]["confidence"] == "HIGH"
    assert f[0]["evidence"]["payload_sha256"] == hashlib.sha256(payload).hexdigest()


def test_zip_comment_verified_container(tmp_path):
    payload = b"zip-comment-payload"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("inside.txt", b"content")
    data = buf.getvalue()
    # rewrite the EOCD comment field with the container
    eocd = data.rfind(b"PK\x05\x06")
    comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
    assert comment_len == 0
    cont = _container(payload)
    new = data[:eocd + 20] + struct.pack("<H", len(cont)) + data[eocd + 22:] + cont
    p = tmp_path / "comment.zip"
    p.write_bytes(new)
    rep = analyze(p)
    f = [x for x in findings_for(rep, "ZIP-008")
         if "sha256-verified" in x["title"]]
    assert f, [x["title"] for x in rep["findings"]]
    assert f[0]["severity"] == "MEDIUM" and f[0]["confidence"] == "HIGH"
    assert f[0]["evidence"]["payload_sha256"] == hashlib.sha256(payload).hexdigest()