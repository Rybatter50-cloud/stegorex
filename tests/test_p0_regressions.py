"""Regression tests for the P0 fixes of the v1.4.0 review (F-01..F-08, F-21).

Each test pins a defect that the pre-existing 313-test suite missed:

- F-01 JPEG overlay: `rfind(FF D9)` let a trailing `FF D9` (or a payload that
  itself contains `FF D9`) hide a sha256-verified STGS container.
- F-02 `--disable-check`: the check body still ran and emitted findings while
  coverage said skipped.
- F-03 ZIP EOCD: EOCD bytes in the comment or an overlay > 65,557 B broke ZIP
  analysis; ZIP64 local headers tripped a false ZIP-001.
- F-04 `find_stgs` only checked the first STGS magic, so a decoy downgraded a
  verified container.
- F-05 PNG iTXt: UTF-8 text round-tripped through latin-1 crashed the PNG
  structure check and corrupted STGS verification.
- F-08 chi-square statistic summed only the even-bin term (half of Pearson's).
- F-21 an AI coverage upgrade left a stale mandatory gap (false
  ERROR-INCOMPLETE).
"""
import base64
import hashlib
import io
import struct
import zipfile
import zlib
from pathlib import Path

import numpy as np
from scipy import stats as _sps

from conftest import analyze, coverage_for, findings_for
from stegosaurus_rex import utils
from stegosaurus_rex.context import AnalysisContext, AnalysisOptions
from stegosaurus_rex.pipeline import Analyzer

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo" / "samples"


def _container(payload: bytes) -> bytes:
    return (utils.STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


def _verified(rep, rule_id):
    return [f for f in rep.get("findings", [])
            if f.get("rule_id") == rule_id
            and (f.get("details") or {}).get("tier") == "verified-container"]


def _pixel_hash(rep, payload):
    want = hashlib.sha256(payload).hexdigest()
    return [f for f in rep.get("findings", [])
            if (f.get("evidence") or {}).get("payload_sha256") == want]


def _chunk(typ: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + typ + data
            + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF))


def _tiny_png(*extra_chunks: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    idat = zlib.compress(b"\x00\x40")
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + b"".join(extra_chunks)
            + _chunk(b"IDAT", idat) + _chunk(b"IEND", b""))


# ---------------------------------------------------------------------------
# F-01 — JPEG overlay / structural end
# ---------------------------------------------------------------------------

def test_jpeg_overlay_with_trailing_ffd9_is_verified(tmp_path):
    jpeg = (DEMO / "jpeg-clean.jpg").read_bytes()
    payload = b"jpeg-overlay-secret " * 32
    p = tmp_path / "overlay_ffd9.jpg"
    p.write_bytes(jpeg + _container(payload) + b"\xff\xd9")
    rep = analyze(p)
    assert rep["verdict"] == "SUSPECTED-STEGO", rep["findings"]
    assert _pixel_hash(rep, payload), "verified STGS payload must be extracted"
    assert coverage_for(rep, "IMG-JPEG-STRUCT")[0]["status"] == "ran"


def test_jpeg_overlay_payload_containing_ffd9_is_verified(tmp_path):
    jpeg = (DEMO / "jpeg-clean.jpg").read_bytes()
    # payload embeds an FF D9 pair (like the red-team PDF does) and is longer
    # than the old rfind-based "structural end" could survive
    payload = b"secret-prefix " + b"\xff\xd9" + b"more-secret-data " * 40
    p = tmp_path / "overlay_inner_ffd9.jpg"
    p.write_bytes(jpeg + _container(payload))
    rep = analyze(p)
    assert rep["verdict"] == "SUSPECTED-STEGO", rep["findings"]
    assert _pixel_hash(rep, payload), "verified STGS payload must be extracted"


def test_jpeg_truncated_reports_missing_eoi(tmp_path):
    jpeg = (DEMO / "jpeg-clean.jpg").read_bytes()
    p = tmp_path / "truncated.jpg"
    p.write_bytes(jpeg[:-2])  # drop the EOI marker
    rep = analyze(p)
    assert findings_for(rep, "IMG-JPEG-002"), "truncated JPEG must report missing EOI"
    # a pristine JPEG must not raise IMG-JPEG-002
    clean = analyze(DEMO / "jpeg-clean.jpg")
    assert not findings_for(clean, "IMG-JPEG-002")


# ---------------------------------------------------------------------------
# F-03 — ZIP EOCD discovery / ZIP64
# ---------------------------------------------------------------------------

def test_zip_comment_with_eocd_signature_is_parsed_and_verified(tmp_path):
    payload = b"zip-comment-decoy payload"
    cont = _container(payload)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("inside.txt", b"content")
        # EOCD signature bytes plus a real verified container in the comment
        z.comment = b"PK\x05\x06" + b"A" * 20 + cont
    p = tmp_path / "comment_eocd.zip"
    p.write_bytes(buf.getvalue())
    rep = analyze(p)
    assert coverage_for(rep, "ZIP-STRUCT")[0]["status"] == "ran"
    assert coverage_for(rep, "ZIP-ENTRIES")[0]["details"]["extracted"] >= 1
    assert _pixel_hash(rep, payload), "verified container in the comment must be promoted"
    assert rep["verdict"] == "SUSPECTED-STEGO"


def test_zip_overlay_larger_than_trailer_window_is_verified(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "hello\n")
    payload = b"zip-overlay-payload " * 24
    cont = _container(payload)
    p = tmp_path / "overlay_70k.zip"
    p.write_bytes(buf.getvalue() + b"\x00" * (70000 - len(cont)) + cont)
    rep = analyze(p)
    assert coverage_for(rep, "ZIP-STRUCT")[0]["status"] == "ran"
    assert _pixel_hash(rep, payload), "overlay container must be verified"
    assert rep["verdict"] == "SUSPECTED-STEGO"


def test_zip64_forced_local_header_no_false_zip001(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        zi = zipfile.ZipInfo("a.txt")
        with z.open(zi, "w", force_zip64=True) as fh:
            fh.write(b"hello zip64 world")
    p = tmp_path / "zip64.zip"
    p.write_bytes(buf.getvalue())
    rep = analyze(p)
    assert not findings_for(rep, "ZIP-001"), [f["title"] for f in findings_for(rep, "ZIP-001")]
    assert coverage_for(rep, "ZIP-STRUCT")[0]["status"] == "ran"
    assert coverage_for(rep, "ZIP-ENTRIES")[0]["details"]["extracted"] == 1
    assert rep["verdict"] == "CLEAN", [f["title"] for f in rep["findings"]]


# ---------------------------------------------------------------------------
# F-04 — find_stgs_all / decoy magic
# ---------------------------------------------------------------------------

def test_find_stgs_all_skips_decoy_and_finds_every_container():
    decoy = utils.STGS_MAGIC + b"\x00" * 60
    one, two = b"payload-one", b"payload-two"
    blob = b"junk" + decoy + _container(one) + b"x" + _container(two)
    hits = utils.find_stgs_all(blob)
    assert [p for _, p in hits] == [one, two]
    assert utils.find_stgs(decoy) is None
    # find_stgs still returns the first *verified* container, skipping the decoy
    assert utils.find_stgs(blob)[1] == one
    # base64-in-text path is decoy-resilient inside a single blob too
    b64 = base64.b64encode(decoy + _container(one)).decode()
    assert utils.find_stgs_in_text("prefix " + b64)[0] == one


def test_7z_trailing_decoy_magic_keeps_verified_promotion(tmp_path):
    payload = b"7z-decoy-trail payload"
    valid = _container(payload)
    decoy = utils.STGS_MAGIC + b"\x00" * 60
    head = (b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + b"\x00\x00\x00\x00"
            + struct.pack("<Q", 0) + struct.pack("<Q", 0)
            + struct.pack("<I", zlib.crc32(b"") & 0xFFFFFFFF))
    assert len(head) == 32
    p = tmp_path / "decoy.7z"
    p.write_bytes(head + decoy + valid)
    rep = analyze(p)
    assert _verified(rep, "7Z-001"), [f["title"] for f in rep["findings"]]
    assert _pixel_hash(rep, payload)
    assert rep["verdict"] == "SUSPECTED-STEGO"


# ---------------------------------------------------------------------------
# F-05 — PNG iTXt raw bytes
# ---------------------------------------------------------------------------

def _itxt(text: bytes, keyword: bytes = b"Comment") -> bytes:
    # keyword NUL, comp flag 0, comp method 0, lang NUL, translated NUL, text
    return _chunk(b"iTXt", keyword + b"\x00" + b"\x00\x00" + b"\x00" + b"\x00" + text)


def test_png_itxt_non_latin1_does_not_abort_png_checks(tmp_path):
    p = tmp_path / "itxt_euro.png"
    p.write_bytes(_tiny_png(_itxt("hello € world — café".encode("utf-8"))))
    rep = analyze(p)
    cov = coverage_for(rep, "IMG-PNG-STRUCT")[0]
    assert cov["status"] == "ran", cov
    # no PNG-structure finding is expected; the 1x1 image is simply too small
    # for the statistical / AI image batteries (which record their own state)
    assert not findings_for(rep, "IMG-PNG-001") and not findings_for(rep, "IMG-PNG-002")
    assert all(c["status"] != "unavailable" for c in coverage_for(rep, "IMG-PNG-STRUCT"))


def test_png_itxt_raw_stgs_container_is_verified(tmp_path):
    payload = b"itxt-raw-binary payload"
    cont = _container(payload)
    # binary container bytes are not all valid UTF-8; verification must use
    # the raw payload bytes, not a latin-1 re-encoding of UTF-8 text
    p = tmp_path / "itxt_stgs.png"
    p.write_bytes(_tiny_png(_itxt(b"prefix-" + cont)))
    rep = analyze(p)
    hits = _verified(rep, "IMG-PNG-005")
    assert hits, [f["title"] for f in rep["findings"]]
    assert hits[0]["evidence"]["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    assert coverage_for(rep, "IMG-PNG-STRUCT")[0]["status"] == "ran"


# ---------------------------------------------------------------------------
# F-02 — --disable-check
# ---------------------------------------------------------------------------

def test_disable_check_rolls_back_findings(tmp_path):
    # zero-width text payload is normally detected by TXT-UNICODE
    rep = analyze(DEMO / "text-zw-stego.txt", disabled_checks={"TXT-UNICODE"})
    assert not findings_for(rep, "TXT-ZW-001"), [f["title"] for f in rep["findings"]]
    cov = coverage_for(rep, "TXT-UNICODE")[0]
    assert cov["status"] == "skipped" and "disabled" in cov.get("reason", "")
    # and enabling it again still detects the payload
    rep2 = analyze(DEMO / "text-zw-stego.txt")
    assert findings_for(rep2, "TXT-ZW-001")


def test_disable_check_rolls_back_png_lsb_plane_findings(tmp_path):
    rep = analyze(DEMO / "png-lsb-stego.png", disabled_checks={"IMG-PNG-LSB-PLANE"})
    assert not findings_for(rep, "IMG-PNG-LSB-PLANE"), [f["title"] for f in rep["findings"]]
    cov = coverage_for(rep, "IMG-PNG-LSB-PLANE")[0]
    assert cov["status"] == "skipped"
    rep2 = analyze(DEMO / "png-lsb-stego.png")
    assert findings_for(rep2, "IMG-PNG-LSB-PLANE")


# ---------------------------------------------------------------------------
# F-08 — Westfeld-Pfitzmann chi-square
# ---------------------------------------------------------------------------

def test_chi_square_matches_pair_reference():
    from stegosaurus_rex.formats import stats

    rng = np.random.default_rng(3)
    chan = rng.integers(0, 256, 16384, dtype=np.uint8)
    r = stats.chi_square_channel(chan)
    counts = np.bincount(chan, minlength=256).astype(np.float64)
    ev, od = counts[0::2], counts[1::2]
    tot = ev + od
    m = tot > 0
    exp = tot[m] / 2.0
    stat = float((((ev[m] - exp) ** 2) / exp + ((od[m] - exp) ** 2) / exp).sum())
    p = float(_sps.chi2.sf(stat, int(m.sum())))
    assert r["df"] == int(m.sum())
    assert abs(r["chi2"] - round(stat, 3)) < 1e-3
    assert abs(r["p"] - round(p, 6)) < 1e-6
    # the old (half-statistic) value would be materially different here
    half = stat / 2.0
    assert abs(stat - half) > 1.0


# ---------------------------------------------------------------------------
# F-21 — AI coverage upgrade must not leave a stale mandatory gap
# ---------------------------------------------------------------------------

def test_ai_coverage_upgrade_clears_stale_mandatory_gap():
    a = Analyzer(AnalysisOptions())
    try:
        ctx = AnalysisContext(a, "x", b"data", 4, {}, a.options, a._new_workdir(),
                              depth=0, origin="input", chain=[])
        ctx.record_ai_coverage("tensor", "unavailable", partial=True,
                               reason="battery could not run")
        assert [g["check_id"] for g in ctx.mandatory_gaps] == ["AI-TENSOR-PROBE"]
        ctx.record_ai_coverage("tensor", "positive", partial=False, reason="battery positive")
        assert ctx.mandatory_gaps == [], ctx.mandatory_gaps
        assert [(c.check_id, c.status) for c in ctx.coverage] == [("AI-TENSOR-PROBE", "positive")]
        # an unavailable that is never upgraded still gates the verdict
        ctx2 = AnalysisContext(a, "y", b"data", 4, {}, a.options, a._new_workdir(),
                               depth=0, origin="input", chain=[])
        ctx2.record_ai_coverage("tensor", "unavailable", partial=True, reason="no battery")
        assert ctx2.mandatory_gaps, "un-upgraded unavailable must still be a mandatory gap"
    finally:
        a.cleanup()
