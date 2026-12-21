import io

import numpy as np
import pytest

from conftest import analyze, findings_for, coverage_for
from util import (build_bmp, build_png, build_zip, cover_rgb, embed_lsb_bits,
                  embed_lsb_text)

PIL = pytest.importorskip("PIL.Image")


def _png_bytes(rgb, **kw):
    return build_png(rgb, **kw)


def test_clean_png_is_clean_and_ai_covered(tmp_path):
    p = tmp_path / "clean.png"
    p.write_bytes(_png_bytes(cover_rgb(96, 96, seed=3)))
    rep = analyze(p)
    assert rep["verdict"] == "CLEAN"
    assert rep["exit_code"] == 0
    assert coverage_for(rep, "IMG-LSB-STATS")[0]["status"] == "ran"
    ai = coverage_for(rep, "AI-IMAGE-PROBE")
    assert ai and ai[0]["status"] == "negative" and ai[0]["partial"] is True
    assert coverage_for(rep, "IMG-ALPHA")[0]["status"] == "n/a"


def test_lsb_text_payload_detected(tmp_path):
    rgb = cover_rgb(128, 128, seed=4)
    secret = b"Stegosaurus Rex LSB channel speaking with a hidden message.\n"
    p = tmp_path / "lsb.png"
    p.write_bytes(_png_bytes(embed_lsb_text(rgb, secret)))
    rep = analyze(p)
    f = findings_for(rep, "IMG-LSB-003")
    assert f and f[0]["severity"] == "MEDIUM"
    assert "Stegosaurus Rex LSB channel" in f[0]["title"]
    assert rep["verdict"] == "SUSPECTED-STEGO"
    assert rep["exit_code"] == 2


def test_full_lsb_embedding_statistical_detection(tmp_path):
    rgb = embed_lsb_bits(cover_rgb(128, 128, seed=5))
    p = tmp_path / "full_lsb.png"
    p.write_bytes(_png_bytes(rgb))
    rep = analyze(p)
    f = findings_for(rep, "IMG-STAT-001")
    assert f and f[0]["severity"] == "MEDIUM"
    assert f[0]["evidence"]["fusion_score"] >= 0.2
    assert f[0]["method_attribution"]["scheme"].startswith("LSB")
    # per-detector coverage records present
    for cid in ("STAT-CHISQUARE", "STAT-RS", "STAT-SPA", "STAT-PRIMARY-SETS", "STAT-FUSION"):
        assert coverage_for(rep, cid)[0]["status"] == "ran"
    # threshold tunable: very high threshold suppresses the statistical finding
    rep2 = analyze(p, stat_threshold=0.99)
    assert not findings_for(rep2, "IMG-STAT-001")


def test_png_trailing_zip_recursed(tmp_path):
    png = _png_bytes(cover_rgb(64, 64, seed=6))
    z = build_zip({"hidden.txt": b"flag{zip_after_png}"})
    p = tmp_path / "polyglot.png"
    p.write_bytes(png + z)
    rep = analyze(p)
    f = findings_for(rep, "TRIAGE-003")
    assert f and f[0]["severity"] == "MEDIUM"
    assert f[0]["evidence"]["magic"] == "zip"
    assert rep["children"] and any("zip" in [i["format_id"] for i in ch["identifications"]]
                                   for ch in rep["children"])
    assert rep["exit_code"] >= 2


def test_wrong_png_height_detected_and_repaired(tmp_path):
    rgb = cover_rgb(96, 96, seed=7)
    wd = tmp_path / "wd"
    p = tmp_path / "cut.png"
    p.write_bytes(build_png(rgb, declared_height=48))  # IDAT actually holds 96 rows
    rep = analyze(p, workdir=str(wd))
    f = findings_for(rep, "IMG-PNG-007")
    assert f and f[0]["severity"] == "MEDIUM"
    assert f[0]["evidence"]["declared_height"] == 48
    assert f[0]["evidence"]["actual_height"] == 96
    assert coverage_for(rep, "IMG-REPAIR")[0]["status"] == "ran"
    repaired = list(wd.rglob("repaired_height.png"))
    assert repaired and repaired[0].is_file()


def test_alpha_transparent_pixel_stego(tmp_path):
    rng = np.random.default_rng(8)
    h = w = 64
    arr = np.zeros((h, w, 4), dtype=np.uint8)
    arr[:, :, :3] = 200
    arr[:, :, 3] = 255
    # left half fully transparent with random RGB + LSB-compatible noise
    arr[:, :32, 3] = 0
    arr[:, :32, :3] = rng.integers(0, 256, (h, 32, 3), dtype=np.uint8)
    arr[:, :32, :3] = embed_lsb_bits(arr[:, :32, :3])
    p = tmp_path / "alpha.png"
    PIL.fromarray(arr, "RGBA").save(p)
    rep = analyze(p)
    assert coverage_for(rep, "IMG-ALPHA")[0]["status"] == "ran"
    alpha_findings = [f for f in rep["findings"] if f["rule_id"].startswith("IMG-ALPHA")]
    # either the transparent-pixel LSB anomaly or the high-entropy-under-alpha check fires
    assert alpha_findings, "hidden transparent-pixel content should be reported"


def test_cover_diff_mode(tmp_path):
    rgb = cover_rgb(128, 128, seed=9)
    cover = tmp_path / "cover.png"
    cover.write_bytes(_png_bytes(rgb))
    sus = tmp_path / "suspect.png"
    sus.write_bytes(_png_bytes(embed_lsb_text(rgb, b"tiny payload bits")))
    rep = analyze(sus, cover=str(cover))
    f = findings_for(rep, "IMG-COVER-001")
    assert f and f[0]["severity"] == "MEDIUM"
    assert f[0]["evidence"]["psnr_db"] > 50
    assert coverage_for(rep, "IMG-COVER-DIFF")[0]["status"] == "ran"


def test_bmp_overlay_detected(tmp_path):
    bmp = build_bmp(cover_rgb(32, 32, seed=10))
    p = tmp_path / "overlay.bmp"
    p.write_bytes(bmp + b"SECRET-TRAILING-PAYLOAD-0123456789")
    rep = analyze(p)
    assert findings_for(rep, "IMG-BMP-001"), "data after declared BMP size should be reported"
    assert rep["exit_code"] >= 1


def test_gif_comment_and_trailing(tmp_path):
    frames = [PIL.fromarray(cover_rgb(32, 32, seed=i)) for i in (1, 2)]
    buf = io.BytesIO()
    frames[0].save(buf, format="GIF", save_all=True, append_images=frames[1:],
                   duration=100, loop=0, comment=b"A" * 300)
    raw = buf.getvalue()
    p = tmp_path / "comment.gif"
    p.write_bytes(raw)
    rep = analyze(p)
    assert coverage_for(rep, "IMG-GIF-STRUCT")[0]["status"] == "ran"
    assert coverage_for(rep, "IMG-GIF-STRUCT")[0]["details"]["frames"] == 2
    assert any(f["severity"] in ("LOW", "MEDIUM") for f in rep["findings"])
    # trailing data after trailer
    p2 = tmp_path / "trailing.gif"
    p2.write_bytes(raw + build_zip({"x.txt": b"trailing"}))
    rep2 = analyze(p2)
    assert findings_for(rep2, "TRIAGE-003") or findings_for(rep2, "IMG-GIF-001")
    assert rep2["exit_code"] >= 1


def test_jpeg_trailing_and_comment(tmp_path):
    im = PIL.fromarray(cover_rgb(96, 96, seed=11))
    buf = io.BytesIO()
    im.save(buf, format="JPEG", quality=85, comment=b"gd-jpeg test comment " + b"X" * 300)
    raw = buf.getvalue()
    p = tmp_path / "test.jpg"
    p.write_bytes(raw)
    rep = analyze(p)
    assert coverage_for(rep, "IMG-JPEG-STRUCT")[0]["status"] == "ran"
    com = findings_for(rep, "IMG-JPEG-003")
    assert com, "long/creator COM comment should be reported"
    assert coverage_for(rep, "IMG-JPEG-PROV")[0]["status"] == "ran"
    # trailing bytes after EOI
    p2 = tmp_path / "trailing.jpg"
    p2.write_bytes(raw + b"TRAILING-JPEG-PAYLOAD-0123456789")
    rep2 = analyze(p2)
    assert findings_for(rep2, "TRIAGE-003")


def test_qim_dct_integer_lattice_unit():
    from stegosaurus_rex.formats import stats
    rng = np.random.default_rng(12)
    base = rng.normal(0, 30, 20000)
    clean = stats.integer_lattice_alignment(base)
    lattice = stats.integer_lattice_alignment(np.round(base / 8) * 8 + rng.normal(0, 0.05, base.size))
    assert clean["available"] and lattice["available"]
    assert lattice["score"] > 0.9
    assert lattice["score"] > clean["score"] + 0.5


def test_stats_fusion_and_rs_syndrome_unit():
    from stegosaurus_rex.formats import stats
    rgb = cover_rgb(96, 96, seed=13)
    clean = stats.analyze_channels({"R": rgb[:, :, 0], "G": rgb[:, :, 1], "B": rgb[:, :, 2]})
    stego_rgb = embed_lsb_bits(rgb)
    stego = stats.analyze_channels({"R": stego_rgb[:, :, 0], "G": stego_rgb[:, :, 1],
                                    "B": stego_rgb[:, :, 2]})
    assert clean["fusion_score"] < 0.2
    assert stego["fusion_score"] >= 0.2
    assert stego["positive"] is True
    assert stego["method_attribution"] is not None
    # RS(255,*) syndrome probing: zero codeword is valid, random data is not
    assert stats.rs_syndrome_valid(bytes(255), nroots=32) is True
    rng = np.random.default_rng(14)
    assert stats.rs_syndrome_valid(bytes(rng.integers(0, 256, 255, dtype=np.uint8)), nroots=32) is False


def test_stats_fusion_composition_and_calibrated_default():
    from stegosaurus_rex.formats import stats
    # Fusion = mean of the available rate estimators (SPA, primary sets);
    # chi-square / PoV / RS stay out of the mean (calibration rationale in
    # analyze_channel: block chi-square p is ~constant on natural images and
    # saturated the old 0.2 threshold).
    rng = np.random.default_rng(16)
    chan = rng.integers(0, 256, 16384, dtype=np.uint8)
    r = stats.analyze_channel(chan)
    avail = [d["score"] for d in (r["spa"], r["primary_sets"]) if d.get("available")]
    assert avail and set(r["fusion_members"]) == {"spa", "primary_sets"}
    assert abs(r["fusion_score"] - sum(avail) / len(avail)) < 1e-3
    # chi-square is still computed for evidence/attribution
    assert r["chi_square"]["p_block_mean"] is not None
    # Calibrated default (0.10) separates synthetic clean from full LSB embedding
    rgb = cover_rgb(96, 96, seed=17)
    stego_rgb = embed_lsb_bits(rgb)
    chans = {"R": rgb[:, :, 0], "G": rgb[:, :, 1], "B": rgb[:, :, 2]}
    stego_chans = {"R": stego_rgb[:, :, 0], "G": stego_rgb[:, :, 1], "B": stego_rgb[:, :, 2]}
    clean = stats.analyze_channels(chans)
    stego = stats.analyze_channels(stego_chans)
    assert clean["positive"] is False
    assert stego["positive"] is True
    assert clean["threshold"] == 0.10
    assert stego["fusion_score"] >= 0.2


def test_spectral_tail_and_rmt_unit():
    from stegosaurus_rex.formats import stats
    rng = np.random.default_rng(15)
    gauss = rng.normal(0, 1, (256, 64))
    clean_t = stats.spectral_tail(gauss)
    clean_r = stats.rmt_bulk_fit(gauss)
    assert clean_t["available"] and clean_r["available"]
    # STMS-style model: payload energy injected into the trailing singular
    # directions raises the tail-energy share while the leading spectrum stays.
    q1, _ = np.linalg.qr(rng.normal(0, 1, (256, 64)))
    q2, _ = np.linalg.qr(rng.normal(0, 1, (64, 64)))
    s_clean = np.array([100.0] * 8 + [1.0] * 56)
    s_inj = np.array([100.0] * 8 + [1.0] * 24 + [10.0] * 32)
    clean_mat = (q1 * s_clean) @ q2.T
    inj_mat = (q1 * s_inj) @ q2.T
    clean_t2 = stats.spectral_tail(clean_mat)
    inj_t = stats.spectral_tail(inj_mat)
    assert inj_t["tail_energy_ratio"] > clean_t2["tail_energy_ratio"] * 5
    assert inj_t["tail_energy_ratio"] > 0.005
