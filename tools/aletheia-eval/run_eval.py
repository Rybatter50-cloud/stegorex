#!/usr/bin/env python3
"""Aletheia vs stegorex adaptive-steganography detection evaluation.

This is the A/B harness recommended before committing to wiring Aletheia in as
an optional steganalysis extra. It follows the same discipline as the red-team
campaign (stegorex-red): generate fixtures with a controlled encoder, hash
everything for reproducibility, run both detectors offline, and compare
detection rates per (method, payload).

Pipeline
--------
1. GENERATE  For each (method, payload), embed into the cover set with
             Aletheia's simulator (UNIWARD / J-UNIWARD / HILL). Requires Octave.
2. SCORE     Run stegorex's full battery on every fixture (verdict from JSON).
             Run Aletheia's matched detector (dci-si) on every fixture.
3. REPORT    Detection rate per (method, payload) for each tool -> report.md.

Nothing here is a hard dependency of stegorex: this is an offline experiment.
If Aletheia wins where stegorex is blind, the follow-up is to wire it in as an
optional extra with graceful degradation (see docs/PLAN, not implemented here).

Requirements
------------
- Octave on PATH (only for the GENERATE step; Aletheia's embedders shell out).
- An Aletheia install (aletheia.py) -- see tools/aletheia-eval/README.md.
- The stegorex CLI launcher.

TensorFlow note: on many-core machines Aletheia's CNN init can stall with the
default thread pool. This harness pins OMP/TF thread counts to a small value.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

# --- Method table -----------------------------------------------------------
# Aletheia simulator names (used both as the generator command and as the
# dci-si detector argument). Spatial methods need bitmap covers; j-uniward
# needs JPEG covers (mirrors Aletheia's own is_compatible rule).
# "nn_model" is the bundled EfficientNet-B0 A-model (cover-vs-stego) used by
# the Octave-free detection mode; it lives in the Aletheia install's
# aletheia-models dir. "format" is the cover format the simulator needs.
MODELS_DIRname = "aletheia-models"
METHODS = {
    "s-uniward-color-sim": {"format": "png",  "label": "S-UNIWARD (spatial)",
                            "nn_model": "effnetb0-A-alaska2-uniw.h5"},
    "hill-color-sim":      {"format": "png",  "label": "HILL (spatial)",
                            "nn_model": "effnetb0-A-alaska2-hill.h5"},
    "j-uniward-color-sim": {"format": "jpeg", "label": "J-UNIWARD (JPEG)",
                            "nn_model": "effnetb0-A-alaska2-juniw.h5"},
}
DEFAULT_METHODS = list(METHODS)
# Adaptive methods were trained at 0.10-0.50 bpp; 0.05 is near the detection
# floor (kept available via --payloads for a low-payload probe).
DEFAULT_PAYLOADS = ["0.1", "0.25", "0.5"]
NN_THRESHOLD = 0.5  # Aletheia: "an image is detected when the prediction is above 0.5"

JPEG_EXT = {".jpg", ".jpeg"}
PNG_EXT = {".png"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, env=None, timeout=None, capture=True):
    """Run a subprocess, return (rc, stdout, stderr)."""
    proc = subprocess.run(
        cmd, env=env, timeout=timeout,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def tf_thread_env():
    """Limit TF/OMP threads to avoid the many-core CNN-init stall."""
    env = dict(os.environ)
    env.setdefault("OMP_NUM_THREADS", "4")
    env.setdefault("TF_NUM_INTRAOP_THREADS", "4")
    env.setdefault("TF_NUM_INTEROP_THREADS", "4")
    env.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
    return env


def list_images(dirpath: Path, fmt: str):
    exts = JPEG_EXT if fmt == "jpeg" else PNG_EXT
    return sorted(p for p in dirpath.rglob("*") if p.suffix.lower() in exts and p.is_file())


def stage_covers(covers_dir: Path, workdir: Path, fmt: str, limit: int | None,
                 max_size: int):
    """Stage covers of the requested format, downscaled to <= max_size px.

    Downscaling keeps Octave embedding tractable (the a20e covers are
    multi-megapixel: HILL took 4+ min/image at native size, ~4 s at 512) and,
    at 512, matches the ALASKA2 training size the bundled detectors were
    trained on, which reduces cover-source mismatch. Aspect ratio is preserved
    (longest side capped); images are re-encoded (PNG lossless, JPEG q95).

    For 'png' we accept .png directly; for 'jpeg' we accept .jpg/.jpeg. If a
    requested format has no native files but the other format does, we convert
    via ImageMagick and record that in the manifest.
    """
    native = list_images(covers_dir, fmt)
    sources, origin = native, "native"
    if not native and fmt == "png":
        sources = list_images(covers_dir, "jpeg")
        origin = "converted jpeg->png"
    if not sources:
        return [], "none"
    if limit:
        sources = sources[:limit]
    dest = workdir / f"covers_{fmt}"
    dest.mkdir(parents=True, exist_ok=True)
    for f in dest.glob("*"):
        f.unlink()
    for p in sources:
        out = dest / (p.stem + (".png" if fmt == "png" else ".jpg"))
        if fmt == "png":
            run(["convert", str(p), "-resize", f"{max_size}x{max_size}>", str(out)])
        else:
            run(["convert", str(p), "-resize", f"{max_size}x{max_size}>",
                 "-quality", "95", str(out)])
    return sorted(dest.glob("*")), origin


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--covers", type=Path, default=None,
                    help="directory of cover images (default: search common fixture dirs)")
    ap.add_argument("--methods", default=",".join(DEFAULT_METHODS),
                    help="comma-separated Aletheia simulator names")
    ap.add_argument("--payloads", default=",".join(DEFAULT_PAYLOADS),
                    help="comma-separated payloads (bpp for spatial, non-AC for JPEG)")
    ap.add_argument("--out", type=Path, default=Path("tools/aletheia-eval/out"),
                    help="output directory for fixtures + results")
    ap.add_argument("--aletheia-bin", default=os.path.expanduser("~/.venvs/aletheia-eval/bin/aletheia.py"),
                    help="path to Aletheia's aletheia.py")
    ap.add_argument("--stegorex-bin", default=str(Path(__file__).resolve().parents[2] / "stegorex"),
                    help="path to the stegorex CLI launcher")
    ap.add_argument("--limit", type=int, default=None, help="max covers per method (quick tests)")
    ap.add_argument("--cover-max-size", type=int, default=512,
                    help="downscale covers so the longest side is <= this many px "
                         "(default 512, matching the ALASKA2 training size; keeps "
                         "Octave embedding tractable)")
    ap.add_argument("--detect", choices=["nn", "dci-si", "both"], default="both",
                    help="Aletheia detection mode. 'nn' = EfficientNet A-model "
                         "(Octave-free, direct signal, subject to cover-source mismatch). "
                         "'dci-si' = reliability-estimated matched detection (needs Octave). "
                         "'both' = nn always, dci-si when Octave is available (default).")
    ap.add_argument("--skip-generate", action="store_true",
                    help="score fixtures that already exist in --out/fixtures (no Octave needed)")
    ap.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    args = ap.parse_args(argv)

    methods = [m.strip() for m in args.methods.split(",") if m.strip()]
    payloads = [p.strip() for p in args.payloads.split(",") if p.strip()]
    for m in methods:
        if m not in METHODS:
            ap.error(f"unknown method {m!r}; known: {', '.join(METHODS)}")

    out = args.out.resolve()
    fixtures_dir = out / "fixtures"
    results_dir = out / "results"
    workdir = out / "work"
    for d in (fixtures_dir, results_dir, workdir):
        d.mkdir(parents=True, exist_ok=True)

    # --- Preflight ----------------------------------------------------------
    preflight = {
        "aletheia_bin": args.aletheia_bin,
        "stegorex_bin": args.stegorex_bin,
        "octave": shutil.which("octave") or None,
        "convert": shutil.which("convert") or None,
    }
    problems = []
    if not Path(args.aletheia_bin).exists():
        problems.append(f"Aletheia binary not found: {args.aletheia_bin}")
    if not Path(args.stegorex_bin).exists():
        problems.append(f"stegorex launcher not found: {args.stegorex_bin}")
    if not args.skip_generate and not preflight["octave"]:
        problems.append("Octave not on PATH -- required to GENERATE fixtures. "
                        "Install it (see README) or re-run with --skip-generate.")
    if problems:
        print("PREFLIGHT PROBLEMS:", file=sys.stderr)
        for p in problems:
            print("  -", p, file=sys.stderr)
        if not args.skip_generate:
            sys.exit(2)

    # --- Cover discovery ----------------------------------------------------
    covers_dir = args.covers
    if covers_dir is None:
        for cand in [Path.home() / "projects/stego", Path("/home/david/projects/stego")]:
            if cand.is_dir():
                covers_dir = cand
                break
    if covers_dir is None or not covers_dir.is_dir():
        print("ERROR: --covers not found. Point it at a directory of cover images.", file=sys.stderr)
        sys.exit(2)

    manifest = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "covers_dir": str(covers_dir),
        "methods": methods,
        "payloads": payloads,
        "detect_mode": args.detect,
        "preflight": preflight,
        "fixtures": [],
    }

    # --- GENERATE -----------------------------------------------------------
    if not args.skip_generate:
        for m in methods:
            fmt = METHODS[m]["format"]
            cover_files, cover_origin = stage_covers(covers_dir, workdir, fmt,
                                                    args.limit, args.cover_max_size)
            if not cover_files:
                print(f"  [{m}] no {fmt} covers available -- skipping", file=sys.stderr)
                continue
            # Aletheia sims take a directory + payload + output dir.
            for payload in payloads:
                dst = fixtures_dir / m / payload
                dst.mkdir(parents=True, exist_ok=True)
                # Stage a clean input dir of covers for this method.
                inp = workdir / f"in_{m}_{fmt}"
                inp.mkdir(parents=True, exist_ok=True)
                for f in inp.glob("*"):
                    f.unlink()
                for f in cover_files:
                    shutil.copy2(f, inp / f.name)
                cmd = [args.aletheia_bin, m, str(inp), payload, str(dst)]
                print(f"  [{m}] payload={payload} generating {len(cover_files)} fixtures ...")
                rc, so, se = run(cmd, env=tf_thread_env())
                if rc != 0:
                    print(f"    GENERATE failed rc={rc}: {se.strip()[:300]}", file=sys.stderr)
                for f in sorted(dst.glob("*")):
                    if f.is_file():
                        manifest["fixtures"].append({
                            "method": m, "payload": payload, "path": str(f),
                            "sha256": sha256(f), "cover_origin": cover_origin,
                        })

    # If --skip-generate, harvest whatever is already in fixtures_dir.
    if args.skip_generate:
        for f in sorted(fixtures_dir.rglob("*")):
            if f.is_file():
                parts = f.relative_to(fixtures_dir).parts
                if len(parts) >= 3:
                    manifest["fixtures"].append({
                        "method": parts[0], "payload": parts[1], "path": str(f),
                        "sha256": sha256(f), "cover_origin": "preexisting",
                    })

    if not manifest["fixtures"]:
        print("ERROR: no fixtures to score. Generation produced nothing.", file=sys.stderr)
        (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
        sys.exit(3)

    # --- SCORE: stegorex ----------------------------------------------------
    sg_dir = results_dir / "stegorex"
    sg_dir.mkdir(parents=True, exist_ok=True)
    for fx in manifest["fixtures"]:
        fp = Path(fx["path"])
        jpath = sg_dir / (fp.stem + f"__{fx['method']}__{fx['payload']}.json")
        fx["stegorex_json"] = str(jpath)
        rc, _, se = run([args.stegorex_bin, "--json", str(jpath), "--quiet",
                         "--no-progress", str(fp)], timeout=600)
        try:
            rep = json.loads(jpath.read_text())
            fx["stegorex_verdict"] = rep.get("verdict")
            fx["stegorex_exit"] = rep.get("exit_code")
        except Exception as e:  # noqa: BLE001
            fx["stegorex_verdict"] = f"ERROR({e})"
            fx["stegorex_exit"] = rc

    # --- SCORE: Aletheia detection -----------------------------------------
    al_dir = results_dir / "aletheia"
    al_dir.mkdir(parents=True, exist_ok=True)
    # Locate the aletheia-models dir relative to the Aletheia install
    # (venv: <root>/lib/python*/site-packages/aletheia-models).
    models_dir = None
    for cand in Path(args.aletheia_bin).resolve().parents:
        for lib in cand.glob("lib/python*/site-packages/aletheia-models"):
            models_dir = lib
            break
        if models_dir:
            break
        mdir = cand / "aletheia-models"
        if mdir.is_dir():
            models_dir = mdir
            break
    if models_dir is None:
        models_dir = Path(args.aletheia_bin).resolve().parents[2] / "aletheia-models"

    # NN mode (Octave-free): run effnetb0-predict once per (method,payload) dir.
    if args.detect in ("nn", "both"):
        if models_dir is None or not models_dir.is_dir():
            print("  WARNING: aletheia-models dir not found; skipping nn detection",
                  file=sys.stderr)
        else:
            for (m, payload) in sorted({(fx["method"], fx["payload"])
                                        for fx in manifest["fixtures"]}):
                model_file = models_dir / METHODS[m]["nn_model"]
                fdir = fixtures_dir / m / payload
                if not model_file.is_file():
                    print(f"  [{m}] model not found: {model_file}; skipping nn", file=sys.stderr)
                    continue
                cmd = [args.aletheia_bin, "effnetb0-predict", str(fdir),
                       str(model_file), "CPU"]
                rc, so, se = run(cmd, env=tf_thread_env(), timeout=1800)
                scores = parse_nn_scores(so)
                for fx in manifest["fixtures"]:
                    if fx["method"] == m and fx["payload"] == payload:
                        base = os.path.basename(fx["path"])
                        sc = scores.get(base)
                        fx["aletheia_nn_score"] = sc
                        fx["aletheia_nn_pred"] = ("stego" if (sc is not None and sc > NN_THRESHOLD)
                                                 else "cover" if sc is not None else None)
                (al_dir / f"nn__{m}__{payload}.txt").write_text(so + "\n--stderr--\n" + se)

    # Persist after the (fast) NN stage so results survive any later interruption.
    finalize(manifest, out)

    # DCI-SI mode (reliability-estimated; needs Octave for the B-set embed).
    if args.detect in ("dci-si", "both") and preflight["octave"]:
        n = len(manifest["fixtures"])
        for i, fx in enumerate(manifest["fixtures"], 1):
            fp = Path(fx["path"])
            tag = fp.stem + f"__{fx['method']}__{fx['payload']}"
            cmd = [args.aletheia_bin, "dci-si", fx["method"], str(fp)]
            rc, so, se = run(cmd, env=tf_thread_env(), timeout=900)
            fx["aletheia_dci_si_rc"] = rc
            fx["aletheia_dci_si_pred"] = parse_dci_si_prediction(so)
            fx["aletheia_dci_si_out"] = str(al_dir / (tag + ".txt"))
            (al_dir / (tag + ".txt")).write_text(so + "\n--stderr--\n" + se)
            print(f"  dci-si [{i}/{n}] {fx['method']} @{fx['payload']} -> {fx['aletheia_dci_si_pred']}",
                  flush=True)
            if i % 10 == 0:
                finalize(manifest, out)
    elif args.detect in ("dci-si", "both"):
        print("  NOTE: Octave not available; dci-si skipped (nn-only results).",
              file=sys.stderr)

    # --- REPORT -------------------------------------------------------------
    finalize(manifest, out)
    print(f"\nWrote: {out/'manifest.json'}, {out/'report.md'}, {out/'results.csv'}")
    return 0


def parse_nn_scores(stdout: str):
    """Parse effnetb0-predict output lines '<path> <score>' into {basename: score}."""
    out = {}
    for line in stdout.splitlines():
        # Parse from the right: the last whitespace token is the score and the
        # path may itself contain spaces (e.g. "MOD_Samsung galaxy ... 1.png").
        parts = line.rsplit(None, 1)
        if len(parts) == 2:
            try:
                score = float(parts[1])
            except ValueError:
                continue
            out[os.path.basename(parts[0].strip())] = score
    return out


def parse_dci_si_prediction(stdout: str):
    """Pull the PREDICTION from dci-si output. Data rows look like:
    '     name.png    0.500      0.630 (stego)' — the verdict is the
    parenthesised token; legend lines also mention 'stego', so match the
    '(stego)'/'(cover)' pattern specifically."""
    import re
    for line in stdout.splitlines():
        m = re.search(r"\((stego|cover)\)", line)
        if m:
            return m.group(1)
    if "ERROR" in stdout.upper():
        return "ERROR"
    return None


def finalize(manifest, out: Path):
    """Persist manifest + report + csv. Called incrementally so NN results
    survive even if a later (slow) detection stage is interrupted."""
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
    (out / "report.md").write_text(build_report(manifest))
    write_csv(out / "results.csv", manifest["fixtures"])


def build_report(manifest) -> str:
    lines = ["# Aletheia vs stegorex — adaptive steganography detection eval", ""]
    lines.append(f"Generated: {manifest['generated_at']}  |  covers: {manifest['covers_dir']}")
    lines.append(f"Detection mode: {manifest['detect_mode']}  |  payloads: {manifest['payloads']}")
    lines.append("")
    # Aggregate per (method, payload).
    from collections import defaultdict
    agg = defaultdict(lambda: {"n": 0, "sg": 0, "nn": 0, "dci": 0})
    has_nn = any("aletheia_nn_pred" in fx for fx in manifest["fixtures"])
    has_dci = any("aletheia_dci_si_pred" in fx for fx in manifest["fixtures"])
    for fx in manifest["fixtures"]:
        key = (fx["method"], fx["payload"])
        a = agg[key]
        a["n"] += 1
        if fx.get("stegorex_verdict") == "SUSPECTED-STEGO":
            a["sg"] += 1
        if fx.get("aletheia_nn_pred") == "stego":
            a["nn"] += 1
        if fx.get("aletheia_dci_si_pred") == "stego":
            a["dci"] += 1

    def pct(x, n):
        return f"{x}/{n} ({100*x/n:.0f}%)" if n else "—"

    header = "| method | payload | n | stegorex | Aletheia NN | Aletheia DCI-SI |"
    sep = "|---|---|---|---|---|---|"
    if has_nn and has_dci:
        pass  # both columns
    elif has_nn:
        header = "| method | payload | n | stegorex | Aletheia NN |"
        sep = "|---|---|---|---|---|"
    elif has_dci:
        header = "| method | payload | n | stegorex | Aletheia DCI-SI |"
        sep = "|---|---|---|---|---|"
    lines.append(header)
    lines.append(sep)
    for (m, p), a in sorted(agg.items()):
        row = [METHODS.get(m, {}).get("label", m), p, str(a["n"]), pct(a["sg"], a["n"])]
        if has_nn:
            row.append(pct(a["nn"], a["n"]))
        if has_dci:
            row.append(pct(a["dci"], a["n"]))
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    lines.append("stegorex 'detect' = verdict SUSPECTED-STEGO. "
                 "Aletheia NN = EfficientNet A-model score > 0.5 (Octave-free). "
                 "Aletheia DCI-SI = reliability-estimated matched detection (needs Octave).")
    lines.append("")
    lines.append("**Caveats**")
    lines.append("- Cover-source mismatch (CSM): the bundled models were trained on ALASKA2; "
                 "on other covers their accuracy can drop toward 0.5. DCI-SI estimates per-image "
                 "trust and is the more reliable signal when available.")
    lines.append("- Low payloads (~0.05) are near the detection floor for J-UNIWARD/HILL even "
                 "for Aletheia; treat low-payload misses as expected, not a regression.")
    lines.append("- stegorex CLEAN means 'no evidence among checks that ran', not proof of cleanliness.")
    return "\n".join(lines) + "\n"


def write_csv(path: Path, fixtures):
    cols = ["method", "payload", "path", "sha256", "stegorex_verdict", "stegorex_exit",
            "aletheia_nn_score", "aletheia_nn_pred", "aletheia_dci_si_pred",
            "aletheia_dci_si_rc", "cover_origin"]
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for fx in fixtures:
            w.writerow(fx)


if __name__ == "__main__":
    sys.exit(main())