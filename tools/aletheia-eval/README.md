# Aletheia evaluation harness

Offline A/B experiment comparing **stegorex**'s detection battery against
**Aletheia** (daniellerch/aletheia) on *adaptive* image steganography
(S-UNIWARD, J-UNIWARD, HILL). This is the "scientifically correct next step"
before deciding whether to wire Aletheia in as an optional steganalysis extra.

It follows the same discipline as the red-team campaign (`stegorex-red`):
generate fixtures with a controlled encoder, record sha256 for every fixture,
run both detectors offline, and compare detection rates per (method, payload).

## Why this exists

stegorex is strong on container/format stego and known signatures, but adaptive
steganography (UNIWARD/HILL/J-UNIWARD at low payload) is exactly the regime where
a rule-based battery can be blind and an ML steganalyzer may win. Before adding
a dependency, we measure whether Aletheia actually detects what we miss, on our
own fixtures.

## Requirements

- **Octave** — required only for *fixture generation* (Aletheia's embedders shell
  out to Octave scripts) and for the DCI-SI detection mode. On Debian/Mint:
  `sudo apt-get install octave octave-image octave-signal octave-nan`
  (plus `liboctave-dev imagemagick steghide outguess` for the full external set).
- **Aletheia** — installed in an isolated venv (does NOT touch stegorex's env):
  ```bash
  python3 -m venv ~/.venvs/aletheia-eval
  ~/.venvs/aletheia-eval/bin/pip install "git+https://github.com/daniellerch/aletheia"
  ```
  Note: the PyPI package named `aletheia` is a *different* project (file
  authorship). The steganalysis toolbox must come from GitHub, as above.
- **Octave code pre-staging (optional, avoids interactive license prompts).**
  Aletheia downloads Octave embedder scripts on first use and asks
  "Do you agree? (y/n)". Pre-download them so headless runs don't block:
  ```bash
  git clone --depth 1 https://github.com/daniellerch/aletheia-external-resources /tmp/aer
  C=~/.venvs/aletheia-eval/lib/python3.12/site-packages/aletheia-cache
  cp -r /tmp/aer/octave/code "$C/octave/"
  # J-UNIWARD (and other JPEG methods) also need a separate JPEG toolbox,
  # which has its own license prompt; pre-stage it too (skip-check is its Makefile):
  mkdir -p "$C/jpeg_toolbox"
  cp /tmp/aer/octave/jpeg_toolbox/{jpeg_read.c,jpeg_write.c,Makefile,LICENSE} "$C/jpeg_toolbox/"
  ```
  (The downloaders short-circuit when the files already exist. The JPEG toolbox
  is compiled to `.mex` on first use; that too is cached.)
- **stegorex** CLI (this repo's `./stegorex` launcher).

## TensorFlow note (important on many-core hosts)

Aletheia's CNN init can **stall** with the default thread pool on hosts with many
cores (observed: 12+ min, ~0% CPU, futex wait). The harness pins
`OMP_NUM_THREADS`/`TF_NUM_INTRAOP_THREADS`/`TF_NUM_INTEROP_THREADS` to 4, which
makes init complete instantly. If you run `aletheia.py` by hand and it hangs, set
those env vars.

## Usage

```bash
# Full run (needs Octave): generate fixtures + score both detectors.
python3 tools/aletheia-eval/run_eval.py --covers ~/projects/stego

# Score fixtures that already exist (no Octave needed for the NN detector):
python3 tools/aletheia-eval/run_eval.py --skip-generate --detect nn

# Detection modes:
#   nn      EfficientNet-B0 A-model, Octave-free, direct signal (CSM-sensitive)
#   dci-si  reliability-estimated matched detection (needs Octave)
#   both    nn always + dci-si when Octave is available  (default)
```

Outputs (under `--out`, gitignored): `manifest.json` (fixtures + sha256),
`results.csv` (per-fixture verdicts/scores), `report.md` (detection-rate table).

## Scientific caveats (from Aletheia's own model docs)

- **Cover-source mismatch (CSM)** is the main limitation: the bundled models were
  trained on ALASKA2; on other covers accuracy can drop toward 0.5 (chance).
  DCI-SI estimates per-image trust and is the more reliable signal when Octave is
  available. Our fixtures are a different source than ALASKA2, so expect this.
- **Low payloads** (~0.05 bpp) are near the detection floor for J-UNIWARD/HILL
  even for Aletheia. Low-payload misses are expected, not a regression.
- Adaptive methods were trained at payloads **0.10–0.50**; defaults match that.
- stegorex `CLEAN` means "no evidence among checks that ran", not proof of
  cleanliness.

## Decision rule (from the recommendation this implements)

- If Aletheia detects what stegorex misses at meaningful payloads → wire it in as
  an **optional** steganalysis extra with graceful degradation (stegorex stays
  fully functional without it).
- If Aletheia is only competitive where we're already blind at trivial payloads,
  or CSM makes it unreliable on our covers → do **not** add a hard dependency.