# Evaluation: Aletheia as an adaptive-steganography detector for stegorex

**Date:** 2026-12-23 · **Evaluated by:** Blue Team ·
**Verdict: do NOT add Aletheia as a hard/core dependency. The blind spot it
targets is real, but out-of-the-box Aletheia does not reliably fix it on
arbitrary covers. Revisit only with cover-source-specific trained models.**

This is the evaluation run recommended before committing to wire Aletheia
(daniellerch/aletheia) in as an optional steganalysis extra. Harness:
`tools/aletheia-eval/` (commit `752a5de`, parser fixes `e23f8c8`). Raw
artifacts (manifest, per-fixture CSV, outputs) live in `tools/aletheia-eval/out/`
(gitignored); this doc is the summary + decision.

## Method

- **Fixtures:** 14 Samsung Galaxy A20e phone photos, downscaled to 512 px.
  Adaptive stego generated with Aletheia's own simulators: S-UNIWARD, HILL
  (spatial/PNG) and J-UNIWARD (JPEG), at payloads 0.1 / 0.25 / 0.5. Verified
  real embedding by pixel diff (e.g. HILL@0.5 changes 60,749 LSB-plane bits).
- **Detectors:** stegorex's full battery (verdict from JSON); Aletheia's
  EfficientNet-B0 A-model (`effnetb0-predict`) and DCI-SI.
- **Controls:** the same 14 covers with NO stego, run through all detectors,
  to measure false-positive (FP) baselines and per-image lift.

## Results

Raw detection (threshold 0.5), n=14 per cell:

| method | payload | stegorex | Aletheia NN | Aletheia DCI-SI |
|---|---|---|---|---|
| S-UNIWARD | 0.1 / 0.25 / 0.5 | 1/14 | 14/14 | 14/14 |
| HILL | 0.1 / 0.25 / 0.5 | 1/14 | 14/14 | 14/14 |
| J-UNIWARD | 0.1 | 1/14 | 14/14 | 13/14 |
| J-UNIWARD | 0.25 | 2/14 | 14/14 | 14/14 |
| J-UNIWARD | 0.5 | 1/14 | 13/14 | 14/14 |

The raw numbers look like Aletheia wins across the board. **The FP baselines
show why that is misleading:**

- stegorex on bare covers: 1/14 SUSPECTED-STEGO (a false positive —
  IMG-STAT-001 flags resize artifacts), 3/14 ANOMALOUS, 10/14 CLEAN. So
  stegorex's ~1/14 on stego fixtures is cover noise, not adaptive detection:
  **stegorex is effectively blind to S-UNIWARD/HILL/J-UNIWARD (≈0/14 true).**
- Aletheia NN on bare covers: **~14/14 flagged >0.5** for every model. Its
  "14/14 detection" of stego is indistinguishable from its FP behavior on
  clean covers.
- Aletheia DCI-SI on bare covers: **13–14/14 predicted stego**, median
  confidence 0.50–0.87. DCI-SI's confidence means "model is consistent", not
  "model is correct" — under cover-source mismatch (CSM) it is consistently
  wrong.

**Per-image lift** (stego score − bare-cover score, same model + cover) — the
only honest discriminator here:

| method | payload | mean lift | lifted >0.1 |
|---|---|---|---|
| S-UNIWARD | 0.1 / 0.25 / 0.5 | +0.001 / +0.004 / +0.002 | 0/14 |
| HILL | 0.1 / 0.25 / 0.5 | +0.001 / −0.001 / +0.001 | 0/14 |
| J-UNIWARD | 0.1 | +0.067 | 3/14 |
| J-UNIWARD | 0.25 | +0.109 | 6/14 |
| J-UNIWARD | 0.5 | +0.116 | 7/14 |

## Interpretation

1. **The blind spot is real.** stegorex does not detect adaptive image
   steganography at any payload tested. Confirmed.
2. **Aletheia out-of-the-box does not reliably fix it.** The bundled models
   were trained on ALASKA2; on these phone photos they saturate (everything
   scores >0.5), so spatial methods show ~zero lift. This is exactly the CSM
   limitation Aletheia's own docs warn about (their S-UNIWARD model scores
   0.500 = chance on BOSSbase).
3. **J-UNIWARD is the one real signal.** Lift grows with payload (+0.07 →
   +0.12; 3 → 7 of 14 images lifted >0.1). The JPEG domain survives CSM
   better than the spatial domain — a hint, not a win.

## Decision

- **No hard dependency.** Out-of-the-box accuracy is source-dependent and, on
  arbitrary covers, Aletheia would flag nearly everything — worse than useless
  as a silent always-on check.
- **The gap is real, though.** If adaptive-stego detection becomes a priority,
  the right path is *not* "drop Aletheia in", but:
  - train Aletheia models on stegorex's target cover sources (it supports
    this), which should turn the J-UNIWARD hint into real discrimination; and/or
  - use Aletheia as an **optional extra gated by DCI-SI** + source-specific
    models, degrading gracefully when no trained model matches the cover.
- **Follow-up worth doing:** re-run this eval with models trained on (or covers
  closer to) the deployment domain, and decide whether adaptive-stego
  detection is a real user need before any integration work.

## Operational notes (for repro)

- TF CNN init stalls on many-core hosts unless `OMP_NUM_THREADS` /
  `TF_NUM_INTRAOP_THREADS` / `TF_NUM_INTEROP_THREADS` are pinned (harness does
  this).
- Aletheia's first-use Octave downloads prompt interactively for a license;
  pre-stage `aletheia-cache/octave/` and `aletheia-cache/jpeg_toolbox/` from
  aletheia-external-resources to run headless (harness README documents this).
- Covers must be downscaled (~512 px) or Octave embedding is ~50× slower.