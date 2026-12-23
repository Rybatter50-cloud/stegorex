# Evaluation: stegosphere (candidate dependency for stegorex)

**Date:** 2026-12-23 · **Evaluated by:** Blue Team ·
**Verdict: abandoned — do NOT integrate. (Final, 2026-12-23: user decided to
abandon stegosphere; the adaptive-technique study will be revisited in a
different project. The eval venv `~/.venvs/stegosphere-eval` has been removed.)**

stegosphere 1.3 — a steganography + steganalysis library for arbitrary NumPy
arrays (images, audio, video, TTF fonts).
Repo: https://github.com/Maximilian-Koch/stegosphere ·
Docs: https://maximilian-koch.github.io/stegosphere/

Embedding schemes: LSB (replacement/matching), BPCS, VD (value differencing),
echo hiding (audio). Cost functions: HILL, WOW. Payload framing: Delimiter,
Elias-Gamma, FixedHeader, FixedLength, Unary. Tools: compression, encryption,
Hamming ECC, multi-file. Analysis: accuracy, capacity, detectability,
efficiency, imperceptibility, robustness. C (ctypes) backend for LSB.

## The size-estimation question (why we looked)

**Short answer: not yet useful — the interesting part is a stub.**

- `analysis.capacity.max_capacity_estimator` raises `NotImplementedError`
  (docstring: "In future versions, this should include heuristics…").
- `bits_per_value` / `payload_ratio` / `bits_per_value_used` are one-line
  division wrappers.
- `LSB.max_capacity` is `array.size * bits` (trivial).
- `detectability.random_detector` literally returns `random.randint(0, 1)`
  ("for testing").
- What *does* work for size: **payload framing + `LSB.extract`** recovers the
  exact payload size — but only for payloads framed the stegosphere way
  (round-trip verified: 450/450 bytes, with and without a PRNG seed). For
  third-party LSB stego without framing you get a raw bit dump, no size.
- `detectability.sp` (Sample Pairs Analysis, Dumitrescu et al. 2002) is a real
  classic attack, but a simplified 2D column-pair variant: it returned -1
  (undetermined) on our grayscale covers and β̂ ≈ 0.04–0.06 per channel on our
  LSB fixtures — directionally plausible, not accurate. stegorex's own
  IMG-STAT-001 already estimates LSB-class payload size, so stegosphere adds
  nothing here.

## License & health (integration risk)

- **License: GPL-3.0-or-later**, declared only in `pyproject.toml`
  (`license = {text = ...}`); there is **no LICENSE file** at the repo root, so
  GitHub reports `license: null`. stegorex is **MIT**. An in-process import at
  distribution time raises copyleft/derivative-work questions; stegorex's
  established pattern for external GPL tools (steghide, outguess) is
  **subprocess / optional-extra**, which sidesteps that.
- **Maintenance:** last push 2025-07-21 (~17 months ago), 14 stars / 0 forks /
  2 watchers, single maintainer (academic; contact is a student e-mail),
  0 open issues, "Development Status: 4 - Beta". Bus factor 1.
- **Packaging bugs found during this eval:**
  - The `[complete]` extra is broken: the key is misspelled
    `optional-depenencies`, so `pip install stegosphere[complete]` installs
    nothing.
  - The C backend is **Windows-only**: `LSB.py` hardcodes `backend/lsb.dll`
    (no platform detection); on Linux it fails with "invalid ELF header" and
    silently falls back to the Python backend (correct but slow). `LSB_c.c` is
    shipped and compilable, but the loader never looks for a `.so`.
  - `requires-python >= 3.6` (stale metadata; runs fine on 3.12).
- Positives: 8 test modules ship; core LSB embed/extract round-trips cleanly.

## Where it could actually help stegorex

1. **Framed-LSB payload recovery** — if a detected LSB payload uses a known
   framing (stegosphere's or a compatible one), `LSB.extract` + the framer
   recovers exact content and size. A nice-to-have report bonus; narrow reach.
2. **Red-team fixture generation (offline, no stegorex dependency)** — BPCS,
   VD and echo hiding are ready-made schemes we do not currently cover, and
   they are pure Python (no Octave). Could seed new red families (e.g.
   value-differencing, BPCS) cheaply. The HILL/WOW costs + selectors also allow
   DIY adaptive embedders.
3. **Imperceptibility/robustness metrics** (PSNR etc.) — report context only.

## Recommendation

- **Do not add stegosphere as a core/hard dependency.** The size-estimation
  functions we hoped for are stubs; the library is a low-maintenance solo
  project; it is GPL-3 vs our MIT; and its C backend is broken on Linux.
- **If framed-LSB payload recovery becomes a real need:** integrate via
  subprocess/optional-extra (the steghide pattern) with graceful degradation,
  or vendor the small framing schemes under MIT attribution.
- **Independent of stegorex:** consider stegosphere offline as a red-team
  fixture source for BPCS/VD/echo-hiding families.