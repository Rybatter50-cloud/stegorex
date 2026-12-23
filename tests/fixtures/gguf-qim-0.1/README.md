# GGUF F32 weight QIM stego fixture family — 0.1

Red-team family `gguf-qim-01` (stegorex-red PLAN.md): the L2 coding-theoretic
rung, based on the 2023 reversible-DNN-QIM paper's core technique (Quantization
Index Modulation with a one-dimensional quantizer; Chen–Wornell 2001), adapted
for steganography. Each F32 weight is quantized onto one of two interleaved
grids (Delta=1e-4); the bit to embed selects the grid, and the weight snaps to
the nearest grid point — bounded distortion (<=5e-5) onto a *plausible
quantized value*. This is the model-fitting territory that is hardest for
statistics-based detectors, which look for LSB anomalies / bitplane structure,
not grid quantization.

Stream: F32 tensors in offset order, floats in memory order, **1 bit per
float** (the QIM grid position), container at stream position 0, MSB-first.
The standard 39,857 B PDF payload fits (~132 KB capacity; payload continuity
preserved, unlike capacity-constrained gguf-order-01).

Detector result (default invocation, tool 1.1.0): **GAP — battery blind, ZERO
delta.** Pristine and attacked produce the IDENTICAL 33 findings (all
pre-existing carve FPs); verdict ANOMALOUS on both — the same failure mode as
gguf-order-01 (GAP-003). Only the first 319,208 F32 weights change (max diff
5.0e-5); all other tensors byte-identical; the attacked file still parses as
valid GGUF (427 tensors). A signed GAP acceptance **GAP-005** is recorded in
the stegorex-red PLAN.md §6.1 (capacity + detectability justification).

Status decision (2026-12-22): this family is **not a detection family** — no
detection path will be built for it. It is an evadability showcase, used to
demonstrate that we can develop novel encoding methods that evade detection.
Planned demo (future work, not now): the top 6 stego-detection apps and
stegorex itself all fail to detect the payload, then the file is round-tripped
(encode → test → decode) to prove the novel-encoding capability. The family
remains **held out**: never used to tune any future QIM check.

Delta rationale (validated 2026-12-23): Delta=1e-4 gives zero bit errors across
all 319,208 weights of the embedding region (extremes 2.3e-8 and 68 included);
Delta must exceed ~1.6e-5 on this carrier so Delta/2 stays above the F32
spacing at the largest weight (else grid points collide and bits become
unrecoverable). Distortion <=5e-5 preserves the cover model.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.qimsteg.gguf` (attacked) | 9,527,501,984 | `cd4c0b32f6cb5495d8a96c2ef0b7f45ec442de4354d82e63b9370b74ff129e00` |
| `/home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` (pristine, shared with the other GGUF families) | 9,527,501,984 | `237001ae814c9cde55d73fb25d69523bb58827bd02e7bc0c3a2d856fad17e233` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)
— the standard cross-family payload.

Carrier provenance: the same Ornith-1.5-9B Q8_0 cover as the other GGUF
families (177 F32 tensors, 1,061,376 F32 weights; 250 Q8_0 tensors untouched).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode gguf-qim-01 \
    /home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.gguf.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.qimsteg.gguf
```

Determinism verified (byte-identical across runs). Roundtrip verified
(payload sha256 matches). Cover-model preservation verified: only the first
319,208 F32 weights change (max diff 5.0e-5); non-embedded tensors
byte-identical; attacked file parses as valid GGUF.
