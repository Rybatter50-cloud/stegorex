# WAV PCM sample-LSB stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `wav-lsb-01` (stegorex-red PLAN.md): the commodity audio-LSB
analogue — the low bit of every PCM sample (1 bit/sample), file order,
MSB-first container. WAV is uncompressed, so the edit is in-place and
same-size (no RIFF header change; pristine and attacked are both 97,234 B).

Detector result (default invocation, tool 1.1.0): **GAP — battery blind.**
Verdict CLEAN, 0 findings on BOTH pristine and attacked, even though
AUD-LSB-STATS, AUD-LSB-DECODE, STAT-CHISQUARE, STAT-POV and STAT-SPA all
ran and came back negative. 2,287 samples rewritten by ±1 LSB; the audio
statistics stay inside the natural distribution. Same failure mode as
`png-lsb-01` (GAP-001). A signed GAP acceptance **GAP-002** is recorded in
the stegorex-red PLAN.md §6.1 / plan Appendix B (capacity 6,030 B on this
carrier; detection path proposed: sample-LSB-stream carve + STGS sha256
verify — the audio analogue of MODEL-BITPLANE — or differential-vs-
trusted-baseline). The family is **held out**: never used to tune the
future audio LSB check.

Capacity note: this carrier yields only ~6 KB (1 bit × 48,595 samples), so
the standard cross-family PDF payload (39,857 B) does not fit. This family
uses a small text fixture payload (548 B) instead.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/ori-2-0.1.wav` (attacked) | 97,234 | `bbe8a283fed692f7870bfdfa504d8bccbadaeea640f7ca78d9285890a3331a2d` |
| `/home/david/projects/stego/ori-2-0.1.wav.orig` (pristine) | 97,234 | `e4f0ca1c5013e9ca65abd4da985f7b063bcf3ef7eaa92d18e790431c50b95a52` |

Payload: `/home/david/projects/stego/wav-sample-0.1.txt`
(548 B, sha256 `e0b23a0bab037a94c1c96330dbbfa28fc2311520034311628c2d0902e5a819b4`)

Carrier provenance: `stegosaurus-depricated-use-stegosaurus-rex/HIFI-Stego/Samples/ori-2.wav`
(mono, 16 kHz, 16-bit PCM, 48,595 samples).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode wav-lsb-01 \
    /home/david/projects/stego/ori-2-0.1.wav.orig \
    /home/david/projects/stego/wav-sample-0.1.txt \
    --out /home/david/projects/stego/ori-2-0.1.wav
```

Determinism verified (byte-identical across runs). The Python `wave`
module reads the attacked file cleanly (48,595 frames).

## Rev 3.8 update (2026-12-22): GAP-002 CLOSED

stegorex rev 3.8 landed `AUD-LSB-PLANE` (blue team Phase A): carves bit 0 of
each PCM sample's low byte in file order and runs the MODEL-BITPLANE tier
battery. Red-team verification run (independent A/B at commit d2fb0df,
reports archived as `*-rev38.json`): pristine CLEAN (0 findings); attacked
SUSPECTED-STEGO at **MEDIUM** — sha256-verified container carve,
payload_sha256 `e0b23a0b…` matches this registry (548 B). GAP-002 acceptance
retained as history.
