# PNG pixel-LSB stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `png-lsb-01` (stegorex-red PLAN.md): the commodity L0
analogue — the low bit of every pixel byte in the IDAT raw stream (all
channels, scanline order, MSB-first, filter bytes skipped), IDAT
decompressed/modified/recompressed (zlib 9). 158,500 pixel bytes (36% of
the image) rewritten by ±1 LSB; high bits verified untouched.

Detector result (default invocation, tool 1.1.0): **GAP — battery blind.**
Verdict CLEAN, 0 findings, even though IMG-LSB-STATS, IMG-LSB-DECODE,
STAT-CHISQUARE, STAT-POV, IMG-QIM and IMG-RS-SYNDROME all ran and came
back negative. Natural-photo LSB noise masks single-bit changes; the
recompressed stream stays inside the natural distribution. A signed GAP
acceptance is recorded in the stegorex-red PLAN.md / plan Appendix B
(capacity 54,556 B on this carrier; detection path proposed: LSB-stream
carve + STGS sha256 verify — the MODEL-BITPLANE analogue for PNG — or
differential-vs-trusted-baseline). The family is **held out**: never used
to tune the future LSB check.

`stegorex-orig.json` is a copy of the shared pristine run (same file as
png-meta-0.1's pristine; both families share the carrier).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/cheese-lsb-0.1.png` (attacked) | 185,003 | `917432e72b77329e7af4996c7a338b29affd41ed13fd6e9694c57f696124c1d7` |
| `/home/david/projects/stego/cheese-0.1.png.orig` (pristine) | 149,182 | `edcb8ecd686c7ffd0f267a0a061764012bd7f6ec824e65907ca6a1efff5e0369` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)

Carrier provenance: `stegosaurus/test-corpus/fixtures/laboratoryb-stegosaurus/samples/cheese.png`
(400x273, 8-bit RGBA natural photo).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode png-lsb-01 \
    /home/david/projects/stego/cheese-0.1.png.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/cheese-lsb-0.1.png
```

Determinism verified (byte-identical across runs; zlib level fixed).
`ffmpeg` decodes the attacked file clean.

## Rev 3.8 update (2026-12-22): GAP-001 CLOSED

stegorex rev 3.8 landed `IMG-PNG-LSB-PLANE` (blue team Phase A): carves the
bit-0 plane of every pixel byte in the decompressed IDAT stream and runs the
MODEL-BITPLANE tier battery. Red-team verification run (independent A/B at
commit d2fb0df, reports archived as `*-rev38.json`): pristine CLEAN (0
findings); attacked SUSPECTED-STEGO at **MEDIUM** — sha256-verified container
carve, payload_sha256 `f3dd328b…` matches this registry (39,857 B), plus a
pdf-magic carve finding. GAP-001 acceptance retained as history.
