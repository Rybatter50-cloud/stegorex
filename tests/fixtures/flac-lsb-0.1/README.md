# FLAC PCM sample LSB stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `flac-lsb-01` (stegorex-red PLAN-detection-coverage.md,
Wave 2): 1 bit per PCM sample embedded in bit 0 of the low byte of each
s16le sample, in file (interleave) order, MSB-first per container byte —
the exact convention of wav-lsb-01 / GAP-002 and the detector's
AUD-LSB-PLANE carve definition. The encoder decodes the carrier FLAC to
PCM (ffmpeg), embeds the STGS container bits, and re-encodes (ffmpeg).
FLAC is lossless: the attacked file decodes to audio differing from the
carrier only in the embedded samples' LSBs (all diffs <=1, verified).
Third family of Wave 2.

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine: verdict CLEAN, 0 findings. Attacked: verdict SUSPECTED-STEGO
with exactly one finding:
- `AUD-STAT-001` (MEDIUM): "Audio PCM LSB statistical anomaly consistent
  with LSB embedding (fusion 0.670 >= threshold 0.5)".

The delta is exactly one attributable finding.

Red-team observations:
1. `AUD-STAT-001` fired on this synthetic carrier but was blind to
   wav-lsb-01's natural-audio carrier (GAP-002 lesson) — the
   statistics-check blindness is carrier-dependent; synthetic audio
   exposes LSB stego, natural audio masks it.
2. `AUD-LSB-PLANE` (the sha256-verified carve) is WAV-ONLY — the FLAC
   LSB path has no carve countermeasure; on natural audio a FLAC LSB
   family would be fully blind like GAP-002.
3. ffmpeg's FLAC encoder appends an 8 KiB zero PADDING block that trips
   `TRIAGE-006`/`TRIAGE-002` on otherwise-clean files. The encoder
   strips it post-encode (`redcore.flac.strip_padding`) so the A/B delta
   stays attributable to the embedding; the stripped file is valid and
   decodes to identical PCM (verified).

Capacity: 88,200 B payload on the fixture carrier (705,600 samples,
1 bit/sample; scales with sample count). The standard 39,857 B PDF
payload fits (319,208 of 705,600 sample bits used).

Carrier recipe (deterministic, documented for reproducibility): 8 s
440 Hz sine + LCG dither (±30), phase-shifted stereo (sin/cos channels)
→ ffmpeg FLAC → padding stripped. Re-encoding the pristine reproduces
the attacked file byte-identically (589,094 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/flac-lsb-0.1.flac` (attacked) | 589,094 | `cbab270943cfec4c869528d7a7d78b1a291a89099eb2b441774e6f8e5c71d273` |
| `/home/david/projects/stego/flac-sample-0.1.flac` (pristine) | 589,049 | `a292963e103b6d974061560f87eeeb81389a118ecac3907654ece06e4a2cc23f` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)