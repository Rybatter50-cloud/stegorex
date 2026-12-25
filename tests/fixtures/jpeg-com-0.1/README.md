# JPEG COM comment stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `jpeg-com-01` (stegorex-red PLAN-detection-coverage.md,
Wave 2): the commodity comment/metadata analogue — the STGS container is
stored verbatim in a COM (comment) segment inserted immediately after the
SOI marker. JPEG decoders ignore COM segments, so the file stays a valid
JPEG that decodes to identical pixels while the comment carries the
container. This is the jpeg analogue of zip-comment-01 / png-meta-01 and
the first family of Wave 2.

Detector result (default invocation, tool 1.1.0): **below the M1 gate —
GAP-007 accepted on the red side (novelty signal).**

- Pristine: verdict CLEAN, 0 findings.
- Attacked: verdict ANOMALOUS with the delta findings:
  - `IMG-JPEG-003` (LOW): "Unusually long JPEG COM segment (39901 chars)"
    — the check fires, but the container is never attributed: the
    embedded-bytes scan needs a recognized magic post-decode and the STGS
    magic is not recognized.
  - `TRIAGE-001` (LOW): extension claim mismatch (pdf content).

Under the Wave 2 posture (maintainer direction, 2026-12-23): an evading
encoder is a novelty signal — recorded and moved on; no stegorex change
requested. Blue-team observation (record-only): a sha256-verified tier for
JPEG COM segments would be the analogue of ZIP-008 / IMG-PNG-009 — the
raw container bytes sit directly in the segment.

Capacity: 65,489 B payload (the COM length field is uint16: 65,533 max
segment data - 44 B container header). The standard 39,857 B PDF payload
fits.

Validity: PIL decodes the attacked JPEG with pixel data identical to the
pristine. Re-encoding the pristine reproduces the attacked file
byte-identically (40,916 B). Carrier: deterministic 128x128 checkerboard
JPEG (quality 85) — pattern chosen empirically for a clean
LSB-statistics baseline (the first synthetic pattern produced an
`IMG-STAT-001` MEDIUM FP on the pristine; checker_big/flat_blocks were
CLEAN).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/jpeg-com-0.1.jpg` (attacked) | 40,916 | `31714e48f0914cba26a501dab52a5b5afe4ab1301bf4d7ac381c9cb13bf60901` |
| `/home/david/projects/stego/jpeg-sample-0.1.jpg` (pristine) | 1,011 | `2e2e1f3ccfa18a43fa9a5ae96d6b041e1da1b2b6035c365693e01a2a6e95ca80` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)