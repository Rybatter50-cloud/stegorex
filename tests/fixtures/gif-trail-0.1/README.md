# GIF trailing-data stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `gif-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 1): the commodity trailing-data channel — the STGS container is
appended AFTER the GIF end-of-file trailer byte (0x3B). GIF readers stop
at the trailer and ignore trailing bytes, so the file stays valid while
the tail carries the container. This is the gif analogue of
gzip-trail-01 / tar-trail-01 / png-deflate-tail-01 and the fourth family
of the detection-spectrum coverage campaign ("detected" orientation).

Carrier: deterministic 128x128 palette GIF (PIL, smooth-diagonal pixel
pattern `((x+y)//8) % 6`, fixed palette). The pattern was chosen
empirically for a clean LSB-statistics baseline: an earlier pattern
produced an `IMG-STAT-001` MEDIUM false positive on the pristine; three
alternates were CLEAN and this one shipped.

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine: verdict CLEAN, 0 findings. Attacked: verdict SUSPECTED-STEGO
with the delta findings:
- `TRIAGE-003` (MEDIUM): "39,901 byte(s) of trailing data after gif end
  at offset 1570" — the overlay path computes the gif structural end via
  `_gif_end` (block walk to the 0x3B trailer) and flags the trailing
  container (>=16 bytes → MEDIUM).
- `TRIAGE-004` (LOW): embedded pdf signature carved at offset 44 inside
  the trailing blob (the container payload).
- `TRIAGE-001` (LOW): extension claim mismatch (pdf content).

The container is sha256-verified (payload `f3dd328b…`). The trailing
check pre-existed (generic overlay tier), so no new detector check was
required — this family confirms the existing detection path fires on red
output.

Plan deviation (recorded): the coverage plan's gap analysis suggested
"LSB / per-frame" for gif (`IMG-GIF-FRAMES`, effort M). The trailing
channel shipped instead (effort S): `_gif_end` + `TRIAGE-003` is a proven,
reliable MEDIUM path (validated twice in this campaign), while the
per-frame LSB path carries empirical risk (fusion statistics on synthetic
frames, palette-index semantics). The per-frame LSB variant remains a
future option — it is the only way to exercise `IMG-GIF-004`, the one gif
check this family does not trigger.

Validity: PIL decodes the attacked GIF with pixel data identical to the
pristine. Re-encoding the pristine reproduces the attacked file
byte-identically (41,471 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/gif-trail-0.1.gif` (attacked) | 41,471 | `9cbeaa594983371b6fa85d5481d83042122cee462a42fe19a1f526b40216a663` |
| `/home/david/projects/stego/gif-sample-0.1.gif` (pristine) | 1,570 | `e1cfc9806f2fa458b6ecf230ebb3304c95fcdcd96d5f3dd87bbc2ceb5fef4fb5` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)