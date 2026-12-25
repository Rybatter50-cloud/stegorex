# PNG trailing-DEFLATE polyglot stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `png-deflate-tail-01` (stegorex-red PLAN.md): the
tweetable-polyglot-png technique (verified 2026-12-22) — the STGS container
is appended AFTER the end of the zlib stream but INSIDE the last IDAT chunk
(chunk length + CRC updated). PNG decoders inflate to the end of the zlib
stream and ignore trailing bytes, so the image renders byte-identically
while the tail carries the container. This is the commodity
platform-evasion channel: Twitter/Imgur do not strip trailing DEFLATE data
provided the image is not re-encoded.

Spike finding baked into the encoder: the cheese carrier has **19 IDAT
chunks forming one zlib stream**; the tail must be appended to the LAST
chunk — appending to a middle chunk corrupts the stream (inflate error -3,
observed during the spike).

Detector result (default invocation, tool 1.1.0, rev 3.9 baseline):
**GAP — battery blind except one LOW carve.** Pristine CLEAN (0 findings);
attacked ANOMALOUS with a single delta finding: `TRIAGE-001` (LOW) — the
payload is carved and identified as pdf. The container sits inside the
declared IDAT length, so structural checks cannot see it, and no rendered
pixel changes, so statistics are blind by construction. A signed GAP
acceptance **GAP-004** is recorded in the stegorex-red PLAN.md §6.1
(capacity ~4 GiB; detection path: DEFLATE-tail scan + STGS sha256-verify —
the rev 3.9 shared `stgs_container` helper closes this — or
differential-vs-trusted-baseline). The family is **held out**: never used to
tune the future DEFLATE-tail check.

Validity: `ffmpeg` decodes the attacked file clean; ImageMagick `identify`
parses it (400x273, 8-bit sRGB).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/cheese-tail-0.1.png` (attacked) | 189,083 | `5e94a902e4b875c59fb7048e68ec70750ef7877ebdabbe4364c5cc71469e3e4b` |
| `/home/david/projects/stego/cheese-0.1.png.orig` (pristine) | 149,182 | `edcb8ecd686c7ffd0f267a0a061764012bd7f6ec824e65907ca6a1efff5e0369` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)
— the standard cross-family payload (fits: the tail is bounded by the uint32
container length field, not the carrier size).

Carrier provenance: same cheese carrier as png-meta-01 / png-lsb-01
(400x273, 8-bit RGBA natural photo; 19 IDAT chunks).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode png-deflate-tail-01 \
    /home/david/projects/stego/cheese-0.1.png.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/cheese-tail-0.1.png
```

Determinism verified (byte-identical across runs).

## Rev 3.10 update (2026-12-22): GAP-004 CLOSED

The blue team landed `IMG-PNG-009` (stegorex rev 3.10): a trailing-DEFLATE
tail scan + sha256-verified container check. Red-team verification run
(independent A/B; reports archived as `*-rev310.json`) confirms: pristine
CLEAN (0 findings); attacked SUSPECTED-STEGO at **MEDIUM** via
`IMG-PNG-009` — sha256-verified STGS container in the trailing DEFLATE tail
of the IDAT stream, payload_sha256 `f3dd328b…` matching this registry.
GAP-004 acceptance retained as history. The family is no longer sub-gate.
