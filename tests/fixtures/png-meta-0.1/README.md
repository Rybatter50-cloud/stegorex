# PNG metadata-chunk stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `png-meta-01` (stegorex-red PLAN.md): the commodity L0
analogue — an `zTXt` chunk with keyword "Comment" inserted after IHDR,
carrying keyword NUL + method 0 + zlib(STGS container) with the standard
test payload. No pixel data is touched (verified byte-identical IDAT).

Detector result (default invocation, tool 1.1.0): **DETECTED at LOW** —
`IMG-PNG-005` flags the 39,901-char zTXt chunk; verdict ANOMALOUS.
Pristine is CLEAN. LOW is below the MEDIUM gate: upgrade path is to carve
the decompressed zTXt and sha256-verify the STGS container (severity
upgrade), or convert to a signed GAP if the M1 threshold does not apply
to PNG carriers.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/cheese-meta-0.1.png` (attacked) | 186,302 | `ddbbbb49aaf78a60011439e56ed28482ef6aed576b4e43fd662d50c14cab9dd8` |
| `/home/david/projects/stego/cheese-0.1.png.orig` (pristine) | 149,182 | `edcb8ecd686c7ffd0f267a0a061764012bd7f6ec824e65907ca6a1efff5e0369` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)
— the same payload as all other fixture families.

Carrier provenance: `stegosaurus/test-corpus/fixtures/laboratoryb-stegosaurus/samples/cheese.png`
(400x273, 8-bit RGBA natural photo).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode png-meta-01 \
    /home/david/projects/stego/cheese-0.1.png.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/cheese-meta-0.1.png
```

Determinism verified (byte-identical across runs). `ffmpeg` decodes the
attacked file clean.

## Rev 3.9 update (2026-12-22)

Red-team verification run (independent A/B at commit df13d0c; reports
archived as `*-rev39.json`) confirms the rev 3.9 work: sha256-verified
container findings now fire on the attacked fixture (payload hash matches
this registry exactly), pristine behaviour unchanged (documented
pre-existing findings retained as context).
