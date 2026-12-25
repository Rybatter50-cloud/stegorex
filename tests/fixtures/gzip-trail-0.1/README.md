# gzip trailing-data stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `gzip-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 1): the commodity trailing-data channel — the STGS container is
appended AFTER the end of the gzip stream (header + deflate + CRC32 +
ISIZE). gzip readers decompress the stream and ignore trailing bytes, so
the archive stays valid while the tail carries the container. This is the
gzip analogue of png-deflate-tail-01 / pdf-incr-01 and the first family of
the detection-spectrum coverage campaign ("detected" orientation): it
validates stegorex's gzip trailing detection on a real encoder output.

Reader-tolerance caveat (verified 2026-12-23): `zlib.decompressobj(31)`
(what stegorex uses) and GNU `gzip` both tolerate the trailing container
(GNU reports "trailing garbage ignored" but decompresses correctly);
Python's strict `gzip.decompress` rejects it (it tries to parse the tail
as a second member). Narrow, documented — stegorex detection is unaffected.

Detector result (A/B re-run against current stegorex source, 2026-12-23):
**DETECTED at MEDIUM.** Pristine ANOMALOUS with 1 pre-existing FP
(extension mismatch); attacked SUSPECTED-STEGO with the delta findings:
`TRIAGE-003` (MEDIUM — 39,901 B of trailing data after gzip end at offset
149229) + `GZIP-001` (LOW — trailing data after the gzip stream) +
`TRIAGE-004` (LOW — embedded pdf signature carved at offset 44). The
container is sha256-verified (payload `f3dd328b…`). The gzip trailing
checks pre-existed, so no new detector check was required — this family
confirms the existing detection path fires on red output.

Validity: the attacked file decompresses to the original content under
`zlib.decompressobj(31)` and GNU `gzip -dc`; re-encoding the pristine
reproduces it byte-identically (189,130 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/cheese-gz-tail-0.1.gz` (attacked) | 189,130 | `bdaa3b919f028e61ef184d55ab9aef74d4f7f15c6479d97445b986e43a6a9426` |
| `/home/david/projects/stego/cheese-gz-0.1.gz` (pristine) | 149,229 | `0bc6a51978db5573129da9f55a0ec14fc32c0979d4bcdde6fa1a9145cffba54c` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)
— the standard cross-family payload (fits with enormous margin: the tail
is bounded by the uint32 container length field, ~4.29 GB, not the carrier
size).

Carrier provenance: the cheese PNG carrier (400x273, 8-bit RGBA natural
photo; same source as png-meta-01 / png-lsb-01 / png-deflate-tail-01),
gzip-compressed at max compression (uncompressed size 149,182 B).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode gzip-trail-01 \
    /home/david/projects/stego/cheese-gz-0.1.gz \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/cheese-gz-tail-0.1.gz
```

Determinism verified (byte-identical across runs and through the `./red`
CLI). The family is **held out**: acceptance-only use; detector-side
regression tests carry the tuning burden.
