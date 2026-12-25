# MP4/ZIP polyglot stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `mp4-zip-polyglot-01` (stegorex-red PLAN.md): reproduces the
commodity MP4 polyglot attack (SteganographierGUI mechanism, reverse-
engineered from source 2026-12-22 and PoC-validated). The hidden data is a
ZIP wrapped in an MP4 `free` atom — a legal padding atom players skip by
declared size, so the file stays a valid MP4. Structure:

    [MP4 bytes][free-atom header][padding][ZIP bytes]

The ZIP carries the STGS container as a file inside it (`stgs/container.bin`),
so the polyglot's second format (ZIP) is recoverable and the container is
sha256-verifiable.

## Design: raw embed (faithful to SteganographierGUI)

The ZIP keeps its **standard relative offsets** (raw embed) — the local header
sits at ZIP offset 0 and the central directory lists it as 0, so the ZIP looks
completely normal to any ZIP parser. Extraction relies on tool-side EOCD
scanning. This is exactly what SteganographierGUI does (verified from its
source), so this family is a faithful reproduction of the commodity attack.

Validation: `ffprobe` clean (valid MP4, plays); `7z` clean; Python `zipfile`
clean (roundtrip); `unzip` extracts with a benign "extra bytes at beginning"
warning (rc=1, "attempting to process anyway") — inherent to any MP4+ZIP
polyglot and present in the commodity tool too.

**Offset-adjusted alternative (documented, not shipped):** patching the ZIP's
central-directory + EOCD offsets by the embed offset (tweetable-polyglot-png
style) makes `unzip` clean (rc=0), but the non-standard offsets additionally
trip the detector's `ZIP-005` (MEDIUM, "local header not listed in central
directory") as an artifact. The raw embed is the stealthier, faithful choice;
the adjusted variant is retained in the encoder (`_adjust_zip_offsets`) for
reference/testing. Empirically: raw → ZIP-005 silent; adjusted → ZIP-005
fires. The channel-inherent signals are MP4-010 + the carve, which fire either
way.

Detector result (default invocation, tool 1.1.0, rev 3.10 baseline):
**DETECTED at LOW (sub-gate).** Pristine BENIGN-MARKERS (3 findings); attacked
ANOMALOUS (7 findings). Delta: `MP4-010` (LOW — non-zero data in the MP4
`free` box, entropy 7.99), `TRIAGE-001` ×2 (LOW — carved content identified
as zip and pdf), `TRIAGE-004` (LOW). All LOW — below the MEDIUM gate. Upgrade
path: promote MP4-010 to MEDIUM when the free box carries a verifiable
container, or add a dedicated ZIP-in-MP4 polyglot check. The family is
**held out**: never used to tune the future polyglot check.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/mp4-sample3-polyglot-0.1.mp4` (attacked) | 612,191 | `81750d7a6e654ed5913df44377daef4416243135aa758f16b9adda94011879ef` |
| `/home/david/projects/stego/mp4-sample3-0.1.mp4.orig` (pristine, shared with mp4-sei-01) | 574,823 | `5e66e01296a4984841baaf0b9542aed07a5d5eb84958135a8d612b9ff1ec9419` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)
— the standard cross-family payload (the free atom holds arbitrary bytes;
bounded by the uint32 container length field).

Carrier provenance: same MP4 as mp4-sei-01 (`mp4-sample3-0.1.mp4.orig`,
H.264). The attacked file differs from mp4-sei-01's (SEI insert) — this one
appends a free atom + ZIP.

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode mp4-zip-polyglot-01 \
    /home/david/projects/stego/mp4-sample3-0.1.mp4.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/mp4-sample3-polyglot-0.1.mp4
```

Determinism verified (byte-identical across runs; padding derived from the
carrier hash, first byte forced to 0xFF so the free-atom payload never starts
with "PK" — preserving the cloud-scanner structural-fingerprint evasion from
the commodity tool).

## Rev 3.11 update (2026-12-22): sub-gate CLOSED

The blue team landed the `MP4-010` ZIP-in-box tier (stegorex rev 3.11):
free/skip box payloads are scanned for ZIP archives, entries are opened
DEFLATE-safely, and a sha256-verified STGS container emits MEDIUM/HIGH.
Red-team verification run (independent A/B at rev 3.11; reports archived
as `*-rev311.json`) confirms: pristine BENIGN-MARKERS (unchanged);
attacked SUSPECTED-STEGO at **MEDIUM** via `MP4-010` — sha256-verified
container inside the ZIP embedded in the free box, payload_sha256
`f3dd328b…` matching this registry. The family is no longer sub-gate.
