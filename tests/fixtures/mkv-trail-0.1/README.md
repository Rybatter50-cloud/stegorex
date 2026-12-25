# Matroska trailing-data stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `mkv-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 3): the commodity trailing-data channel — the STGS container is
appended AFTER the end of the Matroska (MKV) file. MKV readers parse the
EBML structure and ignore trailing bytes, so the file remains a valid
Matroska while the tail carries the container. Seventh family of Wave 3;
the video item (hevc/mkv) via the tractable container-trailing angle.

Detector result (default invocation, tool 1.1.0): **below the M1 gate —
GAP-013 accepted on the red side (novelty signal).**

- Pristine: verdict CLEAN, 0 findings (its single TRIAGE-IDENTITY run
  matches ".mkv" vs "mkv").
- Attacked: verdict ANOMALOUS with one finding:
  - `TRIAGE-001` (LOW): "Extension claim mismatch: '.bin' but content is
    pdf" — the trailing container's pdf payload is carved and analyzed as
    a child context (claimed ".bin" vs identified "pdf"), firing the
    extension mismatch.

Detection mechanism (verified): Matroska has no structural-end function in
stegorex's overlay path (absent from `_END_FUNCS`), so appended trailing
data is not flagged by the overlay tier. The only signal is the indirect
child-analysis mismatch above — the detection is real but soft (LOW), not
a direct MKV trailing check.

Under the Wave 3 posture (maintainer direction, 2026-12-23): an evading
encoder is a novelty signal — recorded and moved on; no stegorex change
requested. Blue-team observation (record-only): a structural-end function
for Matroska (EBML walk) would let the overlay tier (TRIAGE-003) flag MKV
trailing directly, the analogue of the gzip/tar/gif tiers.

Capacity: ~4.29 GB (trailing data is unbounded by the carrier; the limit
is the container's uint32 length field). The standard 39,857 B PDF
payload fits.

Validity: ffmpeg reads the attacked file (rc=0). Carrier: ffmpeg testsrc +
libx265 → matroska (frozen fixture; creation is not bit-deterministic
across runs — the muxer embeds a date — but the fixture is frozen and
hash-referenced, and the encoder (append) is deterministic given the
carrier). Re-encoding the pristine reproduces the attacked file
byte-identically (45,623 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/mkv-trail-0.1.mkv` (attacked) | 45,623 | `2b5b06d5f65fc28ffc5fffb16cac04bbee95c3a4b872b11cdb89d0dc4d98fa8e` |
| `/home/david/projects/stego/mkv-sample-0.1.mkv` (pristine) | 5,722 | `8313ac99a22e6f4f2843eeb9479a3dcacc39c3ac5fcf11d27c819d2c0139878d` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)