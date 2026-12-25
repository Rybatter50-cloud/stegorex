# 7z trailing-data stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `7z-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 2): the commodity trailing-data channel — the STGS container is
appended AFTER the end of the 7z file. 7z readers stop at the declared
end and ignore trailing bytes, so the archive stays valid while the tail
carries the container. Sixth and final family of Wave 2.

Detector result (default invocation, tool 1.1.0): **below the M1 gate —
GAP-011 accepted on the red side (novelty signal + QA finding).**

- Pristine: verdict ANOMALOUS with 2 LOW findings — but these are
  detector-bug false positives, not embedding signals:
  - `7Z-001`: "32 byte(s) after the 7z header/stream"
  - `7Z-001`: "7z next-header CRC mismatch"
- Attacked: verdict ANOMALOUS — the same 2 findings with the trailing
  evidence grown by exactly the container size ("39933 byte(s) after the
  7z header/stream" = 32 + 39,901) + `TRIAGE-001` (pdf content mismatch).

**QA finding (the valuable output here):** stegorex `7Z-STRUCT`
misinterprets `next_header_offset` — it reads it as an absolute offset,
but the 7z spec stores it relative to the end of the 32-byte signature
header. Every normal 7z file therefore trips a CRC mismatch (the CRC is
read from the wrong position) + a spurious 32-byte "trailing" region
(declared_end misses the +32). The A/B baseline is therefore confounded,
and the attribution is the evidence-size delta (= container size).

Under the Wave 2 posture (maintainer direction, 2026-12-23): an evading
encoder is a novelty signal — recorded and moved on; no stegorex change
requested. Blue-team observations (record-only): (1) fix the off-by-32
(header at 32 + next_off per spec) and the two pristine FPs disappear;
(2) a sha256-verified trailing tier for 7z would be the analogue of the
gzip/tar/gif trailing tiers.

The RAR variant remains a future option — carrier creation needs the
proprietary `rar` tool (only `unrar` extraction is available locally);
the detector's RAR-STRUCT check exists and should be exercised when a
RAR carrier can be produced.

Capacity: ~4.29 GB (trailing data is unbounded by the carrier; the limit
is the container's uint32 length field). The standard 39,857 B PDF
payload fits.

Validity: `7z t` passes on both files (rc=0). Re-encoding the pristine
reproduces the attacked file byte-identically (40,078 B). Carrier recipe
documented (content file with fixed mtime 2026-01-01, `7z a` default
LZMA2).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/7z-trail-0.1.7z` (attacked) | 40,078 | `8052a97dc471df3bdb8a39dd034fec53489b3d13a7617658e2239d8753dc5703` |
| `/home/david/projects/stego/7z-sample-0.1.7z` (pristine) | 177 | `5773fa2b1523394174c85d5405832d483d7720d94024121214979feff12bfe72` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)