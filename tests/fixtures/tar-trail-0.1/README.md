# Tar trailing-data stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `tar-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 1): the commodity trailing-data channel — the STGS container is
appended AFTER the tar end-of-archive marker (two 512-byte zero blocks).
tar readers stop at the marker and ignore trailing bytes, so the archive
stays valid while the tail carries the container. This is the tar analogue
of gzip-trail-01 / png-deflate-tail-01 and the second family of the
detection-spectrum coverage campaign ("detected" orientation): it validates
stegorex's tar trailing detection on a real encoder output.

Carrier: deterministic USTAR tar (fixed metadata mtime/uid/gid/uname/gname=0/'',
sorted members) of three sample files (153,600 B incl. terminator).

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine ANOMALOUS with 2 pre-existing findings (TRIAGE-006 zero-run INFO +
TRIAGE-001 extension mismatch); attacked SUSPECTED-STEGO with the delta
findings:
- `TRIAGE-003` (MEDIUM): "39,901 byte(s) of trailing data after tar end at
  offset 153600" — the overlay path computes the tar structural end via
  `_tar_end` and flags the trailing container (>=16 bytes → MEDIUM).
- `TRIAGE-004` (LOW): embedded pdf signature carved at offset 44 inside the
  trailing blob (the container payload).

The container is sha256-verified (payload `f3dd328b…`). The trailing check
pre-existed (generic overlay tier), so no new detector check was required —
this family confirms the existing detection path fires on red output.

Blue-team observation: tar has no trailing-specific check of its own (unlike
GZIP-001 for gzip); detection rides entirely on the generic TRIAGE-OVERLAY
path. A tar-specific trailing tier would be the explicit analogue of
GZIP-001 — recorded as an observation, not a requirement.

Validity: GNU `tar -tf` lists the attacked file cleanly (rc=0) and
`tar -xf` extracts all three members byte-identical to the originals.
Re-encoding the pristine reproduces the attacked file byte-identically
(193,501 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/cheese-tar-tail-0.1.tar` (attacked) | 193,501 | `fe4f016b9052fcd59d26f751b08011e65e54801e0c0f61e4d6acd59d80398652` |
| `/home/david/projects/stego/cheese-tar-0.1.tar` (pristine) | 153,600 | `b5263b70eb70c2113866a3e37f87177fa85ca2396a6a0cd3acf2a31b08f28c1e` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)