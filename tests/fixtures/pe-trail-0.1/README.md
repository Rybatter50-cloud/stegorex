# PE overlay stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `pe-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 3): the classic exe-stego overlay channel — the STGS container is
appended AFTER the end of the PE file (an overlay past the last section's
raw data). Windows loaders map the sections and ignore the overlay. This
is the Windows counterpart of elf-trail-01 and completes the exe-stego
group (pe/elf). Second family of Wave 3.

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine: verdict CLEAN, 0 findings. Attacked: verdict SUSPECTED-STEGO
with the delta findings:
- `TRIAGE-003` (MEDIUM): "39,901 byte(s) of trailing data after pe end at
  offset 1024" — the overlay path computes the PE structural end via
  `_pe_end` (end of the section table extended by section raw data) for an
  unsigned PE and flags the trailing container (>=16 bytes → MEDIUM).
- `TRIAGE-004` (LOW): embedded pdf signature carved at offset 44 inside
  the overlay (the container payload).
- `TRIAGE-001` (LOW): extension claim mismatch (pdf content).

Detection rides on the generic `TRIAGE-OVERLAY` path for an unsigned PE.
Two detector-side quirks recorded (record-only, no action requested):
1. `PE-005` — the format-specific overlay tier — only fires when a
   certificate table exists (`cert_size > 0`), so a normal unsigned PE's
   overlay is caught only by the generic path.
2. `_pe_end` absorbs ALL trailing data when a certificate table exists
   (`end = max(end, len(data))`), so a signed PE's overlay is invisible to
   `TRIAGE-003` too — the two checks interact oddly around certificates.

This family targets the unsigned case (`TRIAGE-003` MEDIUM).

Capacity: ~4.29 GB (overlay data is unbounded by the carrier; the limit
is the container's uint32 length field). The standard 39,857 B PDF
payload fits.

Validity bar: objdump (pe-x86-64 target, a real PE parser) parses the
header and section table (`pei-x86-64`, `.text` at VMA 0x140001000, file
off 0x200); objdump still parses the attacked file. No Windows host is
available for full load testing. Carrier: hand-built minimal PE32+
(x86-64, one `.text` section, no data directories, benign low-entropy
section content). Re-encoding the pristine reproduces the attacked file
byte-identically (40,925 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/pe-trail-0.1.exe` (attacked) | 40,925 | `6b299ea1ff5ee8af4a0ebb2dfcfcc01871480e7ddbcb5c15496b4c7c2553051e` |
| `/home/david/projects/stego/pe-sample-0.1.exe` (pristine) | 1,024 | `1001c9264ae4376c7b1bbea2758f5c3c6b69c6daacda5b1951f743892f052df3` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)