# ELF overlay stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `elf-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 3): the classic exe-stego overlay channel — the STGS container is
appended AFTER the end of the ELF file (an overlay past the section
header table). The kernel loads the program via the program headers and
ignores the overlay; readelf parses the file normally; the executable
still runs. First family of Wave 3 (exe stego; per §5 phasing pe/elf
leads Wave 3).

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine: verdict CLEAN (3 INFO zero-run findings — normal section
padding; INFO does not escalate). Attacked: verdict SUSPECTED-STEGO with
the delta findings:
- `TRIAGE-003` (MEDIUM): "39,901 byte(s) of trailing data after elf end
  at offset 15784" — the overlay path computes the ELF structural end
  via `_elf_end` (end of the section header table, extended by sections
  beyond it) and flags the trailing container (>=16 bytes → MEDIUM).
- `TRIAGE-004` (LOW): embedded pdf signature carved at offset 44 inside
  the overlay (the container payload).
- `TRIAGE-002` (LOW), `TRIAGE-006` (INFO), `TRIAGE-001` (LOW): entropy/
  zero-run/extension findings on the overlay content.

Detection rides entirely on the generic `TRIAGE-OVERLAY` path — ELF has
no format-specific overlay finding of its own (the binaries module
defers overlay reporting to triage by design). Recorded as an observation
for the blue team, same shape as the tar/gif observations.

Validity — proven by execution: the attacked binary still runs and
returns exit code 42 (the kernel ignores the overlay). `readelf -h` and
`readelf -S` parse the attacked file (rc=0). Re-encoding the pristine
reproduces the attacked file byte-identically (55,685 B).

Carrier recipe (documented for reproducibility):
`printf 'int main(void){return 42;}\n' > elf-build.c; gcc -o elf-sample-0.1 elf-build.c`
(gcc version affects the build-id; the fixture is frozen and
hash-referenced).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/elf-trail-0.1` (attacked) | 55,685 | `0696bec1b4e631506f71ce487748eadbbf4c5e3c82cdbcb7d1d04c40eb4109f8` |
| `/home/david/projects/stego/elf-sample-0.1` (pristine) | 15,784 | `5f41e8c3df17bffafd926016a9a52d0142cdadff16792b94619090856788b816` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)