# Pickle trailing-data stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `pickle-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 3): the commodity trailing-data channel — the STGS container is
appended AFTER the end of the pickle stream (the first STOP opcode). A
pickle stream is self-terminating at STOP; readers stop there and ignore
trailing bytes, so the file remains a valid pickle while the tail carries
the container. Third family of Wave 3; first model-format family (the
coverage plan groups onnx/pickle/safetensors/latent as "model-format
stego, extends the gguf work").

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine: verdict CLEAN, 0 findings. Attacked: verdict SUSPECTED-STEGO
with the delta findings:
- `PICKLE-003` (MEDIUM): "39901 byte(s) of data after the first complete
  pickle stream (STOP)" — the trailing tier fires (>=16 bytes → MEDIUM)
  and carves + recurses into the trailing data.
- `TRIAGE-004` (LOW): embedded pdf signature carved at offset 44 inside
  the trailing data (the container payload).
- `TRIAGE-001` (LOW): extension claim mismatch (pdf content).

Detection was verified pre-build: `pickletools.genops` on the attacked
file yields a clean disassembly (STOP last, no error), satisfying the
trailing check's conditions (`stop_positions and not error and not
truncated`). The detector's static-disassembly posture (P-AI-5, never
executed) matches the red side's.

Validity: `pickle.load` works on the attacked file (the reader stops at
STOP and ignores the trailing container). Re-encoding the pristine
reproduces the attacked file byte-identically (39,967 B). Carrier:
`pickle.dumps` of a small dict at protocol 2 (PROTO 0x80 0x02 header →
identified 'pickle' HIGH).

Capacity: ~4.29 GB (trailing data is unbounded by the carrier; the limit
is the container's uint32 length field). The standard 39,857 B PDF
payload fits.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/pickle-trail-0.1.pkl` (attacked) | 39,967 | `587d6202315c68836388a07aebcaf0cbf22252620c264154cc9c6583670b9e16` |
| `/home/david/projects/stego/pickle-sample-0.1.pkl` (pristine) | 66 | `cc8a7d6baf405846af7f447c63219737d3f2e2410cd3fe7bd4b9a662cd0d897a` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)