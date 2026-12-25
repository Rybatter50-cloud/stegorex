# Safetensors trailing-data stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `safetensors-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 3): the commodity trailing-data channel — the STGS container is
appended AFTER the end of the safetensors tensor data block. safetensors
readers map the tensors from the JSON header and ignore trailing bytes, so
the file remains a valid safetensors artifact while the tail carries the
container. Fourth family of Wave 3; second model-format family (after
pickle-trail-01); extends the model-format stego line (the coverage plan
groups onnx/pickle/safetensors/latent as extending the gguf work).

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine: verdict ANOMALOUS with one constant artifact (see below).
Attacked: verdict SUSPECTED-STEGO with the delta findings:
- `SAFETENSORS-005` (MEDIUM): "39901 byte(s) of trailing data after the
  safetensors tensor block" — the trailing tier fires (>=16 bytes →
  MEDIUM) and carves + recurses into the trailing data.
- `TRIAGE-004` (LOW): embedded pdf signature carved at offset 44 inside
  the trailing data (the container payload).
- `TRIAGE-001` (LOW): extension claim mismatch (pdf content).

Baseline caveat (documented, zip-comment precedent): the pristine carries
a constant `AI-TENSOR-003` (LOW) artifact — the EXPERIMENTAL, uncalibrated
RMT detector (Tracy-Widom score > 6.0) flags the synthetic tensor's
singular spectrum vs the Marchenko-Pastur bulk. Uniform, Gaussian, 1-D and
2-D tensors were all flagged, so this is a detector calibration property,
not a family defect. The artifact is present identically on both sides, so
the A/B delta (SAFETENSORS-005 MEDIUM) is fully attributable.

Carrier note: the tensor is sized >=256 sampled values so the mandatory
`AI-TENSOR-PROBE` runs (a smaller tensor skips the tensor probes and drives
the `AI-TENSOR-PROBE unavailable` → `ERROR-INCOMPLETE` verdict). Carrier:
hand-built minimal safetensors (one F32 tensor, 4096 seeded-Gaussian
values — deterministic, natural-looking).

Capacity: ~4.29 GB (trailing data is unbounded by the carrier; the limit
is the container's uint32 length field). The standard 39,857 B PDF
payload fits.

Re-encoding the pristine reproduces the attacked file byte-identically
(56,360 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/safetensors-trail-0.1.safetensors` (attacked) | 56,360 | `a97b9e53107543859679b056ffef9cee4e440567daad0e0ccf4724f6c44e2f52` |
| `/home/david/projects/stego/safetensors-sample-0.1.safetensors` (pristine) | 16,459 | `c7726f11701db4ee42b10a43eb9338b5805a8e9ea5ded7511ca8d1ef37c4305c` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)