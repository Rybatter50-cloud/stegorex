# ONNX trailing-data stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `onnx-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 3): the commodity trailing-data channel — the STGS container is
appended AFTER the end of the ONNX protobuf message. The protobuf walk
stops at the trailing bytes (the walk reads fields until it hits data
that is not a valid protobuf field), so the model's message region stays
parseable while the tail carries the container. Fifth family of Wave 3;
third model-format family (after pickle-trail-01 and safetensors-trail-01);
extends the model-format stego line (the coverage plan groups
onnx/pickle/safetensors/latent as extending the gguf work).

Detector result (default invocation, tool 1.1.0): **below the M1 gate —
GAP-012 accepted on the red side (novelty signal).**

- Pristine: verdict CLEAN, 0 findings.
- Attacked: verdict ANOMALOUS with the delta findings:
  - `ONNX-001` (LOW): "ONNX protobuf walk stopped early: ValueError: bad
    wire type 3" — the generic protobuf walk raises on the trailing
    container's first bytes (the STGS magic 'S' = 0x53 is wire type 3), so
    the walk detects ANOMALY but does not attribute the container.
  - `TRIAGE-001` (LOW): extension claim mismatch (pdf content).

Under the Wave 3 posture (maintainer direction, 2026-12-23): an evading
encoder is a novelty signal — recorded and moved on; no stegorex change
requested. Blue-team observation (record-only): the ONNX walk dead-ends at
the trailing data with a generic "bad wire type" anomaly and never
attributes the container — a sha256-verified trailing tier for ONNX (scan
past the message for the STGS magic) would be the analogue of the
gzip/tar/gif trailing tiers.

Capacity: ~4.29 GB (trailing data is unbounded by the carrier; the limit
is the container's uint32 length field). The standard 39,857 B PDF
payload fits.

Carrier: hand-built minimal ONNX ModelProto (ir_version=8 varint +
producer_name string — 16 bytes); identified via the .onnx extension (the
detector's ONNX identification is extension-assisted, MEDIUM). Re-encoding
the pristine reproduces the attacked file byte-identically (39,917 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/onnx-trail-0.1.onnx` (attacked) | 39,917 | `d557895609ec084f15bee1344be77714a9feae86e195a5eb0f8681fd47ecf479` |
| `/home/david/projects/stego/onnx-sample-0.1.onnx` (pristine) | 16 | `c522dc641bdfa86c6bece9e3b436a5054649f6d30bcc3ae5de85dc87e0edf688` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)