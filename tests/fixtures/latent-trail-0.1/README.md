# NPY/latent trailing-data stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `latent-trail-01` (stegorex-red PLAN-detection-coverage.md,
Wave 3): the commodity trailing-data channel — the STGS container is
appended AFTER the end of the NPY array data. NPY readers map the array
from the header and ignore trailing bytes, so the file remains a valid NPY
dump while the tail carries the container. Sixth family of Wave 3; fourth
model-format family (after pickle-trail-01, safetensors-trail-01 and
onnx-trail-01) — this completes the Wave 3 model-format group.

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine: verdict ANOMALOUS with one constant artifact (see below).
Attacked: verdict SUSPECTED-STEGO with the delta findings:
- `LATENT-002` (MEDIUM): "39901 byte(s) after the NPY array data" — the
  trailing tier fires (>=16 bytes → MEDIUM) and carves + recurses.
- `TRIAGE-004` (LOW): embedded pdf signature carved at offset 44 inside
  the trailing data (the container payload).
- `TRIAGE-001` (LOW): extension claim mismatch (pdf content).

Baseline caveat (documented, zip-comment precedent): the pristine carries
a constant `AI-TENSOR-003` (LOW) artifact — the EXPERIMENTAL, uncalibrated
RMT detector flags the synthetic array's spectrum vs the Marchenko-Pastur
bulk (the same artifact documented for safetensors-trail-01).

Record-only observation: the NPY tensor battery samples `data[arr_start:]`
to EOF, so in the attacked file the trailing container contaminates the
tensor sample (AI-TENSOR-PROBE 'attempted' vs pristine 'positive', and
AI-TENSOR-003 drops off) — the trailing data changes the battery's input.
The detection delta (LATENT-002 MEDIUM) is fully attributable regardless.

Carrier note: the array is sized >=256 so the mandatory `AI-TENSOR-PROBE`
runs (a smaller array skips the tensor probes and drives ERROR-INCOMPLETE,
the same trade-off documented for safetensors-trail-01). Carrier: a NumPy
.npy dump of a 4096-element seeded-Gaussian float32 array.

Validity: `np.load` works on the attacked file. Re-encoding the pristine
reproduces the attacked file byte-identically (56,413 B).

Capacity: ~4.29 GB (trailing data is unbounded by the carrier; the limit
is the container's uint32 length field). The standard 39,857 B PDF
payload fits.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/npy-trail-0.1.npy` (attacked) | 56,413 | `f61ab2c75addb22977fd36539d466661f99cd38f428eb0c2cdba91759307eeef` |
| `/home/david/projects/stego/npy-sample-0.1.npy` (pristine) | 16,512 | `a44e7947b6551f1e1baac41ca74c8957211c2018c2ef39c7dc6040efe3c16c8b` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)