# Demo samples — provenance

Each sample is derived from the stegorex red-team fixture set (carriers are
kept out-of-repo and referenced by hash, per the repo's §5.2 convention).
stegorex identifies files by content, never by filename, so the demo names
below are descriptive only.

| Sample | sha256 | Red-team family | Technique demonstrated | Expected verdict |
|---|---|---|---|---|
| `png-clean.png` | `edcb8ecd686c7ffd…` | — (pristine) | control | CLEAN |
| `png-lsb-stego.png` | `917432e72b77329e…` | `png-lsb-01` | payload in PNG pixel LSB plane (IDAT) | SUSPECTED-STEGO |
| `jpeg-clean.jpg` | `2e2e1f3ccfa18a43…` | — (pristine) | control | CLEAN |
| `jpeg-com-stego.jpg` | `3461a29c95e9a431…` | `jpeg-com-01` | payload in JPEG COM (comment) segment | SUSPECTED-STEGO |
| `gif-clean.gif` | `e1cfc9806f2fa458…` | — (pristine) | control | CLEAN |
| `gif-trail-stego.gif` | `9cbeaa594983371b…` | `gif-trail-01` | payload appended after GIF end-of-file trailer | SUSPECTED-STEGO |
| `wav-clean.wav` | `e4f0ca1c5013e9ca…` | — (pristine) | control | CLEAN |
| `wav-lsb-stego.wav` | `bbe8a283fed692f7…` | `wav-lsb-01` | payload in WAV PCM sample LSB plane | SUSPECTED-STEGO |
| `text-clean.txt` | `c6a70e9b8449f060…` | — (pristine) | control | CLEAN |
| `text-zw-stego.txt` | `7da501df1114a23e…` | `text-zw-01` | payload in zero-width Unicode bit stream (ZWSP/ZWNJ) | SUSPECTED-STEGO |

Full 64-char sha256 values are reproducible with `sha256sum demo/samples/*`.
The embedded payloads are the red-team program's standard test payloads
(a ~39 KB PDF for the binary carriers; small text payloads for WAV/text).