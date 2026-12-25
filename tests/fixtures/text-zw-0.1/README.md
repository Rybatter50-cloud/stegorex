# Zero-width character stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `text-zw-01` (stegorex-red PLAN-detection-coverage.md,
Wave 1): the campaign's one new encoding scheme (binary→text). The base64
of the STGS container is embedded as a zero-width bit stream — ZWSP
(U+200B) = bit 0, ZWNJ (U+200C) = bit 1, MSB-first within each byte —
appended after the file's text. Text readers render the file normally
(zero-width characters are invisible); the visible text is byte-identical
to the pristine.

The base64 alphabet is entirely printable, so the detector's
"decodes to readable text" requirement fires deterministically — the
decoded preview even shows the container magic (`U1RHUw…` = base64 of
`STGS\x01\x00\x00\x00`).

Detector result (default invocation, tool 1.1.0): **DETECTED at MEDIUM.**
Pristine: verdict CLEAN, 0 findings. Attacked: verdict SUSPECTED-STEGO
with exactly one finding:
- `TXT-ZW-001` (MEDIUM, category decoded): "Zero-width characters decode
  to readable text: 'U1RHUwEAAAD2BQAA…'" — the bit stream
  (16,768 chars: 8,868 U+200B + 7,900 U+200C) decodes to the base64 of
  the container.

The MEDIUM decoded finding escalates the verdict; the check pre-existed,
so no new detector check was required — this family confirms the existing
detection path fires on red output.

Capacity constraint (and why the payload is small): structurally the text
length is unbounded, but the attacked file must stay under the identifier's
64 KiB sample. Files >= 64 KiB dominated by zero-width chars are
misidentified as 'unknown' — the sample boundary cuts a 3-byte UTF-8 char,
the UTF-8 decode fails, and the ASCII-ratio fallback rejects the file,
skipping all TXT checks. The fixture uses a 1,526 B payload (50,513 B
file, 23% margin); payload <= ~1,996 B keeps the file under the limit.

Blue-team observations:
1. `is_probably_text` slices `data[:65536]` without character-boundary
   awareness — a multibyte text file >= 64 KiB whose sample boundary cuts
   a UTF-8 char fails the decode and falls through to the ASCII-ratio
   fallback, misidentifying it as 'unknown' (affects clean files too;
   suggested fix: back the slice up to a character boundary). This forced
   the capacity constraint above.
2. `TXT-ZW-001` decodes only the first 512 bytes of the stream —
   sufficient for the MEDIUM finding, but the full container needs the
   red decoder.

Validity: the visible text is byte-identical to the pristine; re-encoding
the pristine reproduces the attacked file byte-identically (50,513 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/text-zw-0.1.txt` (attacked) | 50,513 | `7da501df1114a23e511bff0576eb42a21b906c4c80796d0157c1d4692c6ada2c` |
| `/home/david/projects/stego/text-sample-0.1.txt` (pristine) | 209 | `c6a70e9b8449f0600ae622cc2a63d15a12d2c76a067fbbbc2de041b72cb16130` |

Payload: `/home/david/projects/stego/text-zw-payload-0.1.txt`
(1,526 B, sha256 `e3579d6fe6007b68d0c80d6efaed39d9c350a6aebd3116b134c25d79026b54a4`)