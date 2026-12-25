# SVG data: URI stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `svg-datauri-01` (stegorex-red PLAN-detection-coverage.md,
Wave 1): a base64-encoded STGS container embedded in a `data:` URI inside
an `<image>` element inserted before the `</svg>` closing tag. The file
stays well-formed XML/SVG (base64 is XML-safe; the carrier declares the
xlink namespace, which the encoder requires) and renders normally — a 0x0
image is invisible — while the data URI carries the container.

Detector result (default invocation, tool 1.1.0): **below the M1 gate —
GAP-006 accepted on the red side.** The checks fire but only at INFO:

- Pristine: verdict CLEAN, SVG-CHECKS + TXT-HTML ran clean (0 data URIs).
- Attacked: verdict CLEAN, with the delta findings:
  - `SVG-004` (INFO, confidence MEDIUM): "SVG data: URI
    (application/octet-stream) decodes to 39901 bytes"
  - `TXT-HTML-003` (INFO, confidence MEDIUM): same data URI via the
    text/HTML path.

Root cause (narrow, fixable): `utils.looks_like_container_magic` does not
recognize the STGS magic, so the decoded blob is never attributed — no
LOW upgrade, and the decoded-blob recursion only fires on a recognized
magic. The INFO tier does not escalate the verdict (both sides CLEAN), so
the delta is visible in the findings but not in the verdict.

Sub-gate upgrade requested (blue team): add STGS to
`looks_like_container_magic` and call the shared `verify_stgs` helper in
the SVG-004 / TXT-HTML-003 paths (b64-decode → STGS verify →
MEDIUM/HIGH). The decoded blob is directly addressable — a trivial
upgrade, the direct analogue of ZIP-008 / IMG-PNG-009 / PDF-001.

Red-team observations: (1) an attacker gets a CLEAN read even when the
battery "sees" the channel; (2) base64 is the only viable binary channel
in SVG text — raw container bytes break XML parsers — which constrains
all SVG stego to text encodings.

Validity: the attacked file parses as well-formed XML (ElementTree) and
is identified as svg (HIGH) + text/xml (MEDIUM). Re-encoding the pristine
reproduces the attacked file byte-identically (53,555 B).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/svg-datauri-0.1.svg` (attacked) | 53,555 | `937142f6e1b67a86edb34bb176940f21f14466d5e47fc44d286be27988a9a494` |
| `/home/david/projects/stego/svg-sample-0.1.svg` (pristine) | 271 | `785d768216ab562ccdbb8c1a2a7c76f7c2258a2d858fc1803d8586ef79ad9343` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)