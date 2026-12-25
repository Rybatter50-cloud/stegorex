# OOXML custom XML part stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `ooxml-customxml-01` (stegorex-red PLAN-detection-coverage.md,
Wave 2): the commodity part/metadata analogue — a `customXml/` part
carrying the base64 of the STGS container, declared in
`[Content_Types].xml` and wired via a customXmlPart relationship in
`xl/_rels/workbook.xml.rels` (faithful OOXML package semantics). The
package stays a structurally valid OOXML ZIP; consumers that ignore
custom XML parts render the document normally. Second family of Wave 2.

Detector result (default invocation, tool 1.1.0): **below the M1 gate —
GAP-008 accepted on the red side (novelty signal).**

- Pristine: verdict CLEAN, 0 findings.
- Attacked: verdict ANOMALOUS with one finding:
  - `OOXML-001` (LOW): "OOXML custom XML part present:
    'customXml/item1.xml' (53351 bytes)" — the check fires on the part's
    presence and recurses into it, but the recursion finds no recognized
    magic (the STGS magic is not in `looks_like_container_magic`; the
    base64 decodes to the container, not to a known format).

Under the Wave 2 posture (maintainer direction, 2026-12-23): an evading
encoder is a novelty signal — recorded and moved on; no stegorex change
requested. Blue-team observation (record-only): a sha256-verified tier
for customXml parts (and for the generic decode-chain magic list) would
be the analogue of ZIP-008 / IMG-PNG-009.

Capacity: ~4.29 GB structural (the part is unbounded by the carrier; the
limit is the container's uint32 length field). The standard 39,857 B PDF
payload fits.

Validity bar: well-formed XML parts + correct ZIP + correct content
types/rels wiring; schema-level OOXML validation not performed locally
(the package is structurally plausible, not Excel-verified).

Re-encoding the pristine reproduces the attacked file byte-identically
(40,401 B). Carrier: deterministic minimal 5-part XLSX package (fixed
entry order/metadata; all parts well-formed XML).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/xlsx-customxml-0.1.xlsx` (attacked) | 40,401 | `9dd931fdf5028902180dbe040d2da4eb32cabe0193bf9090b522d6d55d9b4600` |
| `/home/david/projects/stego/xlsx-sample-0.1.xlsx` (pristine) | 1,553 | `1ff5ca070f09512c6afc520e03599cda2fa52bfc748898b31a8b478ecc1bf91c` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)