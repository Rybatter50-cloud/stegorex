# PDF incremental-update stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `pdf-incr-01` (stegorex-red PLAN.md): the format-native
PDF incremental-update mechanism (ISO 32000-1 §7.5.6). A new revision is
appended to the carrier — one new `/Type /EmbeddedFile` stream object
carrying the STGS container, plus a new (traditional) xref section listing
only that object and a new trailer whose `/Prev` points at the previous
section. The original bytes are left exactly as they were, so the file
looks ordinary and only grows. This is what real PDF editors do on save.

Detector result (default invocation, tool 1.1.0): **DETECTED at LOW.**
The attacked file adds two findings over the pristine:
- `PDF-001` (LOW): 3 `%%EOF` markers — "incremental updates leave ghost
  revisions" (the appended-revision structure).
- `TRIAGE-001` (LOW): the embedded payload is carved and identified as pdf.

Verdict ANOMALOUS. LOW is below the MEDIUM gate: the upgrade path is to
recognize the STGS magic in the appended stream and sha256-verify the
container (severity upgrade), or convert to a GAP. The detector carves the
inner PDF but does not recognize the STGS container wrapper.

Pristine-carrier caveat: the pristine `videostego_doc_v0.03.pdf` is NOT
fully silent — it carries a pre-existing `TRIAGE-006` (0x20 × 602 run at
offset 598), present in BOTH runs. The A/B delta is therefore attributable
to the embedding (+PDF-001, +TRIAGE-001), not the carrier quirk.

Validity: the appended revision is a real incremental update — poppler
parses it clean (21 pages, `pdftotext` output byte-identical to the
pristine, no warnings, "Suspects: no"). The xref entry offset was verified
to point exactly at the new object.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/videostego-doc-0.1.pdf` (attacked) | 654,300 | `66f6224c2e22f525813bf29cee14ca968fccbe32ae3c78e8bb17b6685d887706` |
| `/home/david/projects/stego/videostego-doc-0.1.pdf.orig` (pristine) | 614,155 | `f9b334d793ea17fe40cfe420dd58693122edae103d3f33b34fe8b33124895f92` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)
— the standard cross-family payload (PDF has no capacity constraint).

Carrier provenance: `stegosaurus-depricated-use-stegosaurus-rex/videostego/videostego_doc_v0.03.pdf`
(pdfTeX 1.40.21, PDF 1.5, linearized, single revision, xref stream).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode pdf-incr-01 \
    /home/david/projects/stego/videostego-doc-0.1.pdf.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/videostego-doc-0.1.pdf
```

Determinism verified (byte-identical across runs). The new object number
is `max(/Size, highest object)` so it never collides with an existing
(including free) xref entry.

## Rev 3.9 update (2026-12-22)

Red-team verification run (independent A/B at commit df13d0c; reports
archived as `*-rev39.json`) confirms the rev 3.9 work: sha256-verified
container findings now fire on the attacked fixture (payload hash matches
this registry exactly), pristine behaviour unchanged (documented
pre-existing findings retained as context).
