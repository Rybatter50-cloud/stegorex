# ZIP archive-comment stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `zip-comment-01` (stegorex-red PLAN.md): the commodity
comment-field analogue — the ZIP End Of Central Directory (EOCD) comment
field (APPNOTE; max 65,535 bytes), the channel WinZip/7-Zip/`unzip -z`
expose. The STGS container is stored verbatim as the comment. Adding it is
a pure append after the EOCD + a comment-length field update; no central
directory or local header offsets change.

Detector result (default invocation, tool 1.1.0): **DETECTED at LOW.**
The attacked file adds two findings over the pristine:
- `ZIP-008` (LOW): "ZIP archive comment contains 39901 bytes of non-ASCII/
  binary data" — and its preview already shows the `STGS` magic followed by
  the embedded `%PDF-1.3`.
- `TRIAGE-001` (LOW, +1): the carved payload is identified as pdf.

Verdict SUSPECTED-STEGO. LOW is below the MEDIUM gate: the detector already
sees the STGS magic in the comment, so a sha256-verify check would upgrade
severity — or convert to a GAP.

PRISTINE-CARRIER NOISE caveat: the clean ZIP is NOT silent — it produces 24
findings (SUSPECTED-STEGO) because the detector runs image checks on the 14
carved JPEG photos (Samsung Galaxy A20e samples) plus triage heuristics on
the compressed data. The A/B delta is still attributable to the embedding
(+ZIP-008, +TRIAGE-001 pdf). This noise-on-clean-archives behavior is
itself a red-team observation for the blue team: a clean archive full of
photos should not read as SUSPECTED-STEGO.

Validity: `unzip -t` reports no errors; `unzip -z` shows the comment.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/a20e-originals-0.1.zip` (attacked) | 9,643,407 | `c1073c3ba42bb9e3bd43ef214493a8d61fe005295ab43bc6c0834535b2459179` |
| `/home/david/projects/stego/a20e-originals-0.1.zip.orig` (pristine) | 9,603,506 | `2e8fab5e6c9d317b1d8011daa3173526cbc0f3c636cf4785ae821411d63ddbcc` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)
— the standard cross-family payload (fits: comment cap is 65,535 B).

Carrier provenance: `stegosaurus/test-corpus/reveal/a20e_originals.zip`
(14 JPEG files, no pre-existing comment, non-ZIP64).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode zip-comment-01 \
    /home/david/projects/stego/a20e-originals-0.1.zip.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/a20e-originals-0.1.zip
```

Determinism verified (byte-identical across runs). The EOCD is located by
scanning backwards and validating the declared comment length against the
trailing bytes, so a comment that itself contains the EOCD signature is
handled.

## Rev 3.9 update (2026-12-22)

Red-team verification run (independent A/B at commit df13d0c; reports
archived as `*-rev39.json`) confirms the rev 3.9 work: sha256-verified
container findings now fire on the attacked fixture (payload hash matches
this registry exactly), pristine behaviour unchanged (documented
pre-existing findings retained as context).
