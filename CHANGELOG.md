# Changelog

All notable changes to **stegorex** (`stegosaurus-rex`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
semantic versioning.

> Note: entries for 1.2.0 and earlier are summarized from the git history
> (the project was developed over a short window and published in a batch);
> see the commit log for exact timing and detail.

## [1.4.0] - 2026-12-23

Development frozen at this version for the product release.

### Added

- **SVG `data:` URI stego detection** — a sha256-verified STGS container
  embedded in an SVG `data:` URI is now recognized (the STGS magic is
  attributed) and promoted to MEDIUM via `SVG-004` / `TXT-HTML-003`, with the
  payload carved and recursed. Closes red-team GAP-006.
- **Matroska/WebM trailing-data detection** — a Matroska EBML structural-end
  walker was added, so the overlay tier (`TRIAGE-003`) flags data appended
  after the Segment; a sha256-verified STGS container in the trailing data is
  promoted with its payload extracted. Closes red-team GAP-013.
- **Email hidden-MIME-part detection** — a sha256-verified tier for bare
  (filename-less) MIME parts carrying an STGS container (`EMAIL-004`), breaking
  the zero-delta full-evasion class. Closes red-team GAP-010.
- **Overlay verified tier** — a sha256-verified STGS container in the trailing
  data of *any* supported format is now promoted with payload extraction and
  recursion (previously only format-specific channels had the verified tier).

### Fixed

- **7z false positives on pristine archives** — `next_header_offset` is stored
  relative to the end of the 32-byte signature header but was read as an
  absolute offset, and the next-header CRC was checked over a fixed 32-byte
  window. A normal 7z now verifies cleanly instead of raising two false LOW
  findings (a CRC mismatch and a spurious trailing region).

### Changed

- Version bumped to **1.4.0**; the runtime and the packaging metadata now
  report the same version (the runtime `TOOL_VERSION` had drifted at 1.1.0
  while the package said 1.3.0).
- Detector ledger synced to **rev 3.14**; committed fixture reports
  regenerated against tool 1.4.0 (attacked fixtures read SUSPECTED-STEGO,
  pristine baselines read CLEAN).

### Internal

- Added the Aletheia-vs-stegorex adaptive-steganography detection-evaluation
  harness and record (`tools/aletheia-eval/`, `docs/aletheia-eval.md`);
  evaluated `stegosphere` as a dependency candidate and declined it as a hard
  dependency (`docs/stegosphere-eval.md`).

## [1.3.0] - 2026-12-23

- Promoted sha256-verified STGS containers to MEDIUM in five commodity
  channels: JPEG COM segment, OOXML `customXml` part, pcapng capture comment,
  7z trailing data, and ONNX unconsumed tail. Closes red-team GAP-007/008/
  009/011/012.

## [1.2.0] - 2026-12-22

- Accept URL scan targets (`http`/`https`/`file`) alongside local files and
  directories; expanded red-team fixture (A/B) coverage.

## [1.1.x] - 2026-12-22

- Documentation-only releases (1.1.1 through 1.1.4).