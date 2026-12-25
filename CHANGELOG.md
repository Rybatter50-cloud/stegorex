# Changelog

All notable changes to **stegorex** (`stegosaurus-rex`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
semantic versioning.

> Note: entries for 1.2.0 and earlier are summarized from the git history
> (the project was developed over a short window and published in a batch);
> see the commit log for exact timing and detail.

## [1.5.0] - 2026-12-25

Hardening release on top of 1.4.1 (P1 correctness fixes from the v1.4.0 review
plus the TUI lifecycle/export/state fixes; no new detection families).

### Fixed

- **Image parsers** — 16-bit DQT guard (needs 129 bytes) and four-table cap;
  BMP DIB/OS-2 header bounds and height offset; PNG height repair now decodes
  with the corrected IHDR and recurses the repaired image.
- **Archives / binaries** — version-aware RAR4/RAR5 block walking with real
  ENDARC detection; shared PE certificate-table offset/size layout (fixes
  padded signed PEs and triage `_pe_end`); ELF string-table NUL handling.
- **Documents** — PDF stream regex/cursor (no `endstream` false starts),
  bounded Flate/ASCII85/ASCIIHex/LZW filter chains, dictionary-level JS
  indicators; EML binary/8-bit attachments inspected.
- **Captures** — pcap/pcapng cap/complete/malformed flags, pcapng total-length
  validation and per-section BOM, linktype dispatch (Ethernet, raw IP, SLL,
  SLL2, loopback).
- **Media** — MP4 FullBox flags/tkhd dims/empty-stsc fragmented fallback with
  track-aware codec dispatch; HEVC suffix SEI attachment, EPB-aware SEI
  offsets, HEVC PTL sub-layer flags, check-scoped SEI parsing; AU/AIFF
  endianness and signed 8-bit PCM, MP3 per-version/layer frame lengths, WAV
  empty JUNK guard and corrected audio battery thresholds/features.
- **AI artifacts / latent** — Fenwick-lehmer GGUF ranks with safe JSON
  serialisation, GGUF tensor bounds/alignment/overlap/n_dims checks, safetensors
  descriptor-size validation, `ast.literal_eval` NPY dtype/shape validation,
  NPCAP RMT variance guard/Gram path; pickle STACK_GLOBAL stack-memo resolver
  with dotted safe-prefix boundaries and ONNX fixed-width bounds.
- **Bitplane / NTFS / coverage** — validator-aware magic hit caps, 1-byte T1
  containers and STGS T2 fallback; NTFS-ADS scan starts at `mft_lcn *
  cluster_size`; findings/artifact caps and ZIP/PCAP/OOXML caps now surface as
  partial coverage/gaps.
- **TUI** — one run at a time: starting a new run stops and reaps the previous
  supervisor and only cleans its own per-job workdirs (no leaked workers or
  cross-run workdir deletion).  Queued jobs can be cancelled before spawning,
  setup/factory failures become synthetic FAILED reports without leaking temp
  JSON, and shutdown awaits cancelled tasks.  Child artifacts export from each
  child's own workdir; the run table/progress refreshes on cancel and under
  other screens; the default output dir is resolved once (0700); saved
  same-basename reports are disambiguated; duplicate targets are deduped and
  filtering preserves selection; batch `errors` uses the CLI `BATCH` shape
  without duplicating `files[].errors`; a still-active run skips a misleading
  empty batch export; worker argv passes `--` before targets so names starting
  with `-` run.
- **Output permissions** — report outputs reuse private creation helpers
  (`report.json`/`report.sarif`/`report.txt`, `--json`/`--sarif`, TUI reports
  and artifacts); TUI and CLI output directories are created 0700.

## [1.4.1] - 2026-12-25

Freeze-exception hardening release: fixes the P0 findings of the v1.4.0 code
review (detection/verdict integrity). No new detection families.

### Fixed

- **JPEG trailing-data bypass** — the JPEG structural end is now found by
  walking the marker structure (SOI → marker segments → SOS entropy data →
  EOI) instead of `rfind(FF D9)`. A trailing `FF D9` (or a payload that
  contains `FF D9`, such as a PDF with an embedded JPEG) no longer hides an
  appended sha256-verified STGS container or lets the scan read CLEAN.
  `IMG-JPEG-002` now fires for a truncated JPEG (an EOI segment was
  previously synthesized even when absent).
- **`--disable-check` now actually disables** — a disabled check's findings,
  artifacts, children, errors, coverage, gaps and dedupe/AI state are rolled
  back and the check is recorded as `skipped`; previously the body still ran
  and emitted findings while coverage claimed the check was skipped.
- **ZIP EOCD / ZIP64** — a valid ZIP whose comment contains the EOCD
  signature, or whose overlay is larger than the 65,557-byte trailer window,
  is now parsed correctly (shared whole-buffer candidate walk plus ZIP64
  locator/EOCD and 0x0001 extra-field resolution in the new
  `stegosaurus_rex/zipstruct.py`). Forced-ZIP64 local headers no longer raise
  a false `ZIP-001`.
- **Decoy `STGS` magic no longer masks verified containers** —
  `find_stgs_all()` verifies every magic occurrence (bounded), and every
  channel now promotes all verified containers. A decoy magic before a real
  container no longer downgrades e.g. 7z/ONNX trailing containers from
  SUSPECTED-STEGO to ANOMALOUS.
- **PNG iTXt handling** — non-Latin-1 UTF-8 text no longer aborts
  `IMG-PNG-005`/`IMG-PNG-STRUCT` (which skipped PLTE validation, height
  repair and later text chunks); STGS verification runs on the raw chunk
  bytes, so binary containers in iTXt verify.
- **Westfeld-Pfitzmann chi-square statistic** — the statistic now sums both
  members of each frequency pair (it was half of Pearson's) with
  df = number of non-empty pairs, fixing inflated p-values and the
  LSBR/LSBM attribution bias.
- **AI coverage upgrade** — an `unavailable` AI-probe status that is later
  upgraded to `attempted`/`negative`/`positive` no longer leaves a stale
  mandatory gap that forced `ERROR-INCOMPLETE`.

### Added

- `stegosaurus_rex/zipstruct.py` — shared robust ZIP EOCD/ZIP64 helpers.
- `tests/test_p0_regressions.py` — 14 regression tests for the fixes above
  (327 tests total; 3 skipped for the absent HIFI-Stego samples).

### Changed

- Version bumped to **1.4.1** (runtime `TOOL_VERSION` and packaging metadata
  in lockstep); README test count corrected (273 → 327).

### Internal

- v1.4.0 code review record: `findings.md` (39 findings) and
  `recommended.md` (remediation plan); kept as local planning documents.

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
