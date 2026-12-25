# Stegosaurus Rex (stegosaurus-rex)

**Exhaustive steganographic analysis of any file — including frontier
steganography that, as far as we know, has never been seen in the wild.**

Stegorex identifies content by magic bytes and structure (never by filename),
runs file-agnostic triage, dispatches every format module that applies
(polyglot-aware), recursively analyses carved/embedded artifacts, adjudicates
findings against a versioned known-benign/known-attack registry, and emits a
graded report with mandatory coverage records.

Two flagship modules target steganography at the cutting edge of the field —
novel techniques developed inside our red-team program, believed to be
unseen in the wild, and detected by stegorex:

- **Custom SEI injection detection in H.264 bitstreams** — spec-grade
  Annex-D SEI parsing plus a full heuristic battery: UUID-shape forensics,
  registry matching against encoder signatures (x264, YouTube stamps,
  C2PA prefixes), payload-structure interpretation, cadence vs GOP analysis,
  and fabricated/borrowed-signature classification — with payload extraction
  and recursion.
- **GGUF / AI-model-artifact forensics** — detection of steganography hidden
  in model weights and metadata: quantization-grid consistency, internal
  gap/padding sweeps, invisible-Unicode metadata anomalies, KV/tensor-table
  **ordering-channel decode** (sha256-verified containers), and low-bit-plane
  carving forensics (`MODEL-BITPLANE`).  The same battery covers safetensors,
  NPY, ONNX, legacy pickles (static disassembly, never executed), and
  `.npcap` packet captures.

These frontier techniques are precisely what the detection program was built
to catch.

---

## How it works

![stegorex processing flow](docs/processing-flow.svg)

Every file runs the same pipeline: **intake** (forensic hygiene) → **identify**
(content first, never filename) → **triage** → **dispatch** (every module that
applies) → **recurse** (carved artifacts re-enter, bounded) → **adjudicate**
(registry + dedupe) → **report** (verdict, exit code, mandatory coverage).
Batch mode runs one crash-isolated worker subprocess per file.  The Mermaid
source of the diagram is in [`docs/processing-flow.md`](docs/processing-flow.md).

---

## Installation

Requires Python ≥ 3.10 and [pipx](https://pipx.pypa.io) (`python3 -m pip install --user pipx`).

```sh
./install.sh                 # installs 'stegosaurus-rex[tui]' + optional native tools
./install.sh --source .      # from a local checkout instead of PyPI
```

`install.sh` installs the CLI into an isolated pipx venv and, unless you pass
`--no-native`, installs the optional native analysis tools through your system
package manager (apt/dnf/yum/pacman/zypper/apk/brew): **exiftool**, **ffmpeg**,
and **multimon-ng**.  stegorex degrades gracefully without them — the affected
checks are simply reported as unavailable — so a partial install still works.

Other flags: `--cli-only` (skip the TUI extra), `--dry-run` (print commands
without running them).  After installing, ensure pipx's bin dir (usually
`~/.local/bin`) is on your `PATH`.

---

## Quick start

```sh
# single file — prints a concise human summary (status, verified extractions,
# where to collect them, where the full report is)
stegorex suspect.mp4

# remote target — downloaded to a private temp file, then scanned exactly
# like a local file (http/https/file URLs; failures are operational errors)
stegorex https://example.org/suspect.mp4

# collect the sha256-verified extracted items + the full report in one place
stegorex --output-dir ./results suspect.mp4     # report.* + results/artifacts/
stegorex --export-dir ./found suspect.mp4       # verified files only

# see the full forensic text dump on the console instead of the summary
stegorex --verbose suspect.mp4

# machine JSON (use '-' for stdout), SARIF for CI
stegorex --json report.json --sarif report.sarif suspect.mp4

# batch: directory (or several files) — per-file isolated workers, aggregate report
stegorex --json batch.json corpus_dir/

# pick a statistical fusion threshold (default 0.10, corpus-calibrated; 0.25 FP-priority, 0.05 FN-priority)
stegorex --threshold 0.15 image.png

# user marker regexes are highlighted/escalated across all modules
stegorex --marker 'ANU\{[^}]+\}' challenge.bin

# keep artifacts and the private workdir
stegorex --workdir ./work --json report.json suspect.png

# compare against a claimed-clean cover, or give a benign reference corpus
stegorex --cover original.wav suspect.wav
stegorex --reference-corpus ./benign_samples suspect.h264

# list every registered coverage check ID (emitted finding rule IDs are not yet listed)
stegorex --list-checks
```

Requirements: Python 3.10+, `numpy` and `scipy` (analysis core).
Optional: `cryptography` (signed registry updates), `Pillow` (extra image
formats / GIF frames), and external CLI tools (`ffmpeg`, `ffprobe`, `exiftool`,
`multimon-ng`, `stegseek`/`steghide`, `7z`/`7za`/`unrar`,
`tools/mp4ff/mp4ff-nallister`).  Missing
external tools are skipped with an explicit coverage note — never a crash, and
never silently reported as clean.

---

## Reading the scan summary

The console output is deliberately short.  It reports the **file status**
(our classification: `CLEAN` / `BENIGN-MARKERS` / `ANOMALOUS` /
`SUSPECTED-STEGO` / `ERROR-INCOMPLETE`), then separates extractions into
**verified** items — bytes whose SHA-256 was checked against a container's
digest, so a false positive is ~2⁻²⁵⁶ — and **unverified** carve candidates
(mostly noise: they looked like embedded data but yielded no verified
payload).  It then gives you the **extracted-items location** (when you asked
for retention) and the **full-report location**.

The complete forensic log — every finding, coverage record, and artifact
metadata — is always in `report.json` (and `report.txt`).  Use `--verbose` to
print that full text on the console, or `--keep-workdir` / `--workdir` to
retain every intermediate byte for later review.  By default only the
verified items are worth keeping, so `--export-dir` / `--output-dir` copies
just those (0600) and leaves the noise behind.

**While a scan runs** you'll see a single live progress line on the terminal
(it redraws in place, so the report below it stays clean): a spinner, the file
(or `file i/N` in a batch), the current **stage** — `hashing`, `identify`,
`triage`, `module:<name>`, `carve:<label>`, `adjudicate` — and the **elapsed
time**.  It appears only on an interactive terminal (never in pipes, CI, or
captured subprocess runs) and can be turned off with `--no-progress`.  There
is no percentage: the scan is a pipeline of checks whose cost isn't uniform,
so an honest percent would be fiction — stage + elapsed is the real signal.

---

## Interactive TUI

An optional terminal UI to control and monitor stegorex: pick files/folders,
queue them, run with the same crash-isolated per-file workers the CLI batch
path uses, and watch progress, verdicts, and system telemetry live.

```sh
# requires the optional 'tui' extra (textual + psutil)
pip install 'stegosaurus-rex[tui]'

stegorex tui                          # launch the picker
stegorex tui corpus_dir/ suspect.mp4  # seed the picker with targets
stegorex tui --output-dir ./reports --tui-concurrency 4 corpus_dir/
stegorex tui --keep-workdir corpus_dir/  # retain each job's full workdir
```

Keys (picker): `a` select all, `i` invert, `b` browse (a directory browser —
pick files/folders without typing long paths), `f`/`d`/`L` add file/folder/
batch-list by path (the prompt accepts typed **or pasted** paths — Ctrl+V or
your terminal's paste), `/` filter, `x` remove the highlighted candidate,
`Enter` queue + run.  Keys (run view): `Space` pause/resume, `x` cancel a
job, `Enter` open a file's report detail, `s` save it, `e` export the
aggregated batch report (same `--output-dir` shape as the CLI), `r` refresh
telemetry.  Anywhere: `l` log, `o` options (toggles: `k` keep-workdir, `a`
export-all-artifacts), `?` help, `q` quit.  If Textual or psutil is missing, `stegorex tui` prints a
one-line install hint and exits 4 — the CLI is unaffected, and the analysis
engine is reused unchanged.

**Artifact retention:** after each job, the TUI copies cryptographically
verified artifacts (sha256-checked STGS containers / registry-matched
payloads — findings with `details.tier == "verified-container"`, ~2⁻²⁵⁶ FP
rate) to `<output-dir>/artifacts/`, preserving the report's relative paths so
the JSON records stay resolvable; copies are written 0600.  Unverified carve
records are not copied (size discipline); `--export-all-artifacts` (or the `a`
toggle in the options drawer) exports every artifact record instead — volume
stays bounded by the worker's max-artifacts / max-carved-bytes caps.  With
`--keep-workdir` (or the `k` toggle in the options drawer), each job's full
workdir is also retained and the report's `workdir` key stays valid —
mirroring the CLI's `--keep-workdir`.

---

## Exit codes and verdicts

| Exit | Meaning |
|---|---|
| 0 | no finding at LOW+ (CLEAN or INFO-only / BENIGN-MARKERS) |
| 1 | any LOW finding |
| 2 | any MEDIUM finding |
| 3 | any HIGH finding |
| 4 | operational error, or verdict `ERROR-INCOMPLETE` (missing mandatory coverage; `--strict-coverage` upgrades any gap to this) |

Verdicts, highest precedence wins:
`ERROR-INCOMPLETE` > `SUSPECTED-STEGO` > `ANOMALOUS` > `BENIGN-MARKERS` > `CLEAN`.
A plain-language 3-level summary (`found` / `unclear` / `not-found`) is printed
alongside.  `CLEAN` means "no evidence among the checks that ran", not proof of
cleanliness; the report states the transport-fragility caveat (metadata
stripping / lossy re-encoding can destroy payloads).

Every report contains a mandatory `coverage` list.  Regular checks emit
`ran | skipped | unavailable | n/a`; the mandatory AI-encoding attempt
emits `attempted | positive | negative | n/a | unavailable` with
a `partial` flag (true = statistical/fingerprint battery only, no learned
detector).  See `stegosaurus_rex/checks.py` for every declared check.

---

## What is implemented

Pipeline: **intake → identify → triage → dispatch → modules → recurse →
adjudicate → report**.

- **Intake / forensic hygiene** — working copy in a private (`0700`) workdir,
  target opened read-only, SHA-256/MD5/SHA-1 before and after (mismatch is an
  operational error), bounded memory (`--max-bytes`, mmap for large files),
  streaming hashes, recursion depth/size/artifact caps.
- **Content-first identification** — polyglot-aware magic/structural detection;
  extension-vs-content mismatch is a LOW finding.
- **Triage** — entropy (global, chi-square, serial correlation, windowed
  spikes/valleys), overlay/trailing data after every known structural EOF,
  validated embedded-signature carving with recursion, blob hunting
  (base64/base32/hex/base85 decode chains, single-byte XOR probes, hash-type
  identification, strings, user markers), padding/repetition anomalies,
  optional exiftool metadata adapter.
- **H.264 / HEVC bitstreams** — Annex-B and AVCC framing, full NAL
  inventory, real SPS parsing (profile/level/resolution), spec-grade Annex-D SEI
  parser (0xFF continuation sizes, multi-message NALs, truncated tolerance,
  type-5 UUID, type-4, pic_timing, recovery_point, time_code 136, mastering
  display 137, empty type-128 trailer, unknown types), and the full
  heuristic battery: UUID shape forensics (version/variant, fixed 14-byte
  prefix + varying tail), registry matching (x264, YouTube stamp namespace and
  known tails/serials, Microsoft/C2PA prefixes), payload structure
  interpretation (ASCII, decimal serial, Snowflake epoch tests, factorization +
  Miller-Rabin, hash families, zlib, embedded file magic, base64), cadence vs
  IDR/GOP structure, emission-mode fingerprinting, fabricated/borrowed x264
  signature classification (stub alone = LOW, never HIGH; stub + platform
  evidence = INFO), placement checks (mid-GOP, one-off, conflicting SPS),
  reference-corpus negative control, payload extraction/recursion.
  MP4 sample extraction (progressive `stsz/stsc/stco/stts` + fragmented
  `moof/trun`) feeds the same analyzer.  A recognized H.264 stream whose SEI
  parser cannot run yields `ERROR-INCOMPLETE`.
- **MP4 / ISOBMFF** — box-tree walk, size arithmetic, unknown/uuid/duplicate
  boxes, trailing data, creation_time epoch checks, edit lists, track /
  chapter / subtitle / attachment hiding, metadata blob scanning, ffprobe
  cross-check, optional ffmpeg per-frame entropy/residual battery, extracted
  audio track analysis, optional `mp4ff-nallister` cross-validation.
- **Images** — PNG chunk walk + text-chunk blobs + CRC + wrong-height repair
  into the workdir; JPEG segment census, APPn/COM anomalies, quantization-table
  fingerprinting, jdvrif tags (`KDF5`, `RQSLAY*`, `JXSTEG*`); GIF block walk /
  comments / per-frame outlier analysis; BMP/TIFF/WebP structure and overlays;
  LSB statistics (Westfeld–Pfitzmann chi-square, Fridrich RS, Dumitrescu SPA,
  primary sets, pair-of-values; fusion of the calibrated rate estimators —
  SPA + primary sets — with one threshold and message-length estimate;
  chi-square/RS/PoV kept as evidence and attribution), LSB decode search
  (channel order × bit plane,
  `STEG` sentinel packet), chroma (Cb/Cr) statistics, alpha / transparent-pixel
  checks, experimental QIM lattice and gated RS(255,*) syndrome probing,
  cover comparison (PSNR/MSE/LSB correlation), steghide/stegseek adapter.
- **Audio** — WAV RIFF chunk census/overlays, FLAC metadata blocks,
  MP3 ID3/Xing/frame census and trailing data, Ogg pages, AIFF/AU; PCM LSB
  statistics/decode; Goertzel DTMF decoding; optional `multimon-ng`; spectral
  checks; steghide/stegseek adapter (`AUD-STEGHIDE`, stegseek seed path); the HIFI-Stego/BirdsSong **generative fingerprint battery** (int16
  rail samples, digital silence, hard bandwidth edges, dual-mono, onset
  regularity, MFCC/JS/nearest-frame reference matching, cover band-gain and
  hop-quantization differentials).
- **Text / documents** — zero-width, Unicode-tag, bidi, homoglyph, whitespace /
  SNOW-style, mixed line endings; HTML/XML/SVG hidden elements, comments,
  data-URI decoding; PDF structure, incremental ghosts, Flate streams,
  JavaScript/action indicators, embedded-file extraction; OOXML (customXml,
  hidden slides/sheets, VBA, embeddings, external relationships); EPUB;
  TTF/OTF/WOFF/WOFF2 tables, name tables, trailing data; EML/MBOX MIME
  attachments and header anomalies; RTF `\objdata`; OLE light pass.
- **Archives** — ZIP EOCD/central-directory/local-header consistency, hidden
  local entries, comment payloads, path traversal, zip-bomb ratio, bounded entry
  recursion; tar + overlay; gzip/bzip2/xz decompression + trailing-data
  recursion; 7z/rar header sanity.
- **Network captures** — pcap/pcapng block walks, trailing data, capture
  comments, payload strings/base64 blobs, cleartext credential inventory,
  DNS-label tunnel heuristic, IP-ID/TTL header-field channel tests.
- **Executables** — ELF/PE structure, section entropy, unusual sections,
  overlays; Mach-O header sanity.
- **AI model artifacts / latent channels** —
  safetensors (header JSON, offset bounds/overlaps, dtype/metadata blobs,
  trailing data, tensor sampling, internal gap sweep `SAFETENSORS-006`), GGUF
  metadata/tensor-info walk + trailing data + float tensor sampling, ONNX
  protobuf walk/strings, NPY arrays, legacy pickle **static disassembly**
  (`pickletools.genops`, never executed — `PICKLE-00x`), and the `.npcap v1`
  format (magic/header/CRC32/packet census, tail-subspace Marchenko–Pastur /
  Tracy–Widom edge test, QIM lattice, spectral tail).  Additional coverage: canonical `_GGML_BLOCK` audit (IQ-series
  included, real-file reconciled), quantization-grid consistency (`GGUF-003`),
  internal gap/padding sweep (`GGUF-004`), metadata & name anomalies incl.
  invisible-Unicode (`GGUF-005`), KV/tensor-table **ordering-channel decode**
  (`GGUF-006`, Lehmer-rank + sha256-verified container), and
  **`MODEL-BITPLANE`** low-bit-plane carving forensics (float low-byte,
  bit-0 dispersed-embedding countermeasure, and Q-scale LSB planes;
  sha256-verified STGS container tier).  Carve findings inside tensor-data
  regions are down-ranked with evidence retained, never suppressed.
  Tensor detectors are **EXPERIMENTAL** and capped at MEDIUM.
- **Polyglot / container channels** — PNG pixel-LSB plane
  carve (`IMG-PNG-LSB-PLANE`) and trailing-DEFLATE tail scan
  (`IMG-PNG-009`); WAV PCM sample-LSB plane carve (`AUD-LSB-PLANE`); ZIP
  archives embedded in MP4 free/skip padding boxes opened and their entries
  sha256-verified (`MP4-010` ZIP tiers); sha256-verified STGS container
  upgrades in PNG text chunks (`IMG-PNG-005`), PDF streams (`PDF-001`), and
  ZIP comments (`ZIP-008`).  Verified end-to-end against a private
  red-team encoder fixture library: all 11 registered families' **attacked
  carriers** are detected at or above the MEDIUM gate, or carry a signed GAP
  acceptance.
- **Windows registry artifacts** — offline `regf` base-block/checksum/sequence
  checks, hbin/cell walk, `sk` security-descriptor analysis,
  `SYSTEM_RESOURCE_ATTRIBUTE_ACE` (0x12) payload detection/extraction/recursion,
  sk-stash dedup-defeat trailer detection, app-hive namespace hints; raw NTFS
  volume image scan for named `$DATA` alternate data streams.
- **Registry** — data-driven bundled registry (`stegosaurus_rex/registry_data/
  registry.json`) with explicit `match`/`action`/`severity_effect`/`provenance`
  and `review_by`; bidirectional demote / escalate / cap-severity; demotions cap
  severity, never erase findings.  User extensions via `--registry-extra`
  (unsigned, tagged).  Optional signed fetch (`--registry-update`) verifies a
  detached Ed25519 signature against the pinned key
  (`stegosaurus_rex/registry_data/registry_pubkey.pem`), fails closed, and never
  blocks analysis.  `tools/sign_registry.py` creates signed envelopes.
- **Reporting** — human text, versioned JSON (`schema_version 1.1`),
  SARIF 2.1.0, golden diffing (`--normalize-golden`; drops volatile fields
  such as timestamps and elapsed time — absolute path fields are not yet
  normalised), batch aggregate reports, artifacts (decoded blobs, overlays,
  repaired files, trailing data, extracted attachments) persisted under the
  workdir.

---

## Registry updates

```sh
# sign a registry document with your Ed25519 private key PEM
python3 tools/sign_registry.py stegosaurus_rex/registry_data/registry.json \
        /path/to/registry-signing-key.pem /tmp/registry-envelope.json

# consume via stegorex (URL or file://)
stegorex --registry-update file:///tmp/registry-envelope.json suspect.mp4
```

A malformed or badly signed envelope is rejected and the bundled registry is
kept (reported in `registry_notes`).

---

## Tests

```sh
python3 -m pytest tests
```

The default suite (381 tests; 3 skip when the `HIFI-Stego` samples are not
present) covers: P0 regressions (JPEG overlay/EOI walk, ZIP EOCD/ZIP64,
decoy-STGS resilience, PNG iTXt raw bytes, `--disable-check` rollback,
chi-square reference values, AI coverage upgrade); P1 image regressions
(DQT/BMP parser guards, PNG height repair decode + recursion); P1 correctness
regressions (RAR4/5 walker, PDF filter chains/EML binary parts, PE certificate
offset/ELF NUL, pcap caps/linktype, MP4 FullBox/flags/tkhd, HEVC suffix SEI /
EPB offsets / PTL, AU/AIFF/MP3 codecs, audio battery bounds, GGUF ranks/bounds,
safetensors/NPY validation, NPCAP RMT guard, pickle STACK_GLOBAL, ONNX bounds,
bitplane caps, NTFS MFT location, cap/partial coverage); the fixture snapshot
version gate; verdict/exit-code precedence; report schema and
mandatory coverage; read-only target hygiene; registry schema, user extensions,
demotion/escalation and Ed25519 verification; H.264 real-x264, YouTube-stamp,
unknown-UUID, payload-bearing, embedded-ZIP, stub-alone, cadence, AVCC, MP4
sample-extraction, overlay and ZIP-in-box polyglot fixtures; image LSB
statistics/decode, pixel/sample LSB plane carves, PNG DEFLATE-tail scan,
polyglot PNG+ZIP, wrong-height repair, alpha, cover-diff, QIM/RS units; audio
ground truth from `HIFI-Stego/Samples` (clean vs neural stego, cover
differential), LSB payloads, sample-LSB plane carve, DTMF, compressed formats;
text/document stego and formats incl. sha256-verified container upgrades;
archives/ELF/PE; safetensors/NPCAP/NPY/GGUF/ONNX incl. bitplane carving,
quantization-grid and ordering-channel decode; registry hive sk-stash
fixtures and NTFS ADS; AI coverage presence for every carrier class; malformed /
truncated / fuzz-style inputs; deep-polyglot recursion bounds; batch mode;
SARIF; golden normalization; symlink/unreadable paths; and the TUI surface.
Red-team fixture A/B pairs (stegorex-red families) are archived under
`tests/fixtures/` and used for acceptance runs (held out — never used
for tuning).  Their 1.4.1 snapshot reports are indexed in
`docs/fixture-index.md`; with the carrier corpus present, replay them via
`python3 -m pytest tests -q -m corpus` (`test_fixtures_regression.py`).

---

## Known limits / calibration notes (honest coverage)

- The image statistical fusion threshold is corpus-calibrated (default 0.10,
  measured on a 134-image labelled corpus; benign fusion peaked at 0.024 and
  every stat-visible stego file scored ≥ 0.11).  It remains **EXPERIMENTAL**
  pending broader holdout calibration, and per-device tuning via
  `--cover` / `--reference-corpus` is still recommended.  Audio LSB statistics
  require a higher fused score (>0.5) because smooth natural waveforms already
  equalise PoV pairs; the authoritative audio-LSB signal is the decoded
  payload.
- AI-encoding detection is a **partial** battery unless a learned probe is
  supplied (`--ai-probe-model` for the image residual-feature model); coverage
  records always say so via `partial: true`.
- Tensor-domain rules (spectral tail, QIM lattice, RMT bulk, `.npcap` edge)
  are statistical probes, not security proofs, and are capped at MEDIUM.
- `--gpu` is an opt-in hint that adds `-hwaccel auto` to ffmpeg calls; CPU
  remains the default.
- Steghide content detection requires `stegseek`/`steghide` (image and WAV
  adapters); without them the
  coverage note explicitly says statistical silence is not evidence of
  cleanliness against steghide.
- ONNX tensor initializers are not decoded (metadata/string probes only);
  GGUF quantized tensors are checked for grid consistency and scale-plane
  LSB stego but not fully dequantized (K-/IQ-series grid validation is a
  documented follow-up); OLE/CFB directory parsing is a
  light pass; NTFS slack space is not parsed; HEVC support covers SEI framing
  and the same heuristics but is less battle-tested than H.264.
- The red-team encoder fixture library is **private**: fixture pairs are
  referenced by SHA-256 (multi-GB carriers stay out-of-repo) and its encoders
  are never bundled with this package.
- **Known noisy baselines.** Some pristine carriers produce findings and a
  non-CLEAN verdict even though nothing was embedded; they are documented
  fixture noise, not detection claims (full table in `docs/fixture-index.md`):
  - the pristine GGUF cover (`Ornith-1.5-9B-uncensored.Q8_0.gguf.orig`) scans
    ANOMALOUS with 35 findings (carve/noise hits plus the experimental GGUF
    checks);
  - clean `.npy` / `.safetensors` samples trip the experimental
    `AI-TENSOR-003` probe (ANOMALOUS);
  - the pristine `zip-comment` fixture (`a20e-originals-0.1.zip.orig`) scans
    SUSPECTED-STEGO with 22 findings from pre-existing findings inside the
    archive members;
  - `gzip-trail`, `pdf-incr`, and `tar-trail` pristine baselines scan
    ANOMALOUS from `TRIAGE-001` / `TRIAGE-006` findings; the two MP4 pristine
    baselines scan BENIGN-MARKERS from the H.264 SEI inventory; the ELF
    pristine baseline is CLEAN with one INFO `TRIAGE-006` zero-run note.
- Optional external tools (`ffmpeg`, `exiftool`, `multimon-ng`, `stegseek`,
  `mp4ff-nallister`, …) are never required; their absence is recorded as a
  coverage gap.
