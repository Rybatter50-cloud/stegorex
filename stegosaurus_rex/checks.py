"""Declarative check registry.

Every automated check has an ID, a carrier class, a mandatory flag and a
documentation string.  Coverage entries are emitted against these IDs, so the
report can state exactly what ran, what was skipped and why (reviewed-plan
§10 and Principle 7 / §11 definition-of-done).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class CheckSpec:
    check_id: str
    carrier: str
    module: str
    description: str
    mandatory: bool = False
    citation: str = ""


_REGISTRY: dict = {}


def register(spec: CheckSpec) -> CheckSpec:
    _REGISTRY[spec.check_id] = spec
    return spec


def get(check_id: str) -> Optional[CheckSpec]:
    return _REGISTRY.get(check_id)


def all_checks() -> dict:
    return dict(_REGISTRY)


def _c(check_id, carrier, module, description, mandatory=False, citation=""):
    register(CheckSpec(check_id, carrier, module, description, mandatory, citation))


# --- Triage (all carriers) -------------------------------------------------
_c("TRIAGE-IDENTITY", "any", "triage", "Magic/structural identification vs claimed extension", citation="stego-wkflow §1")
_c("TRIAGE-ENTROPY", "any", "triage", "Global + windowed entropy / chi-square / serial correlation")
_c("TRIAGE-OVERLAY", "any", "triage", "Trailing data after structural EOF; overlay extraction")
_c("TRIAGE-CARVE", "any", "triage", "Embedded-format signature carving; recursion into carved artifacts")
_c("TRIAGE-BLOB", "any", "triage", "Strings, base64/base32/hex/base85 blob hunting, decode chains, XOR probes, hash-ID")
_c("TRIAGE-PADDING", "any", "triage", "Suspicious zero/0xFF/repeated-pattern runs and unexplained gaps")
_c("TRIAGE-METADATA", "any", "triage", "Optional exiftool metadata adapter: tag dump, long/base64 values, user markers")
_c("TRIAGE-HASHINTEL", "any", "triage", "Known-hash cross-reference (optional local corpus) and size round-numbers")

# --- H.264 / HEVC bitstream ------------------------------------------------
_c("H264-NAL-INVENTORY", "h264", "h264", "Annex-B / AVCC NAL inventory, type histogram, SPS/PPS sanity", mandatory=True)
_c("H264-SEI-PARSE", "h264", "h264", "Spec-grade SEI message parser (Annex D), all payload types", mandatory=True)
_c("H264-SEI-HEURISTICS", "h264", "h264", "Custom SEI injection heuristic battery (§5.3: UUID forensics, payload structure, serial, emission mode, fabricated encoder signatures, placement)", mandatory=True)
_c("H264-SEI-CADENCE", "h264", "h264", "Marker cadence vs GOP/IDR structure and emission-mode fingerprinting", mandatory=True)
_c("H264-SEI-PAYLOAD", "h264", "h264", "Unknown-UUID payload content extraction and interpretation", mandatory=True)
_c("H264-MP4FF-XCHECK", "h264", "h264", "Optional cross-validation with tools/mp4ff/mp4ff-nallister")
_c("HEVC-SEI-PARSE", "hevc", "h264", "HEVC prefix/suffix SEI (types 39/40) parsing and heuristics", mandatory=True)

# --- MP4 / ISOBMFF ---------------------------------------------------------
_c("MP4-BOX-TREE", "mp4", "mp4", "Box-tree walk: size arithmetic, unknown/uuid boxes, duplicates, trailing data")
_c("MP4-METADATA", "mp4", "mp4", "Container metadata / hdlr / creation_time / tag blob checks")
_c("MP4-TRACKS", "mp4", "mp4", "Track / attachment / chapter / subtitle hiding census")
_c("MP4-SAMPLES", "mp4", "mp4", "AVC/HEVC sample extraction (avcC/hvcC, stsz/stsc/stco/stts, fMP4 moof/trun)")
_c("MP4-EDITS", "mp4", "mp4", "Edit-list (elst) and timing anomalies")
_c("MP4-FFPROBE", "mp4", "mp4", "Optional ffprobe cross-check")
_c("MP4-VIDEO-FRAMES", "video", "mp4", "Optional ffmpeg per-frame entropy/residual outlier battery + mandatory AI video probe")
# MP4-0xx detail IDs emitted by formats/mp4.py (registered 2026-12-23 — they
# were emitted but missing from --list-checks; plan §2 0.4 requires every ID
# registered).  MP4-003 is unused (reserved).
_c("MP4-001", "mp4", "mp4", "Structure anomalies: missing ftyp, box-tree size arithmetic errors")
_c("MP4-002", "mp4", "mp4", "Unknown/uncommon top-level box types")
_c("MP4-004", "mp4", "mp4", "Duplicate top-level boxes")
_c("MP4-005", "mp4", "mp4", "uuid boxes: known-UUID fingerprinting and unknown-UUID payload notes")
_c("MP4-006", "mp4", "mp4", "creation_time/modification_time epoch and range anomalies")
_c("MP4-009", "mp4", "mp4", "Trailing data after the last valid top-level box")
_c("MP4-010", "mp4", "mp4", "Non-zero data in free/skip padding boxes; ZIP-in-box polyglot tiers (sha256-verified STGS container -> MEDIUM/HIGH; ZIP structure without verified container -> MEDIUM)")
_c("MP4-011", "mp4", "mp4", "Base64-like metadata strings and decode chains")
_c("MP4-012", "mp4", "mp4", "Container-shape fingerprint (YouTube/Google transcode pipeline)")
_c("MP4-013", "mp4", "mp4", "ffprobe metadata tags carrying base64 blobs / decode chains")
_c("MP4-014", "mp4", "mp4", "Edit-list anomalies (empty/negative media_time entries)")
_c("MP4-015", "mp4", "mp4", "Non-A/V tracks and chapter lists (hiding census)")
_c("IMG-GIF-FRAMES", "gif", "images", "GIF per-frame LSB outlier analysis (single-frame payload among decoys)")
_c("IMG-JPEG-PROV-NOTE", "jpeg", "images", "JPEG blockiness ratio metric (double-compression / re-embedding note)")
_c("NTFS-SLACK", "ntfs", "reghive", "NTFS slack-space coverage record (requires a full volume parser)")

# --- Images ----------------------------------------------------------------
for _id, _mod, _desc in [
    ("IMG-PNG-STRUCT", "png", "PNG chunk census, CRC, ancillary chunks, tEXt/zTXt/iTXt payloads, trailing data"),
    ("IMG-JPEG-STRUCT", "jpeg", "JPEG segment census, APPn/COM anomalies, oversized ICC/APP2, trailing data"),
    ("IMG-GIF-STRUCT", "gif", "GIF extension/frame parsing, per-frame analysis, trailing data"),
    ("IMG-BMP-STRUCT", "bmp", "BMP header/palette/pixel structure and trailing data"),
    ("IMG-TIFF-STRUCT", "tiff", "TIFF IFD walk, metadata and trailing data"),
    ("IMG-WEBP-STRUCT", "webp", "WebP RIFF chunk census and trailing data"),
    ("IMG-LSB-STATS", "image", "LSB/bit-plane statistics: chi-square, RS, SPA, primary sets, pair-of-values, fusion rating + length estimate"),
    ("IMG-LSB-DECODE", "image", "LSB decode attempts over channel order x bit position x pixel order; STEG sentinel packet"),
    ("IMG-ALPHA", "image", "Alpha/transparent-pixel stego checks"),
    ("IMG-CHROMA", "image", "Per-channel statistics Y/Cb/Cr (chroma-channel robust watermark families)"),
    ("IMG-JPEG-PROV", "jpeg", "JPEG provenance: quantization-table fingerprinting, double-compression/block artifacts"),
    ("IMG-QIM", "image", "QIM lattice histogram on block-DCT coefficients (experimental)"),
    ("IMG-RS-SYNDROME", "image", "Gated Reed-Solomon syndrome probing over candidate mid-frequency block layouts (experimental)"),
    ("IMG-REPAIR", "png", "Corrupted-but-recoverable structure detection and repair in workdir copy"),
    ("IMG-COVER-DIFF", "image", "Original-image comparison mode (PSNR/MSE/LSB-plane correlation)"),
    ("IMG-STEGHIDE", "image", "steghide/stegseek adapter (seed brute-force detection; CVE-2021-27211)"),
]:
    _c(_id, "image", "images", _desc)

_c("AI-IMAGE-PROBE", "image", "ai_probe", "Mandatory AI-encoding attempt: residual/statistical anomaly battery + available learned probe", mandatory=True)
_c("AI-AUDIO-PROBE", "audio", "ai_probe", "Mandatory AI-encoding attempt: generative fingerprint battery + reference matching", mandatory=True)
_c("AI-TENSOR-PROBE", "tensor", "ai_probe", "Mandatory AI-encoding attempt: tensor-domain detectors (spectral tail, QIM lattice, RMT bulk)", mandatory=True)
_c("AI-VIDEO-PROBE", "video", "ai_probe", "Mandatory AI-encoding attempt: per-frame residual battery + audio generative battery")
_c("AI-CARRIER-NA", "any", "ai_probe", "Explicit n/a record when no AI encoder class exists for the carrier")
_c("IMG-PNG-LSB-PLANE", "png", "images", "Pixel LSB plane carve over the decompressed IDAT stream (filter bytes skipped); sha256-verified container + strong-magic tiers — MODEL-BITPLANE analogue, GAP-001 countermeasure (red family png-lsb-01)")
_c("IMG-PNG-009", "png", "images", "Trailing-DEFLATE tail scan: bytes after the zlib-stream end inside the declared IDAT length(s) (decoder-lenient polyglot channel); sha256-verified STGS container tier — GAP-004 countermeasure (red family png-deflate-tail-01)")

# --- Audio -----------------------------------------------------------------
for _id, _desc in [
    ("AUD-WAV-STRUCT", "WAV RIFF chunk census, size mismatch, trailing data, unknown chunks"),
    ("AUD-FLAC-STRUCT", "FLAC metadata block walk, padding/application anomalies, trailing data"),
    ("AUD-MP3-STRUCT", "MP3 ID3/Xing/LAME/frame-header census and trailing data"),
    ("AUD-OGG-STRUCT", "Ogg page walk, comments and trailing data"),
    ("AUD-AIFF-STRUCT", "AIFF/AIFC/AU structure and trailing data"),
    ("AUD-LSB-STATS", "PCM LSB statistics (chi-square/RS/SPA on samples) and LSB bias"),
    ("AUD-LSB-DECODE", "PCM LSB decode attempts (bit planes, channel orders) and magic detection"),
    ("AUD-LSB-PLANE", "PCM sample LSB plane carve (low bit of each sample, file order); sha256-verified container + strong-magic tiers — MODEL-BITPLANE analogue, GAP-002 countermeasure (red family wav-lsb-01)"),
    ("AUD-DTMF", "DTMF tone decoding via Goertzel filter bank"),
    ("AUD-MULTIMON", "Optional multimon-ng adapter (Morse/AFSK/DTMF)"),
    ("AUD-SPECTRAL", "Spectral checks: DC offset, clipping, hard bandwidth edge, noise floor"),
    ("AUD-GENERATIVE", "Generative/neural audio fingerprint battery (HIFI-Stego / BirdsSong class): rails, 160-sample hop, band boost, onset regularity, MFCC reference matching"),
    ("AUD-COVER-DIFF", "Cover-audio differential analysis (band-power gain, hop quantization, correlation)"),
    ("AUD-FFPROBE", "Optional ffprobe cross-check"),
    ("AUD-STEGHIDE", "steghide/stegseek adapter for WAV/AU"),
]:
    _c(_id, "audio", "audio", _desc)

# --- Text / documents ------------------------------------------------------
_c("TXT-UNICODE", "text", "textdoc", "Zero-width, bidi-control, Unicode-tag and homoglyph anomalies")
_c("TXT-WHITESPACE", "text", "textdoc", "Whitespace/SNOW steganography and mixed line endings")
_c("TXT-HTML", "text", "textdoc", "Hidden HTML/CSS content, comments and data URIs")
_c("TXT-BLOB", "text", "textdoc", "Text blob hunting with decode chains, hash-ID, XOR probes")
_c("PDF-STRUCT", "pdf", "textdoc", "PDF header/xref/incremental-update structure and trailing data")
_c("PDF-STREAMS", "pdf", "textdoc", "PDF stream decompression and embedded content extraction")
_c("PDF-JS", "pdf", "textdoc", "PDF JavaScript/actions/open-action indicators")
_c("PDF-EMBED", "pdf", "textdoc", "PDF embedded files/attachments extraction")
_c("OOXML-CHECKS", "ooxml", "textdoc", "OOXML custom XML, hidden slides, comments, VBA/macros, metadata")
_c("EPUB-CHECKS", "epub", "textdoc", "EPUB hidden XHTML, encryption.xml, metadata")
_c("SVG-CHECKS", "svg", "textdoc", "SVG comments, hidden elements, metadata, data URIs")
_c("FONT-CHECKS", "font", "textdoc", "Font name tables, table overlaps, trailing data")
_c("EMAIL-CHECKS", "email", "textdoc", "EML/MBOX header injection, hidden MIME parts, attachment overlays")

# --- Archives --------------------------------------------------------------
_c("ZIP-STRUCT", "zip", "archives", "ZIP EOCD/central-directory/local-header consistency, appended data, comment, hidden entries")
_c("ZIP-ENTRIES", "zip", "archives", "ZIP entry extraction (bounded) and recursion")
_c("TAR-STRUCT", "tar", "archives", "tar header walk, trailing data, multiple-in-one")
_c("TAR-ENTRIES", "tar", "archives", "tar entry extraction (bounded) and recursion")
_c("7Z-STRUCT", "7z", "archives", "7z header/trailing data (external extractor optional)")
_c("RAR-STRUCT", "rar", "archives", "RAR header/trailing data (external extractor optional)")
_c("GZIP-STRUCT", "gzip", "archives", "gzip/bzip2/xz decompression (bounded) and recursion")

# --- Network captures ------------------------------------------------------
_c("PCAP-STRUCT", "pcap", "pcap", "pcap/pcapng block walk, packet census, trailing data")
_c("PCAP-COMMENTS", "pcap", "pcap", "Capture comment fields and option blobs")
_c("PCAP-PAYLOAD", "pcap", "pcap", "Payload strings/blobs in HTTP/DNS/FTP/SMTP bodies")
_c("PCAP-IPID", "pcap", "pcap", "IP-ID and TTL header-field channel anomaly tests")
_c("PCAP-CREDS", "pcap", "pcap", "Cleartext credential inventory")

# --- Executables -----------------------------------------------------------
_c("ELF-STRUCT", "elf", "binaries", "ELF header/section-table sanity")
_c("ELF-SECTIONS", "elf", "binaries", "ELF section entropy anomalies")
_c("ELF-OVERLAY", "elf", "binaries", "Data appended after last ELF section")
_c("PE-STRUCT", "pe", "binaries", "PE header/section-table sanity")
_c("PE-SECTIONS", "pe", "binaries", "PE section entropy anomalies")
_c("PE-OVERLAY", "pe", "binaries", "PE overlay after last section/certificate table")
_c("MACHO-STRUCT", "macho", "binaries", "Mach-O header sanity")

# --- AI model artefacts ----------------------------------------------------
_c("SAFETENSORS-STRUCT", "tensor", "aiartifacts", "safetensors header JSON, tensor offsets, dtype/metadata anomalies, trailing data", mandatory=True)
_c("TENSOR-SPECTRAL-TAIL", "tensor", "aiartifacts", "Spectral-tail concentration detector (STMS signature; experimental, capped)", mandatory=True)
_c("TENSOR-QIM-LATTICE", "tensor", "aiartifacts", "QIM lattice histogram detector on tensor values (experimental, capped)", mandatory=True)
_c("TENSOR-RMT-BULK", "tensor", "aiartifacts", "Random-matrix bulk-fit / edge deviations (Marchenko-Pastur, Tracy-Widom; experimental, capped)", mandatory=True)
_c("GGUF-STRUCT", "gguf", "aiartifacts", "GGUF metadata KV and tensor-info walk, trailing data")
_c("GGUF-003", "gguf", "aiartifacts", "Quantization-grid consistency: block-scale sanity and distribution outliers on legacy quant types (plan §3.1)")
_c("GGUF-004", "gguf", "aiartifacts", "Internal gap / alignment-padding sweep; carve + recurse into non-zero hidden space (plan §3.3)")
_c("GGUF-005", "gguf", "aiartifacts", "Metadata & name anomalies: allowlist-external KV keys, duplicate/empty tensor names, invisible/bidi/tag codepoints (plan §3.4, annex A.7)")
_c("GGUF-006", "gguf", "aiartifacts", "KV + tensor-table ORDERING channel: entry order ranked against canonical sorted order, Lehmer-decoded to a sha256-verified STGS container (plan annex A.5, GAP-003 countermeasure; zero-distortion class invisible to content checks)")
_c("SAFETENSORS-006", "tensor", "aiartifacts", "Internal gap sweep between safetensors tensor regions; carve + recurse into non-zero hidden space (plan §3.3)")
_c("MODEL-BITPLANE", "gguf", "bitplane", "Low-bit-plane carving forensics: float low-byte, bit-0 (dispersal countermeasure, annex A.2) and Q-scale LSB planes; sha256-verified container + strong-magic tiers (plan §3.2)")
_c("PICKLE-STRUCT", "pickle", "picklestatic", "Legacy pickle static disassembly via pickletools.genops — never executed (plan §3.6, P-AI-5)")
_c("PICKLE-001", "pickle", "picklestatic", "GLOBAL opcode references outside the conservative safe set")
_c("PICKLE-002", "pickle", "picklestatic", "PERSISTENT_ID / PERSISTENT_LOAD / PERSISTENT_STORE opcodes")
_c("PICKLE-003", "pickle", "picklestatic", "Long embedded string/byte payloads (>= 1 KiB); carve + recurse")
_c("ONNX-STRUCT", "onnx", "aiartifacts", "ONNX protobuf walk, metadata/doc strings, trailing data")
_c("NPCAP-STRUCT", "npcap", "aiartifacts", "NPCAP v1 header/CRC32/integrity/packet census")
_c("NPCAP-RMT", "npcap", "aiartifacts", "NPCAP tail-subspace Marchenko-Pastur / Tracy-Widom edge test (experimental, capped)")
_c("NPCAP-QIM", "npcap", "aiartifacts", "NPCAP QIM/lattice histogram test (experimental, capped)")
_c("LATENT-ENTROPY", "latent", "aiartifacts", "Raw latent/KV-cache/npy dump entropy and structure checks")

# --- Windows registry artefacts -------------------------------------------
_c("REGF-STRUCT", "regf", "reghive", "regf base block, checksum, hbin/cell walk")
_c("REGF-SK-CELLS", "regf", "reghive", "sk-cell analysis: security-descriptor structure and size anomalies")
_c("REGF-ACE", "regf", "reghive", "SYSTEM_RESOURCE_ATTRIBUTE_ACE (0x12) payload detection/extraction")
_c("REGF-DEDUP", "regf", "reghive", "sk-stash dedup-defeat near-identical SD trailer pattern")
_c("REGF-APP-HIVE", "regf", "reghive", "App-hive namespace (\\Registry\\A\\{GUID}) staging artifacts")
_c("NTFS-STRUCT", "ntfs", "reghive", "Raw NTFS volume boot sector and MFT record scan")
_c("NTFS-ADS", "ntfs", "reghive", "NTFS alternate data streams (named $DATA attributes) in raw volume images")

# --- Statistical detectors (per-detector coverage; reviewed-plan §8) -------
_c("STAT-CHISQUARE", "image/audio", "stats", "Westfeld-Pfitzmann chi-square attack (block-averaged p-value)")
_c("STAT-RS", "image/audio", "stats", "Fridrich RS analysis (regular/singular groups, message-length estimate)")
_c("STAT-SPA", "image/audio", "stats", "Dumitrescu sample-pair analysis (SPA) embedding-rate estimate")
_c("STAT-PRIMARY-SETS", "image/audio", "stats", "Dumitrescu primary sets estimator")
_c("STAT-FUSION", "image/audio", "stats", "StegExpose-style detector fusion with single user-tunable threshold")
_c("STAT-POV", "image/audio", "stats", "Pair-of-values histogram metric (informational)")

# --- Unknown / opaque carriers --------------------------------------------
_c("UNKNOWN-TRIAGE", "unknown", "triage", "Opaque file: triage-only coverage, no silent skip")
