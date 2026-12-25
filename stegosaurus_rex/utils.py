"""Small, dependency-light helpers shared across Stegosaurus Rex modules."""
from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zlib
from collections import Counter
from datetime import datetime, timezone
from typing import Iterable, Optional

import numpy as np

# ---------------------------------------------------------------------------
# Hashing / hashes
# ---------------------------------------------------------------------------

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_bytes(data: bytes) -> dict:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
    }


def hash_file_stream(path: str, chunk: int = 1 << 20, max_bytes: Optional[int] = None) -> dict:
    h256, h1, h5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    n = 0
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            if max_bytes is not None and n + len(b) > max_bytes:
                b = b[: max_bytes - n]
            h256.update(b)
            h1.update(b)
            h5.update(b)
            n += len(b)
            if max_bytes is not None and n >= max_bytes:
                break
    return {"sha256": h256.hexdigest(), "md5": h5.hexdigest(), "sha1": h1.hexdigest()}


def hash_bounded(path: str, max_bytes: int) -> str:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as fh:
        while n < max_bytes:
            b = fh.read(min(1 << 20, max_bytes - n))
            if not b:
                break
            h.update(b)
            n += len(b)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Entropy
# ---------------------------------------------------------------------------

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / float(len(data))
    return float(-(p * np.log2(p)).sum())


def entropy_chi_square(data: bytes) -> float:
    """Pearson chi-square of byte frequencies vs uniform (255 dof)."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).astype(np.float64)
    exp = n / 256.0
    return float(((counts - exp) ** 2 / exp).sum())


def window_entropy(data: bytes, window: int = 4096, max_windows: int = 4096):
    """Return [(offset, entropy, chi2)] for non-overlapping windows."""
    n = len(data)
    if n == 0:
        return []
    stride = max(window, (n + max_windows - 1) // max_windows)
    out = []
    for off in range(0, n, stride):
        chunk = data[off:off + window]
        if len(chunk) < max(64, window // 4) and out:
            break
        out.append((off, shannon_entropy(chunk), entropy_chi_square(chunk)))
    return out


def serial_correlation(data: bytes) -> float:
    """Lag-1 serial correlation coefficient (ent-style)."""
    if len(data) < 3:
        return 0.0
    x = np.frombuffer(data[: min(len(data), 1 << 22)], dtype=np.uint8).astype(np.float64)
    x = x - x.mean()
    denom = float((x * x).sum())
    if denom == 0:
        return 0.0
    return float((x[:-1] * x[1:]).sum() / denom)


# ---------------------------------------------------------------------------
# Bytes helpers
# ---------------------------------------------------------------------------

def u16le(b: bytes, o: int = 0) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32le(b: bytes, o: int = 0) -> int:
    return struct.unpack_from("<I", b, o)[0]


def u64le(b: bytes, o: int = 0) -> int:
    return struct.unpack_from("<Q", b, o)[0]


def u16be(b: bytes, o: int = 0) -> int:
    return struct.unpack_from(">H", b, o)[0]


def u32be(b: bytes, o: int = 0) -> int:
    return struct.unpack_from(">I", b, o)[0]


def u64be(b: bytes, o: int = 0) -> int:
    return struct.unpack_from(">Q", b, o)[0]


def hexdump(data: bytes, max_len: int = 32) -> str:
    return data[:max_len].hex()


def _text_char_ok(ch: str) -> bool:
    if ch.isprintable() or ch in "\r\n\t\f\b":
        return True
    try:
        import unicodedata
        return unicodedata.category(ch) in ("Cf", "Mn", "Me") and ch not in "\x00"
    except Exception:
        return False


def is_probably_text(data: bytes, threshold: float = 0.85) -> bool:
    """True when bytes look like text in UTF-8 / UTF-16 / ASCII-ish latin-1."""
    if not data:
        return False
    sample = data[:65536]
    if sample.startswith(b"\xef\xbb\xbf"):
        sample = sample[3:]
    # UTF-16 heuristic
    if len(sample) >= 4 and sample.count(b"\x00") > len(sample) * 0.25:
        try:
            s = sample.decode("utf-16-le", "strict")
        except UnicodeDecodeError:
            s = None
        if s:
            good = sum(1 for ch in s if _text_char_ok(ch))
            return good / max(len(s), 1) >= threshold
    try:
        s = sample.decode("utf-8")
        good = sum(1 for ch in s if _text_char_ok(ch))
        return good / max(len(s), 1) >= threshold
    except UnicodeDecodeError:
        pass
    # latin-1 fallback only for mostly-ASCII byte streams (otherwise binary data
    # decodes to printable Latin-1 by accident)
    ascii_ok = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13, 12, 8))
    return ascii_ok / max(len(sample), 1) >= 0.90


def text_printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:65536]
    try:
        s = sample.decode("utf-8")
    except UnicodeDecodeError:
        s = sample.decode("latin-1", "replace")
    good = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
    return good / max(len(s), 1)


def is_padding_run(data: bytes, zero_ratio: float = 0.98) -> bool:
    if not data:
        return True
    return data.count(0) / len(data) >= zero_ratio


def bounded_zlib_decompress(data: bytes, max_size: int = 64 << 20) -> Optional[bytes]:
    """Decompress zlib/gzip data with a hard output cap; None on failure."""
    if not data:
        return None
    for wbits in (15, 31, 47, -15):
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(data, max_size)
            if d.unconsumed_tail:
                # cap hit: still return what we have
                return out
            out += d.flush()
            return out[:max_size]
        except Exception:
            continue
    return None


_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{6,}")


def extract_strings(data: bytes, min_len: int = 6, max_strings: int = 4000,
                    utf16: bool = True) -> list:
    """Extract printable ASCII and UTF-16LE strings. Returns [(offset, text, enc)]."""
    out = []
    if len(data) > (64 << 20):
        data = data[: (64 << 20)]
    for m in _ASCII_STR_RE.finditer(data):
        s = m.group().decode("ascii", "replace")
        if len(s) >= min_len:
            out.append((m.start(), s[:512], "ascii"))
            if len(out) >= max_strings:
                return out
    if utf16 and len(out) < max_strings:
        pat = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
        for m in pat.finditer(data):
            s = m.group().decode("utf-16-le", "replace")
            out.append((m.start(), s[:512], "utf-16le"))
            if len(out) >= max_strings:
                break
    return out


def printable_prefix(data: bytes, max_len: int = 64) -> str:
    """Return the leading printable ASCII run (stops at NUL/non-printable)."""
    out = bytearray()
    for b in data[:max_len]:
        if b == 0:
            break
        if 32 <= b < 127 or b in (9, 10, 13):
            out.append(b)
        else:
            break
    return out.decode("ascii", "replace")


def sanitize_name(name: str, max_len: int = 80) -> str:
    name = os.path.basename(name or "artifact")
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._-")
    return (name or "artifact")[:max_len]


def write_gray_png(gray, scale: int = 1) -> bytes:
    """Encode a 2-D uint8 array as a minimal grayscale PNG (artifact helper)."""
    import struct as _struct
    arr = np.asarray(gray, dtype=np.uint8)
    if arr.ndim != 2:
        arr = arr.reshape(1, -1)
    if scale > 1:
        arr = np.kron(arr, np.ones((scale, scale), dtype=np.uint8))
    h, w = arr.shape
    raw = b"".join(b"\x00" + arr[y].tobytes() for y in range(h))
    comp = zlib.compress(raw)

    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (_struct.pack(">I", len(data)) + ctype + data +
                _struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF))

    ihdr = _struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", comp) + chunk(b"IEND", b"")


# ---------------------------------------------------------------------------
# Time / sizes / json
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def human_size(n: int) -> str:
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return f"{n:.1f} TiB"


def canonical_json_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# Subprocesses (no shell, bounded, cwd pinned)
# ---------------------------------------------------------------------------

class ToolResult:
    __slots__ = ("available", "returncode", "stdout", "stderr", "timed_out", "error")

    def __init__(self, available=True, returncode=None, stdout=b"", stderr="",
                 timed_out=False, error=""):
        self.available = available
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out
        self.error = error

    @property
    def ok(self):
        return self.available and not self.timed_out and self.returncode == 0

    def text(self) -> str:
        return self.stdout.decode("utf-8", "replace")


def tool_path(name: str) -> Optional[str]:
    return shutil.which(name)


def run_cmd(cmd: list, timeout: float = 60.0, cwd: Optional[str] = None,
            max_output: int = 8 << 20) -> ToolResult:
    exe = cmd[0]
    if not (os.path.isabs(exe) and os.path.isfile(exe)) and tool_path(exe) is None:
        return ToolResult(available=False, error=f"tool not installed: {exe}")
    try:
        proc = subprocess.run(
            [str(c) for c in cmd],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=max(1.0, timeout),
            cwd=cwd,
            shell=False,
            check=False,
        )
        out = proc.stdout[:max_output]
        err = proc.stderr[:8192].decode("utf-8", "replace")
        return ToolResult(True, proc.returncode, out, err, False, "")
    except subprocess.TimeoutExpired:
        return ToolResult(True, None, b"", "", True, "timeout")
    except FileNotFoundError:
        return ToolResult(False, error=f"tool not installed: {exe}")
    except Exception as exc:  # noqa: BLE001 - tools must never crash analysis
        return ToolResult(True, None, b"", "", False, str(exc)[:300])


# ---------------------------------------------------------------------------
# Decode chains (blob hunting, reviewed-plan §4.5)
# ---------------------------------------------------------------------------

_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]{16,}={0,2}")
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
_B32_RE = re.compile(r"[A-Z2-7]{16,}={0,6}")


def looks_like_container_magic(data: bytes) -> Optional[str]:
    """Cheap magic check used to score decoded blobs (identify.py has the full list)."""
    if len(data) < 4:
        return None
    head = data[:16]
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"fLaC"):
        return "flac"
    if head.startswith(b"OggS"):
        return "ogg"
    if head.startswith(b"RIFF") and len(data) >= 12:
        sub = data[8:12]
        if sub == b"WAVE":
            return "wav"
        if sub == b"AVI ":
            return "avi"
        if sub == b"WEBP":
            return "webp"
        return "riff"
    if head.startswith(b"\xd4\xc3\xb2\xa1") or head.startswith(b"\xa1\xb2\xc3\xd4"):
        return "pcap"
    if head.startswith(b"\x0a\x0d\x0d\x0a"):
        return "pcapng"
    if head.startswith(b"regf"):
        return "regf"
    if head.startswith(b"GGUF"):
        return "gguf"
    if head.startswith(STGS_MAGIC):
        # red-team STGS container magic; cheap attribution only — the
        # sha256-verified promotion lives in find_stgs()/promote_verified_container()
        return "stgs"
    if head.startswith(b"NPCP\x01\x00"):
        return "npcap"
    if head.startswith(b"\x93NUMPY"):
        return "npy"
    if head.startswith(b"MZ") and len(data) >= 64:
        return "pe"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "isobmff"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if head.startswith(b"\x00\x00\x00\x01") or head.startswith(b"\x00\x00\x01"):
        # Require at least two plausible NAL units (start code + valid type)
        # so random binary data starting 00 00 01 is not misread as H.264.
        nals = 0
        valid = 0
        pos = 0
        while nals < 4:
            idx = data.find(b"\x00\x00\x01", pos)
            if idx < 0:
                break
            off = idx + 3
            if idx > 0 and data[idx - 1] == 0:
                off = idx + 3  # 4-byte start code shares the 00 00 01 suffix
            if off >= len(data):
                break
            nals += 1
            hdr = data[off]
            t = hdr & 0x1F
            if (hdr & 0x80) == 0 and t in (1, 5, 6, 7, 8, 9):
                valid += 1
            pos = idx + 3
        if valid >= 2:
            return "h264-annexb"
    return None


def _printability(b: bytes) -> float:
    if not b:
        return 0.0
    sample = b[:8192]
    good = sum(1 for c in sample if 32 <= c < 127 or c in (9, 10, 13))
    return good / len(sample)


def _try_b64(txt: bytes) -> Optional[bytes]:
    try:
        s = txt.strip()
        pad = (-len(s)) % 4
        return base64.b64decode(s + b"=" * pad, validate=False)
    except Exception:
        try:
            return base64.urlsafe_b64decode(txt.strip() + b"===")
        except Exception:
            return None


def _try_b32(txt: bytes) -> Optional[bytes]:
    try:
        s = txt.strip()
        s += b"=" * ((-len(s)) % 8)
        return base64.b32decode(s, casefold=False)
    except Exception:
        return None


def _try_b85(txt: bytes) -> Optional[bytes]:
    try:
        return base64.b85decode(txt.strip())
    except Exception:
        try:
            return base64.a85decode(txt.strip())
        except Exception:
            return None


def _try_hex(txt: bytes) -> Optional[bytes]:
    s = txt.strip()
    if len(s) % 2:
        s = s[:-1]
    try:
        return bytes.fromhex(s.decode("ascii"))
    except Exception:
        return None


def _apply_decoders(blob: bytes):
    """Yield (transform_name, decoded_bytes) for common single-layer decoders."""
    s = blob.strip()
    if not s or len(s) > 8 << 20:
        return
    # text-ish encoded data only
    if _printability(s) > 0.95:
        if b"=" in s or len(s) % 4 == 0:
            d = _try_b64(s)
            if d:
                yield "base64", d
        if re.fullmatch(rb"[A-Z2-7=]+", s) and len(s) >= 16:
            d = _try_b32(s)
            if d:
                yield "base32", d
        if re.fullmatch(rb"[0-9a-fA-F\s]+", s) and len(s) >= 16:
            d = _try_hex(s)
            if d:
                yield "hex", d
        if any(c in s for c in b"!#$%&()*+-;<=>?@^_`{|}~") and len(s) >= 12:
            d = _try_b85(s)
            if d:
                yield "base85", d
        if s.startswith(b"~>") or s.startswith(b"<~"):
            d = _try_b85(s)
            if d:
                yield "base85", d
    # compression layers
    if blob[:2] in (b"\x1f\x8b",) or blob[:1] == b"\x78":
        d = bounded_zlib_decompress(blob, 16 << 20)
        if d:
            yield ("gzip" if blob[:2] == b"\x1f\x8b" else "zlib"), d
    if blob[:3] == b"BZh":
        try:
            import bz2
            yield "bzip2", bz2.decompress(blob[: 16 << 20])[: 16 << 20]
        except Exception:
            pass
    if blob[:6] == b"\xfd7zXZ\x00":
        try:
            import lzma
            yield "xz", lzma.decompress(blob[: 16 << 20])[: 16 << 20]
        except Exception:
            pass


def decode_chain(blob: bytes, max_depth: int = 4, max_results: int = 12) -> list:
    """Iterate decoders; return list of dicts {chain, depth, data, printable, magic}.

    Bounded BFS; the input itself is not included in the result.
    """
    from collections import deque

    results = []
    seen = {hashlib.sha256(blob).hexdigest()}
    queue = deque([(blob, [], 0)])
    while queue and len(results) < max_results:
        cur, chain, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for name, dec in _apply_decoders(cur):
            if not dec or len(dec) > (16 << 20):
                continue
            h = hashlib.sha256(dec).hexdigest()
            if h in seen:
                continue
            seen.add(h)
            new_chain = chain + [name]
            magic = looks_like_container_magic(dec)
            results.append({
                "chain": new_chain,
                "depth": depth + 1,
                "data": dec,
                "sha256": h,
                "printable": _printability(dec),
                "magic": magic,
            })
            if len(results) >= max_results:
                break
            if len(dec) <= (4 << 20):
                queue.append((dec, new_chain, depth + 1))
    return results


def rot_n(data: bytes, n: int) -> bytes:
    out = bytearray()
    for c in data:
        if 65 <= c <= 90:
            out.append((c - 65 + n) % 26 + 65)
        elif 97 <= c <= 122:
            out.append((c - 97 + n) % 26 + 97)
        else:
            out.append(c)
    return bytes(out)


def single_byte_xor_probe(data: bytes, min_len: int = 16, max_len: int = 4096):
    """Try single-byte XOR keys; return best candidate dict or None."""
    sample = data[:max_len]
    if len(sample) < min_len:
        return None
    best = None
    for key in range(1, 256):
        arr = bytes(b ^ key for b in sample)
        score = _printability(arr)
        if score >= 0.95:
            # letter-frequency bias tells English-ish text from punctuation noise
            letters = sum(1 for c in arr if 65 <= c <= 90 or 97 <= c <= 122)
            if letters / len(arr) > 0.45:
                cand = {"key": key, "data": arr, "score": round(score, 4)}
                if best is None or score > best["score"]:
                    best = cand
    return best


def hash_type_families(s: str) -> list:
    s = s.strip()
    out = []
    if s.startswith("$argon2"):
        return [{"family": "Argon2", "cracker_mode": "argon2"}]
    if s.startswith("$2"):
        return [{"family": "bcrypt", "cracker_mode": "bcrypt"}]
    if s.startswith("$6$"):
        return [{"family": "sha512crypt", "cracker_mode": "sha512crypt"}]
    if s.startswith("$5$"):
        return [{"family": "sha256crypt", "cracker_mode": "sha256crypt"}]
    if s.startswith("$1$"):
        return [{"family": "md5crypt", "cracker_mode": "md5crypt"}]
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        n = len(s)
        table = {
            32: [("MD5", "md5"), ("NTLM", "ntlm"), ("MD4", "md4")],
            40: [("SHA-1", "sha1")],
            56: [("SHA-224", "sha224")],
            64: [("SHA-256", "sha256"), ("SHA3-256", "sha3-256"), ("BLAKE2s-256", "blake2s")],
            96: [("SHA-384", "sha384")],
            128: [("SHA-512", "sha512"), ("SHA3-512", "sha3-512"), ("BLAKE2b-512", "blake2b")],
        }
        for fam, mode in table.get(n, []):
            out.append({"family": fam, "cracker_mode": mode})
    return out


# ---------------------------------------------------------------------------
# Safe workdir helpers
# ---------------------------------------------------------------------------

def ensure_private_dir(path: str) -> str:
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def make_workdir(prefix: str = "stegosaurus-rex-") -> str:
    return tempfile.mkdtemp(prefix=prefix)


def safe_join(base: str, name: str) -> str:
    name = sanitize_name(name)
    dest = os.path.join(base, name)
    # Uniquify to avoid collisions.
    stem, ext = os.path.splitext(dest)
    i = 1
    while os.path.exists(dest):
        dest = f"{stem}_{i}{ext}"
        i += 1
    return dest


def write_private(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def open_private(path: str, mode: str = "w"):
    """Open a private text file (0600 from creation, no chmod-after window)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, mode, encoding="utf-8")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def free_space(path: str) -> int:
    try:
        return shutil.disk_usage(path).free
    except OSError:
        return 0


# ---------------------------------------------------------------------------
# STGS container verification (shared across carrier modules)
# ---------------------------------------------------------------------------

STGS_MAGIC = b"STGS\x01\x00\x00\x00"
STGS_HEADER_LEN = 44  # magic(8) + u32 len(4) + sha256(32)
_STGS_MAX_PAYLOAD = 64 << 20


def stgs_container(data, offset: int = 0):
    """Verify an STGS container at `data[offset:]`.

    Layout: 8-byte magic + u32 LE length + 32-byte sha256 + payload, with
    sha256(payload) == digest.  Returns the payload bytes on a verified
    match, else None.  The digest check makes a false positive ~2^-256, so
    callers may promote findings to MEDIUM/HIGH on this signal alone
    (plan §3.2 tier T1; carve adjudication never suppresses these).
    """
    n = len(data)
    if offset < 0 or n < offset + STGS_HEADER_LEN:
        return None
    if data[offset:offset + 8] != STGS_MAGIC:
        return None
    (length,) = struct.unpack_from("<I", data, offset + 8)
    if length < 1 or length > _STGS_MAX_PAYLOAD:
        return None
    if offset + STGS_HEADER_LEN + length > n:
        return None
    payload = data[offset + STGS_HEADER_LEN:offset + STGS_HEADER_LEN + length]
    if hashlib.sha256(payload).digest() != data[offset + 12:offset + 44]:
        return None
    return payload


def find_stgs_all(data: bytes, limit: int = 16, max_candidates: int = 256,
                  max_scan_bytes: int = 64 << 20) -> list:
    """All sha256-verified STGS containers in `data`: [(offset, payload), ...].

    Every `STGS_MAGIC` occurrence is verified, so an invalid/decoy magic
    earlier in the buffer cannot hide a later verified container.  The
    digest check makes a false positive ~2^-256, so callers may promote
    findings on this signal alone (plan §3.2 tier T1).

    Bounded: at most `limit` verified containers are returned, at most
    `max_candidates` magic occurrences are examined, and at most
    `max_scan_bytes` of candidate payload bytes are hashed (a crafted file
    full of plausible-looking magic+length pairs cannot make the scan
    expensive).  The length/offset pre-checks mirror `stgs_container`.
    """
    out = []
    if not data:
        return out
    n = len(data)
    start = 0
    checked = 0
    budget = max(1, int(max_scan_bytes))
    while len(out) < max(1, limit) and checked < max(1, max_candidates):
        ci = data.find(STGS_MAGIC, start)
        if ci < 0:
            break
        checked += 1
        start = ci + len(STGS_MAGIC)
        if ci + STGS_HEADER_LEN > n:
            break
        (length,) = struct.unpack_from("<I", data, ci + 8)
        if length < 1 or length > _STGS_MAX_PAYLOAD:
            continue
        if ci + STGS_HEADER_LEN + length > n:
            continue
        if length > budget:
            break
        budget -= length
        payload = stgs_container(data, ci)
        if payload is not None:
            out.append((ci, payload))
    return out


def find_stgs(data: bytes):
    """(offset, payload) of the first sha256-verified STGS container in `data`.

    Returns None when no verified container is present.  The digest check
    makes a false positive ~2^-256, so callers may promote findings on this
    signal alone (plan §3.2 tier T1).  Callers that must not be fooled by a
    decoy magic earlier in the buffer should use `find_stgs_all`.
    """
    hits = find_stgs_all(data, limit=1)
    return hits[0] if hits else None


def find_stgs_in_text(text: str):
    """(payload, span_start) of a base64-encoded STGS container in `text`.

    Some channels (pcapng comments, OOXML customXml parts) carry the
    container base64-encoded.  Returns None when no verified container is
    present.  Each decoded blob is scanned for every verified container (a
    decoy magic inside the blob cannot hide a later valid container).
    """
    for m in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            raw = base64.b64decode(m.group(0))
        except Exception:
            continue
        for _ci, payload in find_stgs_all(raw):
            return payload, m.start()
    return None


def promote_verified_container(ctx, rule_id: str, carrier: str, payload: bytes,
                               offsets: list, where: str,
                               raw: Optional[bytes] = None,
                               header_offset: int = 0) -> None:
    """Promote a sha256-verified STGS container finding to MEDIUM + recurse.

    Mirrors the ZIP-008 tier: cryptographic evidence (digest matches payload,
    ~2^-256 false-positive rate) stands alone; carve adjudication never
    suppresses these.  Saves the payload as an artifact and recurses into it.
    """
    digest = hashlib.sha256(payload).hexdigest()
    ctx.finding(rule_id, "MEDIUM",
                f"sha256-verified STGS stego container in {where} "
                f"({len(payload)} payload bytes)",
                confidence="HIGH", category="stego", carrier=carrier,
                evidence={"offsets": offsets, "payload_bytes": len(payload),
                          "payload_sha256": digest,
                          **({"header_hex": hexdump(raw[header_offset:header_offset + 44], 44)}
                             if raw is not None else {})},
                details={"tier": "verified-container",
                         "note": "8B marker + u32 len + 32B sha256; digest matches payload"})
    art = ctx.save_artifact(f"{carrier}_stgs_payload.bin", payload, "stego-payload",
                            f"STGS payload from {where}",
                            offsets[0] if offsets else 0)
    if art:
        ctx.recurse(payload, label=os.path.basename(art), edge=f"{carrier}:stgs")
