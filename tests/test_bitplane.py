"""MODEL-BITPLANE tests (plan §3.2).

Synthetic GGUF carriers exercise the two proven red-team families
(Appendix B / gguf-f32-lsb-01, gguf-scale-lsb-01) end-to-end through the
analyzer: containers that span tensor boundaries, the bit-level scale
concatenation across tensors, and a clean-carrier false-positive control.
"""
import hashlib
import struct

import numpy as np

from conftest import analyze, coverage_for, findings_for
from stegosaurus_rex.formats import bitplane as bp

STGS_MAGIC = b"STGS\x01\x00\x00\x00"
F32, Q8_0 = 0, 8


# ---------------------------------------------------------------------------
# builders (mirror the red toolchain wire formats)
# ---------------------------------------------------------------------------

def _container(payload: bytes) -> bytes:
    return (STGS_MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


def _gstr(s: str) -> bytes:
    b = s.encode()
    return struct.pack("<Q", len(b)) + b


def _build_gguf(tensors, alignment: int = 32) -> bytes:
    """tensors: [(name, type, dims, data_bytes)] laid out contiguously from
    the (aligned) data base; dims are u64 as in the project corpus."""
    head = b"GGUF" + struct.pack("<IQQ", 3, len(tensors), 1)
    kv = _gstr("general.alignment") + struct.pack("<I", 4) + struct.pack("<I", alignment)
    info_end = len(head) + len(kv) + sum(
        len(_gstr(n)) + 4 + 8 * len(d) + 4 + 8 for n, _, d, _ in tensors)
    data_start = info_end + ((-info_end) % alignment)
    infos = b""
    off = 0
    for name, ttype, dims, data in tensors:
        infos += (_gstr(name) + struct.pack("<I", len(dims))
                  + struct.pack("<" + "Q" * len(dims), *dims)
                  + struct.pack("<I", ttype) + struct.pack("<Q", off))
        off += len(data)
    body = b"".join(d for *_, d in tensors)
    return head + kv + infos + b"\x00" * (data_start - info_end) + body


def _f32_tensor_data(rng, n: int) -> bytes:
    return rng.normal(0, 0.02, n).astype(np.float32).tobytes()


def _embed_f32(data: bytes, stream: bytes) -> bytes:
    """Write `stream` over the low byte of each float (gguf-f32-lsb-01)."""
    arr = np.frombuffer(data, dtype=np.uint8).reshape(-1, 4).copy()
    n = min(len(stream), arr.shape[0])
    arr[:n, 0] = np.frombuffer(stream[:n], dtype=np.uint8)
    return arr.tobytes()


def _q8_tensor_data(rng, nb: int) -> bytes:
    scales = np.frombuffer(struct.pack("<e", 0.05), dtype=np.uint8)
    out = np.zeros((nb, 34), dtype=np.uint8)
    out[:, :2] = np.tile(scales, (nb, 1))
    out[:, 2:] = rng.integers(-8, 8, (nb, 32)).astype(np.int8).view(np.uint8)
    return out.tobytes()


def _embed_scale_bits(data: bytes, bits: np.ndarray) -> bytes:
    """Set bit 0 of each block's scale low byte to `bits` (MSB-first)."""
    arr = np.frombuffer(data, dtype=np.uint8).reshape(-1, 34).copy()
    n = min(len(bits), arr.shape[0])
    arr[:n, 0] = (arr[:n, 0] & np.uint8(0xFE)) | bits[:n].astype(np.uint8)
    return arr.tobytes()


def _bits(stream: bytes, nbits: int) -> np.ndarray:
    pad = (nbits + 7) // 8
    return np.unpackbits(np.frombuffer(stream.ljust(pad, b"\x00"),
                                       dtype=np.uint8))[:nbits]


# ---------------------------------------------------------------------------
# pure unit: bit-level scale stream concatenation across tensors
# ---------------------------------------------------------------------------

def test_scale_stream_bitlevel_concat():
    # 5-bit tensor then 11-bit tensor: the container crosses the tensor
    # boundary at a non-byte-aligned bit, so concatenation must be bit-level.
    parts = [("a", b"\xf8", 5), ("b", b"\x00\x00", 11)]
    stream, idx = bp._build_scale_stream(parts)
    assert stream == b"\xf8\x00"
    assert idx == [("a", 0, 5), ("b", 5, 11)]
    assert bp._locate(idx, [0, 5], 4)[0] == "a"
    assert bp._locate(idx, [0, 5], 5)[0] == "b"


# ---------------------------------------------------------------------------
# end-to-end: F32 low-byte container spanning three tensors
# ---------------------------------------------------------------------------

def test_gguf_f32_container_spans_tensors(tmp_path):
    rng = np.random.default_rng(11)
    payload = b"%PDF-1.3\n" + b"B" * 2039          # 2048 B -> 2092 B container
    cont = _container(payload)
    assert len(cont) == 2092
    n = 1024                                        # 3 * 1024 = 3072 stream B
    tail = rng.integers(0, 256, 3072 - len(cont), dtype=np.uint8)
    stream = np.concatenate([np.frombuffer(cont, dtype=np.uint8), tail])
    tensors = [(f"t{i}", F32, (n,), _embed_f32(_f32_tensor_data(rng, n),
                                                stream[i * n:(i + 1) * n].tobytes()))
               for i in range(3)]
    p = tmp_path / "f32span.gguf"
    p.write_bytes(_build_gguf(tensors))

    rep = analyze(p)
    f = findings_for(rep, "MODEL-BITPLANE")
    t1 = [x for x in f if x["confidence"] == "HIGH" and "sha256-verified" in x["title"]]
    assert t1, [x["title"] for x in f]
    ev = t1[0]["evidence"]
    assert ev["plane"] == "float:t0" and ev["plane_offset"] == 0
    assert ev["payload_bytes"] == len(payload)
    assert ev["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    # the payload's %PDF header is also carved as a magic hit at offset 44
    t2 = [x for x in f if x.get("evidence", {}).get("magic") == "pdf"
          and x["evidence"]["plane_offset"] == 44]
    assert t2, [x["title"] for x in f]
    cov = coverage_for(rep, "MODEL-BITPLANE")
    assert cov and cov[0]["status"] in ("ran", "positive") and cov[0]["partial"] is not True
    assert cov[0]["details"]["float_tensors"] == 3
    assert rep["children"], "carved payload should be recursed into"


# ---------------------------------------------------------------------------
# end-to-end: scale-bit container crossing tensors at a bit boundary
# ---------------------------------------------------------------------------

def test_gguf_scale_container_crosses_tensor(tmp_path):
    rng = np.random.default_rng(12)
    payload = b"%PDF-1.3\n" + b"C" * 2039          # 2048 B -> 16,736 bits
    cont_bits = _bits(_container(payload), 8 * 2092)
    filler = rng.integers(0, 2, 64, dtype=np.uint8)
    stream_bits = np.concatenate([filler, cont_bits])   # container at bit 64
    n_a, n_b = 32, len(stream_bits) - 32          # tB starts at stream bit 32
    assert n_b == 16768
    tensors = [
        ("tA", Q8_0, (n_a * 32,), _embed_scale_bits(
            _q8_tensor_data(rng, n_a), stream_bits[:n_a])),
        ("tB", Q8_0, (n_b * 32,), _embed_scale_bits(
            _q8_tensor_data(rng, n_b), stream_bits[n_a:])),
    ]
    p = tmp_path / "scalecross.gguf"
    p.write_bytes(_build_gguf(tensors))

    rep = analyze(p)
    f = findings_for(rep, "MODEL-BITPLANE")
    t1 = [x for x in f if x["confidence"] == "HIGH" and "sha256-verified" in x["title"]]
    assert t1, [x["title"] for x in f]
    ev = t1[0]["evidence"]
    assert ev["plane_offset"] == 8                # bit 64 -> stream byte 8
    assert ev["plane"].startswith("scale:tB")     # container starts inside tB
    assert t1[0]["details"].get("marker_hex", "").lower() == "5354475301000000"
    assert ev["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    cov = coverage_for(rep, "MODEL-BITPLANE")
    assert cov and cov[0]["details"]["scale_tensors"] == 2
    assert cov[0]["details"]["scale_blocks"] == n_a + n_b


# ---------------------------------------------------------------------------
# false-positive control: clean carrier stays silent
# ---------------------------------------------------------------------------

def test_gguf_clean_no_bitplane_findings(tmp_path):
    rng = np.random.default_rng(13)
    tensors = [
        ("w0", F32, (4096,), _f32_tensor_data(rng, 4096)),
        ("w1", Q8_0, (64 * 32,), _q8_tensor_data(rng, 64)),
    ]
    p = tmp_path / "clean.gguf"
    p.write_bytes(_build_gguf(tensors))
    rep = analyze(p)
    assert findings_for(rep, "MODEL-BITPLANE") == [], \
        [x["title"] for x in rep["findings"]]
    cov = coverage_for(rep, "MODEL-BITPLANE")
    assert cov and cov[0]["status"] in ("ran", "negative")