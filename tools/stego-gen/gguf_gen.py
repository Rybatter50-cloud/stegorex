#!/usr/bin/env python3
"""Synthetic GGUF weight-stego generators (stegosaurus-rex plan §5.1).

Reference encoders for the red-team program (Appendix B) and the M1
acceptance fixtures.  Two families ship here; both write the STGS container
(8-byte magic + u32 LE length + SHA-256 + payload) into the low bits of F32
tensors, tensors concatenated in offset order into a virtual stream:

  gguf-f32-lsb-01   contiguous low-BYTE LSB (1 byte per float; the §0.1
                    experiment family — reference implementation:
                    stego/tools/gguf_stego.py, mirrored bit-for-bit)
  gguf-spread-01    dispersed 1-bit-per-float (annex A.2): each float's low
                    byte bit 0 carries one stream bit, MSB-first.  No
                    contiguous span exists anywhere in the file domain; the
                    bit-0 plane re-concatenates the stream (the detector's
                    anti-dispersal countermeasure).

Encoders are deterministic: same inputs → byte-identical output (fixture
hashing depends on this).  Provenance metadata (encoder, version, seed,
payload hash, capacity, carrier hash) is written to a .prov.json sidecar
next to the output (plan §5.1).

Usage:
    gguf_gen.py encode <family> <carrier.gguf> <payload> --out PATH
                      [--provenance PATH.json]
    gguf_gen.py decode <family> <carrier.gguf> --out PATH
    gguf_gen.py inspect <family> <carrier.gguf>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import os
import shutil
import struct
import sys

MAGIC = b"STGS\x01\x00\x00\x00"
HEADER_LEN = 8 + 4 + 32
F32 = 0
VERSION = "1.0"

FAMILIES = {
    "gguf-f32-lsb-01": {"mode": "byte", "carrier": "GGUF F32 low byte",
                        "capacity_per_float": 8},
    "gguf-spread-01": {"mode": "bit", "carrier": "GGUF F32 low-byte bit 0",
                       "capacity_per_float": 1},
}


def _container(payload: bytes) -> bytes:
    return (MAGIC + struct.pack("<I", len(payload))
            + hashlib.sha256(payload).digest() + payload)


def parse_gguf(path):
    """Return (tensors, data_base). tensors: [(name, type, offset)] for F32
    only, in file-offset order; offsets are relative to the tensor-data base
    (GGUF v3 semantics, verified §0.1)."""
    with open(path, "rb") as f:
        magic, version = struct.unpack("<4sI", f.read(8))
        if magic != b"GGUF":
            raise ValueError("not a GGUF file")
        if version not in (1, 2, 3):
            raise ValueError(f"unsupported GGUF version {version}")
        tensor_count, kv_count = struct.unpack("<QQ", f.read(16))

        def read_str():
            (n,) = struct.unpack("<Q", f.read(8))
            return f.read(n)

        def skip_val(t):
            if t == 8:
                read_str()
            elif t == 9:
                et, n = struct.unpack("<IQ", f.read(12))
                for _ in range(n):
                    skip_val(et)
            else:
                f.read({0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1,
                        10: 8, 11: 8, 12: 8}[t])

        for _ in range(kv_count):
            read_str()
            (t,) = struct.unpack("<I", f.read(4))
            skip_val(t)
        tensors = []
        for _ in range(tensor_count):
            read_str()
            (nd,) = struct.unpack("<I", f.read(4))
            dims = struct.unpack("<" + "Q" * nd, f.read(8 * nd))
            (tt,) = struct.unpack("<I", f.read(4))
            (off,) = struct.unpack("<Q", f.read(8))
            if tt == F32:
                nelem = 1
                for d in dims:
                    nelem *= int(d)
                tensors.append((off, nelem))
        # data base = aligned position after the tensor-info block
        info_end = f.tell()
        alignment = 32
        data_base = info_end + ((-info_end) % alignment)
    # (offset, nelem) pairs sorted by offset — the virtual stream order
    return sorted(tensors), data_base


def encode(family: str, carrier: str, payload_path: str, out_path: str,
           provenance_path: str | None = None):
    if family not in FAMILIES:
        sys.exit(f"unknown family {family!r}; known: {sorted(FAMILIES)}")
    fam = FAMILIES[family]
    payload = open(payload_path, "rb").read()
    container = _container(payload)
    # hash the carrier streaming (may be multi-GB)
    h = hashlib.sha256()
    with open(carrier, "rb") as fh:
        while chunk := fh.read(1 << 22):
            h.update(chunk)
    carrier_sha = h.hexdigest()

    offsets, data_base = parse_gguf(carrier)
    # copy-then-embed is the default (plan Appendix B.2)
    shutil.copyfile(carrier, out_path)
    fd = os.open(out_path, os.O_RDWR)
    try:
        view = mmap.mmap(fd, 0)
        # Virtual stream order = F32 tensors in offset order, elements within
        # each tensor in memory order — exactly the order the detector's
        # float/bit-0 planes concatenate.  Walk the real tensor regions so the
        # embedding is correct even when F32 tensors are not contiguous.
        total_f32 = sum(ne for _, ne in offsets)
        if fam["mode"] == "byte":
            need = len(container)
            if need > total_f32:
                sys.exit(f"payload container ({need} B) exceeds F32 capacity "
                         f"({total_f32} floats)")
            pos = 0
            for off, ne in offsets:
                addr = data_base + off
                for j in range(ne):
                    if pos >= need:
                        break
                    view[addr + 4 * j] = container[pos]
                    pos += 1
                if pos >= need:
                    break
        else:  # bit mode — dispersed 1 bit/float, MSB-first
            bits = "".join(f"{b:08b}" for b in container)
            if len(bits) > total_f32:
                sys.exit(f"container ({len(bits)} bits) exceeds dispersed "
                         f"capacity ({total_f32} floats)")
            pos = 0
            for off, ne in offsets:
                addr = data_base + off
                for j in range(ne):
                    if pos >= len(bits):
                        break
                    p = addr + 4 * j
                    view[p] = (view[p] & ~1) | (int(bits[pos]) & 1)
                    pos += 1
                if pos >= len(bits):
                    break
        view.flush()
        view.close()
    finally:
        os.close(fd)
    os.chmod(out_path, 0o644)
    prov = {
        "encoder": "stegosaurus-rex tools/stego-gen/gguf_gen.py",
        "encoder_version": VERSION,
        "family": family,
        "mode": fam["mode"],
        "carrier": os.path.basename(carrier),
        "carrier_sha256": carrier_sha,
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "payload_bytes": len(payload),
        "container_bytes": len(container),
        "capacity_bits": total_f32 * fam["capacity_per_float"],
        "deterministic": True,
    }
    if provenance_path:
        with open(provenance_path, "w") as fh:
            json.dump(prov, fh, indent=2, sort_keys=True)
    print(json.dumps(prov, indent=2, sort_keys=True))
    return prov


def decode(family: str, carrier: str, out_path: str):
    if family not in FAMILIES:
        sys.exit(f"unknown family {family!r}; known: {sorted(FAMILIES)}")
    fam = FAMILIES[family]
    offsets, data_base = parse_gguf(carrier)
    fd = os.open(carrier, os.O_RDONLY)
    try:
        view = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
    finally:
        os.close(fd)
    if fam["mode"] == "byte":
        # Reconstruct the virtual stream exactly as the detector carves it:
        # per-tensor low-byte planes (byte 0 of each float), concatenated in
        # tensor offset order.
        import numpy as np
        planes = []
        for off, ne in offsets:
            arr = np.frombuffer(view, dtype=np.uint8, count=ne * 4,
                                offset=data_base + off)
            planes.append(arr.reshape(-1, 4)[:, 0])
        stream = np.concatenate(planes).tobytes() if planes else b""
    else:
        # bit-0 plane: bit 0 of each float's low byte, concatenated at bit
        # level across tensors in offset order, packed MSB-first — the exact
        # inverse of the dispersed encoder and of the detector's bit-0 stream.
        import numpy as np
        bits = []
        for off, ne in offsets:
            arr = np.frombuffer(view, dtype=np.uint8, count=ne * 4,
                                offset=data_base + off)
            bits.append(arr.reshape(-1, 4)[:, 0] & 1)
        stream = np.packbits(np.concatenate(bits)).tobytes() if bits else b""
    if stream[:8] != MAGIC:
        sys.exit("no STGS container at stream position 0")
    (length,) = struct.unpack_from("<I", stream, 8)
    digest = stream[12:44]
    payload = stream[44:44 + length]
    if len(payload) != length or hashlib.sha256(payload).digest() != digest:
        sys.exit("sha256 mismatch — container corrupt or wrong family")
    with open(out_path, "wb") as fh:
        fh.write(payload)
    print(f"wrote {len(payload)} bytes to {out_path} "
          f"(sha256 {hashlib.sha256(payload).hexdigest()})")


def inspect(family: str, carrier: str):
    fam = FAMILIES[family]
    offsets, data_base = parse_gguf(carrier)
    size = os.path.getsize(carrier)
    # Actual usable capacity = the real F32 element count (sum of tensor
    # sizes), NOT a file-size heuristic: quantized carriers spend most of the
    # data region on non-F32 tensors, so (size - data_base) // 4 would badly
    # overestimate.  This matches exactly what encode() can embed.
    n_floats = sum(ne for _, ne in offsets)
    cap_bytes = n_floats * fam["capacity_per_float"] // 8
    print(json.dumps({
        "family": family, "mode": fam["mode"], "carrier": carrier,
        "data_base": data_base, "file_size": size,
        "f32_tensor_offsets": len(offsets), "f32_elements": n_floats,
        "f32_capacity_bytes": cap_bytes,
        "container_overhead_bytes": HEADER_LEN,
        "usable_payload_bytes": max(0, cap_bytes - HEADER_LEN),
    }, indent=2))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    pe = sub.add_parser("encode")
    pe.add_argument("family")
    pe.add_argument("carrier")
    pe.add_argument("payload")
    pe.add_argument("--out", required=True)
    pe.add_argument("--provenance")
    pd = sub.add_parser("decode")
    pd.add_argument("family")
    pd.add_argument("carrier")
    pd.add_argument("--out", required=True)
    pi = sub.add_parser("inspect")
    pi.add_argument("family")
    pi.add_argument("carrier")
    args = ap.parse_args()
    if args.cmd == "encode":
        encode(args.family, args.carrier, args.payload, args.out, args.provenance)
    elif args.cmd == "decode":
        decode(args.family, args.carrier, args.out)
    else:
        inspect(args.family, args.carrier)


if __name__ == "__main__":
    main()