import gzip
import io
import os
import shutil
import tarfile

import pytest

from conftest import analyze, findings_for, coverage_for
from util import build_zip, build_zip_with_hidden


def test_zip_clean_and_entry_recursion(tmp_path):
    z = build_zip({"readme.txt": b"hello world", "nested.zip": build_zip({"inner.txt": b"deep"})})
    p = tmp_path / "test.zip"
    p.write_bytes(z)
    rep = analyze(p)
    assert rep["verdict"] == "CLEAN"
    assert coverage_for(rep, "ZIP-ENTRIES")[0]["details"]["extracted"] == 2
    assert rep["children"], "entries should be recursed into"
    nested = [ch for ch in rep["children"] if "zip" in [i["format_id"] for i in ch["identifications"]]]
    assert nested, "nested ZIP entry should be identified"


def test_zip_hidden_local_entry(tmp_path):
    z = build_zip_with_hidden({"visible.txt": b"visible"}, "hidden.txt", b"hidden payload")
    p = tmp_path / "hidden.zip"
    p.write_bytes(z)
    rep = analyze(p)
    f = findings_for(rep, "ZIP-005")
    assert f and f[0]["severity"] == "MEDIUM"
    assert f[0]["evidence"]["name"] == "hidden.txt"
    assert rep["verdict"] == "ANOMALOUS"


def test_zip_comment_payload(tmp_path):
    inner = build_zip({"x.txt": b"x"})
    import base64
    comment = base64.b64encode(inner) + b" " + b"Z" * 80
    p = tmp_path / "comment.zip"
    p.write_bytes(build_zip({"a.txt": b"a"}, comment=comment))
    rep = analyze(p)
    assert findings_for(rep, "ZIP-008")
    assert rep["children"], "decoded ZIP in comment should be recursed into"


def test_zip_trailing_and_entry_name_anomaly(tmp_path):
    z = build_zip({"../evil.txt": b"x"})
    p = tmp_path / "trail.zip"
    p.write_bytes(z + b"TRAILING-ZIP-DATA-0123456789")
    rep = analyze(p)
    assert findings_for(rep, "ZIP-004"), "path traversal entry name should be flagged"
    assert findings_for(rep, "TRIAGE-003") or findings_for(rep, "ZIP-007")


def test_gzip_trailing_and_decompressed_recursion(tmp_path):
    import zlib
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    gz = gzip.compress(png) + b"EXTRA-GZIP-TRAILING-DATA"
    p = tmp_path / "data.gz"
    p.write_bytes(gz)
    rep = analyze(p)
    assert findings_for(rep, "GZIP-001")
    assert rep["children"], "decompressed stream should be recursed into"
    assert rep["exit_code"] >= 1


def test_tar_entries_and_overlay(tmp_path):
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w") as tf:
        info = tarfile.TarInfo("hello.txt")
        data = b"hello from tar"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    raw = bio.getvalue()
    p = tmp_path / "archive.tar"
    p.write_bytes(raw + b"OVERLAY-AFTER-TAR-0123456789")
    rep = analyze(p)
    assert coverage_for(rep, "TAR-ENTRIES")[0]["status"] == "ran"
    assert coverage_for(rep, "TAR-ENTRIES")[0]["details"]["extracted"] == 1
    assert findings_for(rep, "TRIAGE-003")
    assert rep["children"]


def test_sevenzip_corrupt_no_crash(tmp_path):
    p = tmp_path / "bad.7z"
    p.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 100)
    rep = analyze(p)
    assert coverage_for(rep, "7Z-STRUCT")[0]["status"] in ("ran", "unavailable", "skipped")
    assert 0 <= rep["exit_code"] <= 4


def test_elf_clean_and_overlay(tmp_path):
    elf = shutil.which("true") or "/bin/true"
    if not os.path.exists(elf):
        pytest.skip("/bin/true not available")
    raw = open(elf, "rb").read()
    p = tmp_path / "clean.elf"
    p.write_bytes(raw)
    rep = analyze(p)
    assert rep["verdict"] == "CLEAN", [f["title"] for f in rep["findings"]]
    assert coverage_for(rep, "ELF-SECTIONS")[0]["status"] == "ran"
    p2 = tmp_path / "overlay.elf"
    p2.write_bytes(raw + b"OVERLAY-SECRET-DATA-0123456789")
    rep2 = analyze(p2)
    assert findings_for(rep2, "TRIAGE-003")
    assert rep2["children"]
    assert rep2["exit_code"] >= 2


def test_elf_high_entropy_section(tmp_path):
    # minimal ELF64 with one high-entropy section
    import struct
    rng = __import__("numpy").random.default_rng(0)
    blob = bytes(rng.integers(0, 256, 4096, dtype="uint8"))
    shstrtab = b"\x00.data\x00.shstrtab\x00"
    ehdr_size = 64
    shoff = ehdr_size + 4096 + len(shstrtab)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2
    ehdr[5] = 1
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 16, 2, 62, 1)
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHHHHH", ehdr, 52, 64, 56, 0, 64, 3, 2)
    sh0 = b"\x00" * 64
    sh1 = bytearray(64)
    struct.pack_into("<I", sh1, 0, 1)
    struct.pack_into("<I", sh1, 4, 1)
    struct.pack_into("<Q", sh1, 8, 1)  # SHF_WRITE
    struct.pack_into("<Q", sh1, 0x18, ehdr_size)
    struct.pack_into("<Q", sh1, 0x20, len(blob))
    sh2 = bytearray(64)
    struct.pack_into("<I", sh2, 0, 7)
    struct.pack_into("<I", sh2, 4, 3)
    struct.pack_into("<Q", sh2, 0x18, ehdr_size + len(blob))
    struct.pack_into("<Q", sh2, 0x20, len(shstrtab))
    p = tmp_path / "highent.elf"
    p.write_bytes(bytes(ehdr) + blob + shstrtab + sh0 + bytes(sh1) + bytes(sh2))
    rep = analyze(p)
    assert findings_for(rep, "ELF-003"), "high-entropy section should be flagged"


def test_pe_minimal_overlay(tmp_path):
    import struct
    pe = bytearray(0x600)
    pe[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", pe, 0x3C, e_lfanew)
    pe[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, e_lfanew + 4, 0x14C, 1, 0, 0, 0, 224, 0x102)
    opt = e_lfanew + 24
    struct.pack_into("<H", pe, opt, 0x10B)
    struct.pack_into("<I", pe, opt + 92, 16)
    sec_table = opt + 224
    pe[sec_table:sec_table + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", pe, sec_table + 8, 0, 0x1000, 0x200, 0x400)
    p = tmp_path / "tiny.exe"
    p.write_bytes(bytes(pe) + b"PE-OVERLAY-PAYLOAD-0123456789")
    rep = analyze(p)
    assert coverage_for(rep, "PE-STRUCT")[0]["status"] in ("ran", "unavailable")
    assert "pe" in [i["format_id"] for i in rep["identifications"]]
    assert findings_for(rep, "PE-005") or findings_for(rep, "TRIAGE-003")
