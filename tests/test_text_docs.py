import base64
import io
import re
import struct
import zipfile
import zlib

import numpy as np
import pytest

from conftest import analyze, findings_for, coverage_for
from util import build_png, build_zip, build_zip_with_hidden, cover_rgb


def test_zero_width_text_stego(tmp_path):
    msg = "flag{zero_width_secret}"
    bits = "".join(f"{b:08b}" for b in msg.encode())
    zw = "".join("\u200b" if c == "0" else "\u200c" for c in bits)
    p = tmp_path / "zero.txt"
    p.write_text("Hello" + zw + " world\n", encoding="utf-8")
    rep = analyze(p)
    f = findings_for(rep, "TXT-ZW-001")
    assert f and f[0]["severity"] == "MEDIUM"
    assert "flag{zero_width_secret}" in f[0]["evidence"]["decoded"]
    assert rep["verdict"] == "SUSPECTED-STEGO"
    # user marker regex on decoded text
    rep2 = analyze(p, markers=[re.compile(r"flag\{[^}]+\}")])
    assert any(x["rule_id"] == "TRIAGE-USER-MARKER" and x["severity"] == "HIGH" for x in rep2["findings"])


def test_unicode_tag_characters(tmp_path):
    msg = "tagstego!"
    tagged = "".join(chr(0xE0000 + ord(c)) for c in msg)
    p = tmp_path / "tags.txt"
    p.write_text("visible text " + tagged, encoding="utf-8")
    rep = analyze(p)
    f = findings_for(rep, "TXT-TAG-001")
    assert f and f[0]["severity"] == "HIGH"
    assert rep["verdict"] == "SUSPECTED-STEGO"


def test_whitespace_snow_style(tmp_path):
    bits = "".join(f"{b:08b}" for b in b"hidden in spaces")
    lines = [f"line {i}" + (" " if ch == "0" else "\t") for i, ch in enumerate(bits)]
    p = tmp_path / "ws.txt"
    p.write_text("\n".join(lines) + "\n")
    rep = analyze(p)
    f = findings_for(rep, "TXT-WS-001")
    assert f and f[0]["severity"] == "MEDIUM"
    assert f[0]["evidence"]["decoded"] == "hidden in spaces"


def test_mixed_line_endings_and_bom_soft_hyphen_noise(tmp_path):
    p = tmp_path / "clean.txt"
    p.write_text("ordinary text with a soft\u00adhyphen and no hidden channel\n", encoding="utf-8")
    rep = analyze(p)
    assert rep["verdict"] == "CLEAN"
    assert not findings_for(rep, "TXT-ZW-002")


def test_html_hidden_content_and_data_uri(tmp_path):
    png = build_png(cover_rgb(16, 16, seed=1))
    uri = base64.b64encode(png).decode()
    html = ("<html><body><p>visible</p>"
            "<!-- hidden comment payload SECRETDATA -->"
            f"<img src=\"data:image/png;base64,{uri}\">"
            "<div style=\"display:none\">invisible text</div></body></html>")
    p = tmp_path / "page.html"
    p.write_text(html)
    rep = analyze(p)
    assert findings_for(rep, "TXT-HTML-001")
    assert findings_for(rep, "TXT-HTML-002")
    assert findings_for(rep, "TXT-HTML-003")
    assert rep["children"], "data: URI image should be recursed into"


def test_svg_metadata_and_hidden(tmp_path):
    png = build_png(cover_rgb(8, 8, seed=2))
    uri = base64.b64encode(png).decode()
    svg = ("<svg xmlns=\"http://www.w3.org/2000/svg\">"
           "<!-- svg hidden comment data -->"
           "<metadata>" + "A" * 80 + "<![CDATA[meta]]></metadata>"
           "<rect width=\"1\" height=\"1\" style=\"display:none\"/>"
           f"<image href=\"data:image/png;base64,{uri}\"/>"
           "</svg>")
    p = tmp_path / "pic.svg"
    p.write_text(svg)
    rep = analyze(p)
    assert findings_for(rep, "SVG-001")
    assert findings_for(rep, "SVG-002")
    assert findings_for(rep, "SVG-003")
    assert findings_for(rep, "SVG-004")


def test_pdf_javascript_and_embedded_file_stream(tmp_path):
    png = build_png(cover_rgb(8, 8, seed=3))
    stream1 = zlib.compress(b"BT /F1 12 Tf (hello) Tj ET\n/OpenAction /JavaScript eval('x')")
    stream2 = zlib.compress(png)
    pdf = (b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(stream1)).encode() +
           b" /Filter /FlateDecode >>\nstream\n" + stream1 + b"\nendstream\nendobj\n"
           b"2 0 obj\n<< /Length " + str(len(stream2)).encode() +
           b" /Filter /FlateDecode >>\nstream\n" + stream2 + b"\nendstream\nendobj\n"
           b"trailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n%%EOF\n")
    p = tmp_path / "doc.pdf"
    p.write_bytes(pdf)
    rep = analyze(p)
    assert findings_for(rep, "PDF-JS-001")
    assert findings_for(rep, "PDF-001"), "multiple %%EOF incremental-update ghost should be flagged"
    assert findings_for(rep, "PDF-EMBED-001"), "PNG stream should be carved/reported"
    assert any("png" in [i["format_id"] for i in ch["identifications"]] for ch in rep["children"])


def test_ooxml_hidden_slide_and_custom_xml(tmp_path):
    z = build_zip({
        "[Content_Types].xml": b"<Types></Types>",
        "ppt/presentation.xml": b"<presentation/>",
        "ppt/slides/slide1.xml": b"<p:sld show=\"1\"><p:cSld/></p:sld>",
        "ppt/slides/slide2.xml": b"<p:sld show=\"0\"><p:cSld/></p:sld>",
        "customXml/item1.xml": b"<root><secret>ZXh0cmEgZGF0YQ==</secret></root>",
        "docProps/core.xml": b"<coreProperties><creator>someone</creator></coreProperties>",
    })
    p = tmp_path / "deck.pptx"
    p.write_bytes(z)
    rep = analyze(p)
    assert findings_for(rep, "OOXML-001"), "customXml part should be reported"
    assert findings_for(rep, "OOXML-002"), "hidden slide should be reported"
    assert "ooxml" in [i["format_id"] for i in rep["identifications"]]


def test_epub_encryption_xml(tmp_path):
    z = build_zip({
        "mimetype": b"application/epub+zip",
        "META-INF/container.xml": b"<container/>",
        "META-INF/encryption.xml": b"<encryption/>",
        "OEBPS/chapter1.xhtml": b"<html><body><p style=\"display:none\">hidden</p></body></html>",
    })
    # ensure mimetype is first
    p = tmp_path / "book.epub"
    p.write_bytes(z)
    rep = analyze(p)
    assert findings_for(rep, "EPUB-002")
    assert findings_for(rep, "EPUB-003")
    assert "epub" in [i["format_id"] for i in rep["identifications"]]


def _minimal_ttf(trailing: bytes = b"", name_text: str = "TestFont") -> bytes:
    # one 'name' table with a single platform-3 UTF-16BE string
    s = name_text.encode("utf-16-be")
    name_tbl = struct.pack(">HHH", 0, 1, 6 + 12) + struct.pack(">HHHHHH", 3, 1, 0x409, 1, len(s), 0) + s
    # 12-byte sfnt header + 2 table records (name + dummY)
    header = struct.pack(">IHHHH", 0x00010000, 2, 16, 0, 0)
    name_off = 12 + 16 * 2
    dummy_off = name_off + len(name_tbl)
    dummy = b"\x00" * 4
    recs = (b"name" + struct.pack(">III", 0, name_off, len(name_tbl)) +
            b"dumm" + struct.pack(">III", 0, dummy_off, len(dummy)))
    return header + recs + name_tbl + dummy + trailing


def test_font_trailing_and_name_table(tmp_path):
    p = tmp_path / "font.ttf"
    p.write_bytes(_minimal_ttf(trailing=b"TRAILING-FONT-PAYLOAD-0123456789"))
    rep = analyze(p)
    assert findings_for(rep, "FONT-003")
    assert coverage_for(rep, "FONT-CHECKS")[0]["status"] == "ran"
    p2 = tmp_path / "font_name.ttf"
    p2.write_bytes(_minimal_ttf(name_text="A" * 100 + "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGJhc2U2NCBibG9i"))
    rep2 = analyze(p2)
    assert findings_for(rep2, "FONT-004")


def test_eml_attachment_recursed(tmp_path):
    z = build_zip({"secret.txt": b"flag{email_attachment}"})
    from util import build_eml_with_attachment
    p = tmp_path / "mail.eml"
    p.write_bytes(build_eml_with_attachment(z))
    rep = analyze(p)
    assert findings_for(rep, "EMAIL-004")
    assert "eml" in [i["format_id"] for i in rep["identifications"]]
    assert any("zip" in [i["format_id"] for i in ch["identifications"]] for ch in rep["children"])


def test_rtf_objdata_hex_object(tmp_path):
    png = build_png(cover_rgb(8, 8, seed=4))
    rtf = b"{\\rtf1 hello \\objdata " + png.hex().encode() + b"}"
    p = tmp_path / "obj.rtf"
    p.write_bytes(rtf)
    rep = analyze(p)
    assert findings_for(rep, "TXT-RTF-001")
    assert any(ch for ch in rep["children"])
