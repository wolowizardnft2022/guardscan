"""PDF detection on small, structurally valid PDFs (correct xref) with harmless active-content markers."""

from __future__ import annotations

import zlib
from pathlib import Path

import pytest

from guardscan import pdf
from guardscan.context import FileContext

JS = b"app.alert('guardscan test');"
PAGES = [b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>"]


def make(*objs: bytes) -> bytes:
    out, offsets = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def catalog(extra: bytes) -> bytes:
    return b"<< /Type /Catalog /Pages 2 0 R " + extra + b" >>"


def rules(data: bytes) -> dict[str, str]:
    found = pdf.analyze(FileContext(Path("t.pdf"), "t.pdf", data), lambda m, d: [], 0)
    return {f.rule_id: f.severity.value for f in found}


def test_clean_pdf() -> None:
    assert rules(make(catalog(b""), *PAGES)) == {}


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (
            make(catalog(b"/OpenAction 4 0 R"), *PAGES, b"<< /S /JavaScript /JS (" + JS + b") >>"),
            {"GS-PDF-001": "high"},
        ),
        (
            make(
                catalog(b"/OpenAction << /S /JavaScript /JS 4 0 R >>"),
                *PAGES,
                b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(zlib.compress(JS))
                + zlib.compress(JS)
                + b"\nendstream",
            ),
            {"GS-PDF-001": "high"},
        ),
        (
            make(catalog(b"/#4FpenAction 4 0 R"), *PAGES, b"<< /S /J#61vaScript /J#53 (" + JS + b") >>"),
            {"GS-PDF-001": "high", "GS-PDF-005": "medium"},
        ),
        (
            make(catalog(b"/Names << /JavaScript 4 0 R >>"), *PAGES, b"<< /S /JavaScript /JS (" + JS + b") >>"),
            {"GS-PDF-002": "low"},
        ),
        (
            make(catalog(b"/OpenAction 4 0 R"), *PAGES, b"<< /S /Launch /Win << /F (calc.exe) >> >>"),
            {"GS-PDF-003": "high"},
        ),
        # /F before /S, as HP's manuals write it: a web link, not a program
        (
            make(catalog(b""), *PAGES, b"<< /A << /F (www.example.com/ergo) /S /Launch >> /Subtype /Link >>"),
            {"GS-PDF-003": "low"},
        ),
        (make(catalog(b""), *PAGES, b"<< /A << /S /Launch /F (help@example.com) >> >>"), {"GS-PDF-003": "low"}),
        (
            make(
                catalog(b"/Names << /EmbeddedFiles 4 0 R >>"),
                *PAGES,
                b"<< /Names [(invoice.exe) 5 0 R] >>",
                b"<< /Type /Filespec /F (invoice.exe) /EF << /F 6 0 R >> >>",
                b"<< /Type /EmbeddedFile /Length 4 >>\nstream\nabcd\nendstream",
            ),
            {"GS-PDF-004": "high"},
        ),
    ],
    ids=[
        "js-openaction",
        "js-flate",
        "hex-names",
        "js-only",
        "launch-exe",
        "launch-url",
        "launch-mail",
        "embedded-exe",
    ],
)
def test_active_pdf_content(data: bytes, expected: dict[str, str]) -> None:
    assert rules(data) == expected
