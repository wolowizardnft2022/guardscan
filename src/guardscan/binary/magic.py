"""File-type sniffing from magic bytes, extension mismatch, double extensions and RTLO names."""

from __future__ import annotations

import re
import struct

from guardscan.context import FileContext, printable_bytes
from guardscan.models import Finding, Severity

ENGINE = "anomaly"
EXECUTABLE_KINDS = frozenset({"pe", "elf", "macho", "macho-fat"})
# Formats whose payload is compressed/encrypted by design: entropy says nothing about them.
COMPRESSED_KINDS = frozenset(
    {
        "zip",
        "gzip",
        "bzip2",
        "xz",
        "7z",
        "rar",
        "zstd",
        "png",
        "jpeg",
        "gif",
        "webp",
        "pdf",
        "mp4",
        "ogg",
        "mp3",
        "flac",
        "woff",
        "woff2",
        "cab",
        "lzip",
        "sqlite",
    }
)
DECOY_EXTS = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".txt",
        ".mp4",
        ".mp3",
        ".rtf",
        ".csv",
        ".odt",
    }
)
EXEC_EXTS = frozenset(
    {
        ".exe",
        ".scr",
        ".com",
        ".pif",
        ".bat",
        ".cmd",
        ".js",
        ".jse",
        ".vbs",
        ".vbe",
        ".wsf",
        ".ps1",
        ".lnk",
        ".msi",
        ".jar",
        ".hta",
        ".command",
        ".app",
        ".sh",
        ".dll",
        ".cpl",
    }
)
# A lure needs an extension the user can double-click: a ".pdf.dll" (e.g. Windows.Data.Pdf.dll) is not one.
LURE_EXTS = EXEC_EXTS - {".dll"}
_DOUBLE_EXT = re.compile(
    r"\.("
    + "|".join(e[1:] for e in sorted(DECOY_EXTS))
    + r")\s*\.("
    + "|".join(e[1:] for e in sorted(LURE_EXTS))
    + r")$",
    re.IGNORECASE,
)
_SIGNATURES: tuple[tuple[bytes, int, str], ...] = (
    (b"MZ", 0, "pe"),
    (b"\x7fELF", 0, "elf"),
    (b"\xfe\xed\xfa\xce", 0, "macho"),
    (b"\xfe\xed\xfa\xcf", 0, "macho"),
    (b"\xce\xfa\xed\xfe", 0, "macho"),
    (b"\xcf\xfa\xed\xfe", 0, "macho"),
    (b"PK\x03\x04", 0, "zip"),
    (b"PK\x05\x06", 0, "zip"),
    (b"\x1f\x8b", 0, "gzip"),
    (b"BZh", 0, "bzip2"),
    (b"\xfd7zXZ\x00", 0, "xz"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z"),
    (b"Rar!\x1a\x07", 0, "rar"),
    (b"\x28\xb5\x2f\xfd", 0, "zstd"),
    (b"LZIP", 0, "lzip"),
    (b"MSCF", 0, "cab"),
    (b"\x89PNG\r\n\x1a\n", 0, "png"),
    (b"\xff\xd8\xff", 0, "jpeg"),
    (b"GIF8", 0, "gif"),
    (b"%PDF-", 0, "pdf"),
    (b"OggS", 0, "ogg"),
    (b"ID3", 0, "mp3"),
    (b"fLaC", 0, "flac"),
    (b"wOFF", 0, "woff"),
    (b"wOF2", 0, "woff2"),
    (b"SQLite format 3\x00", 0, "sqlite"),
    (b"ftyp", 4, "mp4"),
    (b"WEBP", 8, "webp"),
    (b"#!", 0, "script"),
)


def sniff(data: bytes) -> str | None:
    for magic, offset, kind in _SIGNATURES:
        if data[offset : offset + len(magic)] == magic:
            if kind == "pe" and not _real_pe(data):
                continue
            return kind
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8:
        # Mach-O universal vs Java class share a magic; Java's next word is its version (>= 45).
        return "macho-fat" if struct.unpack(">I", data[4:8])[0] < 45 else "java-class"
    return None


def _real_pe(data: bytes) -> bool:
    if len(data) < 0x40:
        return False
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    return data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"


def inspect_name(ctx: FileContext) -> list[Finding]:
    findings: list[Finding] = []
    name = ctx.path.name
    if "\u202e" in name:
        findings.append(
            ctx.finding(
                rule_id="GS-BIN-001",
                severity=Severity.CRITICAL,
                category="masquerading",
                engine=ENGINE,
                evidence=name.replace("\u202e", "<RTLO>"),
                reason="Filename contains U+202E right-to-left override (hides the real extension)",
                action="Quarantine; never open files with RTLO names",
            )
        )
    match = _DOUBLE_EXT.search(name)
    if match:
        findings.append(
            ctx.finding(
                rule_id="GS-BIN-002",
                severity=Severity.HIGH,
                category="masquerading",
                engine=ENGINE,
                evidence=name,
                reason=f"Double extension: looks like .{match.group(1)} but is .{match.group(2)}",
                action="Quarantine; do not open",
            )
        )
    return findings


def inspect_mismatch(ctx: FileContext, kind: str | None) -> list[Finding]:
    ext = ctx.suffix
    if kind in EXECUTABLE_KINDS and ext in DECOY_EXTS:
        return [
            ctx.finding(
                rule_id="GS-BIN-003",
                severity=Severity.HIGH,
                category="masquerading",
                engine=ENGINE,
                offset=0,
                evidence=printable_bytes(ctx.data[:16]),
                reason=f"{kind.upper()} executable disguised with a {ext} extension",
                action="Quarantine; do not open",
            )
        ]
    if kind == "script" and ext in DECOY_EXTS:
        return [
            ctx.finding(
                rule_id="GS-BIN-004",
                severity=Severity.MEDIUM,
                category="masquerading",
                engine=ENGINE,
                line=1,
                reason=f"Script (shebang) disguised with a {ext} extension",
                action="Review before opening",
            )
        ]
    return []
