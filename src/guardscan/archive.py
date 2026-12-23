"""In-memory archive inspection: zip family (jar/apk/whl/docx/xlsx...), tar, gzip, bzip2, xz.

Nothing is ever extracted to disk. Hard limits stop decompression bombs and pathological nesting; members are
scanned with the full Layer 1 pipeline through a callback, and their findings carry `member` for the location.
"""

from __future__ import annotations

import bz2
import io
import lzma
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from guardscan.binary.magic import EXEC_EXTS, sniff
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

ENGINE = "archive"
MAX_DEPTH = 3
MAX_MEMBERS = 10_000
MAX_EXPANDED = 200 * 1024 * 1024  # per top-level archive, all levels together
MAX_MEMBER = 50 * 1024 * 1024
BOMB_RATIO = 100
BOMB_MIN = 1 * 1024 * 1024
ARCHIVE_KINDS = frozenset({"zip", "gzip", "bzip2", "xz"})

ScanMember = Callable[[FileContext, int], list[Finding]]


class _Budget:
    def __init__(self) -> None:
        self.left = MAX_EXPANDED

    def take(self, n: int) -> bool:
        self.left -= n
        return self.left >= 0


def is_archive(data: bytes) -> bool:
    return sniff(data) in ARCHIVE_KINDS or _is_tar(data)


def inspect(ctx: FileContext, scan_member: ScanMember, depth: int = 0, budget: _Budget | None = None) -> list[Finding]:
    """Findings for every member (recursively). Archive-level problems are reported on the archive itself."""
    budget = budget or _Budget()
    if depth >= MAX_DEPTH:
        return [_note(ctx, Severity.INFO, "GS-ARC-005", "Archive nested too deeply; inner levels not inspected")]
    kind = sniff(ctx.data)
    try:
        if kind == "zip":
            return _zip(ctx, scan_member, depth, budget)
        if _is_tar(ctx.data):
            return _tar(ctx, io.BytesIO(ctx.data), scan_member, depth, budget)
        if kind in ("gzip", "bzip2", "xz"):
            return _single(ctx, kind, scan_member, depth, budget)
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, zlib.error, lzma.LZMAError) as exc:
        return [_note(ctx, Severity.INFO, "GS-ARC-000", f"Archive could not be fully read: {type(exc).__name__}")]
    return []


def _zip(ctx: FileContext, scan_member: ScanMember, depth: int, budget: _Budget) -> list[Finding]:
    findings: list[Finding] = []
    with zipfile.ZipFile(io.BytesIO(ctx.data)) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_MEMBERS:
            findings.append(
                _note(
                    ctx,
                    Severity.MEDIUM,
                    "GS-ARC-004",
                    f"Archive has {len(infos)} entries; only the first {MAX_MEMBERS} were inspected",
                )
            )
        encrypted_exec = [i.filename for i in infos if i.flag_bits & 0x1 and _is_exec_name(i.filename)]
        encrypted_any = [i.filename for i in infos if i.flag_bits & 0x1]
        if encrypted_exec:
            findings.append(
                _note(
                    ctx,
                    Severity.HIGH,
                    "GS-ARC-002",
                    "Password-protected archive containing a program "
                    f"({encrypted_exec[0]}); a common way to slip malware past scanners",
                    evidence=encrypted_exec[0],
                )
            )
        elif encrypted_any:
            findings.append(
                _note(
                    ctx, Severity.INFO, "GS-ARC-002", f"{len(encrypted_any)} encrypted member(s) could not be inspected"
                )
            )
        for info in infos[:MAX_MEMBERS]:
            if info.is_dir() or info.flag_bits & 0x1:
                continue
            findings.extend(_traversal(ctx, info.filename))
            if info.file_size > BOMB_MIN and info.file_size > BOMB_RATIO * max(info.compress_size, 1):
                findings.append(_bomb(ctx, info.filename, info.file_size, info.compress_size))
                continue
            if info.file_size > MAX_MEMBER or not budget.take(info.file_size):
                findings.append(
                    _note(ctx, Severity.INFO, "GS-ARC-004", f"{info.filename}: over the size budget, not inspected")
                )
                continue
            with archive.open(info) as fh:
                data = fh.read(MAX_MEMBER + 1)
            findings.extend(_scan(ctx, info.filename, data, scan_member, depth, budget))
    return findings


def _tar(ctx: FileContext, stream: io.BytesIO, scan_member: ScanMember, depth: int, budget: _Budget) -> list[Finding]:
    findings: list[Finding] = []
    with tarfile.open(fileobj=stream, mode="r:") as archive:
        for count, member in enumerate(archive):
            if count >= MAX_MEMBERS:
                findings.append(_note(ctx, Severity.MEDIUM, "GS-ARC-004", f"over {MAX_MEMBERS} entries"))
                break
            findings.extend(_traversal(ctx, member.name))
            if member.issym() or member.islnk():
                target = member.linkname
                if target.startswith(("/", "\\")) or ".." in PurePosixPath(target).parts:
                    findings.append(
                        _note(
                            ctx,
                            Severity.MEDIUM,
                            "GS-ARC-003",
                            f"Link entry {member.name} points outside the archive ({target})",
                            evidence=f"{member.name} -> {target}",
                        )
                    )
                continue
            if not member.isfile():
                continue
            if member.size > MAX_MEMBER or not budget.take(member.size):
                findings.append(_note(ctx, Severity.INFO, "GS-ARC-004", f"{member.name}: over the size budget"))
                continue
            fh = archive.extractfile(member)  # returns an in-memory reader; nothing touches the disk
            if fh is None:
                continue
            findings.extend(_scan(ctx, member.name, fh.read(MAX_MEMBER + 1), scan_member, depth, budget))
    return findings


def _single(ctx: FileContext, kind: str, scan_member: ScanMember, depth: int, budget: _Budget) -> list[Finding]:
    limit = min(MAX_MEMBER, max(budget.left, 0))
    data, complete = _bounded_decompress(ctx.data, kind, limit)
    if not complete:
        if len(data) > BOMB_RATIO * max(len(ctx.data), 1):
            return [_bomb(ctx, "(stream)", len(data), len(ctx.data))]
        return [_note(ctx, Severity.INFO, "GS-ARC-004", "Compressed stream exceeds the size budget; not inspected")]
    budget.take(len(data))
    if _is_tar(data):
        return _tar(ctx, io.BytesIO(data), scan_member, depth, budget)
    inner = Path(ctx.display).stem or "(stream)"
    return _scan(ctx, inner, data, scan_member, depth, budget)


def _bounded_decompress(data: bytes, kind: str, limit: int) -> tuple[bytes, bool]:
    if kind == "gzip":
        engine = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif kind == "bzip2":
        engine = bz2.BZ2Decompressor()
    else:
        engine = lzma.LZMADecompressor()
    out = engine.decompress(data, limit + 1)
    if len(out) > limit:
        return out[:limit], False
    if kind == "gzip":
        return out, not engine.unconsumed_tail
    return out, bool(engine.eof)


def _scan(
    ctx: FileContext, name: str, data: bytes, scan_member: ScanMember, depth: int, budget: _Budget
) -> list[Finding]:
    member_ctx = FileContext(path=Path(PurePosixPath(name).name or "member"), display=name, data=data[:MAX_MEMBER])
    nested_prefix = name
    results = []
    for finding in scan_member(member_ctx, depth + 1):
        member = f"{nested_prefix}!{finding.member}" if finding.member else nested_prefix
        results.append(finding.model_copy(update={"path": ctx.display, "member": member}))
    return results


def _traversal(ctx: FileContext, name: str) -> list[Finding]:
    parts = PurePosixPath(name.replace("\\", "/")).parts
    if name.startswith(("/", "\\")) or ".." in parts or (len(name) > 1 and name[1] == ":"):
        return [
            _note(
                ctx,
                Severity.HIGH,
                "GS-ARC-003",
                f"Entry {name} would be written outside the extraction folder (path traversal / 'zip slip')",
                evidence=name,
            )
        ]
    return []


def _bomb(ctx: FileContext, name: str, size: int, packed: int) -> Finding:
    return _note(
        ctx,
        Severity.HIGH,
        "GS-ARC-001",
        f"Decompression bomb: {name} expands {size // max(packed, 1)}:1 to {size / 1e6:.0f}+ MB; not expanded",
        evidence=name,
    )


def _note(ctx: FileContext, severity: Severity, rule_id: str, reason: str, evidence: str = "") -> Finding:
    return ctx.finding(
        rule_id=rule_id,
        severity=severity,
        category="archive",
        engine=ENGINE,
        reason=reason,
        action="Do not extract; inspect in a sandbox"
        if severity.rank >= Severity.MEDIUM.rank
        else "Inspect manually if needed",
        offset=0,
        evidence=evidence or ctx.display,
    )


def _is_exec_name(name: str) -> bool:
    return PurePosixPath(name.lower()).suffix in EXEC_EXTS


def _is_tar(data: bytes) -> bool:
    return len(data) > 262 and data[257:262] == b"ustar"
