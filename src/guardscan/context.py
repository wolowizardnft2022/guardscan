"""Per-file context handed to every detector: raw bytes, lazily decoded text, line mapping."""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from guardscan.models import Finding, Severity
from guardscan.redact import redact

EVIDENCE_MAX = 160
_TEXT_SNIFF = 8192


@dataclass
class FileContext:
    path: Path
    display: str
    data: bytes
    truncated: bool = False  # True when only a head slice was read (file over size limit)
    _line_starts: list[int] | None = field(default=None, repr=False)

    @cached_property
    def encoding(self) -> str | None:
        """Text encoding if the file is text, else None (binary)."""
        head = self.data[:_TEXT_SNIFF]
        if head.startswith((b"\xff\xfe", b"\xfe\xff")):
            return "utf-16"
        if b"\x00" in head:
            return None
        return "utf-8"

    @property
    def is_text(self) -> bool:
        return self.encoding is not None

    @cached_property
    def text(self) -> str:
        if self.encoding is None:
            return ""
        return self.data.decode(self.encoding, errors="replace").lstrip("\ufeff")

    @cached_property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    @property
    def suffix(self) -> str:
        return self.path.suffix.lower()

    def line_of(self, offset: int) -> int | None:
        """1-based line for a byte offset, or None for binary files."""
        if self.encoding is None:
            return None
        if self._line_starts is None:
            newline = b"\n\x00" if self.encoding == "utf-16" else b"\n"
            starts = [0]
            pos = self.data.find(newline)
            while pos != -1:
                starts.append(pos + len(newline))
                pos = self.data.find(newline, pos + 1)
            self._line_starts = starts
        return bisect.bisect_right(self._line_starts, offset)

    def line_text(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1]
        return ""

    def finding(
        self,
        *,
        rule_id: str,
        severity: Severity,
        category: str,
        engine: str,
        reason: str,
        action: str,
        line: int | None = None,
        offset: int | None = None,
        evidence: str | None = None,
    ) -> Finding:
        if evidence is None:
            evidence = self.line_text(line) if line is not None else ""
        return Finding(
            path=self.display,
            rule_id=rule_id,
            severity=severity,
            category=category,
            engine=engine,
            line=line,
            offset=offset,
            evidence=clip(redact(evidence.strip())),
            reason=redact(reason),
            action=action,
        )


def clip(text: str, limit: int = EVIDENCE_MAX) -> str:
    text = "".join(ch if ch.isprintable() else "." for ch in text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def printable_bytes(raw: bytes, limit: int = 80) -> str:
    """Render matched bytes for evidence: ASCII as-is, everything else as \\xNN."""
    out = []
    for b in raw[:limit]:
        out.append(chr(b) if 0x20 <= b < 0x7F else f"\\x{b:02x}")
    suffix = "..." if len(raw) > limit else ""
    return "".join(out) + suffix
