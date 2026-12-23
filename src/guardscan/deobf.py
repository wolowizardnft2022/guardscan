"""Iterative deobfuscation: decode nested payloads in memory (never executed) and re-scan every layer.

Decoders: base64 (incl. url-safe and PowerShell -EncodedCommand UTF-16LE), hex, \\x escapes, %XX / %uXXXX escapes,
char-code lists (String.fromCharCode, [char]N, Chr(N)&, plain byte lists), then gzip / zlib / raw deflate.
Up to MAX_DEPTH layers and MAX_DECODED bytes per file. A layer is kept only if it is an executable or compressed
data, or mostly printable text that looks like code. Random-looking blobs (integrity hashes, images, keys) are
dropped, which keeps the false-positive rate of plain data at zero.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from guardscan.context import FileContext
from guardscan.models import Finding, Severity
from guardscan.redact import redact

MAX_DEPTH = 5
MAX_DECODED = 1024 * 1024
MAX_INPUT = 4 * 1024 * 1024
MAX_CANDIDATES = 64  # per layer
ENGINE = "deobf"

ScanLayer = Callable[[FileContext, int], list[Finding]]

# Every pattern starts with a literal character (or is a plain character run) so the regex engine can skip ahead:
# lookbehinds and leading groups made the first version 30x slower on ordinary source code.
_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")  # base64 and long hex runs (hex is a subset of the alphabet)
_HEXRUN = re.compile(r"(?:[0-9A-Fa-f]{2}){24,}")
_ESC_HEX = re.compile(r"\\x[0-9A-Fa-f]{2}(?:\\x[0-9A-Fa-f]{2}){11,}")
_PERCENT = re.compile(r"%(?:u[0-9A-Fa-f]{4}|[0-9A-Fa-f]{2})(?:%u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2}){11,}")
_PS_CHAR = re.compile(r"\[[cC][hH][aA][rR]\](?:\s*(?:0x[0-9A-Fa-f]+|\d{1,5})\s*[+,]?\s*(?:\[[cC][hH][aA][rR]\])?){8,}")
_VBS_CHR = re.compile(
    r"[Cc][Hh][Rr][WwBb]?\s*\(\s*\d{1,5}\s*\)\s*[&+]\s*_?\s*(?:[Cc][Hh][Rr][WwBb]?\s*\(\s*\d{1,5}\s*\)\s*[&+]?\s*_?\s*){7,}"
)
_N = r"(?:0x[0-9A-Fa-f]{1,4}|\d{1,5})"
_NUMBERS_HINT = re.compile(rf",\s*{_N}\s*,\s*{_N}\s*,\s*{_N}\s*,\s*{_N}\s*,")  # cheap: starts with ","
_NUMBERS = re.compile(rf"{_N}(?:\s*,\s*{_N}){{11,}}")
_FIRST_NUMBER = re.compile(rf"(?<![\w.]){_N}(?=\s*,)")
_NUM = re.compile(r"0x[0-9A-Fa-f]+|\d+")
# Blobs that are data by construction: data: URIs, SRI/lockfile integrity hashes, PEM blocks.
_DATA_CONTEXT = re.compile(r"(data:[\w/+.-]+;base64,|sha(256|384|512)-|integrity|-----BEGIN [A-Z ]+-----)\s*$", re.I)
_CODE = re.compile(
    r"(?i)\b(function|eval|exec|invoke-\w+|iex|new-object|frombase64string|powershell|cmd(\.exe)?\s*/c|bash|sh\s+-c|"
    r"curl|wget|chmod|socket|import\s+\w+|require\(|document\.|window\.|wscript|createobject|shell\.application|"
    r"start-process|downloadstring|net\.webclient|system\(|popen|subprocess|xmlhttp|activexobject|"
    r"https?://|/bin/(ba)?sh|\$\w+\s*=|var\s+\w+|let\s+\w+|const\s+\w+|def\s+\w+\()"
)


@dataclass(frozen=True)
class Layer:
    chain: tuple[str, ...]
    data: bytes
    line: int | None
    is_text: bool


def analyze(ctx: FileContext, scan_layer: ScanLayer, depth: int) -> list[Finding]:
    if not ctx.is_text or len(ctx.data) > MAX_INPUT:
        return []
    findings: list[Finding] = []
    for layer in layers(ctx):
        label = ">".join(layer.chain)
        member = f"decoded[{label}]"
        if not layer.is_text:
            findings.append(
                _note(
                    ctx,
                    layer,
                    Severity.HIGH,
                    "GS-OBF-002",
                    f"Script carries an encoded executable ({label})",
                    "executable payload",
                )
            )
        elif len([s for s in layer.chain if s not in ("utf-16",)]) >= 2:
            preview = redact(layer.data[:160].decode("utf-8", errors="replace"))
            findings.append(
                _note(
                    ctx,
                    layer,
                    Severity.MEDIUM,
                    "GS-OBF-001",
                    f"Code hidden under {len(layer.chain)} encoding layers ({label})",
                    preview,
                )
            )
        seen_rules: set[str] = set()
        # A decoded layer often switches language (VBScript that launches PowerShell): scan it as each one it shows.
        for suffix in _guess_suffixes(layer, ctx.suffix):
            layer_ctx = FileContext(path=Path(f"decoded{suffix}"), display=member, data=layer.data)
            for finding in scan_layer(layer_ctx, depth + 1):
                if finding.severity.rank < Severity.MEDIUM.rank or finding.rule_id in seen_rules:
                    continue
                seen_rules.add(finding.rule_id)
                update = {
                    "path": ctx.display,
                    "member": member,
                    "line": layer.line,
                    "offset": None,
                    "evidence": f"{label}: {finding.evidence}"[:300],
                }
                findings.append(finding.model_copy(update=update))
    return findings


def layers(ctx: FileContext) -> Iterator[Layer]:
    """Every accepted decoded layer, breadth-first, with its decode chain and the source line it came from."""
    budget = MAX_DECODED
    seen: set[bytes] = set()
    queue: list[tuple[str, tuple[str, ...], int | None]] = [(ctx.text, (), None)]
    while queue:
        text, chain, origin_line = queue.pop(0)
        for start, steps, raw in list(_candidates(text))[:MAX_CANDIDATES]:
            for more, payload in _unwrap(raw):
                digest = hashlib.sha1(payload, usedforsecurity=False).digest()
                if digest in seen or len(payload) > budget:
                    continue
                kind = _accept(payload)
                if kind is None:
                    continue
                seen.add(digest)
                budget -= len(payload)
                line = origin_line if origin_line is not None else ctx.line_of(len(text[:start].encode()))
                layer = Layer(chain + steps + more, payload, line, kind == "text")
                yield layer
                if layer.is_text and len(layer.chain) < MAX_DEPTH:
                    queue.append((payload.decode("utf-8", errors="replace"), layer.chain, line))
                break
            if budget <= 0:
                return


def _candidates(text: str) -> Iterator[tuple[int, tuple[str, ...], bytes]]:
    for m in _TOKEN.finditer(text):
        blob = m.group()
        if _DATA_CONTEXT.search(text[max(0, m.start() - 48) : m.start()]):
            continue
        if _HEXRUN.fullmatch(blob):
            yield m.start(), ("hex",), bytes.fromhex(blob)
            continue
        try:
            urlsafe = "-" in blob or "_" in blob
            raw = base64.b64decode(
                blob.rstrip("=") + "=" * (-len(blob.rstrip("=")) % 4),
                altchars=b"-_" if urlsafe else None,
                validate=True,
            )
        except (binascii.Error, ValueError):
            continue
        yield m.start(), ("base64",), raw
    if "\\x" in text:
        for m in _ESC_HEX.finditer(text):
            yield m.start(), ("\\x-escapes",), bytes.fromhex(m.group().replace("\\x", ""))
    if "%" in text:
        for m in _PERCENT.finditer(text):
            yield m.start(), ("%-escapes",), _percent(m.group())
    for rx, name in ((_PS_CHAR, "[char] codes"), (_VBS_CHR, "Chr() codes")):
        for m in rx.finditer(text):
            if raw := _codes(_NUM.findall(m.group())):
                yield m.start(), (name,), raw
    end = 0
    for hint in _NUMBERS_HINT.finditer(text):
        if hint.start() < end:
            continue
        end = hint.end()
        # the hint is the run's first ", n, n, n, n,": its first number sits just before it
        first = _FIRST_NUMBER.search(text, max(0, hint.start() - 8), hint.start())
        m = _NUMBERS.match(text, first.start()) if first else None
        if m is None:
            continue
        end = m.end()
        if raw := _codes(_NUM.findall(m.group())):
            yield m.start(), ("char codes",), raw


def _codes(numbers: list[str]) -> bytes | None:
    values = [int(n, 16) if n.lower().startswith("0x") else int(n) for n in numbers]
    if not values or max(values) > 0xFFFF:
        return None
    if max(values) > 0xFF:
        return "".join(map(chr, values)).encode("utf-8", errors="replace")
    return bytes(values)


def _percent(text: str) -> bytes:
    values = [
        int(t[2:], 16) if t[1] in "uU" else int(t[1:], 16)
        for t in re.findall(r"%u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2}", text)
    ]
    return bytes(values) if max(values) < 256 else "".join(map(chr, values)).encode("utf-8", errors="replace")


def _unwrap(raw: bytes) -> Iterator[tuple[tuple[str, ...], bytes]]:
    """The decoded bytes as-is, plus decompressed / UTF-16 views (first acceptable one wins)."""
    for name, inflated in _decompress(raw):
        steps, data = _utf16_step(inflated)
        yield (name, *steps), data
    yield _utf16_step(raw)


def _decompress(raw: bytes) -> Iterator[tuple[str, bytes]]:
    attempts = []
    if raw[:2] == b"\x1f\x8b":
        attempts.append(("gzip", 31))
    elif raw[:1] == b"\x78" and raw[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
        attempts.append(("zlib", 15))
    elif not _mostly_printable(raw):
        attempts.append(("deflate", -15))  # PowerShell DeflateStream / raw deflate carries no header
    for name, wbits in attempts:
        try:
            engine = zlib.decompressobj(wbits)
            out = engine.decompress(raw, MAX_DECODED)
        except zlib.error:
            continue
        if out and (engine.eof or len(out) >= MAX_DECODED):
            yield name, out


def _utf16_step(raw: bytes) -> tuple[tuple[str, ...], bytes]:
    if len(raw) >= 8 and raw[1::2].count(0) >= len(raw) // 2 * 0.8:
        try:
            return ("utf-16",), raw.decode("utf-16-le").encode("utf-8")
        except UnicodeDecodeError:
            pass
    return (), raw


def _mostly_printable(data: bytes) -> bool:
    if not data:
        return False
    printable = sum(1 for b in data[:4096] if 32 <= b < 127 or b in (9, 10, 13))
    return printable / min(len(data), 4096) >= 0.9


def _accept(payload: bytes) -> str | None:
    if (payload[:2] == b"MZ" and len(payload) >= 512) or payload[:4] == b"\x7fELF":
        return "binary"
    if len(payload) < 12 or not _mostly_printable(payload):
        return None
    text = payload[:65536].decode("utf-8", errors="replace")
    if _CODE.search(text) or any(rx.search(text) for rx in (_TOKEN, _ESC_HEX, _PS_CHAR, _VBS_CHR, _PERCENT)):
        return "text"
    return None


_SUFFIX_HINTS = (
    (
        re.compile(
            r"(?i)\b(invoke-\w+|iex|iwr|irm|new-object|start-process|frombase64string|powershell)\b"
            r"|\$env:|-encodedcommand|-outfile\b"
        ),
        ".ps1",
    ),
    (re.compile(r"(?i)\b(createobject|wscript\.|dim\s+\w+|chr\(\d+\))"), ".vbs"),
    (re.compile(r"(?i)^\s*@?echo\s+off|\bset\s+\w+=|%comspec%"), ".bat"),
    (re.compile(r"(?i)\b(function\s*\(|document\.|window\.|eval\(|var\s+\w+\s*=|=>|require\()"), ".js"),
    (re.compile(r"(?m)^\s*(import\s+\w+|from\s+\w+\s+import|def\s+\w+\()"), ".py"),
    (re.compile(r"(?i)(#!/bin/(ba)?sh|\|\s*(ba)?sh\b|/dev/tcp/|\bchmod\s+\+x)"), ".sh"),
)


def _guess_suffixes(layer: Layer, origin: str) -> list[str]:
    if not layer.is_text:
        return [".bin"]
    text = layer.data[:65536].decode("utf-8", errors="replace")
    return [suffix for rx, suffix in _SUFFIX_HINTS if rx.search(text)] or [origin or ".txt"]


def _note(ctx: FileContext, layer: Layer, severity: Severity, rule: str, reason: str, evidence: str) -> Finding:
    return Finding(
        path=ctx.display,
        rule_id=rule,
        severity=severity,
        category="obfuscation",
        engine=ENGINE,
        line=layer.line,
        evidence=f"{'>'.join(layer.chain)}: {evidence}"[:300],
        reason=reason,
        action="Inspect the decoded layer (shown in evidence); do not run this file",
        member=f"decoded[{'>'.join(layer.chain)}]",
    )
