"""PDF active content: auto-run JavaScript, /Launch, embedded programs, hex-obfuscated names.

Bytes are searched as-is and inside Flate-compressed streams (bounded), after decoding `#xx` name escapes, so
`/J#61vaScript` and keywords hidden in object streams are still seen. JavaScript literals go through the JS
analyzer. Nothing is rendered or executed.
"""

from __future__ import annotations

import re
import zlib
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from guardscan.binary.magic import EXEC_EXTS
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

ENGINE = "pdf"
MAX_STREAMS = 500
MAX_INFLATED = 20 * 1024 * 1024
_STREAM = re.compile(rb"<<(.{0,2000}?)>>\s*stream\r?\n", re.DOTALL)
_NAME_ESCAPE = re.compile(rb"/[A-Za-z0-9]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*")
_KEYS = {
    "js": re.compile(rb"/(?:JavaScript|JS)\b"),
    "auto": re.compile(rb"/(?:OpenAction|AA)\b"),
    "launch": re.compile(rb"/Launch\b"),
    "embedded": re.compile(rb"/EmbeddedFiles?\b"),
}
_FILE_NAME = re.compile(rb"/(?:F|UF)\s*\(([^)]{1,200})\)")
_JS_LITERAL = re.compile(rb"/JS\s*\(((?:[^()\\]|\\.){1,20000})\)", re.DOTALL)
_LAUNCH_FILE = re.compile(rb"/F\s*\(([^)]{1,200})\)")

ScanMember = Callable[[FileContext, int], list[Finding]]


def is_pdf(data: bytes) -> bool:
    return data[:1024].lstrip().startswith(b"%PDF-") or b"%PDF-" in data[:1024]


_LAUNCH_EXEC = re.compile(rb"(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|bash|sh)(\.exe)?\b", re.I)


def _launch_target(body: bytes) -> str | None:
    """The /F of the action dictionary holding /Launch: /F may come before or after /S /Launch, or under /Win."""
    worst: str | None = None
    for m in re.finditer(rb"/S\s*/Launch\b", body):
        start = body.rfind(b"<<", max(0, m.start() - 400), m.start())
        window = body[start if start >= 0 else m.start() : m.end() + 400]
        found = _LAUNCH_FILE.search(window)
        if found:
            target = found.group(1).decode("latin-1", errors="replace")
            if worst is None or _launch_severity(target)[0].rank > _launch_severity(worst)[0].rank:
                worst = target
    return worst


def _launch_severity(target: str | None) -> tuple[Severity, str]:
    """A /Launch of a program is the attack; HP/Adobe manuals use it to open an e-mail address or a document."""
    if target is None:
        return Severity.MEDIUM, "starts an external program (target not parsed)"
    clean = target.strip().lower().replace("\\", "/")
    if ("@" in clean and "/" not in clean) or clean.startswith(("mailto:", "http://", "https://", "www.")):
        return Severity.LOW, f"opens {target}"
    if PurePosixPath(clean).suffix in EXEC_EXTS or _LAUNCH_EXEC.search(clean.encode()):
        return Severity.HIGH, f"starts {target}"
    return Severity.MEDIUM, f"opens {target}"


def analyze(ctx: FileContext, scan_member: ScanMember, depth: int) -> list[Finding]:
    raw = ctx.data
    obfuscated = sorted(
        {m.group(0).decode("latin-1") for m in _NAME_ESCAPE.finditer(raw) if _decoded_is_key(m.group(0))}
    )
    text = _NAME_ESCAPE.sub(lambda m: _decode_name(m.group(0)), raw)
    body = text + b"\n" + b"\n".join(_inflate_streams(raw))
    seen = {key: bool(rx.search(body)) for key, rx in _KEYS.items()}
    findings: list[Finding] = []
    if seen["launch"]:
        what = _launch_target(body)
        sev, label = _launch_severity(what)
        findings.append(
            _note(ctx, sev, "GS-PDF-003", "dropper", f"PDF /Launch action {label}", evidence=what or "/Launch")
        )
    if seen["js"] and seen["auto"]:
        findings.append(
            _note(
                ctx,
                Severity.HIGH,
                "GS-PDF-001",
                "dropper",
                "PDF runs JavaScript automatically when opened (/OpenAction or /AA)",
                evidence="/OpenAction|/AA + /JavaScript",
            )
        )
    elif seen["js"]:
        findings.append(
            _note(
                ctx,
                Severity.LOW,
                "GS-PDF-002",
                "script",
                "PDF contains JavaScript (common in fillable forms; runs on user interaction)",
                evidence="/JavaScript",
            )
        )
    if seen["embedded"]:
        names = [m.group(1).decode("latin-1", errors="replace") for m in _FILE_NAME.finditer(body)]
        programs = [n for n in names if PurePosixPath(n.replace("\\", "/").lower()).suffix in EXEC_EXTS]
        if programs:
            findings.append(
                _note(
                    ctx,
                    Severity.HIGH,
                    "GS-PDF-004",
                    "dropper",
                    f"PDF carries an embedded program: {programs[0]}",
                    evidence=programs[0],
                )
            )
    if obfuscated:
        findings.append(
            _note(
                ctx,
                Severity.MEDIUM,
                "GS-PDF-005",
                "obfuscation",
                f"PDF hides keywords with #hex escapes ({', '.join(obfuscated[:3])})",
                evidence=obfuscated[0],
            )
        )
    for index, match in enumerate(_JS_LITERAL.finditer(body)):
        if index >= 20:
            break
        js = _unescape_literal(match.group(1))
        js_ctx = FileContext(path=Path(f"pdf-script-{index + 1}.js"), display=f"script {index + 1}", data=js)
        for finding in scan_member(js_ctx, depth + 1):
            if finding.severity.rank >= Severity.MEDIUM.rank:
                findings.append(finding.model_copy(update={"path": ctx.display, "member": f"js:{index + 1}"}))
    return findings


def _inflate_streams(raw: bytes) -> list[bytes]:
    out: list[bytes] = []
    budget = MAX_INFLATED
    for count, match in enumerate(_STREAM.finditer(raw)):
        if count >= MAX_STREAMS or budget <= 0:
            break
        if b"FlateDecode" not in match.group(1) and b"/Fl" not in match.group(1):
            continue
        start = match.end()
        end = raw.find(b"endstream", start)
        if end == -1:
            continue
        try:
            chunk = zlib.decompressobj().decompress(raw[start:end], budget)
        except zlib.error:
            continue
        budget -= len(chunk)
        out.append(_NAME_ESCAPE.sub(lambda m: _decode_name(m.group(0)), chunk))
    return out


def _decode_name(name: bytes) -> bytes:
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), name)


def _decoded_is_key(name: bytes) -> bool:
    return any(rx.search(_decode_name(name)) for rx in _KEYS.values())


def _unescape_literal(raw: bytes) -> bytes:
    return re.sub(rb"\\([nrt()\\])", lambda m: {b"n": b"\n", b"r": b"\r", b"t": b"\t"}.get(m.group(1), m.group(1)), raw)


def _note(ctx: FileContext, severity: Severity, rule_id: str, category: str, reason: str, evidence: str) -> Finding:
    action = (
        "Open only in a sandboxed viewer with JavaScript disabled" if severity.rank >= 2 else "Review if unexpected"
    )
    return ctx.finding(
        rule_id=rule_id,
        severity=severity,
        category=category,
        engine=ENGINE,
        reason=reason,
        action=action,
        offset=0,
        evidence=evidence,
    )
