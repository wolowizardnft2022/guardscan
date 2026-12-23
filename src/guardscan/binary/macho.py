"""Minimal Mach-O parser (thin + universal): load commands, imported symbols, dylibs, signature, entropy.

macholib only parses from a filename; this parser works on the bytes we already read, which keeps
scanning to a single read and lets synthetic fixtures be tested in memory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from guardscan.binary.entropy import PACKED_THRESHOLD, shannon
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

ENGINE = "macho"
LC_SEGMENT, LC_SYMTAB, LC_LOAD_DYLIB, LC_SEGMENT_64, LC_CODE_SIGNATURE = 0x1, 0x2, 0xC, 0x19, 0x1D
LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB = 0x80000018, 0x8000001F
_THIN = {
    b"\xce\xfa\xed\xfe": ("<", False),
    b"\xcf\xfa\xed\xfe": ("<", True),
    b"\xfe\xed\xfa\xce": (">", False),
    b"\xfe\xed\xfa\xcf": (">", True),
}
KEY_CAPTURE = frozenset({"_CGEventTapCreate", "_IOHIDManagerCreate", "_IOHIDDeviceRegisterInputValueCallback"})
NETWORK = frozenset(
    {
        "_connect",
        "_send",
        "_sendto",
        "_CFHTTPMessageCreateRequest",
        "_curl_easy_perform",
        "_CFStreamCreatePairWithSocketToHost",
        "_nw_connection_create",
        "_CFSocketCreate",
    }
)
SUSPICIOUS_DYLIB_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/Users/Shared/")
MAX_SLICES = 8


@dataclass
class Slice:
    offset: int
    imports: set[str] = field(default_factory=set)
    dylibs: list[tuple[str, int]] = field(default_factory=list)  # (path, file offset of the string)
    signed: bool = False
    text_sections: list[tuple[str, int, int]] = field(default_factory=list)  # (name, offset, size)


def parse(data: bytes) -> list[Slice]:
    """Return one Slice per architecture. Raises struct.error / ValueError on malformed input."""
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        wide = data[3] == 0xBF
        (count,) = struct.unpack_from(">I", data, 4)
        if count > MAX_SLICES:
            raise ValueError(f"implausible fat_arch count {count}")
        slices = []
        for i in range(count):
            if wide:
                _, _, off, size, _, _ = struct.unpack_from(">iiQQII", data, 8 + i * 32)
            else:
                _, _, off, size, _ = struct.unpack_from(">iiIII", data, 8 + i * 20)
            slices.append(_parse_thin(data, off, off + size))
        return slices
    return [_parse_thin(data, 0, len(data))]


def _parse_thin(data: bytes, base: int, end: int) -> Slice:
    try:
        endian, is64 = _THIN[data[base : base + 4]]
    except KeyError as exc:
        raise ValueError("not a Mach-O header") from exc
    _, _, _, _, ncmds, _, _ = struct.unpack_from(endian + "IiiIIII", data, base)
    pos = base + (32 if is64 else 28)
    out = Slice(offset=base)
    for _ in range(ncmds):
        cmd, size = struct.unpack_from(endian + "II", data, pos)
        if size < 8 or pos + size > end:
            raise ValueError(f"load command 0x{cmd:x} overruns the slice")
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            _segment(data, pos, endian, cmd == LC_SEGMENT_64, base, out)
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            (name_off,) = struct.unpack_from(endian + "I", data, pos + 8)
            raw = data[pos + name_off : pos + size].split(b"\x00", 1)[0]
            out.dylibs.append((raw.decode("utf-8", "replace"), pos + name_off))
        elif cmd == LC_CODE_SIGNATURE:
            out.signed = True
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", data, pos + 8)
            out.imports = _undefined_symbols(data, base, endian, is64, symoff, nsyms, stroff, strsize)
        pos += size
    return out


def _segment(data: bytes, pos: int, endian: str, is64: bool, base: int, out: Slice) -> None:
    # segment_command(_64): segname at +8; nsects at +64 (64-bit) / +48 (32-bit); sections follow the header.
    (segname,) = struct.unpack_from("16s", data, pos + 8)
    if is64:
        (nsects,) = struct.unpack_from(endian + "I", data, pos + 64)
        sect_pos, sect_size, fmt = pos + 72, 80, endian + "16s16sQQI"
    else:
        (nsects,) = struct.unpack_from(endian + "I", data, pos + 48)
        sect_pos, sect_size, fmt = pos + 56, 68, endian + "16s16sIII"
    if segname.rstrip(b"\x00") != b"__TEXT":
        return
    for i in range(nsects):
        sectname, _, _, size, offset = struct.unpack_from(fmt, data, sect_pos + i * sect_size)
        out.text_sections.append((sectname.rstrip(b"\x00").decode("ascii", "replace"), base + offset, size))


def _undefined_symbols(
    data: bytes, base: int, endian: str, is64: bool, symoff: int, nsyms: int, stroff: int, strsize: int
) -> set[str]:
    entry = 16 if is64 else 12
    names: set[str] = set()
    strtab = data[base + stroff : base + stroff + strsize]
    for i in range(min(nsyms, 200_000)):
        n_strx, n_type = struct.unpack_from(endian + "IB", data, base + symoff + i * entry)
        if n_type & 0x0E == 0 and n_type & 0x01 and n_type & 0xE0 == 0:  # N_UNDF | N_EXT, not a stab
            names.add(strtab[n_strx:].split(b"\x00", 1)[0].decode("utf-8", "replace"))
    return names


def inspect(ctx: FileContext) -> list[Finding]:
    try:
        slices = parse(ctx.data)
    except (struct.error, ValueError) as exc:
        return [_f(ctx, "GS-MACHO-000", Severity.LOW, "anomaly", f"Malformed Mach-O: {exc}", "Review", 0)]
    findings: list[Finding] = []
    seen: set[str] = set()
    for sl in slices:
        for finding in _slice_checks(ctx, sl):
            if finding.rule_id not in seen:
                seen.add(finding.rule_id)
                findings.append(finding)
    return findings


def _slice_checks(ctx: FileContext, sl: Slice) -> list[Finding]:
    findings: list[Finding] = []
    capture = sorted(sl.imports & KEY_CAPTURE)
    if capture:
        net = sorted(sl.imports & NETWORK)
        unicode = "_CGEventKeyboardGetUnicodeString" in sl.imports
        if net or unicode:
            apis = capture + net + (["_CGEventKeyboardGetUnicodeString"] if unicode else [])
            findings.append(
                _f(
                    ctx,
                    "GS-MACHO-001",
                    Severity.HIGH if net else Severity.MEDIUM,
                    "keylogger",
                    "Keyboard event capture"
                    + (" with network APIs" if net else " translated to text")
                    + f": {', '.join(apis)}",
                    "Quarantine if not a known input utility",
                    ctx.data.find(capture[0].encode()),
                    " + ".join(apis),
                )
            )
    for path, offset in sl.dylibs:
        if path.startswith(SUSPICIOUS_DYLIB_DIRS):
            findings.append(
                _f(
                    ctx,
                    "GS-MACHO-002",
                    Severity.HIGH,
                    "injection",
                    f"Loads a dylib from a world-writable location: {path}",
                    "Quarantine",
                    offset,
                    path,
                )
            )
    if not sl.signed:
        for name, offset, size in sl.text_sections:
            if size < 1024:
                continue
            entropy = shannon(ctx.data[offset : offset + size])
            if entropy > PACKED_THRESHOLD:
                findings.append(
                    _f(
                        ctx,
                        "GS-MACHO-003",
                        Severity.MEDIUM,
                        "packer",
                        f"Unsigned binary with packed __TEXT,{name} (entropy {entropy:.2f})",
                        "Analyse in a sandbox",
                        offset,
                        f"__TEXT,{name} H={entropy:.2f}",
                    )
                )
                break
    return findings


def _f(
    ctx: FileContext,
    rule_id: str,
    severity: Severity,
    category: str,
    reason: str,
    action: str,
    offset: int | None,
    evidence: str = "",
) -> Finding:
    return ctx.finding(
        rule_id=rule_id,
        severity=severity,
        category=category,
        engine=ENGINE,
        reason=reason,
        action=action,
        offset=offset if offset is None or offset >= 0 else None,
        evidence=evidence,
    )
