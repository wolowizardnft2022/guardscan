"""Linux ELF inspection with pyelftools: packers, stripped headers, preload rootkits, evdev keyloggers."""

from __future__ import annotations

import io

from elftools.common.exceptions import ELFError
from elftools.construct import ConstructError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from guardscan.binary.entropy import PACKED_THRESHOLD, shannon
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

ENGINE = "elf"
STANDARD_INTERP_PREFIXES = (
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/system/bin/linker",
    "/libexec/",
    "/nix/store/",
    "/usr/libexec/",
    "/data/data/com.termux/",
)
HOOKABLE = frozenset({"readdir", "readdir64", "opendir", "fopen", "fopen64", "stat", "lstat", "access"})
NETWORK = frozenset({"connect", "send", "sendto", "curl_easy_perform", "SSL_write"})


def inspect(ctx: FileContext) -> list[Finding]:
    try:
        elf = ELFFile(io.BytesIO(ctx.data))
        imports, exports = _dynamic_symbols(elf)
        interp = _interpreter(elf)
        shnum = elf["e_shnum"]
    except (ELFError, ConstructError, ValueError, KeyError, IndexError) as exc:
        return [_f(ctx, "GS-ELF-000", Severity.LOW, "anomaly", f"Malformed ELF: {exc}", "Review", 0)]

    findings: list[Finding] = []
    data = ctx.data
    upx = data.find(b"UPX!")
    entropy = shannon(data)
    if upx != -1:
        severity = Severity.HIGH if entropy > PACKED_THRESHOLD else Severity.MEDIUM
        findings.append(
            _f(
                ctx,
                "GS-ELF-001",
                severity,
                "packer",
                f"UPX-packed ELF (file entropy {entropy:.2f})",
                "Unpack (upx -d) and re-scan",
                upx,
                "UPX!",
            )
        )
    if shnum == 0:
        severity = Severity.HIGH if entropy > PACKED_THRESHOLD else Severity.LOW
        findings.append(
            _f(
                ctx,
                "GS-ELF-002",
                severity,
                "anti-analysis",
                f"ELF without section headers (entropy {entropy:.2f})",
                "Analyse in a sandbox",
                0,
                "e_shnum=0",
            )
        )
    preload = data.find(b"ld.so.preload")
    hooks = sorted(exports & HOOKABLE)
    if preload != -1 and hooks and "dlsym" in imports:
        findings.append(
            _f(
                ctx,
                "GS-ELF-003",
                Severity.CRITICAL,
                "rootkit",
                f"Shared object exports libc hooks ({', '.join(hooks)}) via dlsym and references "
                "ld.so.preload (userland rootkit)",
                "Quarantine; check /etc/ld.so.preload",
                preload,
                "ld.so.preload + " + ",".join(hooks),
            )
        )
    ld_env = data.find(b"LD_PRELOAD")
    if ld_env != -1 and {"ptrace", "dlopen"} <= imports:
        findings.append(
            _f(
                ctx,
                "GS-ELF-004",
                Severity.MEDIUM,
                "injection",
                "ptrace + dlopen imports with LD_PRELOAD string (process injection)",
                "Analyse in a sandbox",
                ld_env,
                "LD_PRELOAD + ptrace + dlopen",
            )
        )
    evdev = data.find(b"/dev/input/event")
    if evdev != -1 and "ioctl" in imports:
        net = sorted(imports & NETWORK)
        findings.append(
            _f(
                ctx,
                "GS-ELF-005",
                Severity.HIGH if net else Severity.MEDIUM,
                "keylogger",
                "Reads raw keyboard events" + (f" and uses network APIs ({', '.join(net)})" if net else ""),
                "Quarantine if not an input-device tool",
                evdev,
                "/dev/input/event",
            )
        )
    if interp and not interp.startswith(STANDARD_INTERP_PREFIXES):
        findings.append(
            _f(
                ctx,
                "GS-ELF-006",
                Severity.MEDIUM,
                "anomaly",
                f"Non-standard program interpreter {interp!r}",
                "Inspect the interpreter binary",
                data.find(interp.encode()),
                interp,
            )
        )
    return findings


def _dynamic_symbols(elf: ELFFile) -> tuple[set[str], set[str]]:
    imports: set[str] = set()
    exports: set[str] = set()
    for section in elf.iter_sections():
        if not isinstance(section, SymbolTableSection) or section.name != ".dynsym":
            continue
        for symbol in section.iter_symbols():
            if not symbol.name:
                continue
            (imports if symbol["st_shndx"] == "SHN_UNDEF" else exports).add(symbol.name.split("@")[0])
    return imports, exports


def _interpreter(elf: ELFFile) -> str | None:
    for segment in elf.iter_segments():
        if segment["p_type"] == "PT_INTERP":
            return segment.get_interp_name()
    return None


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
