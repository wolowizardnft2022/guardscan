"""Windows PE inspection with pefile: suspicious import combinations, packers, entry point, overlay."""

from __future__ import annotations

import pefile

from guardscan.binary.entropy import PACKED_THRESHOLD, shannon
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

ENGINE = "pe"
_DIRS = [pefile.DIRECTORY_ENTRY[d] for d in ("IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_TLS")]
_SECURITY_DIR = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
MEM_EXECUTE = 0x20000000
PACKER_SECTIONS = frozenset(
    {
        "UPX0",
        "UPX1",
        "UPX2",
        ".themida",
        ".vmp0",
        ".vmp1",
        ".aspack",
        ".adata",
        "MPRESS1",
        "MPRESS2",
        ".petite",
        ".nsp0",
        ".nsp1",
        ".enigma1",
        ".enigma2",
    }
)
INJECT_ALLOC = frozenset({"VirtualAllocEx", "WriteProcessMemory"})
INJECT_EXEC = frozenset(
    {
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "NtCreateThreadEx",
        "RtlCreateUserThread",
        "QueueUserAPC",
        "NtQueueApcThread",
        "SetThreadContext",
    }
)
KEY_HOOK = frozenset({"SetWindowsHookExA", "SetWindowsHookExW"})
KEY_STATE = frozenset({"GetAsyncKeyState", "GetKeyState", "GetKeyboardState"})
NETWORK = frozenset(
    {
        "InternetOpenA",
        "InternetOpenW",
        "HttpSendRequestA",
        "HttpSendRequestW",
        "WinHttpSendRequest",
        "WSAStartup",
        "send",
        "connect",
        "InternetOpenUrlA",
        "InternetOpenUrlW",
    }
)
DOWNLOAD = frozenset({"URLDownloadToFileA", "URLDownloadToFileW"})
LAUNCH = frozenset(
    {
        "ShellExecuteA",
        "ShellExecuteW",
        "ShellExecuteExA",
        "ShellExecuteExW",
        "WinExec",
        "CreateProcessA",
        "CreateProcessW",
    }
)


def inspect(ctx: FileContext) -> list[Finding]:
    try:
        pe = pefile.PE(data=ctx.data, fast_load=True)
        pe.parse_data_directories(directories=_DIRS)
    except pefile.PEFormatError as exc:
        return [_f(ctx, "GS-PE-000", Severity.LOW, "anomaly", f"Malformed PE header: {exc}", "Review", offset=0)]
    # No pe.close(): with data= there is no file handle, and pefile's close() runs a full gc.collect() per file
    # (17% of scan time on real System32 DLLs).
    return _checks(ctx, pe)


def _checks(ctx: FileContext, pe: pefile.PE) -> list[Finding]:
    findings: list[Finding] = []
    imports = {
        imp.name.decode("ascii", "replace")
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
        for imp in entry.imports
        if imp.name
    }

    if imports >= INJECT_ALLOC and imports & INJECT_EXEC:
        apis = sorted(INJECT_ALLOC | (imports & INJECT_EXEC))
        findings.append(
            _api(
                ctx,
                "GS-PE-001",
                Severity.HIGH,
                "injection",
                apis,
                "Remote process injection import set",
                "Quarantine; analyse in a sandbox",
            )
        )
    if imports & KEY_HOOK and imports & KEY_STATE:
        apis = sorted((imports & KEY_HOOK) | (imports & KEY_STATE))
        net = sorted(imports & NETWORK)
        findings.append(
            _api(
                ctx,
                "GS-PE-002",
                Severity.HIGH if net else Severity.MEDIUM,
                "keylogger",
                apis + net,
                "Keyboard hook + key-state imports" + (" with network APIs" if net else ""),
                "Quarantine if not a known hotkey/accessibility tool",
            )
        )
    if imports & DOWNLOAD and imports & LAUNCH:
        apis = sorted((imports & DOWNLOAD) | (imports & LAUNCH))
        findings.append(
            _api(
                ctx,
                "GS-PE-003",
                Severity.MEDIUM,
                "dropper",
                apis,
                "Downloads a file and launches processes",
                "Review what is downloaded and run",
            )
        )

    entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_section = None
    packed: list[str] = []
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("ascii", "replace")
        raw = section.get_data()
        is_exec = bool(section.Characteristics & MEM_EXECUTE)
        if section.contains_rva(entry):
            ep_section = (name, is_exec)
        if name in PACKER_SECTIONS:
            packed.append(name)
            findings.append(
                _f(
                    ctx,
                    "GS-PE-004",
                    Severity.MEDIUM,
                    "packer",
                    f"Packer section {name!r}",
                    "Unpack and re-scan",
                    offset=section.PointerToRawData,
                    evidence=name,
                )
            )
        if is_exec and len(raw) >= 1024:
            entropy = shannon(raw)
            if entropy > PACKED_THRESHOLD:
                packed.append(name)
                findings.append(
                    _f(
                        ctx,
                        "GS-PE-005",
                        Severity.HIGH,
                        "packer",
                        f"Executable section {name!r} entropy {entropy:.2f} > {PACKED_THRESHOLD} "
                        "(packed or encrypted code)",
                        "Unpack and re-scan",
                        offset=section.PointerToRawData,
                        evidence=f"{name} H={entropy:.2f}",
                    )
                )
    if entry and (ep_section is None or not ep_section[1]):
        where = "outside every section" if ep_section is None else f"in non-executable section {ep_section[0]!r}"
        findings.append(
            _f(
                ctx,
                "GS-PE-006",
                Severity.MEDIUM,
                "anomaly",
                f"Entry point 0x{entry:x} {where}",
                "Analyse in a sandbox",
                offset=None,
                evidence=f"AddressOfEntryPoint=0x{entry:x}",
            )
        )
    if packed and _has_tls_callbacks(pe):
        findings.append(
            _f(
                ctx,
                "GS-PE-007",
                Severity.MEDIUM,
                "defense-evasion",
                "TLS callbacks in a packed binary (code runs before the entry point; anti-debug)",
                "Analyse in a sandbox",
                evidence="IMAGE_DIRECTORY_ENTRY_TLS",
            )
        )
    findings.extend(_overlay(ctx, pe))
    return findings


def _has_tls_callbacks(pe: pefile.PE) -> bool:
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    return bool(tls and tls.struct.AddressOfCallBacks)


def _overlay(ctx: FileContext, pe: pefile.PE) -> list[Finding]:
    start = pe.get_overlay_data_start_offset()
    signed = pe.OPTIONAL_HEADER.DATA_DIRECTORY[_SECURITY_DIR].Size > 0
    if start is None or signed or len(ctx.data) - start < 4096:
        return []
    entropy = shannon(ctx.data[start:])
    if entropy <= PACKED_THRESHOLD:
        return []
    return [
        _f(
            ctx,
            "GS-PE-008",
            Severity.LOW,
            "packer",
            f"Unsigned PE with {len(ctx.data) - start} byte high-entropy overlay (H={entropy:.2f})",
            "Check whether this is a known installer",
            offset=start,
            evidence=f"overlay@0x{start:x}",
        )
    ]


def _api(
    ctx: FileContext, rule_id: str, severity: Severity, category: str, apis: list[str], reason: str, action: str
) -> Finding:
    offset = next((ctx.data.find(a.encode()) for a in apis if ctx.data.find(a.encode()) >= 0), None)
    return _f(
        ctx,
        rule_id,
        severity,
        category,
        f"{reason}: {', '.join(apis)}",
        action,
        offset=offset,
        evidence=" + ".join(apis),
    )


def _f(
    ctx: FileContext,
    rule_id: str,
    severity: Severity,
    category: str,
    reason: str,
    action: str,
    offset: int | None = None,
    evidence: str = "",
) -> Finding:
    return ctx.finding(
        rule_id=rule_id,
        severity=severity,
        category=category,
        engine=ENGINE,
        reason=reason,
        action=action,
        offset=offset,
        evidence=evidence,
    )
