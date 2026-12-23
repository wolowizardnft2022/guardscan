"""Office documents: VBA/XLM macros (oletools olevba), embedded OLE packages, DDE, remote templates, XLM sheets.

OLE files (.doc/.xls/.ppt and the vbaProject.bin inside .docm/.xlsm) are analysed here; OOXML zips are walked by
the archive scanner, so a macro inside a .docm is reported at `file.docm!word/vbaProject.bin`. Nothing is
executed, and embedded payloads are only ever held in memory.
"""

from __future__ import annotations

import io
import re
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from guardscan.binary.magic import EXEC_EXTS
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

ENGINE = "office"
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
# olevba "Suspicious" keywords that mean the macro fetches or launches something.
_DROP_EXEC = re.compile(
    r"urldownloadtofile|xmlhttp|winhttp|internetexplorer|adodb\.stream|savetofile|shell|wscript\.shell|"
    r"powershell|createprocess|run\b|exec|win32_process|mshta|certutil|bitsadmin|regsvr32|rundll32",
    re.IGNORECASE,
)
_DDE = re.compile(r"\bDDE(?:AUTO)?\b", re.IGNORECASE)
_INSTR = re.compile(r"<w:instrText[^>]*>([^<]*)</w:instrText>|w:instr=\"([^\"]*)\"")
_REMOTE_TEMPLATE = re.compile(
    r"Type=\"[^\"]*/(?:attachedTemplate|oleObject|frame|subDocument)\"[^>]*Target=\"(https?://[^\"]+|\\\\[^\"]+)\"|"
    r"Target=\"(https?://[^\"]+|\\\\[^\"]+)\"[^>]*Type=\"[^\"]*/(?:attachedTemplate|oleObject|frame|subDocument)\"",
    re.IGNORECASE,
)
_AUTO_OPEN_NAME = re.compile(r"_xlnm\.Auto_Open|Auto_Open", re.IGNORECASE)

ScanMember = Callable[[FileContext, int], list[Finding]]


def is_ole(data: bytes) -> bool:
    return data.startswith(OLE_MAGIC)


def is_ooxml(data: bytes) -> bool:
    return data.startswith(b"PK\x03\x04") and b"[Content_Types].xml" in data[:65536]


def analyze_ole(ctx: FileContext, scan_member: ScanMember, depth: int) -> list[Finding]:
    findings = _vba(ctx, scan_member, depth)
    findings.extend(_ole_package(ctx, scan_member, depth))
    findings.extend(_encrypted(ctx))
    return findings


def analyze_ooxml(ctx: FileContext) -> list[Finding]:
    """Document-level OOXML checks that are not visible from individual members."""
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(io.BytesIO(ctx.data)) as doc:
            names = doc.namelist()
            for name in names:
                if not name.endswith((".xml", ".rels")) or doc.getinfo(name).file_size > 20 * 1024 * 1024:
                    continue
                text = doc.read(name).decode("utf-8", errors="replace")
                if name.endswith(".rels"):
                    for match in _REMOTE_TEMPLATE.finditer(text):
                        target = match.group(1) or match.group(2)
                        findings.append(
                            _note(
                                ctx,
                                Severity.HIGH,
                                "GS-DOC-005",
                                "dropper",
                                f"Document loads a remote template/object from {target} "
                                "(template injection: code arrives after opening)",
                                evidence=target,
                                member=name,
                            )
                        )
                if name.startswith("word/") and ("instrText" in text or "w:instr=" in text):
                    field_text = " ".join(a or b for a, b in _INSTR.findall(text))
                    if _DDE.search(field_text):
                        findings.append(
                            _note(
                                ctx,
                                Severity.HIGH,
                                "GS-DOC-004",
                                "dropper",
                                "Word DDE field: runs a command when the document updates fields",
                                evidence=field_text.strip()[:200],
                                member=name,
                            )
                        )
                if name == "xl/workbook.xml" and any(n.startswith("xl/macrosheets/") for n in names):
                    auto = bool(_AUTO_OPEN_NAME.search(text))
                    findings.append(
                        _note(
                            ctx,
                            Severity.HIGH if auto else Severity.MEDIUM,
                            "GS-DOC-006",
                            "macro",
                            "Excel 4.0 (XLM) macro sheet" + (" that runs on open (Auto_Open)" if auto else ""),
                            evidence="xl/macrosheets/",
                            member=name,
                        )
                    )
    except (zipfile.BadZipFile, OSError, KeyError):
        return []
    return findings


_WEAK_INDICATORS = frozenset({"hex strings", "register", "base64 strings", "chr", "strreverse", "environ"})
_USER_EVENT = re.compile(
    r"_(Click|DblClick|Change|KeyDown|KeyPress|KeyUp|MouseDown|MouseUp|MouseMove|"
    r"BeforeUpdate|AfterUpdate|Enter|Exit|GotFocus|LostFocus)$",
    re.IGNORECASE,
)


def _vba(ctx: FileContext, scan_member: ScanMember, depth: int) -> list[Finding]:
    from oletools.olevba import VBA_Parser  # heavy import, only when an OLE file is actually seen

    try:
        parser = VBA_Parser(ctx.display, data=ctx.data)
    except Exception:  # noqa: BLE001 - olevba raises bare Exception subclasses for unsupported/corrupt files
        return []
    try:
        if not (parser.detect_vba_macros() or parser.detect_xlm_macros()):
            return []
        results = parser.analyze_macros() or []
        # olevba's AutoExec also lists control events (Button1_Click, TabStrip1_Change) that need a user action;
        # only document/workbook open-close triggers count as "runs on open".
        auto = sorted({kw for kind, kw, _ in results if kind == "AutoExec" and not _USER_EVENT.search(kw)})
        suspicious = sorted({kw for kind, kw, _ in results if kind == "Suspicious"})
        iocs = sorted({kw for kind, kw, _ in results if kind == "IOC"})
        codes = [(vba_name, code) for _, _, vba_name, code in parser.extract_macros() if code]
    except Exception:  # noqa: BLE001 - same reason; a partial parse is still reported below
        auto, suspicious, iocs, codes = [], [], [], []
    finally:
        parser.close()
    # olevba's weakest indicators fire on ordinary spreadsheets (measured: Office SOLVSAMP.XLS, CUDA calculator);
    # they are reported but do not by themselves make a macro "suspicious".
    strong = [kw for kw in suspicious if kw.lower() not in _WEAK_INDICATORS]
    dropper = [kw for kw in strong if _DROP_EXEC.search(kw)]
    facts = "; ".join(
        part
        for part in (
            f"auto-run: {', '.join(auto[:4])}" if auto else "",
            f"suspicious: {', '.join(suspicious[:6])}" if suspicious else "",
            f"IOCs: {', '.join(iocs[:3])}" if iocs else "",
        )
        if part
    )
    if auto and dropper:
        sev, rid, what = Severity.CRITICAL, "GS-DOC-001", "Macro runs automatically and downloads/executes code"
    elif auto and strong:
        sev, rid, what = Severity.HIGH, "GS-DOC-001", "Macro runs automatically and uses suspicious functions"
    elif strong:
        sev, rid, what = Severity.MEDIUM, "GS-DOC-002", "Macro uses suspicious functions"
    else:
        sev, rid, what = Severity.LOW, "GS-DOC-003", "Document contains macros"
    findings = [
        _note(
            ctx, sev, rid, "macro", f"{what} ({facts})" if facts else what, evidence=facts or "VBA/XLM macros present"
        )
    ]
    for index, (name, code) in enumerate(codes[:50]):
        # synthetic name: the stream name (e.g. "xlm_macro.txt") must not itself trip filename rules
        code_ctx = FileContext(
            path=Path(f"macro-{index + 1}.vbs"), display=name or "macro", data=code.encode("utf-8", errors="replace")
        )
        for finding in scan_member(code_ctx, depth + 1):
            if finding.severity.rank >= Severity.MEDIUM.rank:
                findings.append(finding.model_copy(update={"path": ctx.display, "member": f"macro:{name}"}))
    return findings


def _ole_package(ctx: FileContext, scan_member: ScanMember, depth: int) -> list[Finding]:
    """Files embedded as OLE 'Package' objects (Ole10Native): the classic 'double-click the icon' lure."""
    import olefile
    from oletools.oleobj import OleNativeStream

    findings: list[Finding] = []
    try:
        ole = olefile.OleFileIO(ctx.data)
    except (OSError, ValueError):
        return []
    try:
        for entry in ole.listdir():
            if entry[-1] != "\x01Ole10Native":
                continue
            try:
                native = OleNativeStream(ole.openstream(entry).read())
            except Exception:  # noqa: BLE001 - oleobj raises generic errors on malformed streams
                continue
            name = str(native.filename or native.src_path or "embedded")
            payload = bytes(native.data or b"")
            if PurePosixPath(name.replace("\\", "/").lower()).suffix in EXEC_EXTS:
                findings.append(
                    _note(
                        ctx,
                        Severity.HIGH,
                        "GS-DOC-007",
                        "dropper",
                        f"Document embeds a program/script as an object: {name}",
                        evidence=name,
                    )
                )
            member_ctx = FileContext(
                path=Path(PurePosixPath(name.replace("\\", "/")).name or "embedded"), display=name, data=payload
            )
            for finding in scan_member(member_ctx, depth + 1):
                findings.append(finding.model_copy(update={"path": ctx.display, "member": f"embedded:{name}"}))
    finally:
        ole.close()
    return findings


def _encrypted(ctx: FileContext) -> list[Finding]:
    import olefile

    try:
        ole = olefile.OleFileIO(ctx.data)
    except (OSError, ValueError):
        return []
    try:
        encrypted = ole.exists("EncryptionInfo") and ole.exists("EncryptedPackage")
    finally:
        ole.close()
    if not encrypted:
        return []
    return [
        _note(
            ctx,
            Severity.LOW,
            "GS-DOC-008",
            "obfuscation",
            "Password-encrypted Office document: contents cannot be inspected",
            evidence="EncryptedPackage",
        )
    ]


def _note(
    ctx: FileContext,
    severity: Severity,
    rule_id: str,
    category: str,
    reason: str,
    *,
    evidence: str,
    member: str | None = None,
) -> Finding:
    action = {
        "macro": "Do not enable content; open only in Protected View or a sandbox",
        "dropper": "Do not open; inspect in a sandbox",
        "obfuscation": "Open only if you expected an encrypted document from this sender",
    }[category]
    finding = ctx.finding(
        rule_id=rule_id,
        severity=severity,
        category=category,
        engine=ENGINE,
        reason=reason,
        action=action,
        offset=0,
        evidence=evidence,
    )
    return finding.model_copy(update={"member": member}) if member else finding
