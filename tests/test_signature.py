"""Code-signature verification against the real OS (Windows: WinVerifyTrust). Skipped where not available."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

from guardscan.binary import signature
from guardscan.models import Finding, Severity

windows = pytest.mark.skipif(sys.platform != "win32", reason="Authenticode needs Windows")
SYSTEM32 = Path(r"C:\Windows\System32")


def _finding(engine: str, severity: Severity) -> Finding:
    return Finding(
        path="x",
        rule_id="GS-PE-001",
        severity=severity,
        category="injection",
        engine=engine,
        evidence="",
        reason="r",
        action="a",
    )


@windows
def test_embedded_and_catalog_signed_system_files() -> None:
    kernel = signature.verify(SYSTEM32 / "kernel32.dll")
    notepad = signature.verify(SYSTEM32 / "notepad.exe")
    assert kernel is not None and kernel.status == "valid" and kernel.kind == "embedded"
    assert kernel.signer and "Microsoft" in kernel.signer
    assert notepad is not None and notepad.status == "valid"


@windows
def test_tampered_signed_file_is_invalid_and_flagged(tmp_path: Path) -> None:
    copy = tmp_path / "k32.dll"
    shutil.copyfile(SYSTEM32 / "kernel32.dll", copy)
    data = bytearray(copy.read_bytes())
    data[0x1000] ^= 0xFF  # inside .text: the Authenticode hash no longer matches
    copy.write_bytes(bytes(data))
    assert signature.verify(copy).status == "invalid"  # type: ignore[union-attr]
    out = signature.apply(copy, "k32.dll", bytes(data), [])
    assert [(f.rule_id, f.severity) for f in out] == [("GS-SIG-001", Severity.HIGH)]


@windows
def test_valid_signature_softens_capability_heuristics_only() -> None:
    path = SYSTEM32 / "kernel32.dll"
    findings = [_finding("pe", Severity.HIGH), _finding("yara-community", Severity.HIGH)]
    out = signature.apply(path, "kernel32.dll", path.read_bytes(), findings)
    assert [f.severity for f in out] == [Severity.INFO, Severity.HIGH]
    assert "signed by Microsoft" in out[0].reason


def test_unsigned_pe_keeps_findings(tmp_path: Path) -> None:
    exe = tmp_path / "x.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 200)
    findings = [_finding("pe", Severity.HIGH)]
    assert signature.apply(exe, "x.exe", exe.read_bytes(), findings) == findings
