"""Code-signature verification against the real OS (Windows: WinVerifyTrust, macOS: codesign). Skipped elsewhere."""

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


macos = pytest.mark.skipif(sys.platform != "darwin", reason="codesign needs macOS")


@macos
def test_macos_apple_binary_verifies() -> None:
    sig = signature.verify(Path("/bin/ls"))
    assert sig is not None and sig.status == "valid" and sig.kind == "codesign", sig
    assert sig.signer and "Software Signing" in sig.signer, sig


@macos
def test_macos_modified_binary_is_invalid(tmp_path: Path) -> None:
    import platform
    import subprocess

    thin = tmp_path / "ls"
    # one architecture only, so the flipped byte is in the slice codesign verifies on this machine
    archs = subprocess.run(["/usr/bin/lipo", "-archs", "/bin/ls"], capture_output=True, text=True, check=True)
    # Apple ships arm64e (not arm64) slices on Apple silicon: pick the slice for this machine's CPU family
    arch = next(a for a in archs.stdout.split() if a.startswith(platform.machine()))
    subprocess.run(["/usr/bin/lipo", "-thin", arch, "/bin/ls", "-output", str(thin)], check=True)
    assert signature.verify(thin).status == "valid"  # type: ignore[union-attr]
    data = bytearray(thin.read_bytes())
    data[0x4000] ^= 0xFF  # a code page covered by the signature's page hashes
    thin.write_bytes(bytes(data))
    sig = signature.verify(thin)
    assert sig is not None and sig.status == "invalid", sig
    out = signature.apply(thin, "ls", bytes(data), [])
    assert [(f.rule_id, f.severity) for f in out] == [("GS-SIG-001", Severity.HIGH)]


@macos
def test_macos_unsigned_file(tmp_path: Path) -> None:
    script = tmp_path / "x.sh"
    script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    sig = signature.verify(script)
    assert sig is not None and sig.status == "unsigned", sig


def test_signed_macho_is_always_verified() -> None:
    """A signed Mach-O must reach codesign even with no other findings, or tampering would go unseen."""
    from tests.fixtures.builders import build_macho

    assert signature.has_embedded_signature(build_macho(signed=True))
    assert not signature.has_embedded_signature(build_macho(signed=False))
    assert not signature.has_embedded_signature(b"\xcf\xfa\xed\xfe" + b"\x00" * 8)  # truncated: no crash
