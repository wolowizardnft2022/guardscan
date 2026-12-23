"""PE / ELF / Mach-O parsing, entropy, magic sniffing and filename tricks."""

from __future__ import annotations

import os
import random
from pathlib import Path

from guardscan import binary
from guardscan.binary import entropy, macho, magic
from guardscan.context import FileContext
from tests.fixtures.builders import build_elf, build_fat, build_macho, build_pe


def inspect(name: str, data: bytes) -> dict[str, str]:
    findings = binary.inspect(FileContext(Path(name), name, data))
    return {f.rule_id: f.severity.value for f in findings}


def test_entropy_bounds() -> None:
    assert entropy.shannon(b"") == 0.0
    assert entropy.shannon(b"a" * 1000) == 0.0
    assert entropy.shannon(os.urandom(200_000)) > 7.9
    assert 7.9 < entropy.shannon(os.urandom(3 * 1024 * 1024)) <= 8.0  # sampled path


def test_sniff_kinds() -> None:
    assert magic.sniff(build_pe()) == "pe"
    assert magic.sniff(b"MZ" + b"\x00" * 100) is None  # MZ without a PE header is not an executable
    assert magic.sniff(build_elf()) == "elf"
    assert magic.sniff(build_macho()) == "macho"
    assert magic.sniff(build_fat(build_macho())) == "macho-fat"
    assert magic.sniff(b"\xca\xfe\xba\xbe\x00\x00\x00\x34") == "java-class"


def test_pe_injection_offset_points_at_api_name() -> None:
    data = build_pe({"kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]})
    finding = next(f for f in binary.inspect(FileContext(Path("a.exe"), "a.exe", data)) if f.rule_id == "GS-PE-001")
    assert finding.offset is not None
    assert data[finding.offset :].startswith(b"VirtualAllocEx") or data[finding.offset :].startswith(b"Create")


def test_pe_packed_section_and_bad_entry() -> None:
    found = inspect("p.exe", build_pe(section_name=b"UPX1", section_payload=os.urandom(8192), entry_in_section=False))
    assert found["GS-PE-004"] == "medium"
    assert found["GS-PE-005"] == "high"
    assert found["GS-PE-006"] == "medium"


def test_pe_keylogger_with_network_is_high() -> None:
    found = inspect(
        "k.exe", build_pe({"user32.dll": ["SetWindowsHookExW", "GetAsyncKeyState"], "wininet.dll": ["InternetOpenW"]})
    )
    assert found["GS-PE-002"] == "high"


def test_pe_clean_and_malformed() -> None:
    assert inspect("ok.exe", build_pe({"kernel32.dll": ["ExitProcess"]})) == {}
    assert inspect("bad.exe", build_pe()[:0x60]) == {"GS-PE-000": "low"}  # header cut mid-COFF


def test_elf_checks() -> None:
    assert inspect("x", build_elf(interp="/tmp/ld.so"))["GS-ELF-006"] == "medium"
    assert inspect("x", build_elf(no_sections=True, payload=os.urandom(50_000)))["GS-ELF-002"] == "high"
    assert (
        inspect("x", build_elf(imports=["ioctl", "connect"], strings=b"/dev/input/event3\x00"))["GS-ELF-005"] == "high"
    )
    assert inspect("ok", build_elf(imports=["printf"], interp="/lib64/ld-linux-x86-64.so.2")) == {}


def test_macho_parse_thin_and_fat() -> None:
    thin = build_macho(imports=["_printf"], dylibs=["/usr/lib/libSystem.B.dylib"], signed=True)
    (sl,) = macho.parse(thin)
    assert sl.imports == {"_printf"} and sl.signed and sl.dylibs[0][0] == "/usr/lib/libSystem.B.dylib"
    fat = build_fat(thin, build_macho(dylibs=["/tmp/evil.dylib"]))
    assert len(macho.parse(fat)) == 2
    assert inspect("u", fat)["GS-MACHO-002"] == "high"


def test_macho_unsigned_packed_text() -> None:
    assert inspect("m", build_macho(text_payload=os.urandom(8192)))["GS-MACHO-003"] == "medium"
    assert inspect("m", build_macho(text_payload=os.urandom(8192), signed=True)) == {}


def test_macho_truncated_is_reported_not_raised() -> None:
    assert inspect("t", build_macho(imports=["_a"])[:40]) == {"GS-MACHO-000": "low"}


def test_filename_tricks_and_disguise() -> None:
    assert inspect("invoice.pdf.exe", b"hello")["GS-BIN-002"] == "high"
    assert inspect("photo\u202egpj.exe", b"hello")["GS-BIN-001"] == "critical"
    assert inspect("report.pdf", build_pe())["GS-BIN-003"] == "high"
    assert inspect("notes.txt", b"#!/bin/sh\necho hi\n")["GS-BIN-004"] == "medium"
    assert inspect("archive.tar.gz", b"\x1f\x8b" + os.urandom(10_000)) == {}


def test_unknown_high_entropy_blob() -> None:
    # Fixed seed: os.urandom occasionally starts with a real file signature (gzip is just 2 bytes) and made this flaky.
    blob = random.Random(20261223).randbytes(10_000)
    assert magic.sniff(blob) is None
    assert inspect("data.bin", blob) == {"GS-BIN-010": "info"}  # plain data blob: informational only
    assert inspect("helper.py", b"\x00" + blob) == {"GS-BIN-010": "medium"}


def test_dll_names_with_dots_are_not_lures() -> None:
    assert "GS-BIN-002" not in inspect("Windows.Data.Pdf.dll", b"\x00" * 64)
    assert inspect("invoice.pdf.exe", b"\x00" * 64).get("GS-BIN-002") == "high"
