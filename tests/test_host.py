"""Host-OS adapters: NTFS ADS (Windows), SUID and xattrs (POSIX)."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from guardscan.context import FileContext
from guardscan.host import get_host_check
from tests.fixtures.builders import build_pe


def _check(path: Path) -> dict[str, str]:
    ctx = FileContext(path=path, display=path.name, data=path.read_bytes())
    return {f.rule_id: f.severity.value for f in get_host_check()(ctx, path.stat().st_mode)}


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS alternate data streams")
def test_ads_with_executable_payload(tmp_path: Path) -> None:
    target = tmp_path / "readme.txt"
    target.write_text("hello")
    try:
        Path(f"{target}:hidden.bin").write_bytes(build_pe())
        Path(f"{target}:Zone.Identifier").write_text("[ZoneTransfer]\nZoneId=3\nHostUrl=https://dl.example/x\n")
    except OSError:
        pytest.skip("filesystem without alternate data streams")
    found = _check(target)
    assert found == {"GS-HOST-003": "critical", "GS-HOST-002": "info"}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
def test_suid_bit(tmp_path: Path) -> None:
    target = tmp_path / "helper"
    target.write_bytes(b"#!/bin/sh\n")
    target.chmod(0o4755)
    if not target.stat().st_mode & stat.S_ISUID:
        pytest.skip("filesystem drops SUID bits (nosuid mount)")
    assert _check(target) == {"GS-HOST-010": "high"}


@pytest.mark.skipif(not hasattr(os, "setxattr") and sys.platform != "darwin", reason="no xattr support")
def test_payload_hidden_in_xattr(tmp_path: Path) -> None:
    target = tmp_path / "doc.txt"
    target.write_text("hello")
    try:
        if sys.platform == "darwin":
            import ctypes
            import ctypes.util

            libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
            value = build_pe()
            if libc.setxattr(str(target).encode(), b"user.blob", value, len(value), 0, 0) != 0:
                pytest.skip("setxattr refused")
        else:
            os.setxattr(target, "user.blob", build_pe())
    except OSError:
        pytest.skip("filesystem without user xattrs")
    assert _check(target) == {"GS-HOST-011": "critical"}


def test_plain_file_has_no_host_findings(tmp_path: Path) -> None:
    target = tmp_path / "plain.txt"
    target.write_text("hello")
    assert _check(target) == {}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths; the SUID check only runs on Linux/BSD")
def test_suid_in_system_dirs_is_not_flagged() -> None:
    import stat as stat_mod
    from pathlib import Path

    from guardscan.context import FileContext
    from guardscan.host import posix

    mode = stat_mod.S_IFREG | stat_mod.S_ISUID | 0o755
    assert posix.suid_findings(FileContext(Path("/usr/bin/mount"), "mount", b""), mode) == []
    assert posix.suid_findings(FileContext(Path("/home/u/.x/run"), "run", b""), mode)[0].rule_id == "GS-HOST-010"
