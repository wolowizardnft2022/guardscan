"""Traversal edge cases: ignores, symlinks/loops, permissions, special files, size limit."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from guardscan.walker import walk
from tests.conftest import scan


def _collect(root: Path, **kwargs: object) -> tuple[list[str], list[tuple[str, str]]]:
    skipped: list[tuple[str, str]] = []
    files = [e.rel for e in walk(root, on_skip=lambda p, r: skipped.append((p, r)), **kwargs)]  # type: ignore[arg-type]
    return sorted(files), skipped


def test_default_excludes_and_ignore_file(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "out.js").write_text("x")
    (tmp_path / "keep.py").write_text("x")
    (tmp_path / "skip.log").write_text("x")
    (tmp_path / ".guardscanignore").write_text("# comment\n*.log\nbuild/\n")
    files, _ = _collect(tmp_path)
    assert files == [".guardscanignore", "keep.py"]


def test_cli_excludes(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x")
    (tmp_path / "b.txt").write_text("x")
    files, _ = _collect(tmp_path, excludes=("*.txt",))
    assert files == ["a.py"]


def test_data_dir_is_never_scanned(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / "quarantine").mkdir(parents=True)
    (home / "quarantine" / "x.quar").write_text("x")
    (tmp_path / "a.py").write_text("x")
    files, _ = _collect(tmp_path, exclude_dirs=(home,))
    assert files == ["a.py"]


def _symlinks_supported(tmp_path: Path) -> bool:
    try:
        (tmp_path / "probe").symlink_to(tmp_path, target_is_directory=True)
    except OSError:
        return False
    (tmp_path / "probe").unlink()
    return True


def test_symlink_loop_is_safe(tmp_path: Path) -> None:
    if not _symlinks_supported(tmp_path):
        pytest.skip("symlink creation not permitted (Windows without Developer Mode)")
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f.py").write_text("x")
    (tmp_path / "d" / "loop").symlink_to(tmp_path / "d", target_is_directory=True)
    files, skipped = _collect(tmp_path)
    assert files == ["d/f.py"] and any("symlink not followed" in r for _, r in skipped)
    files, skipped = _collect(tmp_path, follow_symlinks=True)
    assert files == ["d/f.py"] and any("loop" in r for _, r in skipped)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_unreadable_directory_and_file(tmp_path: Path, data_dir: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root ignores permission bits")
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "x.py").write_text("x")
    secret = tmp_path / "secret.py"
    secret.write_text("x")
    locked.chmod(0)
    secret.chmod(0)
    try:
        report = scan(tmp_path, data_dir)
    finally:
        locked.chmod(0o755)
        secret.chmod(0o644)
    reasons = {s.path: s.reason for s in report.skipped}
    assert reasons["locked"].startswith("unreadable directory")
    assert reasons["secret.py"].startswith("unreadable")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX-only")
def test_fifo_is_skipped_not_read(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")
    files, skipped = _collect(tmp_path)
    assert files == [] and skipped == [("pipe", "not a regular file (device, FIFO or socket)")]


def test_oversized_file_gets_name_checks_only(tmp_path: Path, data_dir: Path) -> None:
    big = tmp_path / "invoice.pdf.exe"
    big.write_bytes(b"x" * 300_000)
    report = scan(tmp_path, data_dir, max_file_mb=0.1)
    (result,) = report.results
    assert result.note and "name/magic checks only" in result.note
    assert result.sha256 is None
    assert [f.rule_id for f in result.findings] == ["GS-BIN-002"]


def test_single_file_root(tmp_path: Path) -> None:
    target = tmp_path / "one.py"
    target.write_text("x")
    files, _ = _collect(target)
    assert files == ["one.py"]
