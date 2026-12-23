"""Hard invariant: a full scan never modifies any target file (content, mtime, mode)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from tests.conftest import scan
from tests.threats import write_samples


def _state(root: Path) -> dict[str, tuple[str, int, int]]:
    return {
        p.relative_to(root).as_posix(): (
            hashlib.sha256(p.read_bytes()).hexdigest(),
            p.stat().st_mtime_ns,
            p.stat().st_mode,
        )
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_scan_is_read_only(tmp_path: Path, data_dir: Path) -> None:
    root = tmp_path / "targets"
    write_samples(root)
    before = _state(root)
    report = scan(root, data_dir)
    assert report.findings()
    assert _state(root) == before
