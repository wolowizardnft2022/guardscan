"""Quarantine vault: obfuscated storage, read-only, round-trip of mode/mtime, refuse overwrite, dedupe."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from pathlib import Path

import pytest

from guardscan import quarantine
from guardscan.db import Database
from tests.fixtures.builders import build_pe


@pytest.fixture
def db(data_dir: Path) -> Database:
    database = Database(data_dir / "guardscan.db")
    yield database  # type: ignore[misc]
    database.close()


def test_round_trip(tmp_path: Path, data_dir: Path, db: Database) -> None:
    target = tmp_path / "invoice.pdf.exe"
    payload = build_pe()
    target.write_bytes(payload)
    if sys.platform != "win32":
        target.chmod(0o750)
    os.utime(target, ns=(1_600_000_000_000_000_000, 1_600_000_000_000_000_000))
    mode = stat.S_IMODE(target.stat().st_mode)

    entry = quarantine.quarantine_file(db, data_dir, target, "GS-BIN-002")
    assert not target.exists()
    stored = entry.vault_file.read_bytes()
    assert entry.vault_file.name == f"{hashlib.sha256(payload).hexdigest()}.quar"
    assert stored != payload and not stored.startswith(b"MZ"), "vault copy must not be runnable as-is"
    assert not os.access(entry.vault_file, os.W_OK)
    if sys.platform != "win32":
        assert stat.S_IMODE(entry.vault_file.stat().st_mode) == 0o400

    (row,) = quarantine.list_entries(db)
    assert row.original_path == str(target) and row.reason == "GS-BIN-002"

    restored = quarantine.restore_file(db, data_dir, entry.id)
    assert restored == target and target.read_bytes() == payload
    assert stat.S_IMODE(target.stat().st_mode) == mode
    assert target.stat().st_mtime_ns == 1_600_000_000_000_000_000
    assert not entry.vault_file.exists()
    assert quarantine.list_entries(db) == []
    with pytest.raises(quarantine.QuarantineError, match="already restored"):
        quarantine.restore_file(db, data_dir, entry.id)


def test_restore_refuses_overwrite_and_supports_to(tmp_path: Path, data_dir: Path, db: Database) -> None:
    target = tmp_path / "a.bin"
    target.write_bytes(b"payload")
    entry = quarantine.quarantine_file(db, data_dir, target, "test")
    target.write_bytes(b"new file in the way")
    with pytest.raises(quarantine.QuarantineError, match="already exists"):
        quarantine.restore_file(db, data_dir, entry.id)
    elsewhere = quarantine.restore_file(db, data_dir, entry.id, tmp_path / "sub" / "a.restored")
    assert elsewhere.read_bytes() == b"payload"
    assert target.read_bytes() == b"new file in the way"


def test_corrupted_vault_is_not_restored(tmp_path: Path, data_dir: Path, db: Database) -> None:
    target = tmp_path / "a.bin"
    target.write_bytes(b"payload")
    entry = quarantine.quarantine_file(db, data_dir, target, "test")
    entry.vault_file.chmod(stat.S_IWRITE | stat.S_IREAD)
    entry.vault_file.write_bytes(b"tampered")
    with pytest.raises(quarantine.QuarantineError, match="corrupted"):
        quarantine.restore_file(db, data_dir, entry.id)
    assert not target.exists()


def test_identical_files_share_one_vault_blob(tmp_path: Path, data_dir: Path, db: Database) -> None:
    a, b = tmp_path / "a.exe", tmp_path / "b.exe"
    a.write_bytes(b"same")
    b.write_bytes(b"same")
    ea = quarantine.quarantine_file(db, data_dir, a, "t")
    eb = quarantine.quarantine_file(db, data_dir, b, "t")
    assert ea.vault_file == eb.vault_file
    quarantine.restore_file(db, data_dir, ea.id)
    assert eb.vault_file.exists(), "blob still referenced by the second entry"
    quarantine.restore_file(db, data_dir, eb.id)
    assert not eb.vault_file.exists()


def test_rejects_directories_and_missing(tmp_path: Path, data_dir: Path, db: Database) -> None:
    with pytest.raises(quarantine.QuarantineError, match="not a regular file"):
        quarantine.quarantine_file(db, data_dir, tmp_path, "t")
    with pytest.raises(quarantine.QuarantineError, match="not a regular file"):
        quarantine.quarantine_file(db, data_dir, tmp_path / "nope", "t")
    with pytest.raises(quarantine.QuarantineError, match="no quarantine entry"):
        quarantine.restore_file(db, data_dir, 999)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows blocks deleting files that are open")
def test_open_file_leaves_everything_unchanged(tmp_path: Path, data_dir: Path, db: Database) -> None:
    target = tmp_path / "in_use.exe"
    target.write_bytes(b"payload in use")
    # CPython opens without FILE_SHARE_DELETE, like a running program would.
    with target.open("rb"), pytest.raises(quarantine.QuarantineError, match="nothing was quarantined"):
        quarantine.quarantine_file(db, data_dir, target, "t")
    assert target.read_bytes() == b"payload in use" and quarantine.list_entries(db) == []
    assert list((data_dir / "quarantine").iterdir()) == []
