"""Quarantine vault: move a file into <data>/quarantine/<sha256>.quar (XOR-obfuscated, read-only), restore it.

Order of operations guarantees no data loss: write + verify the vault copy, unlink the original, then
record it. If the original cannot be removed (e.g. locked on Windows) the vault copy is rolled back and
the database is untouched.
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from guardscan.db import Database, QuarantineRow

XOR_KEY = 0xA5
_XOR_TABLE = bytes(b ^ XOR_KEY for b in range(256))


class QuarantineError(Exception):
    """User-facing failure; the filesystem and database are left consistent."""


@dataclass(frozen=True)
class Quarantined:
    id: int
    sha256: str
    vault_file: Path
    original: Path


def obfuscate(data: bytes) -> bytes:
    return data.translate(_XOR_TABLE)  # XOR is its own inverse


def vault_path(data_dir: Path, sha256: str) -> Path:
    return data_dir / "quarantine" / f"{sha256}.quar"


def quarantine_file(db: Database, data_dir: Path, target: Path, reason: str) -> Quarantined:
    path = target.absolute()
    if path.is_symlink():
        raise QuarantineError(f"{path} is a symlink; quarantine its target instead")
    if not path.is_file():
        raise QuarantineError(f"{path} is not a regular file")
    try:
        st = path.stat()
        data = path.read_bytes()
    except OSError as exc:
        raise QuarantineError(f"cannot read {path}: {exc.strerror or exc}") from exc
    sha256 = hashlib.sha256(data).hexdigest()
    dest = vault_path(data_dir, sha256)
    created = not dest.exists()
    if created:
        _write_vault(dest, obfuscate(data), sha256)
    try:
        _make_writable(path)
        path.unlink()
    except OSError as exc:
        if created:
            _remove_vault(dest)
        raise QuarantineError(f"could not remove {path}: {exc.strerror or exc}; nothing was quarantined") from exc
    entry_id = db.add_quarantine(sha256, str(path), st.st_mode, st.st_mtime_ns, st.st_size, reason)
    return Quarantined(entry_id, sha256, dest, path)


def restore_file(db: Database, data_dir: Path, entry_id: int, to: Path | None = None) -> Path:
    entry = db.quarantine_entry(entry_id)
    if entry is None:
        raise QuarantineError(f"no quarantine entry #{entry_id}")
    if entry.restored_at is not None:
        raise QuarantineError(f"entry #{entry_id} was already restored at {entry.restored_at}")
    source = vault_path(data_dir, entry.sha256)
    if not source.is_file():
        raise QuarantineError(f"vault file {source.name} is missing")
    data = obfuscate(source.read_bytes())
    if hashlib.sha256(data).hexdigest() != entry.sha256:
        raise QuarantineError(f"vault file {source.name} is corrupted (hash mismatch); not restoring")
    target = to.absolute() if to is not None else Path(entry.original_path)
    if target.exists():
        raise QuarantineError(f"{target} already exists; pass --to to restore elsewhere")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as fh:
        fh.write(data)
    target.chmod(stat.S_IMODE(entry.original_mode))
    os.utime(target, ns=(entry.original_mtime_ns, entry.original_mtime_ns))
    db.mark_restored(entry_id)
    if db.active_quarantine_refs(entry.sha256) == 0:
        _remove_vault(source)
    return target


def list_entries(db: Database, include_restored: bool = False) -> list[QuarantineRow]:
    return db.quarantine_entries(include_restored)


def _write_vault(dest: Path, payload: bytes, sha256: str) -> None:
    tmp = dest.with_suffix(".tmp")
    tmp.write_bytes(payload)
    if hashlib.sha256(obfuscate(tmp.read_bytes())).hexdigest() != sha256:
        tmp.unlink()
        raise QuarantineError("vault write verification failed; original left in place")
    tmp.replace(dest)
    dest.chmod(stat.S_IREAD)  # 0o400 on POSIX, read-only attribute on Windows


def _remove_vault(path: Path) -> None:
    _make_writable(path)
    path.unlink(missing_ok=True)


def _make_writable(path: Path) -> None:
    if sys.platform == "win32" and path.exists():
        path.chmod(stat.S_IWRITE | stat.S_IREAD)  # Windows refuses to delete read-only files
