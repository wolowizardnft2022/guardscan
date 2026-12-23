"""SQLite store (WAL): file cache, scan history, known-bad hashes, online lookups, quarantine, rule events.

A single connection guarded by a lock. The engine reads the cache in bulk before a scan and writes it
in one transaction afterwards, so worker threads never touch the database.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import TypeAdapter

from guardscan.models import AiVerdict, Finding, ScanReport

SCHEMA_VERSION = 1
SCHEMA = """
CREATE TABLE IF NOT EXISTS file_cache (
  path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
  sha256 TEXT NOT NULL, ruleset_digest TEXT NOT NULL,
  findings_json TEXT NOT NULL, scanned_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_cache_sha ON file_cache(sha256);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY, started_at TEXT, finished_at TEXT, root TEXT,
  files_total INTEGER, files_scanned INTEGER, files_cached INTEGER, files_skipped INTEGER,
  critical INTEGER, high INTEGER, medium INTEGER, low INTEGER, clean INTEGER,
  duration_ms INTEGER, ruleset_digest TEXT, ai_used INTEGER, degraded TEXT);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY, scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
  path TEXT, sha256 TEXT, rule_id TEXT, severity TEXT, line INTEGER, offset INTEGER,
  evidence TEXT, reason TEXT, action TEXT, engine TEXT,
  ai_verdict TEXT, ai_confidence REAL, ai_json TEXT);
CREATE INDEX IF NOT EXISTS ix_findings_scan ON findings(scan_id);
CREATE TABLE IF NOT EXISTS known_bad (
  sha256 TEXT PRIMARY KEY, name TEXT, source TEXT, added_at TEXT);
CREATE TABLE IF NOT EXISTS hash_lookups (
  sha256 TEXT, provider TEXT, verdict TEXT, detail TEXT, looked_up_at TEXT,
  PRIMARY KEY (sha256, provider));
CREATE TABLE IF NOT EXISTS quarantine (
  id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, original_path TEXT NOT NULL,
  original_mode INTEGER, original_mtime_ns INTEGER, size INTEGER,
  reason TEXT, quarantined_at TEXT, restored_at TEXT);
CREATE TABLE IF NOT EXISTS rule_events (
  id INTEGER PRIMARY KEY, rule_file TEXT, action TEXT, sha256 TEXT,
  gate_passed INTEGER, detail TEXT, at TEXT);
"""
_CHUNK = 500


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass(frozen=True, slots=True)
class CacheRow:
    path: str
    size: int
    mtime_ns: int
    sha256: str
    ruleset_digest: str
    findings_json: str


@dataclass(frozen=True, slots=True)
class QuarantineRow:
    id: int
    sha256: str
    original_path: str
    original_mode: int
    original_mtime_ns: int
    size: int
    reason: str
    quarantined_at: str
    restored_at: str | None


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=30, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._migrate()

    def _migrate(self) -> None:
        (version,) = self._conn.execute("PRAGMA user_version").fetchone()
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"{self.path} has schema v{version}; this guardscan supports v{SCHEMA_VERSION}")
        if version == 0:
            with self._lock:
                self._conn.executescript(SCHEMA)  # idempotent DDL; executescript manages its own transaction
                self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                yield cur
            except BaseException:
                cur.execute("ROLLBACK")
                raise
            cur.execute("COMMIT")

    def _query(self, sql: str, params: Iterable[object] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchall()

    # ---- file cache ------------------------------------------------------------------------------
    def cache_rows(self, paths: list[str]) -> dict[str, CacheRow]:
        rows: dict[str, CacheRow] = {}
        for i in range(0, len(paths), _CHUNK):
            chunk = paths[i : i + _CHUNK]
            marks = ",".join("?" * len(chunk))
            for r in self._query(f"SELECT * FROM file_cache WHERE path IN ({marks})", chunk):
                rows[r["path"]] = CacheRow(
                    r["path"], r["size"], r["mtime_ns"], r["sha256"], r["ruleset_digest"], r["findings_json"]
                )
        return rows

    def store_cache(self, rows: Iterable[CacheRow]) -> None:
        stamp = now_iso()
        with self.transaction() as cur:
            cur.executemany(
                "INSERT OR REPLACE INTO file_cache VALUES (?,?,?,?,?,?,?)",
                [(r.path, r.size, r.mtime_ns, r.sha256, r.ruleset_digest, r.findings_json, stamp) for r in rows],
            )

    # ---- scans -----------------------------------------------------------------------------------
    def record_scan(self, report: ScanReport) -> int:
        counts = report.file_counts()
        with self.transaction() as cur:
            cur.execute(
                "INSERT INTO scans (started_at, finished_at, root, files_total, files_scanned, files_cached,"
                " files_skipped, critical, high, medium, low, clean, duration_ms, ruleset_digest, ai_used, degraded)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    report.started_at,
                    report.finished_at,
                    report.root,
                    report.files_total,
                    report.files_scanned,
                    report.files_cached,
                    len(report.skipped),
                    counts["critical"],
                    counts["high"],
                    counts["medium"],
                    counts["low"],
                    counts["clean"],
                    report.duration_ms,
                    report.ruleset_digest,
                    int(bool(report.ai_triage)),
                    "; ".join(report.degraded) or None,
                ),
            )
            scan_id = int(cur.lastrowid or 0)
            ai = {t.path: t.verdict for t in report.ai_triage if t.verdict is not None}
            cur.executemany(
                "INSERT INTO findings (scan_id, path, sha256, rule_id, severity, line, offset, evidence, reason,"
                " action, engine, ai_verdict, ai_confidence, ai_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        scan_id,
                        f.path,
                        r.sha256,
                        f.rule_id,
                        f.severity.value,
                        f.line,
                        f.offset,
                        f.evidence,
                        f.reason,
                        f.action,
                        f.engine,
                        *_ai_columns(ai.get(r.path)),
                    )
                    for r in report.results
                    for f in r.findings
                ],
            )
        return scan_id

    def scans(self, limit: int) -> list[sqlite3.Row]:
        return self._query("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))

    def scan(self, scan_id: int) -> sqlite3.Row | None:
        rows = self._query("SELECT * FROM scans WHERE id = ?", (scan_id,))
        return rows[0] if rows else None

    def scan_findings(self, scan_id: int) -> list[sqlite3.Row]:
        return self._query("SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,))

    # ---- hash intel ------------------------------------------------------------------------------
    def add_known_bad(self, entries: Iterable[tuple[str, str | None]], source: str) -> int:
        stamp = now_iso()
        with self.transaction() as cur:
            before = self._conn.total_changes
            cur.executemany(
                "INSERT OR IGNORE INTO known_bad VALUES (?,?,?,?)",
                [(sha.lower(), name, source, stamp) for sha, name in entries],
            )
            return self._conn.total_changes - before

    def known_bad_count(self) -> int:
        return int(self._query("SELECT COUNT(*) FROM known_bad")[0][0])

    def known_bad(self, hashes: list[str]) -> dict[str, sqlite3.Row]:
        found: dict[str, sqlite3.Row] = {}
        for i in range(0, len(hashes), _CHUNK):
            chunk = hashes[i : i + _CHUNK]
            marks = ",".join("?" * len(chunk))
            for r in self._query(f"SELECT * FROM known_bad WHERE sha256 IN ({marks})", chunk):
                found[r["sha256"]] = r
        return found

    def cached_lookup(self, sha256: str, provider: str, max_age: timedelta) -> sqlite3.Row | None:
        rows = self._query("SELECT * FROM hash_lookups WHERE sha256 = ? AND provider = ?", (sha256, provider))
        if rows and datetime.fromisoformat(rows[0]["looked_up_at"]) > datetime.now(UTC) - max_age:
            return rows[0]
        return None

    def store_lookup(self, sha256: str, provider: str, verdict: str, detail: str) -> None:
        with self.transaction() as cur:
            cur.execute(
                "INSERT OR REPLACE INTO hash_lookups VALUES (?,?,?,?,?)", (sha256, provider, verdict, detail, now_iso())
            )

    # ---- quarantine ------------------------------------------------------------------------------
    def add_quarantine(self, sha256: str, original_path: str, mode: int, mtime_ns: int, size: int, reason: str) -> int:
        with self.transaction() as cur:
            cur.execute(
                "INSERT INTO quarantine (sha256, original_path, original_mode, original_mtime_ns, size, reason,"
                " quarantined_at) VALUES (?,?,?,?,?,?,?)",
                (sha256, original_path, mode, mtime_ns, size, reason, now_iso()),
            )
            return int(cur.lastrowid or 0)

    def quarantine_entries(self, include_restored: bool = False) -> list[QuarantineRow]:
        where = "" if include_restored else " WHERE restored_at IS NULL"
        return [QuarantineRow(*tuple(r)) for r in self._query(f"SELECT * FROM quarantine{where} ORDER BY id")]

    def quarantine_entry(self, entry_id: int) -> QuarantineRow | None:
        rows = self._query("SELECT * FROM quarantine WHERE id = ?", (entry_id,))
        return QuarantineRow(*tuple(rows[0])) if rows else None

    def mark_restored(self, entry_id: int) -> None:
        with self.transaction() as cur:
            cur.execute("UPDATE quarantine SET restored_at = ? WHERE id = ?", (now_iso(), entry_id))

    def active_quarantine_refs(self, sha256: str) -> int:
        rows = self._query("SELECT COUNT(*) FROM quarantine WHERE sha256 = ? AND restored_at IS NULL", (sha256,))
        return int(rows[0][0])

    # ---- rule events -----------------------------------------------------------------------------
    def rule_event(
        self, rule_file: str, action: str, sha256: str | None, detail: str, gate_passed: bool | None = None
    ) -> None:
        with self.transaction() as cur:
            cur.execute(
                "INSERT INTO rule_events (rule_file, action, sha256, gate_passed, detail, at) VALUES (?,?,?,?,?,?)",
                (rule_file, action, sha256, None if gate_passed is None else int(gate_passed), detail, now_iso()),
            )


_FINDINGS = TypeAdapter(list[Finding])


def findings_to_json(findings: list[Finding]) -> str:
    return _FINDINGS.dump_json(findings).decode()


def findings_from_json(raw: str, display_path: str) -> list[Finding]:
    """Replay cached findings under the path they are displayed with in the current scan."""
    return [f.model_copy(update={"path": display_path}) for f in _FINDINGS.validate_json(raw)]


def _ai_columns(verdict: AiVerdict | None) -> tuple[str | None, float | None, str | None]:
    if verdict is None:
        return None, None, None
    return verdict.verdict, verdict.confidence, verdict.model_dump_json()
