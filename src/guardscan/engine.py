"""Layer 1 orchestration: walk, bounded parallel per-file pipeline, dedupe, report assembly."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Iterable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from datetime import UTC, datetime
from functools import cached_property

from guardscan import __version__, analyzers, binary
from guardscan.config import ScanConfig
from guardscan.context import FileContext
from guardscan.db import CacheRow, Database, findings_from_json, findings_to_json
from guardscan.host import HostCheck, get_host_check
from guardscan.models import FileResult, Finding, ScanReport, Severity, Skipped
from guardscan.walker import WalkEntry, walk
from guardscan.yara_engine import YaraEngine, load_engine

HEAD_BYTES = 64 * 1024
Detector = Callable[[FileContext], list[Finding]]


class Scanner:
    """Holds compiled rules and host adapter; `scan_file` is thread-safe."""

    def __init__(self, cfg: ScanConfig, yara: YaraEngine | None = None, host: HostCheck | None = None) -> None:
        self.cfg = cfg
        self.yara = yara if yara is not None else load_engine(cfg.data_dir / "rules" / "custom")
        self.host = host if host is not None else get_host_check()

    @cached_property
    def digest(self) -> str:
        """Cache key for 'same rules, same analyzers, same limits'."""
        material = f"{self.yara.digest}|{__version__}|{self.cfg.max_file_mb}"
        return hashlib.sha256(material.encode()).hexdigest()

    def scan_file(self, entry: WalkEntry, prior: CacheRow | None = None) -> FileResult | Skipped:
        digest = self.digest
        fresh = prior is not None and prior.ruleset_digest == digest
        if fresh and prior is not None and (prior.size, prior.mtime_ns) == (entry.size, entry.mtime_ns):
            return self._replay(entry, prior)
        oversized = entry.size > self.cfg.max_file_bytes
        try:
            with entry.path.open("rb") as fh:
                data = fh.read(HEAD_BYTES if oversized else -1)
        except OSError as exc:
            return Skipped(path=entry.rel, reason=f"unreadable: {exc.strerror or exc}")
        sha256 = None if oversized else hashlib.sha256(data).hexdigest()
        if fresh and prior is not None and prior.sha256 == sha256:
            return self._replay(entry, prior)  # touched but unchanged: content findings still valid

        ctx = FileContext(path=entry.path, display=entry.rel, data=data, truncated=oversized)
        return FileResult(
            path=entry.rel,
            size=entry.size,
            sha256=sha256,
            findings=self.content_findings(ctx, host=self._host_detector(entry)),
            note=f"over --max-file-mb ({self.cfg.max_file_mb:g} MB): name/magic checks only" if oversized else None,
        )

    def content_findings(self, ctx: FileContext, host: Detector | None = None) -> list[Finding]:
        """All detectors over in-memory bytes; never touches the file system (used by fix and the rule gate)."""
        detectors: list[Detector] = [binary.inspect] if host is None else [binary.inspect, host]
        if not ctx.truncated:
            detectors = [self.yara.match, *analyzers.analyzers_for(ctx), *detectors]
        findings: list[Finding] = []
        for detector in detectors:
            findings.extend(_run_detector(detector, ctx))
        return dedupe(findings)

    def _host_detector(self, entry: WalkEntry) -> Detector:
        return lambda ctx: self.host(ctx, entry.mode)

    def _replay(self, entry: WalkEntry, row: CacheRow) -> FileResult:
        """Cached content findings + fresh host checks (ADS/SUID/xattrs change without touching content)."""
        ctx = FileContext(path=entry.path, display=entry.rel, data=b"")
        findings = findings_from_json(row.findings_json, entry.rel) + _run_detector(self._host_detector(entry), ctx)
        return FileResult(path=entry.rel, size=entry.size, sha256=row.sha256, findings=dedupe(findings), cached=True)


def _run_detector(detector: Detector, ctx: FileContext) -> list[Finding]:
    try:
        return detector(ctx)
    except Exception as exc:  # noqa: BLE001 - isolation boundary: one broken detector must not abort a scan
        name = getattr(detector, "__module__", "detector")
        return [
            ctx.finding(
                rule_id="GS-ENGINE-ERR",
                severity=Severity.INFO,
                category="engine",
                engine=name,
                evidence="",
                reason=f"{name} failed on this file: {type(exc).__name__}: {exc}",
                action="Report this as a guardscan bug",
            )
        ]


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """One finding per (location, category); keep the most severe and note the others' rule IDs."""
    best: dict[tuple[int | None, int | None, str], Finding] = {}
    also: dict[tuple[int | None, int | None, str], list[str]] = {}
    for finding in findings:
        key = (finding.line, finding.offset, finding.category)
        current = best.get(key)
        if current is None:
            best[key] = finding
        elif finding.severity.rank > current.severity.rank:
            also.setdefault(key, []).append(current.rule_id)
            best[key] = finding
        elif finding.rule_id != current.rule_id:
            also.setdefault(key, []).append(finding.rule_id)
    out = []
    for key, finding in best.items():
        extra = sorted(set(also.get(key, [])) - {finding.rule_id})
        out.append(
            finding.model_copy(update={"reason": f"{finding.reason} | also: {', '.join(extra)}"}) if extra else finding
        )
    return sorted(out, key=lambda f: (-f.severity.rank, f.line or 0, f.offset or 0))


def run(
    cfg: ScanConfig,
    *,
    db: Database | None = None,
    on_total: Callable[[int], None] | None = None,
    on_file: Callable[[str], None] | None = None,
    scanner: Scanner | None = None,
    enrich: Callable[[list[FileResult]], list[FileResult]] | None = None,
) -> ScanReport:
    """Scan cfg.root. `db` enables the file cache; `enrich` post-processes results (hash intelligence)."""
    started = datetime.now(UTC)
    t0 = time.perf_counter()
    scanner = scanner or Scanner(cfg)
    skipped: list[Skipped] = []
    entries = list(
        walk(
            cfg.root,
            excludes=cfg.excludes,
            follow_symlinks=cfg.follow_symlinks,
            exclude_dirs=(cfg.data_dir,),
            on_skip=lambda path, reason: skipped.append(Skipped(path=path, reason=reason)),
        )
    )
    if on_total:
        on_total(len(entries))
    prior = db.cache_rows([str(e.path) for e in entries]) if db is not None and cfg.use_cache else {}

    results: list[FileResult] = []
    to_cache: list[CacheRow] = []
    window = max(1, cfg.workers) * 4
    digest = scanner.digest
    with ThreadPoolExecutor(max_workers=max(1, cfg.workers), thread_name_prefix="guardscan") as pool:
        pending: dict[Future[FileResult | Skipped], WalkEntry] = {}
        queue = iter(entries)
        while True:
            for entry in queue:
                pending[pool.submit(scanner.scan_file, entry, prior.get(str(entry.path)))] = entry
                if len(pending) >= window:
                    break
            if not pending:
                break
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                entry = pending.pop(future)
                outcome = future.result()
                if isinstance(outcome, Skipped):
                    skipped.append(outcome)
                else:
                    results.append(outcome)
                    if outcome.sha256 and not (outcome.cached and _same_stat(prior.get(str(entry.path)), entry)):
                        content = [f for f in outcome.findings if f.engine != "host"]
                        to_cache.append(
                            CacheRow(
                                str(entry.path),
                                entry.size,
                                entry.mtime_ns,
                                outcome.sha256,
                                digest,
                                findings_to_json(content),
                            )
                        )
                if on_file:
                    on_file(entry.rel)

    if db is not None and to_cache:
        db.store_cache(to_cache)
    if enrich is not None:
        results = enrich(results)
    degraded = [] if scanner.yara.available else ["YARA engine unavailable (yara-x not importable)"]
    warnings = [f"custom rule file skipped: {err}" for err in scanner.yara.errors] if scanner.yara.available else []
    results.sort(key=lambda r: r.path)
    return ScanReport(
        root=str(cfg.root.resolve()),
        started_at=started.isoformat(timespec="seconds"),
        finished_at=datetime.now(UTC).isoformat(timespec="seconds"),
        duration_ms=int((time.perf_counter() - t0) * 1000),
        files_total=len(entries),
        files_scanned=len(results),
        files_cached=sum(r.cached for r in results),
        results=results,
        skipped=sorted(skipped, key=lambda s: s.path),
        degraded=degraded,
        warnings=warnings,
        ruleset_digest=digest,
    )


def _same_stat(row: CacheRow | None, entry: WalkEntry) -> bool:
    return row is not None and (row.size, row.mtime_ns) == (entry.size, entry.mtime_ns)
