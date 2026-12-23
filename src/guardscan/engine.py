"""Layer 1 orchestration: walk, bounded parallel per-file pipeline, dedupe, report assembly."""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Callable, Iterable
from concurrent.futures import FIRST_COMPLETED, Executor, Future, ProcessPoolExecutor, ThreadPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from datetime import UTC, datetime
from functools import cached_property

from guardscan import __version__, analyzers, archive, binary, deobf, office, pdf
from guardscan.binary import signature
from guardscan.config import ScanConfig
from guardscan.context import FileContext
from guardscan.db import CacheRow, Database, findings_from_json, findings_to_json
from guardscan.host import HostCheck, get_host_check
from guardscan.models import FileResult, Finding, ScanReport, Severity, Skipped
from guardscan.walker import WalkEntry, walk
from guardscan.yara_engine import YaraEngine, load_engine

HEAD_BYTES = 64 * 1024
ANALYZERS_REVISION = 7  # bump whenever detection logic changes, so cached verdicts are recomputed
SIGNED_KINDS = frozenset({"pe", "macho", "macho-fat"})
# The analyzers and yara-x both hold the GIL (measured: 12 threads = 1 thread on real DLLs), so big scans use
# worker processes; each loads the compiled rules once (~1 s), which only pays off above this much new data.
PROCESS_THRESHOLD_BYTES = 32 * 1024 * 1024
_WORKER: Scanner | None = None
Detector = Callable[[FileContext], list[Finding]]


class Scanner:
    """Holds compiled rules and host adapter; `scan_file` is thread-safe."""

    def __init__(self, cfg: ScanConfig, yara: YaraEngine | None = None, host: HostCheck | None = None) -> None:
        self.cfg = cfg
        self.yara = (
            yara
            if yara is not None
            else load_engine(
                cfg.data_dir / "rules" / "custom", cfg.data_dir / "rules" / "community", cfg.data_dir / "cache"
            )
        )
        self.host = host if host is not None else get_host_check()

    @cached_property
    def digest(self) -> str:
        """Cache key for 'same rules, same analyzers, same limits'."""
        material = f"{self.yara.digest}|{__version__}|{ANALYZERS_REVISION}|{self.cfg.max_file_mb}"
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
        findings = self.content_findings(ctx, host=self._host_detector(entry))
        if not oversized and binary.magic.sniff(data) in SIGNED_KINDS:
            findings = signature.apply(entry.path, entry.rel, data, findings)  # real on-disk file only
        return FileResult(
            path=entry.rel,
            size=entry.size,
            sha256=sha256,
            findings=findings,
            note=f"over --max-file-mb ({self.cfg.max_file_mb:g} MB): name/magic checks only" if oversized else None,
        )

    def content_findings(
        self, ctx: FileContext, host: Detector | None = None, depth: int = 0, *, deobfuscate: bool = True
    ) -> list[Finding]:
        """All detectors over in-memory bytes; never touches the file system (used by fix and the rule gate)."""
        detectors: list[Detector] = [binary.inspect] if host is None else [binary.inspect, host]
        if not ctx.truncated:
            detectors = [self.yara.match, *analyzers.analyzers_for(ctx), *detectors]
            member_scan = lambda m, d: self.content_findings(m, depth=d)  # noqa: E731
            if archive.is_archive(ctx.data):
                detectors.append(lambda c: archive.inspect(c, member_scan, depth))
            if office.is_ole(ctx.data):
                detectors.append(lambda c: office.analyze_ole(c, member_scan, depth))
            elif office.is_ooxml(ctx.data):
                detectors.append(office.analyze_ooxml)
            elif pdf.is_pdf(ctx.data):
                detectors.append(lambda c: pdf.analyze(c, member_scan, depth))
            if deobfuscate and ctx.is_text:
                # deobf walks all nested layers itself, so the layers it re-scans must not be decoded again
                layer_scan = lambda m, d: self.content_findings(m, depth=d, deobfuscate=False)  # noqa: E731
                detectors.append(lambda c: deobf.analyze(c, layer_scan, depth))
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
    """One finding per (member, location, category); keep the most severe and note the others' rule IDs."""
    best: dict[tuple[str | None, int | None, int | None, str], Finding] = {}
    also: dict[tuple[str | None, int | None, int | None, str], list[str]] = {}
    for finding in findings:
        key = (finding.member, finding.line, finding.offset, finding.category)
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
    scanner_given = scanner is not None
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
    digest = scanner.digest
    processes = _process_count(cfg, entries, prior, digest, explicit_scanner=scanner_given)
    warnings: list[str] = []
    finished: set[str] = set()

    def consume(stream: Iterable[tuple[WalkEntry, FileResult | Skipped]]) -> None:
        for entry, outcome in stream:
            finished.add(str(entry.path))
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

    try:
        consume(_execute(cfg, scanner, entries, prior, processes))
    except BrokenProcessPool:
        warnings.append("scan worker processes failed; the remaining files were scanned in-process")
        consume(_execute(cfg, scanner, [e for e in entries if str(e.path) not in finished], prior, 0))

    if db is not None and to_cache:
        db.store_cache(to_cache)
    if enrich is not None:
        results = enrich(results)
    degraded = [] if scanner.yara.available else ["YARA engine unavailable (yara-x not importable)"]
    if scanner.yara.available:
        warnings += [f"custom rule file skipped: {err}" for err in scanner.yara.errors]
    degraded += [f"rule integrity: {problem}" for problem in scanner.yara.integrity]
    warnings += scanner.yara.integrity_notes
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


def _process_count(
    cfg: ScanConfig, entries: list[WalkEntry], prior: dict[str, CacheRow], digest: str, *, explicit_scanner: bool
) -> int:
    if explicit_scanner or cfg.workers <= 1:
        return 0
    fresh = 0
    for entry in entries:
        row = prior.get(str(entry.path))
        if not (row is not None and row.ruleset_digest == digest and _same_stat(row, entry)):
            fresh += min(entry.size, cfg.max_file_bytes)
    if fresh < PROCESS_THRESHOLD_BYTES:
        return 0
    return max(1, min(cfg.workers, os.cpu_count() or 1))


def _execute(
    cfg: ScanConfig, scanner: Scanner, entries: list[WalkEntry], prior: dict[str, CacheRow], processes: int
) -> Iterable[tuple[WalkEntry, FileResult | Skipped]]:
    """Yield (entry, outcome) as files finish, keeping a bounded number of tasks in flight."""
    pool: Executor
    if processes:
        pool = ProcessPoolExecutor(max_workers=processes, initializer=_init_worker, initargs=(cfg,))
        task: Callable[[WalkEntry, CacheRow | None], FileResult | Skipped] = _worker_scan
        window = processes * 8
    else:
        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="guardscan")
        task = scanner.scan_file
        window = 8
    with pool:
        pending: dict[Future[FileResult | Skipped], WalkEntry] = {}
        queue = iter(entries)
        while True:
            for entry in queue:
                pending[pool.submit(task, entry, prior.get(str(entry.path)))] = entry
                if len(pending) >= window:
                    break
            if not pending:
                break
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                yield pending.pop(future), future.result()


def _init_worker(cfg: ScanConfig) -> None:
    global _WORKER
    _WORKER = Scanner(cfg)


def _worker_scan(entry: WalkEntry, prior: CacheRow | None) -> FileResult | Skipped:
    assert _WORKER is not None, "worker not initialised"
    return _WORKER.scan_file(entry, prior)


def _same_stat(row: CacheRow | None, entry: WalkEntry) -> bool:
    return row is not None and (row.size, row.mtime_ns) == (entry.size, entry.mtime_ns)
