"""YARA-X rule compilation (bundled + custom) and matching into Findings."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

from guardscan.context import FileContext, printable_bytes
from guardscan.models import Finding, Severity

BUNDLED_DIR = Path(__file__).parent / "rules" / "yara"
REQUIRED_META = ("id", "severity", "category", "description", "action", "platform")
SCAN_TIMEOUT_S = 10

try:
    import yara_x
except ImportError:  # documented fallback: scan continues degraded, see SPEC §12
    yara_x = None


@dataclass
class RuleSource:
    path: Path
    namespace: str
    text: str
    bundled: bool


@dataclass
class YaraEngine:
    rules: Any | None
    sources: list[RuleSource]
    errors: list[str] = field(default_factory=list)

    @property
    def available(self) -> bool:
        return self.rules is not None

    @cached_property
    def digest(self) -> str:
        h = hashlib.sha256()
        for src in self.sources:
            h.update(src.namespace.encode())
            h.update(src.text.encode())
        return h.hexdigest()

    def _scanner(self) -> Any:
        # A fresh scanner per call (~50 us). yara-x scanners are thread-bound ("unsendable"): caching them in
        # thread-locals let the GC free one on another thread under Python 3.14, which yara-x rejects.
        scanner = yara_x.Scanner(self.rules)
        scanner.set_timeout(SCAN_TIMEOUT_S)
        return scanner

    def match(self, ctx: FileContext) -> list[Finding]:
        if self.rules is None:
            return []
        try:
            results = self._scanner().scan(ctx.data)
        except (yara_x.ScanError, yara_x.TimeoutError) as exc:
            return [
                ctx.finding(
                    rule_id="GS-YARA-ERR",
                    severity=Severity.INFO,
                    category="engine",
                    engine="yara",
                    reason=f"YARA scan aborted: {exc}",
                    action="Re-scan with a higher timeout",
                    evidence="",
                )
            ]
        return [_to_finding(ctx, rule) for rule in results.matching_rules]


def collect_sources(custom_dir: Path | None) -> list[RuleSource]:
    sources: list[RuleSource] = []
    for path in sorted(BUNDLED_DIR.rglob("*.yar")):
        ns = "gs_" + "_".join(path.relative_to(BUNDLED_DIR).with_suffix("").parts)
        sources.append(RuleSource(path, ns, path.read_text(encoding="utf-8"), bundled=True))
    if custom_dir is not None and custom_dir.is_dir():
        for path in sorted(custom_dir.glob("*.yar")):
            sources.append(
                RuleSource(path, "custom_" + path.stem, path.read_text(encoding="utf-8", errors="replace"), False)
            )
    return sources


def load_engine(custom_dir: Path | None) -> YaraEngine:
    sources = collect_sources(custom_dir)
    if yara_x is None:
        return YaraEngine(None, sources, ["yara-x is not installed: YARA engine unavailable"])
    compiler = yara_x.Compiler()
    errors: list[str] = []
    kept: list[RuleSource] = []
    for src in sources:
        compiler.new_namespace(src.namespace)
        try:
            compiler.add_source(src.text, origin=str(src.path))
            kept.append(src)
        except yara_x.CompileError as exc:
            if src.bundled:
                raise  # a broken bundled rule is a bug, never silently degrade
            errors.append(f"{src.path.name}: {exc}")
    return YaraEngine(compiler.build(), kept, errors)


def _to_finding(ctx: FileContext, rule: Any) -> Finding:
    meta = dict(rule.metadata)
    hits = sorted(((m.offset, m.length, p.identifier) for p in rule.patterns for m in p.matches), key=lambda h: h[0])
    offset, length, _ = hits[0] if hits else (0, 0, "")
    line = ctx.line_of(offset)
    if line is not None:
        evidence = ctx.line_text(line)
        where = [f"{ident}@L{ctx.line_of(off)}" for off, _, ident in _first_per_pattern(hits)]
    else:
        evidence = printable_bytes(ctx.data[offset : offset + max(length, 1)])
        where = [f"{ident}@0x{off:x}" for off, _, ident in _first_per_pattern(hits)]
    description = str(meta.get("description", rule.identifier))
    return ctx.finding(
        rule_id=str(meta.get("id", f"{rule.namespace}.{rule.identifier}")),
        severity=_severity(meta.get("severity")),
        category=str(meta.get("category", "yara")),
        engine="yara",
        line=line,
        offset=None if line is not None else offset,
        evidence=evidence,
        reason=f"{description} [matched {', '.join(where[:4])}]" if where else description,
        action=str(meta.get("action", "Review the file")),
    )


def _first_per_pattern(hits: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    seen: dict[str, tuple[int, int, str]] = {}
    for hit in hits:
        seen.setdefault(hit[2], hit)
    return list(seen.values())


def _severity(raw: object) -> Severity:
    try:
        return Severity.parse(str(raw))
    except ValueError:
        return Severity.MEDIUM
