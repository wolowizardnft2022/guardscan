"""YARA-X rule compilation (bundled + custom) and matching into Findings."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

from guardscan import integrity
from guardscan.context import FileContext, printable_bytes
from guardscan.models import Finding, Severity

BUNDLED_DIR = Path(__file__).parent / "rules" / "yara"
REQUIRED_META = ("id", "severity", "category", "description", "action", "platform")
SCAN_TIMEOUT_S = 10
COMMUNITY_NS = "community"
COMMUNITY_FILE = "yara-forge.yar"
_RULE_HEAD = re.compile(r"^(?:private\s+|global\s+)*rule\s+(\w+)", re.MULTILINE)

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
    community: bool = False


@dataclass
class YaraEngine:
    rules: Any | None
    sources: list[RuleSource]
    errors: list[str] = field(default_factory=list)
    disabled: frozenset[str] = frozenset()  # community rule identifiers switched off by the local FP gate
    integrity: list[str] = field(default_factory=list)  # rule files that no longer match their manifest
    integrity_notes: list[str] = field(default_factory=list)

    @property
    def community_rules(self) -> int:
        return sum(len(_RULE_HEAD.findall(src.text)) for src in self.sources if src.community)

    @property
    def available(self) -> bool:
        return self.rules is not None

    @cached_property
    def digest(self) -> str:
        h = hashlib.sha256()
        for src in self.sources:
            h.update(src.namespace.encode())
            h.update(src.text.encode())
        h.update("|".join(sorted(self.disabled)).encode())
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
        return [
            _to_finding(ctx, rule)
            for rule in results.matching_rules
            if not (rule.namespace == COMMUNITY_NS and rule.identifier in self.disabled)
        ]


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


def load_engine(
    custom_dir: Path | None, community_dir: Path | None = None, cache_dir: Path | None = None
) -> YaraEngine:
    sources = collect_sources(custom_dir)
    disabled: frozenset[str] = frozenset()
    problems = integrity.check_bundled(BUNDLED_DIR)
    notes: list[str] = []
    pack = community_dir / COMMUNITY_FILE if community_dir is not None else None
    if pack is not None and pack.is_file():
        sources.append(RuleSource(pack, COMMUNITY_NS, pack.read_text(encoding="utf-8"), False, community=True))
        disabled = _community_disabled(community_dir)  # type: ignore[arg-type]
        pack_problems, notes = integrity.check_community(pack, pack.parent / "manifest.json")
        problems += pack_problems
    if yara_x is None:
        return YaraEngine(
            None, sources, ["yara-x is not installed: YARA engine unavailable"], disabled, problems, notes
        )
    engine = YaraEngine(None, sources, [], disabled, problems, notes)
    has_pack = any(src.community for src in sources)  # bundled-only compiles in ms; only the big pack is cached
    cached = cache_dir / f"rules-{engine.digest[:32]}.yarx" if cache_dir is not None and has_pack else None
    if cached is not None and cached.is_file() and integrity.compiled_ok(cached):
        try:
            with cached.open("rb") as fh:
                engine.rules = yara_x.Rules.deserialize_from(fh)
            return engine
        except (OSError, ValueError, RuntimeError):
            cached.unlink(missing_ok=True)  # stale or corrupt: rebuild below
    compiler = yara_x.Compiler()
    kept: list[RuleSource] = []
    for src in sources:
        compiler.new_namespace(src.namespace)
        try:
            compiler.add_source(src.text, origin=str(src.path))
            kept.append(src)
        except yara_x.CompileError as exc:
            if src.bundled:
                raise  # a broken bundled rule is a bug, never silently degrade
            engine.errors.append(f"{src.path.name}: {exc}")
    engine.sources = kept
    engine.rules = compiler.build()
    if cached is not None and not engine.errors:
        _store_compiled(engine.rules, cache_dir, cached)  # type: ignore[arg-type]
    return engine


# Community rules verified to hit legitimate software broadly, disabled for every installed pack (with evidence).
KNOWN_NOISY: dict[str, str] = {
    "CAPE_Hijackloaderstub": "matches every Squirrel.Windows launcher stub ('\\app-' + stub code): verified "
    "2026-12-23 on validly signed GitHub Desktop and Wispr Flow",
}


def _community_disabled(folder: Path) -> frozenset[str]:
    try:
        manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        return frozenset(manifest.get("disabled", {})) | frozenset(KNOWN_NOISY)
    except (OSError, ValueError, AttributeError):
        return frozenset(KNOWN_NOISY)


def _store_compiled(rules: Any, cache_dir: Path, target: Path) -> None:
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        for old in [*cache_dir.glob("rules-*.yarx"), *cache_dir.glob("rules-*.yarx.sha256")]:
            old.unlink(missing_ok=True)
        tmp = target.with_suffix(".tmp")
        with tmp.open("wb") as fh:
            rules.serialize_into(fh)
        tmp.replace(target)
        integrity.sidecar(target).write_text(integrity.file_digest_raw(target), encoding="ascii")
    except OSError:
        pass  # the cache is an optimisation only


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
    if rule.namespace == COMMUNITY_NS:
        author = str(meta.get("author", "unknown author"))
        return ctx.finding(
            rule_id=f"YF-{rule.identifier}"[:120],
            severity=community_severity(meta.get("score")),
            category="community-yara",
            engine="yara-community",
            line=line,
            offset=None if line is not None else offset,
            evidence=evidence,
            reason=f"{description} (YARA Forge rule by {author}) [matched {', '.join(where[:4])}]",
            action="Quarantine and investigate; check the rule's reference for the threat it describes",
        )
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


def community_severity(score: object) -> Severity:
    """YARA Forge 'score' (0-100) -> severity. Most rules score 70-75."""
    try:
        value = int(str(score))
    except ValueError:
        return Severity.MEDIUM
    if value >= 90:
        return Severity.CRITICAL
    if value >= 75:
        return Severity.HIGH
    if value >= 60:
        return Severity.MEDIUM
    return Severity.LOW


def _severity(raw: object) -> Severity:
    try:
        return Severity.parse(str(raw))
    except ValueError:
        return Severity.MEDIUM
