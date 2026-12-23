"""Rule management: list, validate/test, enable/disable custom rules, import known-bad hashes."""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from guardscan.analyzers import applescript, batch, html, javascript, powershell, shell, vbscript
from guardscan.db import Database
from guardscan.yara_engine import REQUIRED_META, RuleSource, collect_sources, yara_x

_RULE_START = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)", re.MULTILINE)
_META_PAIR = re.compile(r'(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"')
_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_PATTERN_MODULES = (powershell, batch, vbscript, shell, applescript, html, javascript)


@dataclass(frozen=True)
class RuleInfo:
    rule_id: str
    severity: str
    category: str
    description: str
    engine: str
    origin: str


@dataclass
class RuleCheck:
    file: str
    origin: str
    ok: bool = True
    problems: list[str] = field(default_factory=list)


def yara_rule_blocks(text: str) -> list[tuple[str, dict[str, str]]]:
    """(rule name, meta dict) for every rule in a YARA source, by lightweight parsing."""
    starts = list(_RULE_START.finditer(text))
    blocks = []
    for i, match in enumerate(starts):
        body = text[match.end() : starts[i + 1].start() if i + 1 < len(starts) else len(text)]
        meta_section = body.split("strings:", 1)[0].split("condition:", 1)[0]
        blocks.append((match.group(1), dict(_META_PAIR.findall(meta_section))))
    return blocks


def list_rules(data_dir: Path) -> list[RuleInfo]:
    infos: list[RuleInfo] = []
    for src in collect_sources(data_dir / "rules" / "custom"):
        for name, meta in yara_rule_blocks(src.text):
            infos.append(
                RuleInfo(
                    meta.get("id", name),
                    meta.get("severity", "medium"),
                    meta.get("category", "-"),
                    meta.get("description", name),
                    "yara",
                    _origin(src),
                )
            )
    for module in _PATTERN_MODULES:
        for rule in module.RULES:
            infos.append(
                RuleInfo(rule.rule_id, rule.severity.value, rule.category, rule.description, module.ENGINE, "bundled")
            )
    return sorted(infos, key=lambda r: r.rule_id)


def check_rules(data_dir: Path, include_staging: bool = False) -> list[RuleCheck]:
    """Compile each rule file alone and all together; verify required metadata."""
    if yara_x is None:
        return [RuleCheck("yara-x", "engine", ok=False, problems=["yara-x is not importable"])]
    sources = collect_sources(data_dir / "rules" / "custom")
    if include_staging:
        sources += [
            RuleSource(p, "staging_" + p.stem, p.read_text(encoding="utf-8", errors="replace"), False)
            for p in sorted((data_dir / "rules" / "staging").glob("*.yar"))
        ]
    checks: list[RuleCheck] = []
    ids: dict[str, str] = {}
    for src in sources:
        check = RuleCheck(src.path.name, _origin(src))
        try:
            compiler = yara_x.Compiler()
            compiler.add_source(src.text, origin=str(src.path))
            compiler.build()
            for warning in compiler.warnings():
                check.problems.append(f"warning: {warning.get('title', warning)}")
        except yara_x.CompileError as exc:
            check.ok = False
            check.problems.append(f"compile error: {exc}")
        for name, meta in yara_rule_blocks(src.text):
            missing = [k for k in REQUIRED_META if k not in meta]
            if missing:
                check.ok = False
                check.problems.append(f"rule {name}: missing meta {', '.join(missing)}")
            rid = meta.get("id")
            if rid and rid in ids:
                check.ok = False
                check.problems.append(f"rule {name}: id {rid} already used in {ids[rid]}")
            elif rid:
                ids[rid] = src.path.name
        checks.append(check)
    return checks


def set_enabled(db: Database, data_dir: Path, name: str, enabled: bool) -> Path:
    custom, disabled = data_dir / "rules" / "custom", data_dir / "rules" / "disabled"
    filename = name if name.endswith(".yar") else f"{name}.yar"
    source, target = (disabled / filename, custom / filename) if enabled else (custom / filename, disabled / filename)
    if not source.is_file():
        raise FileNotFoundError(f"{filename} not found in {source.parent}")
    if target.exists():
        raise FileExistsError(f"{target} already exists")
    shutil.move(source, target)
    db.rule_event(filename, "enable" if enabled else "disable", None, f"moved to {target.parent.name}/")
    return target


def parse_hash_file(path: Path) -> list[tuple[str, str | None]]:
    """One SHA-256 per line, or a MalwareBazaar CSV export (sha256 + signature columns)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if "MalwareBazaar" in text[:400]:
        from guardscan.feeds import _rows

        return _rows(line for line in text.splitlines() if line and not line.startswith("#"))
    entries: list[tuple[str, str | None]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _SHA256.search(line)
        if not match:
            continue
        cells = [c.strip().strip('"') for c in line.split(",")]
        name = cells[8] if len(cells) > 8 and cells[8] not in ("", "n/a") else None  # MB CSV: signature column
        entries.append((match.group(0).lower(), name))
    return entries


def _origin(src: RuleSource) -> str:
    if src.bundled:
        return "bundled"
    return "staging" if src.namespace.startswith("staging_") else "custom"
