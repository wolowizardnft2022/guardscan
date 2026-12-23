"""Signal/combination engine for line-oriented script analyzers.

Each analyzer declares named regex *signals* and *rules* that fire only when all required signals
co-occur (on one line, or anywhere in the file). Severity therefore reflects capability
correlation instead of single keywords, which keeps false positives low.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from guardscan.context import FileContext
from guardscan.models import Finding, Severity

MAX_LINE_SCAN = 20_000  # characters per line examined; minified blobs beyond this are truncated


@dataclass(frozen=True, slots=True)
class Signal:
    name: str
    regex: re.Pattern[str]
    label: str


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    severity: Severity
    category: str
    description: str
    action: str
    requires: tuple[str, ...]
    scope: Literal["line", "file"] = "file"


Hit = tuple[int, str]  # (line number, matched text)
EvidenceHook = Callable[[FileContext, Rule, int], str | None]


def sig(name: str, pattern: str, label: str, flags: int = re.IGNORECASE) -> Signal:
    return Signal(name, re.compile(pattern, flags), label)


def collect(ctx: FileContext, signals: Sequence[Signal]) -> dict[str, list[Hit]]:
    hits: dict[str, list[Hit]] = {}
    for lineno, line in enumerate(ctx.lines, start=1):
        chunk = line[:MAX_LINE_SCAN]
        for signal in signals:
            match = signal.regex.search(chunk)
            if match:
                hits.setdefault(signal.name, []).append((lineno, match.group(0)))
    return hits


def evaluate(
    ctx: FileContext,
    engine: str,
    signals: Sequence[Signal],
    rules: Sequence[Rule],
    evidence_hook: EvidenceHook | None = None,
) -> list[Finding]:
    hits = collect(ctx, signals)
    labels = {s.name: s.label for s in signals}
    findings: list[Finding] = []
    for rule in rules:
        if not all(name in hits for name in rule.requires):
            continue
        if rule.scope == "line":
            line_sets = [{ln for ln, _ in hits[name]} for name in rule.requires]
            lines = sorted(set.intersection(*line_sets))[:3]
            for line in lines:
                findings.append(_make(ctx, engine, rule, line, [f"{labels[n]}" for n in rule.requires], evidence_hook))
        else:
            anchor = hits[rule.requires[0]][0][0]
            parts = [f"{labels[n]} @L{hits[n][0][0]}" for n in rule.requires]
            findings.append(_make(ctx, engine, rule, anchor, parts, evidence_hook))
    return findings


def _make(ctx: FileContext, engine: str, rule: Rule, line: int, parts: list[str], hook: EvidenceHook | None) -> Finding:
    evidence = hook(ctx, rule, line) if hook else None
    return ctx.finding(
        rule_id=rule.rule_id,
        severity=rule.severity,
        category=rule.category,
        engine=engine,
        line=line,
        evidence=evidence,
        reason=f"{rule.description} ({' + '.join(parts)})",
        action=rule.action,
    )


# Signals shared across languages.
EXFIL_DEST = (
    r"discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|webhook\.site|pipedream\.net"
    r"|\.oast\.(?:fun|pro|live|site|online|me)|burpcollaborator\.net|oastify\.com|interact\.sh"
    r"|ngrok(?:-free)?\.(?:io|app)|transfer\.sh|pastebin\.com/api"
)
RAW_IP_URL = r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?/"
PS_ENCODED = (
    r"(?:powershell|pwsh)(?:\.exe)?[\"']?\s[^\n]{0,120}?\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)"
    r"\s+[\"']?([A-Za-z0-9+/]{20,}={0,2})"
)
