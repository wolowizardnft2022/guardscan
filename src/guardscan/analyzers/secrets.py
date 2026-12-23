"""Hardcoded secret detection for every text file (values are always redacted)."""

from __future__ import annotations

from guardscan.context import FileContext
from guardscan.models import Finding
from guardscan.redact import SECRET_PATTERNS, is_placeholder, mask

ENGINE = "secrets"
MAX_PER_RULE = 5


def analyze(ctx: FileContext) -> list[Finding]:
    findings: list[Finding] = []
    text = ctx.text
    for pattern in SECRET_PATTERNS:
        if not pattern.may_match(text):
            continue
        count = 0
        for match in pattern.regex.finditer(text):
            value = match.group(0)
            if pattern.rule_id != "GS-SEC-008" and is_placeholder(value):
                continue
            line = text.count("\n", 0, match.start()) + 1
            findings.append(
                ctx.finding(
                    rule_id=pattern.rule_id,
                    severity=pattern.severity,
                    category="secret",
                    engine=ENGINE,
                    line=line,
                    evidence=value if pattern.rule_id == "GS-SEC-008" else mask(value),
                    reason=f"Hardcoded {pattern.name}",
                    action="Revoke/rotate the credential and load it from a secret store or environment variable",
                )
            )
            count += 1
            if count >= MAX_PER_RULE:
                break
    return findings
