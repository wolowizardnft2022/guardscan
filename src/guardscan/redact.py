"""Secret patterns and redaction. Every output path and AI prompt goes through `redact`."""

from __future__ import annotations

import re
from dataclasses import dataclass

from guardscan.models import Severity


@dataclass(frozen=True, slots=True)
class SecretPattern:
    rule_id: str
    name: str
    regex: re.Pattern[str]
    severity: Severity
    hints: tuple[str, ...]  # cheap substring prefilter: the regex only runs if one of these occurs

    def may_match(self, text: str) -> bool:
        return any(h in text for h in self.hints)


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "GS-SEC-001", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.HIGH, ("AKIA", "ASIA")
    ),
    SecretPattern(
        "GS-SEC-002",
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"),
        Severity.HIGH,
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    ),
    SecretPattern(
        "GS-SEC-003", "Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), Severity.MEDIUM, ("xox",)
    ),
    SecretPattern(
        "GS-SEC-004",
        "Stripe live secret key",
        re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b"),
        Severity.HIGH,
        ("sk_live_",),
    ),
    SecretPattern(
        "GS-SEC-005", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), Severity.MEDIUM, ("AIza",)
    ),
    SecretPattern(
        "GS-SEC-006",
        "OpenAI API key",
        re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}"),
        Severity.HIGH,
        ("sk-proj-", "sk-svcacct-", "sk-admin-"),
    ),
    SecretPattern(
        "GS-SEC-007", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{40,}"), Severity.HIGH, ("sk-ant-",)
    ),
    SecretPattern(
        "GS-SEC-008",
        "Private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
        Severity.HIGH,
        ("PRIVATE KEY-----",),
    ),
    SecretPattern(
        "GS-SEC-009",
        "Discord webhook URL",
        re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{60,70}"),
        Severity.MEDIUM,
        ("/api/webhooks/",),
    ),
    SecretPattern(
        "GS-SEC-010", "Telegram bot token", re.compile(r"\b\d{8,10}:AA[\w-]{33}\b"), Severity.MEDIUM, (":AA",)
    ),
)

_ASSIGNED_SECRET = re.compile(
    r"""(?i)\b(\w*?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\w*\s*[:=]\s*["'])([^"'\s]{6,})(["'])"""
)
_PLACEHOLDER_MARKERS = ("example", "xxxx", "dummy", "placeholder", "your_", "changeme", "redacted")


def is_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    return len(set(value)) < 6


def mask(value: str) -> str:
    """Keep a non-secret prefix (4 chars, or a webhook URL up to its token) and hide the rest."""
    marker = value.find("/webhooks/")
    keep = marker + len("/webhooks/") if marker != -1 else 4
    return f"{value[:keep]}...[redacted, {len(value) - keep} chars]"


def redact(text: str) -> str:
    """Mask provider secrets and quoted credential assignments in text."""
    for pattern in SECRET_PATTERNS:
        if pattern.rule_id == "GS-SEC-008" or not pattern.may_match(text):
            continue  # the PEM header itself is not secret; key material is never on the header line
        text = pattern.regex.sub(lambda m: mask(m.group(0)), text)
    return _ASSIGNED_SECRET.sub(lambda m: f"{m.group(1)}{mask(m.group(2))}{m.group(3)}", text)
