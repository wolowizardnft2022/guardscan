"""AppleScript (.applescript) analyzer."""

from __future__ import annotations

from guardscan.analyzers.patterns import Rule, evaluate, sig
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

EXTENSIONS = frozenset({".applescript"})
ENGINE = "applescript"

SIGNALS = (
    sig("cred_prompt", r'display dialog[^\n]*default answer\s*""[^\n]*with hidden answer', "hidden-answer dialog"),
    sig("admin", r"do shell script[^\n]*with administrator privileges", "admin shell"),
    sig("download", r'do shell script\s+"[^"\n]*\b(?:curl|wget)\b', "download via shell"),
    sig("agent", r"Library/Launch(?:Agents|Daemons)", "launch agent path"),
    sig("write", r"do shell script|write\s+[^\n]*\bto\b", "file/shell write"),
    sig("keychain", r"security\s+(?:find-generic-password|find-internet-password|dump-keychain)", "keychain query"),
)

RULES = (
    Rule(
        "GS-OSA-001",
        Severity.HIGH,
        "stealer",
        "Password prompt with hidden input (credential phishing)",
        "Quarantine; change the password if it was entered",
        ("cred_prompt",),
        "line",
    ),
    Rule(
        "GS-OSA-002",
        Severity.HIGH,
        "dropper",
        "Downloads code and runs shell commands as administrator",
        "Quarantine; review the downloaded content",
        ("admin", "download"),
    ),
    Rule(
        "GS-OSA-003",
        Severity.MEDIUM,
        "persistence",
        "Installs a LaunchAgent/LaunchDaemon",
        "Confirm the background job is expected",
        ("agent", "write"),
    ),
    Rule(
        "GS-OSA-004",
        Severity.HIGH,
        "stealer",
        "Reads secrets from the keychain",
        "Quarantine; rotate keychain passwords",
        ("keychain",),
        "line",
    ),
)


def analyze(ctx: FileContext) -> list[Finding]:
    return evaluate(ctx, ENGINE, SIGNALS, RULES)
