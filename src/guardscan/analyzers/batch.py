"""Windows batch (.bat/.cmd) analyzer."""

from __future__ import annotations

from guardscan.analyzers.patterns import PS_ENCODED, Rule, evaluate, sig
from guardscan.analyzers.powershell import encoded_evidence
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

EXTENSIONS = frozenset({".bat", ".cmd"})
ENGINE = "batch"

SIGNALS = (
    sig("enc", PS_ENCODED, "encoded PowerShell"),
    sig("certutil", r"certutil(?:\.exe)?\s[^\n]*-(?:urlcache|decode|decodehex)\b", "certutil download/decode"),
    sig("bitsadmin", r"bitsadmin(?:\.exe)?\s[^\n]*/transfer\b", "bitsadmin transfer"),
    sig("runkey", r"\breg(?:\.exe)?\s+add\s[^\n]*currentversion\\run", "Run key write"),
    sig(
        "schtask_bad",
        r"schtasks(?:\.exe)?\s+/create\b[^\n]*(?:%temp%|%appdata%|%public%|\\appdata\\|https?://)",
        "task from user-writable path",
    ),
    sig(
        "ransom",
        r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete"
        r"|bcdedit(?:\.exe)?\s[^\n]*recoveryenabled\s+no|wbadmin(?:\.exe)?\s+delete\s+catalog",
        "recovery destruction",
    ),
    sig(
        "ps_download",
        r"powershell[^\n]*(?:downloadstring|downloadfile|invoke-webrequest|\biwr\s|net\.webclient)",
        "PowerShell download",
    ),
    sig("hidden", r"-w(?:indowstyle)?\s+h(?:idden)?\b|start\s+/min\b", "hidden window"),
    sig(
        "lolbin",
        r"mshta(?:\.exe)?\s+[\"']?(?:https?:|vbscript:|javascript:)"
        r"|regsvr32(?:\.exe)?\s[^\n]*/i:https?://|rundll32(?:\.exe)?\s[^\n]*javascript:",
        "script-host LOLBin",
    ),
)

RULES = (
    Rule(
        "GS-BAT-001",
        Severity.HIGH,
        "obfuscation",
        "Encoded PowerShell launched from batch",
        "Decode the payload offline",
        ("enc",),
        "line",
    ),
    Rule(
        "GS-BAT-002",
        Severity.HIGH,
        "dropper",
        "certutil abused to download or decode a payload",
        "Quarantine; review the fetched file",
        ("certutil",),
        "line",
    ),
    Rule(
        "GS-BAT-003",
        Severity.MEDIUM,
        "dropper",
        "bitsadmin file transfer",
        "Review the transferred file",
        ("bitsadmin",),
        "line",
    ),
    Rule(
        "GS-BAT-004",
        Severity.MEDIUM,
        "persistence",
        "Autostart Run key written",
        "Confirm the entry is expected",
        ("runkey",),
        "line",
    ),
    Rule(
        "GS-BAT-005",
        Severity.HIGH,
        "persistence",
        "Scheduled task running a payload from a user-writable path",
        "Delete the task and quarantine the payload",
        ("schtask_bad",),
        "line",
    ),
    Rule(
        "GS-BAT-006",
        Severity.CRITICAL,
        "ransomware",
        "Shadow copies / recovery destroyed",
        "Quarantine immediately and isolate the machine",
        ("ransom",),
        "line",
    ),
    Rule(
        "GS-BAT-007",
        Severity.MEDIUM,
        "dropper",
        "PowerShell download from batch",
        "Review the downloaded content",
        ("ps_download",),
        "line",
    ),
    Rule(
        "GS-BAT-008",
        Severity.HIGH,
        "dropper",
        "Hidden PowerShell download from batch",
        "Quarantine; review the downloaded content",
        ("ps_download", "hidden"),
        "line",
    ),
    Rule(
        "GS-BAT-009",
        Severity.HIGH,
        "dropper",
        "Script host LOLBin executing remote or inline script",
        "Quarantine",
        ("lolbin",),
        "line",
    ),
)


def analyze(ctx: FileContext) -> list[Finding]:
    return evaluate(ctx, ENGINE, SIGNALS, RULES, encoded_evidence)
