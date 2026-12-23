"""VBScript (.vbs/.vbe/.wsf) analyzer."""

from __future__ import annotations

from guardscan.analyzers.patterns import Rule, evaluate, sig
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

EXTENSIONS = frozenset({".vbs", ".vbe", ".wsf"})
ENGINE = "vbscript"

SIGNALS = (
    sig("shell", r"wscript\.shell|shell\.application", "shell object"),
    sig("run", r"\.(?:run|exec|shellexecute)\b", "process launch"),
    sig("http", r"msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|microsoft\.xmlhttp", "HTTP client"),
    sig("stream", r"adodb\.stream", "binary stream"),
    sig("save", r"\.savetofile\b", "save to disk"),
    sig("exec_chr", r"\b(?:execute|executeglobal|eval)\b\s*\(?[^\n]*\bchrw?\s*\(", "execute of Chr() chain"),
    sig("runkey", r"currentversion\\run", "Run key"),
    sig("regwrite", r"\.regwrite\b", "registry write"),
    sig("encoded", r"#@~\^", "encoded VBScript marker"),
)

RULES = (
    Rule(
        "GS-VBS-001",
        Severity.CRITICAL,
        "dropper",
        "Downloads a file, writes it to disk and executes it",
        "Quarantine; review the downloaded payload",
        ("http", "stream", "save", "shell", "run"),
    ),
    Rule(
        "GS-VBS-002",
        Severity.MEDIUM,
        "dropper",
        "HTTP client combined with process execution",
        "Review what is fetched and executed",
        ("http", "shell", "run"),
    ),
    Rule(
        "GS-VBS-003",
        Severity.HIGH,
        "obfuscation",
        "Execute/Eval of a Chr()-encoded string",
        "Decode the string offline",
        ("exec_chr",),
        "line",
    ),
    Rule(
        "GS-VBS-004",
        Severity.MEDIUM,
        "persistence",
        "Autostart Run key written",
        "Confirm the entry is expected",
        ("runkey", "regwrite"),
    ),
    Rule(
        "GS-VBS-005",
        Severity.MEDIUM,
        "obfuscation",
        "Script-encoded VBScript (.vbe) content",
        "Decode with a VBE decoder and review",
        ("encoded",),
        "line",
    ),
)


def analyze(ctx: FileContext) -> list[Finding]:
    return evaluate(ctx, ENGINE, SIGNALS, RULES)
