"""JavaScript/TypeScript analyzer plus package.json lifecycle-script checks."""

from __future__ import annotations

import json
import re

from guardscan.analyzers.patterns import EXFIL_DEST, PS_ENCODED, RAW_IP_URL, Rule, evaluate, sig
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
ENGINE = "javascript"

SIGNALS = (
    sig("dyn_exec", r"\beval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*[\"'`]", "dynamic code"),
    sig(
        "decode",
        r"\batob\s*\(|Buffer\.from\s*\([^)]*,\s*[\"'](?:base64|hex)[\"']|String\.fromCharCode\s*\("
        r"|\bunescape\s*\(",
        "decoder",
    ),
    sig(
        "cp_import",
        r"require\(\s*[\"'](?:node:)?child_process[\"']\s*\)|from\s+[\"'](?:node:)?child_process[\"']",
        "child_process import",
        0,
    ),
    sig("cp_call", r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(", "process launch", 0),
    sig("secrets_src", r"document\.cookie|localStorage\.getItem|localStorage\[", "cookie/localStorage read", 0),
    sig("beacon", r"navigator\.sendBeacon\s*\(|new\s+XMLHttpRequest|\bfetch\s*\(\s*[\"'`]https?://", "network send", 0),
    sig("exfil_dest", EXFIL_DEST, "exfiltration endpoint"),
    sig("rawip", RAW_IP_URL, "bare-IP URL"),
    sig(
        "keylistener",
        r"addEventListener\s*\(\s*[\"'](?:keydown|keypress|keyup)[\"']|\bonkey(?:down|press|up)\s*=",
        "keystroke listener",
    ),
    sig(
        "env_dump",
        r"JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:entries|keys)\s*\(\s*process\.env\s*\)",
        "environment dump",
        0,
    ),
)

RULES = (
    Rule(
        "GS-JS-001",
        Severity.HIGH,
        "obfuscation",
        "Decoded string executed as code",
        "Decode the payload offline and review",
        ("dyn_exec", "decode"),
        "line",
    ),
    Rule(
        "GS-JS-002",
        Severity.HIGH,
        "obfuscation",
        "Process launched with decoded arguments",
        "Decode the arguments offline and review",
        ("cp_import", "cp_call", "decode"),
    ),
    Rule(
        "GS-JS-003",
        Severity.CRITICAL,
        "exfiltration",
        "Cookies/localStorage sent to an exfiltration endpoint",
        "Quarantine; invalidate user sessions",
        ("secrets_src", "exfil_dest"),
    ),
    Rule(
        "GS-JS-004",
        Severity.HIGH,
        "exfiltration",
        "Cookies/localStorage sent over the network on the same line",
        "Review the destination; invalidate sessions if unknown",
        ("secrets_src", "beacon"),
        "line",
    ),
    Rule(
        "GS-JS-005",
        Severity.CRITICAL,
        "keylogger",
        "Keystroke listener with an exfiltration endpoint",
        "Quarantine; assume typed input was captured",
        ("keylistener", "exfil_dest"),
    ),
    Rule(
        "GS-JS-006",
        Severity.MEDIUM,
        "keylogger",
        "Keystroke listener in a file that beacons data",
        "Review what the key handler sends",
        ("keylistener", "beacon"),
    ),
    Rule(
        "GS-JS-007",
        Severity.CRITICAL,
        "exfiltration",
        "Environment variables dumped and sent to a collector",
        "Quarantine; rotate every secret in the environment",
        ("env_dump", "exfil_dest"),
    ),
    Rule(
        "GS-JS-008",
        Severity.HIGH,
        "exfiltration",
        "Environment variables dumped and sent to a bare IP",
        "Quarantine; rotate every secret in the environment",
        ("env_dump", "rawip"),
    ),
)

_HEX_IDENT = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_LIFECYCLE = ("preinstall", "install", "postinstall", "preuninstall", "postuninstall")
_BAD_SCRIPT = re.compile(
    r"\b(?:curl|wget)\b[^|]*\|\s*(?:ba|z)?sh\b|node\s+-e\s+[^\n]*(?:atob|base64|Buffer\.from|eval)"
    r"|" + PS_ENCODED + "|" + RAW_IP_URL + "|" + EXFIL_DEST,
    re.IGNORECASE,
)


def wants(ctx: FileContext) -> bool:
    return ctx.suffix in EXTENSIONS or ctx.path.name == "package.json"


def analyze(ctx: FileContext) -> list[Finding]:
    if ctx.path.name == "package.json":
        return _package_json(ctx)
    findings = evaluate(ctx, ENGINE, SIGNALS, RULES)
    findings.extend(_obfuscator_density(ctx))
    return findings


def _obfuscator_density(ctx: FileContext) -> list[Finding]:
    matches = _HEX_IDENT.findall(ctx.text)
    kb = max(len(ctx.text) / 1024, 1.0)
    if len(matches) < 50 or len(matches) / kb < 20:
        return []
    first = _HEX_IDENT.search(ctx.text)
    line = ctx.text.count("\n", 0, first.start()) + 1 if first else 1
    has_exec = re.search(r"\beval\s*\(|\bnew\s+Function\s*\(", ctx.text) is not None
    return [
        ctx.finding(
            rule_id="GS-JS-010",
            severity=Severity.HIGH if has_exec else Severity.MEDIUM,
            category="obfuscation",
            engine=ENGINE,
            line=line,
            reason=f"obfuscator.io-style identifiers: {len(matches)} _0x names ({len(matches) / kb:.0f}/KB)"
            + (" plus dynamic code execution" if has_exec else ""),
            action="Deobfuscate and review before running or shipping",
        )
    ]


def _package_json(ctx: FileContext) -> list[Finding]:
    try:
        manifest = json.loads(ctx.text)
    except json.JSONDecodeError:
        return []
    scripts = manifest.get("scripts") if isinstance(manifest, dict) else None
    if not isinstance(scripts, dict):
        return []
    findings: list[Finding] = []
    for hook in _LIFECYCLE:
        command = scripts.get(hook)
        if not isinstance(command, str):
            continue
        match = _BAD_SCRIPT.search(command)
        if not match:
            continue
        line = next((i for i, text in enumerate(ctx.lines, 1) if f'"{hook}"' in text), None)
        findings.append(
            ctx.finding(
                rule_id="GS-JS-020",
                severity=Severity.HIGH,
                category="supply-chain",
                engine=ENGINE,
                line=line,
                evidence=f'"{hook}": "{command}"',
                reason=f"npm {hook} script runs a downloader/decoder automatically on install ({match.group(0)[:60]})",
                action="Do not install; report the package to the registry",
            )
        )
    return findings
