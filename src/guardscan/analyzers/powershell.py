"""PowerShell (.ps1/.psm1/.psd1) analyzer."""

from __future__ import annotations

import base64
import binascii
import re

from guardscan.analyzers.patterns import PS_ENCODED, RAW_IP_URL, Rule, evaluate, sig
from guardscan.context import FileContext, clip
from guardscan.models import Finding, Severity

EXTENSIONS = frozenset({".ps1", ".psm1", ".psd1"})
ENGINE = "powershell"
_ENCODED = re.compile(PS_ENCODED, re.IGNORECASE)

SIGNALS = (
    sig("enc", PS_ENCODED, "encoded command"),
    sig("iex", r"\b(?:iex|invoke-expression)\b", "Invoke-Expression"),
    sig(
        "download",
        r"downloadstring|downloaddata|downloadfile|net\.webclient|invoke-webrequest|\biwr\s"
        r"|invoke-restmethod|\birm\s|start-bitstransfer",
        "download",
    ),
    sig("b64", r"frombase64string", "base64 decode"),
    sig("amsi", r"amsiutils|amsiinitfailed", "AMSI tampering"),
    sig(
        "defender",
        r"add-mppreference\s[^\n]*-exclusion(?:path|process|extension)"
        r"|set-mppreference\s[^\n]*-disable(?:realtimemonitoring|ioavprotection|behaviormonitoring)",
        "Defender change",
    ),
    sig("hidden", r"-w(?:indowstyle)?\s+h(?:idden)?\b", "hidden window"),
    sig("runkey", r"currentversion\\run(?:once)?\b", "Run key"),
    sig("setreg", r"set-itemproperty|new-itemproperty|\breg(?:\.exe)?\s+add\b", "registry write"),
    sig("schtask", r"register-scheduledtask|new-scheduledtaskaction|schtasks(?:\.exe)?\s+/create", "scheduled task"),
    sig("keyapi", r"getasynckeystate|setwindowshookex", "keyboard API"),
    sig(
        "netsend",
        r"invoke-webrequest|invoke-restmethod|uploadstring|uploaddata|uploadfile|net\.mail\.smtpclient",
        "network send",
    ),
    sig("tcpclient", r"net\.sockets\.tcpclient", "raw TCP client"),
    sig("getstream", r"\.getstream\(\)", "socket stream"),
    sig(
        "dl_exe",
        r"(?:downloadfile|-outfile|start-bitstransfer)[^\n]*\.(?:exe|scr|dll|msi|bat|cmd|vbs|hta)\b",
        "executable downloaded to disk",
    ),
    sig(
        "run_exe",
        r"(?:start-process|invoke-item|\bsaps\b|^\s*&)[^\n]*\.(?:exe|scr|bat|cmd|vbs|hta)\b",
        "executable started",
    ),
    sig("raw_ip", RAW_IP_URL, "raw-IP URL"),
    sig("user_tmp", r"\$env:(?:temp|tmp|appdata|localappdata|public)\b|gettemppath\(", "user-writable temp dir"),
)

RULES = (
    Rule(
        "GS-PS-001",
        Severity.HIGH,
        "obfuscation",
        "PowerShell -EncodedCommand payload",
        "Decode the payload offline and review",
        ("enc",),
        "line",
    ),
    Rule(
        "GS-PS-002",
        Severity.CRITICAL,
        "dropper",
        "Download cradle executed in memory",
        "Quarantine; fetch the URL in a sandbox only",
        ("iex", "download"),
        "line",
    ),
    Rule(
        "GS-PS-003",
        Severity.MEDIUM,
        "dropper",
        "Script both downloads content and invokes expressions",
        "Review what is downloaded and what is evaluated",
        ("iex", "download"),
    ),
    Rule(
        "GS-PS-004",
        Severity.HIGH,
        "obfuscation",
        "Base64-decoded content passed to Invoke-Expression",
        "Decode the blob offline",
        ("iex", "b64"),
        "line",
    ),
    Rule("GS-PS-005", Severity.CRITICAL, "defense-evasion", "AMSI bypass", "Quarantine", ("amsi",), "line"),
    Rule(
        "GS-PS-006",
        Severity.HIGH,
        "defense-evasion",
        "Defender exclusion or protection disabled",
        "Revert with Remove-MpPreference / Set-MpPreference",
        ("defender",),
        "line",
    ),
    Rule(
        "GS-PS-007",
        Severity.HIGH,
        "dropper",
        "Hidden-window PowerShell downloading content",
        "Quarantine; review the downloaded payload",
        ("hidden", "download"),
        "line",
    ),
    Rule(
        "GS-PS-008",
        Severity.MEDIUM,
        "persistence",
        "Autostart Run key written",
        "Confirm the autostart entry is expected",
        ("runkey", "setreg"),
    ),
    Rule(
        "GS-PS-009",
        Severity.MEDIUM,
        "persistence",
        "Scheduled task created alongside a download",
        "Confirm the task and its payload are expected",
        ("schtask", "download"),
    ),
    Rule(
        "GS-PS-013",
        Severity.MEDIUM,
        "dropper",
        "Downloads an executable to disk and runs it",
        "Verify the download source and the program's signature",
        ("dl_exe", "run_exe"),
    ),
    Rule(
        "GS-PS-014",
        Severity.HIGH,
        "dropper",
        "Downloads an executable from a raw IP address and runs it",
        "Quarantine; legitimate installers come from named, signed hosts",
        ("dl_exe", "run_exe", "raw_ip"),
    ),
    Rule(
        "GS-PS-015",
        Severity.HIGH,
        "dropper",
        "Downloads an executable into a user temp/appdata folder and runs it",
        "Quarantine; review the dropped program",
        ("dl_exe", "run_exe", "user_tmp"),
    ),
    Rule(
        "GS-PS-010",
        Severity.LOW,
        "keylogger",
        "Keyboard state/hook API used from PowerShell",
        "Review why the script reads keyboard state",
        ("keyapi",),
    ),
    Rule(
        "GS-PS-011",
        Severity.HIGH,
        "keylogger",
        "Keyboard capture API combined with network upload",
        "Quarantine; assume typed input was captured",
        ("keyapi", "netsend"),
    ),
    Rule(
        "GS-PS-012",
        Severity.CRITICAL,
        "reverse-shell",
        "TCP client stream fed to Invoke-Expression",
        "Quarantine; check outbound connections",
        ("tcpclient", "getstream", "iex"),
    ),
)


def decode_encoded_command(line: str) -> str | None:
    """Decode a PowerShell -EncodedCommand (base64 of UTF-16LE) found on `line`."""
    match = _ENCODED.search(line)
    if not match:
        return None
    blob = match.group(1)
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw.decode("utf-16-le", errors="replace")


def encoded_evidence(ctx: FileContext, rule: Rule, line: int) -> str | None:
    if "enc" not in rule.requires:
        return None
    text = ctx.line_text(line)
    decoded = decode_encoded_command(text)
    if decoded is None:
        return None
    return f"{clip(text.strip(), 70)}  => decoded: {clip(decoded, 120)}"


def analyze(ctx: FileContext) -> list[Finding]:
    return evaluate(ctx, ENGINE, SIGNALS, RULES, encoded_evidence)
