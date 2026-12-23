"""HTML (.html/.htm/.hta) analyzer: inline script obfuscation, hidden iframes, phishing forms, smuggling."""

from __future__ import annotations

import re

from guardscan.analyzers.patterns import EXFIL_DEST, RAW_IP_URL, Rule, evaluate, sig
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

EXTENSIONS = frozenset({".html", ".htm", ".xhtml", ".hta"})
ENGINE = "html"

SIGNALS = (
    sig(
        "decode_exec",
        r"eval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\("
        r"|document\.write\s*\(\s*unescape\s*\(",
        "decoded inline script",
    ),
    sig("blob_b64", r"new\s+Blob\s*\(\s*\[[^\]]*(?:atob|Uint8Array)", "Blob built from decoded bytes", 0),
    sig(
        "dl_exec",
        r"\.download\s*=\s*[\"'][^\"']+\.(?:exe|scr|iso|img|vhd|msi|js|hta|lnk|zip|dll|bat|ps1)[\"']",
        "forced download of executable/container",
    ),
)

RULES = (
    Rule(
        "GS-HTML-001",
        Severity.HIGH,
        "obfuscation",
        "Inline script executes decoded content",
        "Decode offline; check how the page was modified",
        ("decode_exec",),
        "line",
    ),
    Rule(
        "GS-HTML-002",
        Severity.HIGH,
        "dropper",
        "HTML smuggling: payload assembled in the browser and auto-downloaded",
        "Quarantine; do not open the downloaded file",
        ("blob_b64", "dl_exec"),
    ),
)

_IFRAME = re.compile(r"<iframe\b[^>]*>", re.IGNORECASE)
_HIDDEN = re.compile(
    r"""(?:width|height)\s*=\s*["']?0(?:px)?["'\s>]|display\s*:\s*none|visibility\s*:\s*hidden""", re.IGNORECASE
)
_EXTERNAL_SRC = re.compile(r"""\bsrc\s*=\s*["']?https?://""", re.IGNORECASE)
_FORM = re.compile(r"<form\b[^>]*\baction\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)
_PASSWORD = re.compile(r"""type\s*=\s*["']?password""", re.IGNORECASE)
_BAD_ACTION = re.compile(RAW_IP_URL + "|" + EXFIL_DEST + r"|\.php\?.*(?:pass|pwd)", re.IGNORECASE)


def analyze(ctx: FileContext) -> list[Finding]:
    findings = evaluate(ctx, ENGINE, SIGNALS, RULES)
    text = ctx.text
    for tag in _IFRAME.finditer(text):
        if _HIDDEN.search(tag.group(0)) and _EXTERNAL_SRC.search(tag.group(0)):
            findings.append(
                ctx.finding(
                    rule_id="GS-HTML-003",
                    severity=Severity.MEDIUM,
                    category="injection",
                    engine=ENGINE,
                    line=text.count("\n", 0, tag.start()) + 1,
                    evidence=tag.group(0),
                    reason="Invisible iframe loading an external page (drive-by / clickjacking pattern)",
                    action="Remove the iframe; check how it was injected",
                )
            )
    if _PASSWORD.search(text):
        for form in _FORM.finditer(text):
            if _BAD_ACTION.search(form.group(1)):
                findings.append(
                    ctx.finding(
                        rule_id="GS-HTML-004",
                        severity=Severity.HIGH,
                        category="phishing",
                        engine=ENGINE,
                        line=text.count("\n", 0, form.start()) + 1,
                        evidence=form.group(0),
                        reason="Password form posts to a bare IP or exfiltration endpoint (credential phishing)",
                        action="Quarantine; do not enter credentials",
                    )
                )
    return findings
