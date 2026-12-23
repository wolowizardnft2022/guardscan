"""POSIX shell (.sh/.bash/.zsh/.ksh or shebang) analyzer."""

from __future__ import annotations

import re

from guardscan.analyzers.patterns import RAW_IP_URL, Rule, evaluate, sig
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

EXTENSIONS = frozenset({".sh", ".bash", ".zsh", ".ksh", ".command"})
SHEBANG = re.compile(rb"^#!\s*\S*\b(?:ba|z|k|da)?sh\b")
ENGINE = "shell"
TMP = r"/(?:tmp|dev/shm|var/tmp)/"

SIGNALS = (
    sig(
        "pipe_sh",
        r"\b(?:curl|wget|fetch)\b[^|;\n]{0,300}\|\s*(?:sudo\s+)?(?:/usr)?(?:/bin/)?(?:ba|z|da|k)?sh\b",
        "download piped to shell",
    ),
    sig("rawip", RAW_IP_URL, "bare-IP URL"),
    sig("plain_http", r"\b(?:curl|wget)\b[^\n]*\bhttp://", "unencrypted download"),
    sig("devtcp", r"/dev/(?:tcp|udp)/\S+/\d+", "/dev/tcp socket"),
    sig("interactive", r"\b(?:ba|z)?sh\s+-i\b|[0-9]?>&\s?[0-9]", "interactive/redirected shell"),
    sig(
        "nc_exec",
        r"\b(?:nc|ncat|netcat)\b[^\n]*\s-[ec]\s+\S*sh\b|\bncat\b[^\n]*--(?:sh-)?exec\b"
        r"|mkfifo[^\n]*\|\s*(?:nc|ncat)\b|\bsocat\b[^\n]*exec:[^\n]*sh",
        "netcat/socat shell",
    ),
    sig("b64sh", r"base64\s+(?:-d|--decode|-D)\b[^\n|]*\|\s*(?:ba|z)?sh\b", "base64 decoded into shell"),
    sig("tmp_chmod", r"chmod\s+(?:\+x|[0-7]*[1357][0-7]*)\s+[\"']?" + TMP, "temp file made executable"),
    sig("tmp_download", r"\b(?:curl|wget)\b[^\n]*(?:-o|-O|>)\s*[\"']?" + TMP, "download to temp dir"),
    sig(
        "profile",
        r">>\s*[\"']?(?:~|\$HOME|\$\{HOME\})/\.(?:bashrc|zshrc|bash_profile|profile|zprofile|zshenv)\b"
        r"|>>\s*/etc/(?:profile|bash\.bashrc|zshenv)\b",
        "shell startup file append",
    ),
    sig(
        "profile_tmp",
        TMP + r"[^\n]*>>\s*[\"']?(?:~|\$HOME|\$\{HOME\})/\.(?:bashrc|zshrc|bash_profile|profile|zprofile)\b",
        "temp-dir program added to startup file",
    ),
    sig("cron", r"\|\s*crontab\s+-(?:\s|$)|>\s*/etc/cron\.|/var/spool/cron", "crontab rewrite"),
    sig("systemd_tmp", r"ExecStart\s*=\s*-?" + TMP, "systemd unit from temp dir"),
    sig("preload_file", r"/etc/ld\.so\.preload", "ld.so.preload"),
    sig("preload_env", r"\bexport\s+LD_PRELOAD=", "LD_PRELOAD export"),
    sig(
        "quarantine",
        r"xattr\s+(?:-[a-z]+\s+)*-[a-z]*d[a-z]*\s+(?:-[a-z]+\s+)*com\.apple\.quarantine",
        "quarantine attribute removed",
    ),
    sig(
        "history",
        r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|HISTFILE=/dev/null|export\s+HISTSIZE=0\b",
        "shell history disabled",
    ),
    sig("xinput", r"\bxinput\s+(?:--)?test(?:-xi2)?\b|\bcat\s+/dev/input/event\d*", "raw keyboard capture"),
)

RULES = (
    Rule(
        "GS-SH-001",
        Severity.LOW,
        "dropper",
        "Remote script piped straight into a shell",
        "Pin a checksum or download, verify, then run",
        ("pipe_sh",),
        "line",
    ),
    Rule(
        "GS-SH-002",
        Severity.HIGH,
        "dropper",
        "Remote script from a bare IP piped into a shell",
        "Do not run; fetch in a sandbox and review",
        ("pipe_sh", "rawip"),
        "line",
    ),
    Rule(
        "GS-SH-003",
        Severity.HIGH,
        "dropper",
        "Unencrypted (http://) script piped into a shell",
        "Do not run; switch to HTTPS and verify a checksum",
        ("pipe_sh", "plain_http"),
        "line",
    ),
    Rule(
        "GS-SH-004",
        Severity.CRITICAL,
        "reverse-shell",
        "Shell attached to a /dev/tcp socket",
        "Quarantine; check outbound connections",
        ("devtcp", "interactive"),
        "line",
    ),
    Rule(
        "GS-SH-005",
        Severity.CRITICAL,
        "reverse-shell",
        "netcat/socat wired to a shell",
        "Quarantine",
        ("nc_exec",),
        "line",
    ),
    Rule(
        "GS-SH-006",
        Severity.HIGH,
        "obfuscation",
        "Base64-decoded payload executed by a shell",
        "Decode offline and review",
        ("b64sh",),
        "line",
    ),
    Rule(
        "GS-SH-007",
        Severity.MEDIUM,
        "dropper",
        "File in a temp directory made executable",
        "Review what is executed from the temp directory",
        ("tmp_chmod",),
        "line",
    ),
    Rule(
        "GS-SH-008",
        Severity.HIGH,
        "dropper",
        "Payload downloaded to a temp dir and made executable",
        "Quarantine the script and the dropped file",
        ("tmp_download", "tmp_chmod"),
    ),
    Rule(
        "GS-SH-009",
        Severity.LOW,
        "persistence",
        "Appends to a shell startup file",
        "Confirm the appended line is expected",
        ("profile",),
        "line",
    ),
    Rule(
        "GS-SH-010",
        Severity.HIGH,
        "persistence",
        "Shell startup file modified by a script that downloads code",
        "Inspect the startup file for injected commands",
        ("profile", "pipe_sh"),
    ),
    Rule(
        "GS-SH-011",
        Severity.HIGH,
        "persistence",
        "Shell startup file modified by a reverse-shell script",
        "Inspect the startup file for injected commands",
        ("profile", "devtcp"),
    ),
    Rule(
        "GS-SH-020",
        Severity.HIGH,
        "persistence",
        "Shell startup file made to launch a program from a temp dir",
        "Remove the injected line and quarantine the referenced program",
        ("profile_tmp",),
        "line",
    ),
    Rule(
        "GS-SH-012",
        Severity.MEDIUM,
        "persistence",
        "Crontab rewritten from a script",
        "Review crontab -l for unexpected jobs",
        ("cron",),
        "line",
    ),
    Rule(
        "GS-SH-013",
        Severity.HIGH,
        "persistence",
        "systemd unit executes from a temp directory",
        "Disable the unit and quarantine the binary",
        ("systemd_tmp",),
        "line",
    ),
    Rule(
        "GS-SH-014",
        Severity.HIGH,
        "persistence",
        "System-wide library preload configured",
        "Inspect /etc/ld.so.preload",
        ("preload_file",),
        "line",
    ),
    Rule(
        "GS-SH-015",
        Severity.LOW,
        "persistence",
        "LD_PRELOAD exported",
        "Confirm the preloaded library",
        ("preload_env",),
        "line",
    ),
    Rule(
        "GS-SH-016",
        Severity.MEDIUM,
        "defense-evasion",
        "Gatekeeper quarantine attribute removed",
        "Verify the code signature before running",
        ("quarantine",),
        "line",
    ),
    Rule(
        "GS-SH-017",
        Severity.HIGH,
        "defense-evasion",
        "Quarantine attribute removed from downloaded code",
        "Verify the code signature before running",
        ("quarantine", "tmp_download"),
    ),
    Rule(
        "GS-SH-018",
        Severity.MEDIUM,
        "defense-evasion",
        "Shell history disabled or wiped (anti-forensics)",
        "Review why the script hides its activity",
        ("history",),
        "line",
    ),
    Rule(
        "GS-SH-019",
        Severity.MEDIUM,
        "keylogger",
        "Raw keyboard event capture",
        "Review; assume keystroke logging",
        ("xinput",),
        "line",
    ),
)


def wants(ctx: FileContext) -> bool:
    return ctx.suffix in EXTENSIONS or (ctx.suffix == "" and bool(SHEBANG.match(ctx.data[:128])))


def analyze(ctx: FileContext) -> list[Finding]:
    return evaluate(ctx, ENGINE, SIGNALS, RULES)
