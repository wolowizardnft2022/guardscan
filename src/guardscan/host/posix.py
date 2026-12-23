"""Linux/BSD: SUID/SGID bits and payloads hidden in extended attributes (os.listxattr)."""

from __future__ import annotations

import os
import stat
from collections.abc import Callable

from guardscan.context import FileContext
from guardscan.host.common import hidden_payload
from guardscan.models import Finding, Severity

# Where distributions install their setuid tools (mount, sudo, passwd...). /bin is often a symlink to /usr/bin,
# so the real path is compared.
SYSTEM_DIRS = (
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/libexec/",
    "/lib/",
    "/lib64/",
    "/snap/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
)


def suid_findings(ctx: FileContext, mode: int) -> list[Finding]:
    bits = [label for flag, label in ((stat.S_ISUID, "SUID"), (stat.S_ISGID, "SGID")) if mode & flag]
    if not bits or os.path.realpath(ctx.path).startswith(SYSTEM_DIRS):
        return []
    return [
        ctx.finding(
            rule_id="GS-HOST-010",
            severity=Severity.HIGH if "SUID" in bits else Severity.MEDIUM,
            category="privilege",
            engine="host",
            evidence=f"mode={stat.filemode(mode)}",
            reason=f"{'/'.join(bits)} bit set on a file outside system directories (privilege escalation)",
            action="Remove the bit (chmod u-s,g-s) unless this is an intended setuid tool",
        )
    ]


def xattr_findings(ctx: FileContext, names: list[str], read: Callable[[str], bytes]) -> list[Finding]:
    findings: list[Finding] = []
    for name in names:
        if name.startswith(("com.apple.", "security.", "system.", "trusted.", "user.xdg.")):
            continue
        try:
            value = read(name)
        except OSError:
            continue
        finding = hidden_payload(ctx, "GS-HOST-011", f"extended attribute {name}", value[:4096], len(value))
        if finding:
            findings.append(finding)
    return findings


def inspect(ctx: FileContext, mode: int) -> list[Finding]:
    findings = suid_findings(ctx, mode)
    path = str(ctx.path)
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except (OSError, AttributeError):
        return findings
    findings += xattr_findings(ctx, names, lambda n: os.getxattr(path, n, follow_symlinks=False))
    return findings
