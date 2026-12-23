"""Host-OS specific checks, selected once per process."""

from __future__ import annotations

import sys
from collections.abc import Callable

from guardscan.context import FileContext
from guardscan.models import Finding

HostCheck = Callable[[FileContext, int], list[Finding]]


def get_host_check() -> HostCheck:
    if sys.platform == "win32":
        from guardscan.host import windows

        return windows.inspect
    if sys.platform == "darwin":
        from guardscan.host import darwin

        return darwin.inspect
    from guardscan.host import posix

    return posix.inspect
