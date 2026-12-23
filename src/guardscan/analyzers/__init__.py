"""Analyzer registry: picks the script analyzers that apply to a file."""

from __future__ import annotations

from collections.abc import Callable

from guardscan.analyzers import (
    applescript,
    batch,
    html,
    javascript,
    powershell,
    python_ast,
    secrets,
    shell,
    vbscript,
)
from guardscan.context import FileContext
from guardscan.models import Finding

Analyzer = Callable[[FileContext], list[Finding]]

_BY_EXTENSION: dict[str, Analyzer] = {}
for _module in (python_ast, powershell, batch, vbscript, applescript, html):
    for _ext in _module.EXTENSIONS:
        _BY_EXTENSION[_ext] = _module.analyze

SOURCE_EXTENSIONS = frozenset(_BY_EXTENSION) | javascript.EXTENSIONS | shell.EXTENSIONS


def analyzers_for(ctx: FileContext) -> list[Analyzer]:
    if not ctx.is_text:
        return []
    chosen: list[Analyzer] = [secrets.analyze]
    if ctx.suffix in _BY_EXTENSION:
        chosen.append(_BY_EXTENSION[ctx.suffix])
    elif javascript.wants(ctx):
        chosen.append(javascript.analyze)
    elif shell.wants(ctx):
        chosen.append(shell.analyze)
    return chosen
