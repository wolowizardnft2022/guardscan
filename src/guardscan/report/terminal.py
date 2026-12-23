"""Rich terminal output: live progress, severity summary, findings table, ASCII fallback."""

from __future__ import annotations

import os
import sys
from collections import Counter
from collections.abc import Callable
from types import TracebackType
from typing import TextIO

from rich import box
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    ProgressColumn,
    Task,
    TaskID,
    TextColumn,
    TimeElapsedColumn,
)
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from guardscan.models import ScanReport, Severity

__all__ = [
    "Console",
    "LiveProgress",
    "Syntax",
    "Text",
    "escape",
    "make_console",
    "needs_ascii",
    "print_rows",
    "render",
    "to_ascii",
]

STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def needs_ascii(stream: TextIO) -> bool:
    if os.environ.get("TERM") == "dumb":
        return True
    try:
        "│━█…".encode(stream.encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        return True
    return False


def make_console(*, ascii_mode: bool, stderr: bool = False, quiet: bool = False) -> Console:
    stream = sys.stderr if stderr else sys.stdout
    return Console(
        file=stream,
        safe_box=True,
        emoji=False,
        highlight=False,
        quiet=quiet,
        no_color=bool(os.environ.get("NO_COLOR")),
        legacy_windows=None if not ascii_mode else False,
        force_terminal=None,
    )


class _RateColumn(ProgressColumn):
    def render(self, task: Task) -> Text:
        return Text(f"{task.speed or 0:,.0f} files/s", style="dim")


class LiveProgress:
    """Progress bar on stderr so stdout stays clean for reports."""

    def __init__(self, console: Console, *, ascii_mode: bool) -> None:
        columns: list[ProgressColumn | str] = [TextColumn("[bold]Scanning")]
        if not ascii_mode:
            columns.append(BarColumn())
        columns += [MofNCompleteColumn(), _RateColumn(), TimeElapsedColumn(), TextColumn("{task.fields[current]}")]
        self._progress = Progress(*columns, console=console, transient=True, refresh_per_second=10)
        self._task: TaskID | None = None

    def __enter__(self) -> LiveProgress:
        self._progress.start()
        self._task = self._progress.add_task("scan", total=None, current="walking...")
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self._progress.stop()

    def set_total(self, total: int) -> None:
        if self._task is not None:
            self._progress.update(self._task, total=total, current="")

    def advance(self, path: str) -> None:
        if self._task is not None:
            shown = path if len(path) <= 50 else "..." + path[-47:]
            self._progress.update(self._task, advance=1, current=shown)


def render(report: ScanReport, console: Console, *, min_severity: Severity, ascii_mode: bool) -> None:
    table_box = box.ASCII if ascii_mode else box.SIMPLE_HEAVY
    sep = " | " if ascii_mode else " │ "
    counts = report.file_counts()

    for problem in report.degraded:
        console.print(Panel(Text(f"DEGRADED SCAN: {problem}", style="bold white on red"), box=table_box))
    for warning in report.warnings:
        console.print(Text(f"warning: {warning}", style="yellow"))

    summary = Text()
    for i, sev in enumerate((Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)):
        if i:
            summary.append(sep)
        summary.append(f"{sev.value.upper()} {counts[sev.value]}", style=STYLE[sev] if counts[sev.value] else "dim")
    summary.append(sep)
    summary.append(f"CLEAN {counts['clean']}", style="green")
    stats = Text(
        f"{report.files_scanned} files scanned ({report.files_cached} cached), {len(report.skipped)} skipped, "
        f"{report.duration_ms / 1000:.2f}s - {report.root}",
        style="dim",
    )
    console.print(Panel(Group(summary, stats), title="guardscan", title_align="left", box=table_box))

    findings = report.findings(min_severity)
    safe = _ascii if ascii_mode else str
    if findings:
        table = Table(box=table_box, show_lines=False, expand=True, header_style="bold")
        table.add_column("Severity", no_wrap=True)
        table.add_column("Location", overflow="fold", ratio=2)
        table.add_column("Rule", no_wrap=True)
        table.add_column("Evidence / reason", overflow="fold", ratio=4)
        table.add_column("Action", overflow="fold", ratio=2)
        for f in findings:
            detail = Text(safe(f.evidence or "(no snippet)"))
            detail.append(f"\n{safe(f.reason)}", style="dim")
            table.add_row(
                Text(f.severity.value.upper(), style=STYLE[f.severity]), safe(f.location), f.rule_id, detail, f.action
            )
        console.print(table)
    elif report.files_scanned:
        console.print(Text(f"No findings at {min_severity.value} or above.", style="green"))

    if report.ai_triage:
        _render_ai(report, console, table_box, safe)
    if report.skipped:
        reasons = Counter(s.reason.split(":")[0].split(" (")[0] for s in report.skipped)
        console.print(Text("Skipped: " + ", ".join(f"{n} x {r}" for r, n in reasons.most_common()), style="dim"))
    oversized = [r.path for r in report.results if r.note]
    if oversized:
        console.print(Text(f"{len(oversized)} file(s) over the size limit got name/magic checks only.", style="dim"))


def _ascii(text: str) -> str:
    return text.encode("ascii", "replace").decode("ascii")


def print_rows(
    console: Console, title: str, columns: list[str], rows: list[list[str]], *, ascii_mode: bool, empty: str = ""
) -> None:
    """Generic table for vault/history/rules listings (cell text is never parsed as markup)."""
    if not rows:
        console.print(Text(empty or "Nothing to show.", style="dim"))
        return
    safe = _ascii if ascii_mode else str
    table = Table(title=title, box=box.ASCII if ascii_mode else box.SIMPLE_HEAVY, header_style="bold", expand=True)
    for name in columns:
        table.add_column(name, overflow="fold")
    for row in rows:
        table.add_row(*(Text(safe(cell)) for cell in row))
    console.print(table)


_AI_STYLE = {"malicious": "bold red", "suspicious": "yellow", "benign": "green"}


def _render_ai(report: ScanReport, console: Console, table_box: box.Box, safe: Callable[[str], str]) -> None:
    first = report.ai_triage[0]
    table = Table(
        title=f"AI triage (advisory - {first.provider}:{first.model}; Layer 1 severities above are unchanged)",
        box=table_box,
        expand=True,
        header_style="bold",
    )
    for name, ratio in (
        ("File", 2),
        ("AI verdict", 1),
        ("Conf.", 1),
        ("FP risk", 1),
        ("Suggests", 1),
        ("Behaviour (model's words)", 5),
    ):
        table.add_column(name, overflow="fold", ratio=ratio)
    for t in report.ai_triage:
        if t.verdict is None:
            table.add_row(safe(t.path), Text("error", style="dim"), "", "", "", Text(safe(t.error or ""), style="dim"))
            continue
        v = t.verdict
        table.add_row(
            safe(t.path),
            Text(v.verdict, style=_AI_STYLE[v.verdict]),
            f"{v.confidence:.2f}",
            v.false_positive_likelihood,
            v.recommended_action,
            Text(safe(v.behavior_summary)),
        )
    console.print(table)


to_ascii = _ascii
