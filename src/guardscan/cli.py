"""guardscan command-line interface.

Bare `guardscan` (or `guardscan PATH`) scans; subcommands are dispatched normally. A positional PATH
on the root would swallow subcommand names, so `GuardscanApp` routes any argv whose first token is not
a registered subcommand to `scan` before typer parses it.
"""

from __future__ import annotations

import errno
import hashlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer

from guardscan import __version__, engine, hashintel, quarantine, rules_admin
from guardscan.ai import providers, triage
from guardscan.config import ScanConfig, resolve_data_dir
from guardscan.db import Database
from guardscan.models import FileResult, ScanReport, Severity
from guardscan.report import html_report, json_report, terminal

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR, EXIT_DEGRADED = 0, 1, 2, 3
_ROOT_FLAGS = frozenset({"--help", "-h", "--version"})


class GuardscanApp(typer.Typer):
    def command_names(self) -> set[str]:
        names = {info.name or info.callback.__name__ for info in self.registered_commands if info.callback}
        return names | {info.name for info in self.registered_groups if info.name}

    def route(self, argv: list[str]) -> list[str]:
        if not argv or (argv[0] not in self.command_names() and argv[0] not in _ROOT_FLAGS):
            return ["scan", *argv]
        return argv

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if not args and "args" not in kwargs:
            kwargs["args"] = self.route(sys.argv[1:])
            kwargs.setdefault("prog_name", "guardscan")
        return super().__call__(*args, **kwargs)


DataDir = Annotated[Path | None, typer.Option("--data-dir", help="Override GUARDSCAN_HOME.")]
Ascii = Annotated[bool, typer.Option("--ascii", help="Plain ASCII output for legacy terminals.")]

app = GuardscanApp(
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
    help="Fast, static, read-only malware and risky-code scanner. Bare `guardscan` scans the current folder.",
)


def _version(value: bool) -> None:
    if value:
        typer.echo(f"guardscan {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version and exit.")
    ] = False,
) -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    if ctx.invoked_subcommand is None:  # reached when invoked without argv routing (e.g. embedded use)
        run_scan(ScanOptions())


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc


def open_db(data_dir: Path) -> Database:
    return Database(data_dir / "guardscan.db")


def _consoles(ascii_flag: bool, quiet: bool = False) -> tuple[terminal.Console, terminal.Console, bool]:
    ascii_mode = ascii_flag or terminal.needs_ascii(sys.stdout)
    out = terminal.make_console(ascii_mode=ascii_mode)
    err = terminal.make_console(ascii_mode=ascii_mode, stderr=True, quiet=quiet)
    return out, err, ascii_mode


def _fail(err: terminal.Console, message: str) -> typer.Exit:
    err.print(f"[bold red]error:[/] {terminal.escape(message)}")
    return typer.Exit(EXIT_ERROR)


# ---------------------------------------------------------------------------------------------- scan
@app.command()
def scan(
    path: Annotated[Path, typer.Argument(exists=True, help="File or directory to scan.")] = Path(),
    max_file_mb: Annotated[float, typer.Option(min=0.001, help="Skip content checks above this size.")] = 50.0,
    workers: Annotated[int | None, typer.Option(min=1, max=128, help="Worker threads.")] = None,
    exclude: Annotated[list[str] | None, typer.Option("--exclude", "-x", help="Glob to skip (repeatable).")] = None,
    follow_symlinks: Annotated[bool, typer.Option(help="Follow symlinks (loop-safe).")] = False,
    fail_on: Annotated[str, typer.Option(help="Exit 1 if any finding is at/above this severity.")] = "high",
    min_severity: Annotated[str, typer.Option(help="Hide findings below this severity.")] = "low",
    json_out: Annotated[bool, typer.Option("--json", help="Print the JSON report to stdout.")] = False,
    out_file: Annotated[Path | None, typer.Option("--out", help="Write a report file (.html or .json).")] = None,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Rescan files even if unchanged.")] = False,
    online_hash: Annotated[
        bool, typer.Option("--online-hash", help="Look up SHA-256 (never the file) on MalwareBazaar/VirusTotal.")
    ] = False,
    interactive_quarantine: Annotated[
        bool, typer.Option("--quarantine", help="Offer to quarantine files at/above --fail-on.")
    ] = False,
    ai: Annotated[bool, typer.Option("--ai", help="AI triage of MEDIUM+ files (advisory; local Ollama).")] = False,
    model: Annotated[str | None, typer.Option(help="AI model (default: auto-detect a local Ollama model).")] = None,
    provider: Annotated[
        str, typer.Option(help="ollama (local, default) | openai | anthropic (remote: sends redacted excerpts).")
    ] = "ollama",
    ollama_url: Annotated[str | None, typer.Option(help="Ollama base URL (default OLLAMA_HOST or :11434).")] = None,
    ascii_mode: Ascii = False,
    data_dir: DataDir = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="No progress bar.")] = False,
) -> None:
    """Scan PATH (default: current directory)."""
    if out_file is not None and out_file.suffix.lower() not in (".html", ".htm", ".json"):
        raise typer.BadParameter("--out must end in .html or .json", param_hint="--out")
    run_scan(
        ScanOptions(
            path=path,
            max_file_mb=max_file_mb,
            workers=workers,
            excludes=tuple(exclude or ()),
            follow_symlinks=follow_symlinks,
            fail_on=_severity(fail_on),
            min_severity=_severity(min_severity),
            json_out=json_out,
            out_file=out_file,
            use_cache=not no_cache,
            online_hash=online_hash,
            interactive_quarantine=interactive_quarantine,
            ai=ai,
            model=model,
            provider=provider,
            ollama_url=ollama_url,
            ascii_mode=ascii_mode,
            data_dir=data_dir,
            quiet=quiet,
        )
    )


@dataclass(frozen=True)
class ScanOptions:
    path: Path = Path()
    max_file_mb: float = 50.0
    workers: int | None = None
    excludes: tuple[str, ...] = ()
    follow_symlinks: bool = False
    fail_on: Severity = Severity.HIGH
    min_severity: Severity = Severity.LOW
    json_out: bool = False
    out_file: Path | None = None
    use_cache: bool = True
    online_hash: bool = False
    interactive_quarantine: bool = False
    ai: bool = False
    model: str | None = None
    provider: str = "ollama"
    ollama_url: str | None = None
    ascii_mode: bool = False
    data_dir: Path | None = None
    quiet: bool = False


def run_scan(opts: ScanOptions) -> None:
    out, err, ascii_mode = _consoles(opts.ascii_mode, opts.quiet)
    data_dir = resolve_data_dir(opts.data_dir)
    cfg = ScanConfig(
        root=opts.path,
        data_dir=data_dir,
        max_file_mb=opts.max_file_mb,
        excludes=opts.excludes,
        follow_symlinks=opts.follow_symlinks,
        use_cache=opts.use_cache,
        **({"workers": opts.workers} if opts.workers else {}),
    )
    db = open_db(data_dir)
    try:
        online = hashintel.OnlineLookup.from_env(db) if opts.online_hash else None

        def enrich(results: list[FileResult]) -> list[FileResult]:
            results = hashintel.apply_known_bad(db, results)
            return online.apply(results) if online is not None else results

        with terminal.LiveProgress(err, ascii_mode=ascii_mode) as progress:
            report = engine.run(cfg, db=db, on_total=progress.set_total, on_file=progress.advance, enrich=enrich)
        if online is not None:
            report = report.model_copy(update={"warnings": report.warnings + online.notices})
        if opts.ai:
            report = _run_ai(report, opts, err)
        db.record_scan(report)
        if opts.out_file is not None:
            text = (
                json_report.render(report)
                if opts.out_file.suffix.lower() == ".json"
                else html_report.render(report, opts.min_severity)
            )
            opts.out_file.write_text(text, encoding="utf-8")
            err.print(f"report written to {terminal.escape(str(opts.out_file))}")
        try:
            if opts.json_out:
                sys.stdout.write(json_report.render(report, opts.min_severity) + "\n")
                sys.stdout.flush()
            else:
                terminal.render(report, out, min_severity=opts.min_severity, ascii_mode=ascii_mode)
        except OSError as exc:
            if not _is_closed_pipe(exc):
                raise
            _silence_stdout()  # reader went away (e.g. `guardscan | head`): finish quietly, keep the exit code
        if opts.interactive_quarantine:
            _offer_quarantine(db, data_dir, report, opts.fail_on, err)
    finally:
        db.close()
    raise typer.Exit(exit_code(report, opts.fail_on))


def _run_ai(report: ScanReport, opts: ScanOptions, err: terminal.Console) -> ScanReport:
    """Layer 2 never blocks Layer 1: any provider problem becomes a warning and the scan result stands."""
    targets = triage.candidates(report)
    if not targets:
        return report
    with httpx.Client(headers={"User-Agent": "guardscan"}) as client:
        try:
            choice = providers.make_provider(opts.provider, opts.model, client, opts.ollama_url)
        except providers.ProviderError as exc:
            return report.model_copy(update={"warnings": [*report.warnings, f"AI triage skipped: {exc}"]})
        for notice in choice.notices:
            err.print(f"[yellow]warning:[/] {terminal.escape(notice)}")
        with err.status(f"AI triage of {len(targets)} file(s) with {choice.provider.name}:{choice.provider.model}..."):
            results = triage.triage_report(choice.provider, report)
    return report.model_copy(update={"ai_triage": results, "warnings": [*report.warnings, *choice.notices]})


def _is_closed_pipe(exc: OSError) -> bool:
    # POSIX raises BrokenPipeError (EPIPE); Windows reports a closed pipe as EINVAL on write.
    return isinstance(exc, BrokenPipeError) or (sys.platform == "win32" and exc.errno == errno.EINVAL)


def _silence_stdout() -> None:
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, sys.stdout.fileno())
    os.close(devnull)


def exit_code(report: ScanReport, threshold: Severity) -> int:
    if report.findings(threshold):
        return EXIT_FINDINGS
    return EXIT_DEGRADED if report.degraded else EXIT_CLEAN


def _offer_quarantine(
    db: Database, data_dir: Path, report: ScanReport, threshold: Severity, err: terminal.Console
) -> None:
    candidates = [r for r in report.results if r.max_severity and r.max_severity.rank >= threshold.rank]
    if not candidates:
        return
    if not _interactive():
        err.print("--quarantine needs an interactive terminal; skipped.")
        return
    root = Path(report.root)
    base = root if root.is_dir() else root.parent
    for result in candidates:
        top = result.findings[0]
        prompt = f"Quarantine {result.path} ({top.severity.value.upper()} {top.rule_id})?"
        if _confirm(prompt):
            try:
                entry = quarantine.quarantine_file(db, data_dir, base / result.path, f"{top.rule_id}: {top.reason}")
            except quarantine.QuarantineError as exc:
                err.print(f"[red]{terminal.escape(str(exc))}[/]")
                continue
            err.print(f"quarantined as #{entry.id}")


# ---------------------------------------------------------------------------------------------- vault
@app.command("quarantine")
def quarantine_cmd(
    path: Annotated[Path, typer.Argument(help="File to move into the vault.")],
    reason: Annotated[str, typer.Option(help="Why it is being quarantined.")] = "manual",
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
    data_dir: DataDir = None,
) -> None:
    """Move a file into the quarantine vault (obfuscated, read-only, restorable)."""
    _, err, _ = _consoles(False)
    if not yes and not _confirm(f"Quarantine {path}? (use --yes in scripts)"):
        raise typer.Exit(EXIT_CLEAN)
    home = resolve_data_dir(data_dir)
    db = open_db(home)
    try:
        entry = quarantine.quarantine_file(db, home, path, reason)
    except quarantine.QuarantineError as exc:
        raise _fail(err, str(exc)) from exc
    finally:
        db.close()
    typer.echo(f"quarantined #{entry.id}: {entry.original} -> {entry.vault_file.name}")


@app.command("restore")
def restore_cmd(
    entry_id: Annotated[int, typer.Argument(metavar="ID", help="Vault entry id (see `guardscan vault list`).")],
    to: Annotated[Path | None, typer.Option(help="Restore to this path instead of the original.")] = None,
    data_dir: DataDir = None,
) -> None:
    """Restore a quarantined file with its original permissions and modification time."""
    _, err, _ = _consoles(False)
    home = resolve_data_dir(data_dir)
    db = open_db(home)
    try:
        target = quarantine.restore_file(db, home, entry_id, to)
    except quarantine.QuarantineError as exc:
        raise _fail(err, str(exc)) from exc
    finally:
        db.close()
    typer.echo(f"restored #{entry_id} to {target}")


vault_app = typer.Typer(help="Inspect the quarantine vault.", no_args_is_help=True)
app.add_typer(vault_app, name="vault")


@vault_app.command("list")
def vault_list(
    show_all: Annotated[bool, typer.Option("--all", help="Include restored entries.")] = False,
    ascii_mode: Ascii = False,
    data_dir: DataDir = None,
) -> None:
    """List quarantined files."""
    out, _, ascii_mode = _consoles(ascii_mode)
    db = open_db(resolve_data_dir(data_dir))
    try:
        rows = quarantine.list_entries(db, show_all)
    finally:
        db.close()
    terminal.print_rows(
        out,
        "Quarantine vault",
        ["ID", "Quarantined", "Original path", "Mode", "Size", "SHA-256", "Reason", "Restored"],
        [
            [
                str(r.id),
                r.quarantined_at,
                r.original_path,
                oct(r.original_mode & 0o7777),
                str(r.size),
                r.sha256[:16],
                r.reason,
                r.restored_at or "",
            ]
            for r in rows
        ],
        ascii_mode=ascii_mode,
        empty="The vault is empty.",
    )


# ---------------------------------------------------------------------------------------------- history
@app.command()
def history(
    limit: Annotated[int, typer.Option(min=1, help="How many scans to list.")] = 20,
    show: Annotated[int | None, typer.Option(help="Show the findings of one scan id.")] = None,
    ascii_mode: Ascii = False,
    data_dir: DataDir = None,
) -> None:
    """Past scan summaries (and findings of one scan with --show)."""
    out, err, ascii_mode = _consoles(ascii_mode)
    db = open_db(resolve_data_dir(data_dir))
    try:
        if show is None:
            rows = db.scans(limit)
            terminal.print_rows(
                out,
                "Scan history",
                ["ID", "Started", "Root", "Files", "Cached", "CRIT", "HIGH", "MED", "LOW", "CLEAN", "Time", "Degraded"],
                [
                    [
                        str(r["id"]),
                        r["started_at"],
                        r["root"],
                        str(r["files_scanned"]),
                        str(r["files_cached"]),
                        str(r["critical"]),
                        str(r["high"]),
                        str(r["medium"]),
                        str(r["low"]),
                        str(r["clean"]),
                        f"{r['duration_ms'] / 1000:.2f}s",
                        r["degraded"] or "",
                    ]
                    for r in rows
                ],
                ascii_mode=ascii_mode,
                empty="No scans recorded yet.",
            )
            return
        if db.scan(show) is None:
            raise _fail(err, f"no scan with id {show}")
        rows = db.scan_findings(show)
        terminal.print_rows(
            out,
            f"Findings of scan #{show}",
            ["Severity", "Location", "Rule", "Evidence", "Reason"],
            [
                [
                    r["severity"].upper(),
                    f"{r['path']}:{r['line']}"
                    if r["line"] is not None
                    else (f"{r['path']}@0x{r['offset']:x}" if r["offset"] is not None else r["path"]),
                    r["rule_id"],
                    r["evidence"],
                    r["reason"],
                ]
                for r in rows
            ],
            ascii_mode=ascii_mode,
            empty="That scan had no findings.",
        )
    finally:
        db.close()


# ---------------------------------------------------------------------------------------------- rules
rules_app = typer.Typer(help="List, test and manage detection rules.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")


@rules_app.command("list")
def rules_list(ascii_mode: Ascii = False, data_dir: DataDir = None) -> None:
    """All YARA and analyzer rules with severity and origin."""
    out, _, ascii_mode = _consoles(ascii_mode)
    infos = rules_admin.list_rules(resolve_data_dir(data_dir))
    terminal.print_rows(
        out,
        f"{len(infos)} rules",
        ["Rule", "Severity", "Category", "Engine", "Origin", "Description"],
        [[i.rule_id, i.severity.upper(), i.category, i.engine, i.origin, i.description] for i in infos],
        ascii_mode=ascii_mode,
    )


@rules_app.command("test")
def rules_test(
    staging: Annotated[bool, typer.Option(help="Also check rules in rules/staging/.")] = False,
    ascii_mode: Ascii = False,
    data_dir: DataDir = None,
) -> None:
    """Compile every rule file and validate required metadata and unique ids."""
    out, _, ascii_mode = _consoles(ascii_mode)
    checks = rules_admin.check_rules(resolve_data_dir(data_dir), include_staging=staging)
    terminal.print_rows(
        out,
        "Rule check",
        ["File", "Origin", "Result", "Problems"],
        [[c.file, c.origin, "OK" if c.ok else "FAIL", "; ".join(c.problems)] for c in checks],
        ascii_mode=ascii_mode,
    )
    failed = [c for c in checks if not c.ok]
    typer.echo(f"{len(checks) - len(failed)}/{len(checks)} rule files OK")
    raise typer.Exit(EXIT_FINDINGS if failed else EXIT_CLEAN)


@rules_app.command("verify")
def rules_verify(data_dir: DataDir = None) -> None:
    """Check bundled rules and the installed community pack against their SHA-256 manifests (exit 3 on mismatch)."""
    from guardscan import integrity
    from guardscan.yara_engine import BUNDLED_DIR, COMMUNITY_FILE

    home = resolve_data_dir(data_dir)
    problems = integrity.check_bundled(BUNDLED_DIR)
    pack_problems, notes = integrity.check_community(
        home / "rules" / "community" / COMMUNITY_FILE, home / "rules" / "community" / "manifest.json"
    )
    problems += pack_problems
    bundled = len(list(BUNDLED_DIR.rglob("*.yar")))
    for line in problems:
        typer.echo(f"TAMPERED  {line}")
    for line in notes:
        typer.echo(f"NOTE      {line}")
    if not problems:
        typer.echo(f"OK  {bundled} bundled rule files match {integrity.MANIFEST_NAME}")
        if (home / "rules" / "community" / COMMUNITY_FILE).is_file() and not notes:
            typer.echo("OK  community pack matches the digest recorded at install")
    raise typer.Exit(EXIT_DEGRADED if problems else EXIT_CLEAN)


def _toggle(name: str, enabled: bool, data_dir: Path | None) -> None:
    _, err, _ = _consoles(False)
    home = resolve_data_dir(data_dir)
    db = open_db(home)
    try:
        target = rules_admin.set_enabled(db, home, name, enabled)
    except (FileNotFoundError, FileExistsError) as exc:
        raise _fail(err, str(exc)) from exc
    finally:
        db.close()
    typer.echo(f"{'enabled' if enabled else 'disabled'}: {target}")


@rules_app.command("disable")
def rules_disable(
    name: Annotated[str, typer.Argument(help="Custom rule file name.")], data_dir: DataDir = None
) -> None:
    """Move a custom rule file to rules/disabled/."""
    _toggle(name, False, data_dir)


@rules_app.command("enable")
def rules_enable(
    name: Annotated[str, typer.Argument(help="Disabled rule file name.")], data_dir: DataDir = None
) -> None:
    """Move a disabled rule file back to rules/custom/."""
    _toggle(name, True, data_dir)


@rules_app.command("import-hashes")
def rules_import_hashes(
    file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="SHA-256 list or MalwareBazaar CSV.")],
    data_dir: DataDir = None,
) -> None:
    """Add SHA-256 hashes to the local known-bad database."""
    entries = rules_admin.parse_hash_file(file)
    db = open_db(resolve_data_dir(data_dir))
    try:
        added = db.add_known_bad(entries, source=file.name)
    finally:
        db.close()
    typer.echo(f"parsed {len(entries)} hashes, added {added} new")


# -------------------------------------------------------------------------------------- evolve / fix
Provider = Annotated[
    str, typer.Option(help="ollama (local, default) | openai | anthropic (remote: sends redacted excerpts).")
]
Model = Annotated[str | None, typer.Option(help="AI model (default: auto-detect a local Ollama model).")]
OllamaUrl = Annotated[str | None, typer.Option(help="Ollama base URL (default OLLAMA_HOST or :11434).")]


def _interactive() -> bool:
    return sys.stdin.isatty()


def _confirm(prompt: str) -> bool:
    """Explicit approval only: needs a terminal, defaults to No, and there is deliberately no --yes."""
    if not _interactive():
        return False
    try:
        return typer.confirm(prompt, default=False, err=True)
    except (typer.Abort, EOFError):  # Ctrl-C / closed stdin is a "no", never a crash mid-way
        return False


def _connect(
    provider: str, model: str | None, ollama_url: str | None, client: httpx.Client, err: terminal.Console
) -> providers.Provider:
    try:
        choice = providers.make_provider(provider, model, client, ollama_url)
    except providers.ProviderError as exc:
        raise _fail(err, str(exc)) from exc
    for notice in choice.notices:
        err.print(f"[yellow]warning:[/] {terminal.escape(notice)}")
    return choice.provider


@app.command()
def evolve(
    from_scan: Annotated[int | None, typer.Option(help="Scan id to learn from (default: latest --ai scan).")] = None,
    draft: Annotated[
        Path | None, typer.Option(exists=True, dir_okay=False, help="Gate your own .yar file instead of an AI draft.")
    ] = None,
    target: Annotated[
        list[Path] | None, typer.Option(exists=True, dir_okay=False, help="Sample the --draft rule must match.")
    ] = None,
    provider: Provider = "ollama",
    model: Model = None,
    ollama_url: OllamaUrl = None,
    ascii_mode: Ascii = False,
    data_dir: DataDir = None,
) -> None:
    """Draft YARA rules for AI-confirmed samples, run the rule gate, and activate only on your confirmation."""
    from guardscan.ai import evolve as evo
    from guardscan.gate.checks import Target

    out, err, ascii_mode = _consoles(ascii_mode)
    home = resolve_data_dir(data_dir)
    db = open_db(home)
    try:
        staged: list[tuple[Path, list[Target]]] = []
        if draft is not None:
            if not target:
                raise _fail(err, "--draft needs at least one --target sample the rule must match")
            targets = [
                Target(sha256=hashlib.sha256(t.read_bytes()).hexdigest(), path=str(t.absolute())) for t in target
            ]
            file = evo.stage(home, draft.read_text(encoding="utf-8"), draft.stem)
            db.rule_event(file.name, "stage", None, f"from --draft {draft.name}")
            staged.append((file, targets))
        else:
            scan_id, cands = evo.candidates(db, home, from_scan)
            if not cands:
                where = f"scan #{scan_id}" if scan_id else "any scan"
                raise _fail(
                    err, f"no AI-confirmed malicious/suspicious files in {where}; run `guardscan PATH --ai` first"
                )
            with httpx.Client(headers={"User-Agent": "guardscan"}) as client:
                llm = _connect(provider, model, ollama_url, client, err)
                for cand in cands:
                    try:
                        with err.status(f"drafting a rule for {cand.path} with {llm.name}:{llm.model}..."):
                            rule = evo.draft_rule(llm, cand)
                        text = evo.render_rule(rule, evo.next_rule_id(db), [cand.sha256])
                    except (providers.ProviderError, ValueError, FileNotFoundError) as exc:
                        err.print(f"[yellow]skipped {terminal.escape(cand.path)}:[/] {terminal.escape(str(exc))}")
                        continue
                    file = evo.stage(home, text, rule.name)
                    db.rule_event(file.name, "stage", None, f"AI draft from scan #{scan_id} sample {cand.path}")
                    staged.append((file, [cand.target]))
        any_failed = False
        for file, targets in staged:
            with err.status(f"running the rule gate on {file.name}..."):
                gate = evo.gate_staged(home, file, targets)
            out.print(terminal.Text(f"\nStaged rule: {file}", style="bold"))
            out.print(
                terminal.Syntax(file.read_text(encoding="utf-8"), "c", theme="ansi_dark", line_numbers=False)
                if not ascii_mode
                else file.read_text(encoding="utf-8")
            )
            diff = evo.diff_against_custom(home, file)
            out.print(terminal.Syntax(diff, "diff", theme="ansi_dark") if not ascii_mode else diff)
            rows = [[c.name, c.outcome.upper(), c.detail] for c in gate.checks] or [["gate", "ERROR", gate.error or ""]]
            terminal.print_rows(
                out,
                f"Rule gate: {'PASSED' if gate.passed else 'REJECTED'}",
                ["Check", "Result", "Detail"],
                rows,
                ascii_mode=ascii_mode,
            )
            if not gate.passed:
                any_failed = True
                evo.reject(db, file, gate, "gate failed")
                typer.echo(f"not activated; left in {file.parent}")
            elif _confirm(f"Activate {file.name}?"):
                typer.echo(f"activated: {evo.activate(db, home, file, gate)}")
            else:
                why = "declined" if _interactive() else "no interactive terminal"
                evo.reject(db, file, gate, why)
                typer.echo(f"not activated ({why}); left in {file.parent}")
    finally:
        db.close()
    raise typer.Exit(EXIT_FINDINGS if any_failed else EXIT_CLEAN)


@app.command()
def fix(
    file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="Source file to patch.")],
    provider: Provider = "ollama",
    model: Model = None,
    ollama_url: OllamaUrl = None,
    ascii_mode: Ascii = False,
    data_dir: DataDir = None,
) -> None:
    """Propose an AI patch for a malicious/vulnerable SOURCE file; writes only after your explicit approval."""
    from guardscan.ai import fix as fixer

    out, err, ascii_mode = _consoles(ascii_mode)
    home = resolve_data_dir(data_dir)
    try:
        src = fixer.load_source(file)
    except fixer.FixRefused as exc:
        raise _fail(err, str(exc)) from exc
    scanner = engine.Scanner(ScanConfig(root=file.parent, data_dir=home))
    if not fixer.scan_text(scanner, file.name, src.text):
        typer.echo(f"{file}: no MEDIUM+ findings, nothing to fix")
        raise typer.Exit(EXIT_CLEAN)
    with httpx.Client(headers={"User-Agent": "guardscan"}) as client:
        llm = _connect(provider, model, ollama_url, client, err)
        try:
            with err.status(f"asking {llm.name}:{llm.model} for a patch..."):
                proposal = fixer.propose(llm, scanner, src)
        except (providers.ProviderError, fixer.FixRefused) as exc:
            raise _fail(err, str(exc)) from exc
    out.print(
        terminal.Text("Proposed fix (model's explanation): ", style="bold")
        + terminal.Text(terminal.to_ascii(proposal.explanation) if ascii_mode else proposal.explanation)
    )
    out.print(
        terminal.Syntax(proposal.display_diff, "diff", theme="ansi_dark") if not ascii_mode else proposal.display_diff
    )
    ids_before = ", ".join(sorted({f.rule_id for f in proposal.before}))
    ids_after = ", ".join(sorted({f.rule_id for f in proposal.after})) or "none"
    typer.echo(f"MEDIUM+ findings: {len(proposal.before)} ({ids_before}) -> {len(proposal.after)} ({ids_after})")
    if not _confirm(f"Write this patch to {file}?"):
        typer.echo(
            "not applied; the file is unchanged" + ("" if _interactive() else " (needs an interactive terminal)")
        )
        raise typer.Exit(EXIT_FINDINGS)
    try:
        backup = fixer.write_fix(src, proposal.new_text, home / "backups")
    except (fixer.PatchError, OSError) as exc:
        raise _fail(err, str(exc)) from exc
    typer.echo(f"patched {file}; backup: {backup}")


@rules_app.command("update")
def rules_update(
    pack: Annotated[str, typer.Option(help="YARA Forge pack: core (default), extended or full.")] = "core",
    remove: Annotated[bool, typer.Option("--remove", help="Delete the installed community pack.")] = False,
    feeds: Annotated[
        bool,
        typer.Option(
            "--feeds",
            help="Instead of the rule pack, import the MalwareBazaar recent SHA-256 export (last 48 h) into the "
            "local known-bad list. Needs GUARDSCAN_MB_KEY.",
        ),
    ] = False,
    data_dir: DataDir = None,
) -> None:
    """Download + verify the YARA Forge community rule pack; rules that hit clean files are disabled."""
    from guardscan import community

    _, err, _ = _consoles(False)
    home = resolve_data_dir(data_dir)
    if feeds:
        _import_feeds(home, err)
        return
    if remove:
        typer.echo("community pack removed" if community.remove(home) else "no community pack installed")
        return
    with httpx.Client(headers={"User-Agent": "guardscan"}) as client:
        try:
            with err.status(f"downloading and verifying YARA Forge '{pack}' pack..."):
                manifest = community.update(home, client, pack)
        except community.CommunityError as exc:
            raise _fail(err, f"{exc} (existing rules unchanged)") from exc
    typer.echo(
        f"installed YARA Forge {manifest.pack} {manifest.release}: {manifest.rule_count} rules, "
        f"sha256 {manifest.sha256[:16]}... verified"
    )
    if manifest.disabled:
        typer.echo(f"disabled {len(manifest.disabled)} rule(s) that matched clean files:")
        for name, why in sorted(manifest.disabled.items()):
            typer.echo(f"  {name}: {why}")
    typer.echo(f"rules: {community.community_dir(home)}")


def _import_feeds(home: Path, err: terminal.Console) -> None:
    from guardscan import feeds

    key = os.environ.get("GUARDSCAN_MB_KEY", "").strip()
    if not key:
        raise _fail(err, "GUARDSCAN_MB_KEY is not set (free abuse.ch Auth-Key: https://auth.abuse.ch/)")
    with httpx.Client(headers={"User-Agent": "guardscan"}) as client:
        try:
            with err.status("downloading the MalwareBazaar recent export..."):
                result = feeds.fetch_malwarebazaar(client, key, home / "cache" / "feeds")
        except feeds.FeedError as exc:
            raise _fail(err, f"{exc} (known-bad list unchanged)") from exc
    if result.skipped:
        typer.echo(f"MalwareBazaar fetched less than 5 minutes ago (export of {result.generated}); not fetched again")
        return
    db = open_db(home)
    try:
        added = db.add_known_bad(result.entries, source=feeds.MB_SOURCE)
        total = db.known_bad_count()
    finally:
        db.close()
    families = len({name for _, name in result.entries if name})
    typer.echo(
        f"MalwareBazaar export of {result.generated}: {len(result.entries)} hashes ({families} families), "
        f"{added} new; known-bad list now {total}"
    )


@app.command()
def deps(
    path: Annotated[Path, typer.Argument(exists=True, help="Project folder or a single lockfile.")] = Path(),
    exclude: Annotated[list[str] | None, typer.Option("--exclude", "-x", help="Glob to skip (repeatable).")] = None,
    fail_on: Annotated[str, typer.Option(help="Exit 1 if any finding is at/above this severity.")] = "high",
    min_severity: Annotated[str, typer.Option(help="Hide findings below this severity.")] = "low",
    json_out: Annotated[bool, typer.Option("--json", help="Print the JSON report to stdout.")] = False,
    ascii_mode: Ascii = False,
    data_dir: DataDir = None,
) -> None:
    """Check lockfiles against OSV.dev for malicious packages and known vulnerabilities.

    Online: sends ecosystem + package name + exact version only. Packages from private registries, git or local
    paths are never sent. Nothing is installed or executed.
    """
    from datetime import UTC, datetime

    from guardscan import deps as deps_mod

    threshold, floor = _severity(fail_on), _severity(min_severity)
    out, err, ascii_safe = _consoles(ascii_mode)
    home = resolve_data_dir(data_dir)
    started = datetime.now(UTC)
    with httpx.Client(headers={"User-Agent": "guardscan"}) as client:
        osv = deps_mod.Osv(client, cache_dir=home / "cache" / "osv")
        try:
            with err.status("reading lockfiles...") as status:
                result = deps_mod.check(path, osv, excludes=exclude or [], on_status=status.update)
        except deps_mod.DepsError as exc:
            raise _fail(err, str(exc)) from exc
    finished = datetime.now(UTC)
    err.print(
        f"{len(result.results)} lockfile(s), {result.packages} package version(s) checked on OSV.dev "
        "(name + version only)"
    )
    notes: list[str] = []
    if result.private:
        notes.append(f"{result.private} private/git/path package(s) not sent to OSV and not checked")
    if result.unpinned:
        notes.append(f"{result.unpinned} requirements line(s) without an exact == pin not checked")
    report = ScanReport(
        root=str(path.resolve()),
        started_at=started.isoformat(timespec="seconds"),
        finished_at=finished.isoformat(timespec="seconds"),
        duration_ms=int((finished - started).total_seconds() * 1000),
        files_total=len(result.results),
        files_scanned=len(result.results),
        files_cached=0,
        results=result.results,
        skipped=[],
        warnings=notes + result.errors,
        ruleset_digest="osv.dev",
        unit="lockfiles",
    )
    if json_out:
        sys.stdout.write(json_report.render(report, floor) + "\n")
    else:
        terminal.render(report, out, min_severity=floor, ascii_mode=ascii_safe)
    if not result.results:
        err.print(
            "no lockfiles found (package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, uv.lock, "
            "Pipfile.lock, requirements*.txt)"
        )
    raise typer.Exit(2 if result.errors and not result.results else exit_code(report, threshold))


@app.command()
def host(
    show_all: Annotated[bool, typer.Option("--all", help="Also list clean entries signed by the OS vendor.")] = False,
    fail_on: Annotated[str, typer.Option(help="Exit 1 if any finding is at/above this severity.")] = "high",
    min_severity: Annotated[str, typer.Option(help="Hide findings below this severity.")] = "low",
    json_out: Annotated[bool, typer.Option("--json", help="Print every entry as JSON to stdout.")] = False,
    ascii_mode: Ascii = False,
    data_dir: DataDir = None,
) -> None:
    """Audit this machine's autostart/persistence entries (read-only) and scan what each one runs."""
    import json as json_mod
    from datetime import UTC, datetime

    from guardscan import persistence

    threshold, floor = _severity(fail_on), _severity(min_severity)
    out, err, ascii_safe = _consoles(ascii_mode)
    home = resolve_data_dir(data_dir)
    started = datetime.now(UTC)
    scanner = engine.Scanner(ScanConfig(root=Path.cwd(), data_dir=home))
    with err.status("reading autostart locations...") as status:
        entries = persistence.collect()
        status.update(f"scanning the targets of {len(entries)} autostart entries...")
        persistence.audit(entries, scanner, on_progress=lambda d, t: status.update(f"scanning targets {d}/{t}..."))
    finished = datetime.now(UTC)
    report = ScanReport(
        root=f"persistence audit ({sys.platform})",
        started_at=started.isoformat(timespec="seconds"),
        finished_at=finished.isoformat(timespec="seconds"),
        duration_ms=int((finished - started).total_seconds() * 1000),
        files_total=len(entries),
        files_scanned=len(entries),
        files_cached=0,
        results=[FileResult(path=e.label, size=0, findings=e.findings) for e in entries],
        skipped=[],
        ruleset_digest=scanner.digest,
        unit="autostart entries",
    )
    if json_out:
        payload = {
            "format": "guardscan-host/1",
            "platform": sys.platform,
            "summary": report.file_counts(),
            "entries": [
                {
                    "kind": e.kind,
                    "name": e.name,
                    "location": e.location,
                    "line": e.line,
                    "command": e.command,
                    "target": e.target,
                    "target_exists": e.exists,
                    "enabled": e.enabled,
                    "signer": e.signer,
                    "verdict": e.verdict,
                    "findings": [f.model_dump(mode="json") for f in e.findings if f.severity.rank >= floor.rank],
                }
                for e in entries
            ],
        }
        sys.stdout.write(json_mod.dumps(payload, indent=2) + "\n")
        raise typer.Exit(exit_code(report, threshold))

    vendor = (
        "valid: Microsoft Windows",
        "valid: Microsoft Corporation",
        "valid: Microsoft Windows Publisher",
        "valid: Software Signing",
        "valid: Apple",
    )
    shown = [e for e in entries if show_all or e.verdict != "clean" or not e.signer.startswith(vendor)]
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "target missing": 4, "clean": 5}
    shown.sort(key=lambda e: (rank.get(e.verdict, 5), e.kind, e.name.lower()))
    rows = [
        [e.verdict, e.kind + ("" if e.enabled else " (disabled)"), e.name, e.target or e.command, e.signer or "-"]
        for e in shown
    ]
    terminal.print_rows(
        out,
        "Autostart entries",
        ["Verdict", "Kind", "Name", "Runs", "Signature"],
        rows,
        ascii_mode=ascii_safe,
        empty="No autostart entries found.",
    )
    hidden = len(entries) - len(shown)
    if hidden:
        err.print(f"{hidden} clean entries signed by the OS vendor hidden (--all to list them)")
    terminal.render(report, out, min_severity=floor, ascii_mode=ascii_safe)
    raise typer.Exit(exit_code(report, threshold))


def run() -> None:
    """Console entry point: `app()` plus a closed-pipe guard for output that has no exit code of its own
    (`guardscan --help | head`). Commands with meaningful exit codes (scan) handle the closed pipe themselves."""
    try:
        app()
    except OSError as exc:
        if not _is_closed_pipe(exc):
            raise
        _silence_stdout()
        sys.exit(EXIT_CLEAN)
