"""Read-only persistence audit: every autostart entry on this machine, its target, and a Layer 1 verdict.

Collectors only read (registry with KEY_READ, files, and `schtasks /query` on Windows). Targets are scanned
in memory with the normal engine; nothing is executed, modified or loaded.
"""

from __future__ import annotations

import contextlib
import ntpath
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from guardscan.binary import signature
from guardscan.context import FileContext
from guardscan.engine import Scanner
from guardscan.models import FileResult, Finding, Severity
from guardscan.persistence import parse
from guardscan.walker import WalkEntry

ENGINE = "persistence"
MAX_TARGET = 50 * 1024 * 1024


@dataclass
class Entry:
    kind: str  # "Run key", "service", "driver", "scheduled task", "startup folder", "LaunchAgent", ...
    name: str
    location: str  # registry key / file that defines the entry
    command: str
    target: str | None = None  # file actually run (the payload behind a LOLBin when there is one)
    enabled: bool = True
    line: int | None = None
    signer: str = ""  # "valid: Microsoft Windows" | "unsigned" | "untrusted" | ""
    exists: bool = False
    findings: list[Finding] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"[{self.kind}] {self.name}"

    @property
    def verdict(self) -> str:
        top = max((f.severity for f in self.findings), key=lambda s: s.rank, default=None)
        if top is not None and top is not Severity.INFO:
            return top.value.upper()
        return "target missing" if self.target and not self.exists and _path_like(self.target) else "clean"


# Staging locations malware loves and legitimate installers avoid (AppData\Local\Programs is normal, so not here).
_STAGING = re.compile(
    r"(?i)([\\/](temp|tmp)[\\/]|\\users\\public\\|[\\/]downloads[\\/]|^/dev/shm/|^/var/tmp/|^/tmp/|"
    r"\\appdata\\roaming\\[^\\]+\.(exe|dll|vbs|js|ps1|bat|cmd|scr)$|\\programdata\\[^\\]+\.(exe|dll|vbs|js|ps1)$)"
)
WINDOWS_KINDS = frozenset(
    {"Run key", "RunOnce key", "Winlogon", "IFEO debugger", "service", "driver", "scheduled task", "startup folder"}
)
_ACCESSIBILITY = {
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "narrator.exe",
    "magnify.exe",
    "displayswitch.exe",
    "atbroker.exe",
}


# ----------------------------------------------------------------------------------------- Windows
def _win_env() -> dict[str, str]:
    env = {k.upper(): v for k, v in os.environ.items()}
    env.setdefault("SYSTEMROOT", r"C:\Windows")
    env.setdefault("WINDIR", env["SYSTEMROOT"])
    return env


_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,30}:(//|(?![\\/]))")


def _path_like(target: str) -> bool:
    return ("\\" in target or "/" in target) and not _URI.match(target)


def _plantable(target: str) -> bool:
    """A missing target whose nearest existing parent folder the current user can write is a hijack opportunity.
    A missing file under protected System32 is only a harmless leftover."""
    folder = Path(target).parent
    while not folder.exists() and folder != folder.parent:
        folder = folder.parent
    return dir_writable(folder)


def dir_writable(folder: Path) -> bool:
    """Can the current user create files in `folder`? Checked without writing anything.

    Windows: os.access only looks at the read-only attribute (it says System32 is writable), so ask the kernel to
    open the folder with FILE_ADD_FILE access, an ACL check that modifies nothing, and close the handle."""
    if sys.platform != "win32":
        return os.access(folder, os.W_OK | os.X_OK)
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    file_add_file, share_all, open_existing, backup_semantics = 0x2, 0x7, 3, 0x02000000
    handle = kernel32.CreateFileW(str(folder), file_add_file, share_all, None, open_existing, backup_semantics, None)
    if handle in (None, wintypes.HANDLE(-1).value):
        return False
    kernel32.CloseHandle(handle)
    return True


def _resolve_windows(program: str, args: str, env: dict[str, str]) -> str | None:
    payload = parse.win_payload(program, args)
    chosen = win_expand_path(payload or program, env)
    if not chosen or _URI.match(chosen):
        return None  # protocol handler (hpdiags://, ms-settings:): not a file on disk
    if ntpath.isabs(chosen) and not ntpath.splitext(chosen)[1] and Path(chosen + ".exe").exists():
        return chosen + ".exe"  # CreateProcess appends .exe (service ImagePath "System32\ibtsiva")
    if not ntpath.isabs(chosen):
        system32 = ntpath.join(env["SYSTEMROOT"], "System32")
        for candidate in (ntpath.join(system32, chosen), ntpath.join(system32, chosen + ".exe")):
            if Path(candidate).exists():
                return candidate
        return shutil.which(chosen) or chosen
    return chosen


def win_expand_path(path: str, env: dict[str, str]) -> str:
    return parse.win_expand(path.strip().strip('"'), env)


def collect_windows() -> Iterator[Entry]:  # pragma: no cover - exercised by the real run on Windows
    import winreg

    env = _win_env()

    def entry(kind: str, name: str, location: str, command: str, **kw: object) -> Entry:
        program, args = parse.win_split(parse.win_expand(command, env))
        return Entry(kind, name, location, command, _resolve_windows(program, args, env), **kw)  # type: ignore[arg-type]

    def values(hive: int, path: str, view: int = winreg.KEY_WOW64_64KEY) -> Iterator[tuple[str, object]]:
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view) as key:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                    except OSError:
                        return
                    yield name, value
                    index += 1
        except OSError:
            return

    def subkeys(hive: int, path: str) -> Iterator[str]:
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                index = 0
                while True:
                    try:
                        yield winreg.EnumKey(key, index)
                    except OSError:
                        return
                    index += 1
        except OSError:
            return

    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    run_keys = [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ]
    for hive_name, hive in hives.items():
        for path in run_keys:
            for name, value in values(hive, path):
                if isinstance(value, str) and value.strip():
                    kind = "RunOnce key" if path.endswith("RunOnce") else "Run key"
                    yield entry(kind, name or "(default)", f"{hive_name}\\{path}", value)

    winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    for name, value in values(winreg.HKEY_LOCAL_MACHINE, winlogon):
        if name in ("Shell", "Userinit") and isinstance(value, str):
            for part in filter(None, (p.strip() for p in value.split(","))):
                item = entry("Winlogon", name, f"HKLM\\{winlogon}", part)
                default = {"Shell": "explorer.exe", "Userinit": "userinit.exe"}[name]
                if ntpath.basename(part.strip('"')).lower() != default:
                    item.findings.append(
                        _note(
                            item,
                            Severity.HIGH,
                            "GS-PER-005",
                            f"Winlogon {name} runs a non-default program at every logon",
                        )
                    )
                yield item

    ifeo = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    for exe in subkeys(winreg.HKEY_LOCAL_MACHINE, ifeo):
        for name, value in values(winreg.HKEY_LOCAL_MACHINE, f"{ifeo}\\{exe}"):
            if name == "Debugger" and isinstance(value, str) and value.strip():
                item = entry("IFEO debugger", exe, f"HKLM\\{ifeo}\\{exe}", value)
                if exe.lower() in _ACCESSIBILITY:
                    item.findings.append(
                        _note(
                            item,
                            Severity.CRITICAL,
                            "GS-PER-004",
                            f"{exe} is hijacked: its Debugger runs another program, a classic logon-screen backdoor",
                        )
                    )
                else:
                    item.findings.append(
                        _note(
                            item,
                            Severity.MEDIUM,
                            "GS-PER-004",
                            f"Launching {exe} silently runs another program instead",
                        )
                    )
                yield item

    services = r"SYSTEM\CurrentControlSet\Services"
    root = env["SYSTEMROOT"]
    for name in subkeys(winreg.HKEY_LOCAL_MACHINE, services):
        meta = dict(values(winreg.HKEY_LOCAL_MACHINE, f"{services}\\{name}"))
        start, kind_bits = meta.get("Start"), meta.get("Type")
        if start not in (0, 1, 2) or not isinstance(kind_bits, int):
            continue  # only boot/system/automatic starts
        driver = bool(kind_bits & 0x3)
        image = str(meta.get("ImagePath") or (f"System32\\drivers\\{name}.sys" if driver else ""))
        if not image:
            continue
        dll = dict(values(winreg.HKEY_LOCAL_MACHINE, f"{services}\\{name}\\Parameters")).get("ServiceDll")
        command = str(dll) if isinstance(dll, str) and dll else image
        item = entry("driver" if driver else "service", name, f"HKLM\\{services}\\{name}", command)
        if item.target and not ntpath.isabs(item.target):
            item.target = ntpath.join(root, item.target)
        yield item

    yield from _scheduled_tasks(env)

    folders = [
        Path(env.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
        Path(env.get("PROGRAMDATA", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\StartUp",
    ]
    for folder in folders:
        if not folder.is_dir():
            continue
        for item_path in sorted(folder.iterdir()):
            if item_path.name.lower() == "desktop.ini" or not item_path.is_file():
                continue
            if item_path.suffix.lower() == ".lnk":
                try:
                    target, args = parse.lnk_target(item_path.read_bytes()[: 1 << 20])
                except OSError:
                    target, args = None, ""
                command = f'"{target}" {args}'.strip() if target else "(unreadable shortcut)"
                yield (
                    entry("startup folder", item_path.name, str(folder), command)
                    if target
                    else Entry("startup folder", item_path.name, str(folder), command, None)
                )
            else:
                # Explorer opens each file by its type: "x.lnk.disabled" has no handler and never runs.
                runs = item_path.suffix.lower() in (*parse.WIN_EXEC_EXTS, ".url", ".appref-ms")
                yield Entry("startup folder", item_path.name, str(folder), str(item_path), str(item_path), enabled=runs)


def _scheduled_tasks(env: dict[str, str]) -> Iterator[Entry]:  # pragma: no cover - real Windows only
    schtasks = ntpath.join(env["SYSTEMROOT"], "System32", "schtasks.exe")
    try:
        proc = subprocess.run([schtasks, "/query", "/xml", "ONE"], capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return
    raw = proc.stdout
    text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", errors="replace")
    for name, command, enabled in parse.scheduled_tasks(text):
        program, args = parse.win_split(parse.win_expand(command, env))
        yield Entry(
            "scheduled task", name, "Task Scheduler", command, _resolve_windows(program, args, env), enabled=enabled
        )


# ------------------------------------------------------------------------------------------- POSIX
def _resolve_posix(command: str) -> str | None:
    program = parse.posix_target(command)
    if not program:
        return None
    if "/" not in program:
        return shutil.which(program) or program
    return str(Path(program).expanduser())


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace") if path.stat().st_size < 4 << 20 else None
    except OSError:
        return None


def collect_linux(home: Path | None = None, root: Path = Path("/")) -> Iterator[Entry]:
    home = home or Path.home()
    unit_dirs = [root / "etc/systemd/system", home / ".config/systemd/user", root / "etc/systemd/user"]
    seen: set[Path] = set()
    for base in unit_dirs:
        if not base.is_dir():
            continue
        for unit in sorted(base.rglob("*.service")):
            real = unit.resolve()
            if real in seen or not real.is_file():
                continue  # *.wants/ symlinks point at the same unit
            seen.add(real)
            text = _read(real) or ""
            for number, command in parse.systemd_execs(text):
                yield Entry("systemd unit", unit.name, str(real), command, _resolve_posix(command), line=number)

    for base in (home / ".config/autostart", root / "etc/xdg/autostart"):
        for desktop in sorted(base.glob("*.desktop")) if base.is_dir() else []:
            found = parse.desktop_exec(_read(desktop) or "")
            if found:
                yield Entry(
                    "XDG autostart", desktop.name, str(desktop), found[1], _resolve_posix(found[1]), line=found[0]
                )

    crontabs = [(root / "etc/crontab", True)]
    crontabs += [(p, True) for p in sorted((root / "etc/cron.d").glob("*"))] if (root / "etc/cron.d").is_dir() else []
    for spool in (root / "var/spool/cron/crontabs", root / "var/spool/cron"):
        if spool.is_dir():
            with contextlib.suppress(OSError):  # root-only spools are unreadable as a normal user
                crontabs += [(p, False) for p in sorted(spool.iterdir()) if p.is_file()]
    for path, system in crontabs:
        text = _read(path)
        for number, schedule, command in parse.crontab_commands(text or "", system=system):
            yield Entry("cron", f"{path.name}: {schedule}", str(path), command, _resolve_posix(command), line=number)
    for period in ("hourly", "daily", "weekly", "monthly"):
        folder = root / f"etc/cron.{period}"
        for script in sorted(folder.iterdir()) if folder.is_dir() else []:
            if script.is_file() and not script.name.startswith("."):
                yield Entry(f"cron.{period}", script.name, str(folder), str(script), str(script))

    yield from _shell_rc(
        home,
        root,
        extra=[root / "etc/bash.bashrc", *sorted((root / "etc/profile.d").glob("*.sh"))]
        if (root / "etc/profile.d").is_dir()
        else [root / "etc/bash.bashrc"],
    )

    preload = root / "etc/ld.so.preload"
    text = _read(preload)
    for number, raw in enumerate((text or "").splitlines(), 1):
        for lib in raw.split("#", 1)[0].split():
            item = Entry("ld.so.preload", lib, str(preload), lib, lib, line=number)
            item.findings.append(
                _note(
                    item,
                    Severity.MEDIUM,
                    "GS-PER-006",
                    "Library force-loaded into every process via /etc/ld.so.preload "
                    "(a rootkit technique; rare in legitimate setups)",
                )
            )
            yield item


def _shell_rc(home: Path, root: Path, extra: list[Path]) -> Iterator[Entry]:
    files = [
        home / n for n in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv", ".bash_login")
    ]
    files += [root / "etc/profile", root / "etc/zshrc", root / "etc/zprofile", *extra]
    for path in files:
        if path.is_file():
            yield Entry("shell startup", path.name, str(path.parent), str(path), str(path))


def collect_macos(home: Path | None = None, root: Path = Path("/")) -> Iterator[Entry]:
    home = home or Path.home()
    folders = [
        (home / "Library/LaunchAgents", "LaunchAgent"),
        (root / "Library/LaunchAgents", "LaunchAgent"),
        (root / "Library/LaunchDaemons", "LaunchDaemon"),
    ]
    for folder, kind in folders:
        for plist in sorted(folder.glob("*.plist")) if folder.is_dir() else []:
            try:
                program, command, eager = parse.launchd_command(plist.read_bytes())
            except Exception:  # noqa: BLE001 - plistlib raises InvalidFileException, ValueError, OSError...
                yield Entry(kind, plist.name, str(plist), "(unparseable plist)", None)
                continue
            yield Entry(kind, plist.name, str(plist), command, program, enabled=eager)
    yield from _shell_rc(home, root, extra=[])


def collect() -> list[Entry]:
    if sys.platform == "win32":
        return list(collect_windows())
    if sys.platform == "darwin":
        return list(collect_macos())
    return list(collect_linux())


# -------------------------------------------------------------------------------------------- audit
def _note(entry: Entry, severity: Severity, rule: str, reason: str) -> Finding:
    return Finding(
        path=entry.label,
        rule_id=rule,
        severity=severity,
        category="persistence",
        engine=ENGINE,
        line=entry.line,
        evidence=entry.command[:300],
        reason=reason,
        action="Check who created this autostart entry; remove it if you do not recognise it",
        member=None,
    )


def audit(
    entries: list[Entry], scanner: Scanner, *, on_progress: Callable[[int, int], None] | None = None
) -> list[Entry]:
    """Judge every entry: its command text, its location, and its target file (scanned once per path)."""
    targets = sorted({e.target for e in entries if e.target})
    verdicts: dict[str, tuple[bool, str, list[Finding]]] = {}

    def judge(target: str) -> tuple[str, tuple[bool, str, list[Finding]]]:
        return target, _scan_target(Path(target), scanner)

    with ThreadPoolExecutor(max_workers=8) as pool:
        for done, (target, verdict) in enumerate(pool.map(judge, targets), 1):
            verdicts[target] = verdict
            if on_progress:
                on_progress(done, len(targets))

    for entry in entries:
        suffix = ".cmd" if entry.kind in WINDOWS_KINDS else ".sh"  # judge the command as the shell that runs it
        command_ctx = FileContext(path=Path(f"autostart{suffix}"), display=entry.label, data=entry.command.encode())
        for finding in scanner.content_findings(command_ctx):
            if finding.severity.rank >= Severity.MEDIUM.rank:
                entry.findings.append(
                    finding.model_copy(update={"path": entry.label, "member": "command", "line": entry.line})
                )
        if entry.target and _STAGING.search(entry.target):
            entry.findings.append(
                _note(
                    entry,
                    Severity.HIGH,
                    "GS-PER-001",
                    f"Autostart program lives in a temp/public/download folder: {entry.target}",
                )
            )
        if entry.target:
            entry.exists, entry.signer, found = verdicts[entry.target]
            entry.findings += [f.model_copy(update={"path": entry.label, "member": entry.target}) for f in found]
            if not entry.exists and entry.enabled and _path_like(entry.target) and _plantable(entry.target):
                entry.findings.append(
                    _note(
                        entry,
                        Severity.LOW,
                        "GS-PER-003",
                        f"Autostart entry points to a missing file in a folder you can write to: {entry.target} "
                        "(anything placed there would run)",
                    )
                )
    return entries


def _scan_target(path: Path, scanner: Scanner) -> tuple[bool, str, list[Finding]]:
    try:
        stat = path.stat()
    except (OSError, ValueError):
        # App Execution Aliases (WindowsApps) are reparse points that stat() cannot follow, yet they exist.
        return os.path.lexists(path), "", []
    if not path.is_file():
        return True, "", []
    entry = WalkEntry(path=path, rel=str(path), size=stat.st_size, mtime_ns=stat.st_mtime_ns, mode=stat.st_mode)
    outcome = scanner.scan_file(entry)
    findings = outcome.findings if isinstance(outcome, FileResult) else []
    signer = ""
    try:
        with path.open("rb") as fh:
            head = fh.read(4)
    except OSError:
        head = b""
    if head[:2] == b"MZ" or head in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"):
        sig = signature.verify(path)
        if sig is not None:
            signer = f"valid: {sig.signer or 'unknown'}" if sig.status == "valid" else sig.status
    return True, signer, [f for f in findings if f.severity.rank >= Severity.LOW.rank]
