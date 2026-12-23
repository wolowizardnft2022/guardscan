"""Pure parsers for autostart definitions (no OS access): command lines, .lnk, crontab, systemd, .desktop,
launchd plists, Task Scheduler XML. Kept OS-independent so every parser is tested on every CI runner."""

from __future__ import annotations

import ntpath
import plistlib
import re
import shlex
import struct
from collections.abc import Iterator
from xml.etree import ElementTree

# ------------------------------------------------------------------------------------- command lines
WIN_EXEC_EXTS = (
    ".exe",
    ".com",
    ".bat",
    ".cmd",
    ".scr",
    ".pif",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".ps1",
    ".hta",
    ".dll",
    ".sys",
    ".cpl",
    ".msi",
    ".lnk",
)
# Program -> how to find the file it actually runs (the payload is what matters, not the LOLBin).
_UNQUOTED_EXE = re.compile(r"(?i)\.(" + "|".join(e[1:] for e in WIN_EXEC_EXTS) + r")(?=\s|$)")
WIN_HOSTS = {"rundll32", "regsvr32", "mshta", "wscript", "cscript", "powershell", "pwsh", "cmd", "conhost"}
POSIX_INTERPRETERS = re.compile(r"^(sh|bash|dash|zsh|ksh|fish|python[\d.]*|perl[\d.]*|ruby[\d.]*|node|php[\d.]*)$")


def win_expand(text: str, env: dict[str, str]) -> str:
    """%VAR% expansion plus the kernel-path prefixes seen in service ImagePath values."""
    text = re.sub(r"%([^%]+)%", lambda m: env.get(m.group(1).upper(), m.group(0)), text.strip())
    root = env.get("SYSTEMROOT", r"C:\Windows")
    if text[:4] in ("\\??\\", "\\\\?\\"):
        text = text[4:]
    if text.lower().startswith("\\systemroot\\"):
        text = root + text[11:]
    elif re.match(r"(?i)^(system32|syswow64)\\", text):
        text = root + "\\" + text
    return text


def win_split(command: str) -> tuple[str, str]:
    """(program, arguments) of a Windows command line, honouring quotes and unquoted paths with spaces."""
    command = command.strip()
    if command.startswith('"'):
        end = command.find('"', 1)
        return (command[1:end], command[end + 1 :].strip()) if end > 0 else (command[1:], "")
    head, _, rest = command.partition(" ")
    base = ntpath.splitext(ntpath.basename(head))[0].lower()
    if base in WIN_HOSTS or base == "start" or ntpath.splitext(head)[1].lower() in WIN_EXEC_EXTS:
        return head, rest.strip()
    # unquoted "C:\Program Files\x\app.exe -arg": cut right after the first executable extension
    match = _UNQUOTED_EXE.search(command)
    if match:
        return command[: match.end()], command[match.end() :].strip()
    head, _, rest = command.partition(" ")
    return head, rest.strip()


def _win_args(args: str) -> list[str]:
    out, buf, quoted = [], "", False
    for ch in args:
        if ch == '"':
            quoted = not quoted
        elif ch == " " and not quoted:
            if buf:
                out.append(buf)
            buf = ""
        else:
            buf += ch
    if buf:
        out.append(buf)
    return out


def win_payload(program: str, args: str) -> str | None:
    """The file a LOLBin is told to run: rundll32 x.dll,Entry / regsvr32 /s x.dll / wscript x.vbs / -File x.ps1."""
    base = ntpath.splitext(ntpath.basename(program))[0].lower()
    if base not in WIN_HOSTS:
        return None
    tokens = _win_args(args)
    if base == "rundll32":
        files = [t for t in tokens if not t.startswith("/")]  # rundll32 /d acproxy.dll,Entry
        return files[0].split(",", 1)[0] if files else None
    if base == "cmd":
        lowered = [t.lower() for t in tokens]
        for flag in ("/c", "/k"):
            if flag in lowered:
                rest = args[args.lower().index(flag) + 2 :].strip()
                rest = re.sub(r'(?i)^start\s+("[^"]*"\s+)?((/\w+)\s+)*', "", rest)  # start "" /min prog
                inner, inner_args = win_split(rest)
                return win_payload(inner, inner_args) or inner or None
        return None
    if base in ("powershell", "pwsh"):
        lowered = [t.lower() for t in tokens]
        for flag in ("-file", "-f"):
            if flag in lowered and lowered.index(flag) + 1 < len(tokens):
                return tokens[lowered.index(flag) + 1]
        return None  # inline -Command / -EncodedCommand: judged from the command text
    files = [t for t in tokens if not t.startswith(("/", "-"))]
    if base == "mshta":
        return files[0] if files and not re.match(r"(?i)^(https?|javascript|vbscript):", files[0]) else None
    return files[-1] if base == "regsvr32" and files else (files[0] if files else None)


def posix_target(command: str) -> str | None:
    """Program (or interpreted script) a POSIX command line runs."""
    try:
        tokens = shlex.split(command, comments=False)
    except ValueError:
        tokens = command.split()
    tokens = [t for t in tokens if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t)]  # env assignments
    if tokens and tokens[0].rsplit("/", 1)[-1] == "env":
        tokens = [t for t in tokens[1:] if not t.startswith("-")]
    if not tokens:
        return None
    program = tokens[0]
    if POSIX_INTERPRETERS.match(program.rsplit("/", 1)[-1]):
        rest = tokens[1:]
        if any(t in ("-c", "-e") for t in rest):
            return program  # inline code: judged from the command text
        scripts = [t for t in rest if not t.startswith("-")]
        if scripts:
            return scripts[0]
    return program


# ---------------------------------------------------------------------------------------------- .lnk
_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")


def lnk_target(data: bytes) -> tuple[str | None, str]:
    """(target path, arguments) from a Shell Link (.lnk) file [MS-SHLLINK]; (None, "") if not parseable."""
    if len(data) < 0x4C or data[:4] != b"\x4c\x00\x00\x00" or data[4:20] != _LNK_CLSID:
        return None, ""
    flags = struct.unpack_from("<I", data, 0x14)[0]
    unicode = bool(flags & 0x80)
    pos = 0x4C
    try:
        if flags & 0x01:  # HasLinkTargetIDList
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        target = None
        if flags & 0x02:  # HasLinkInfo
            info_size, header_size, info_flags = struct.unpack_from("<III", data, pos)
            local_off, _, suffix_off = struct.unpack_from("<III", data, pos + 16)
            if info_flags & 0x01:
                if header_size >= 0x24:
                    uni_local, uni_suffix = struct.unpack_from("<II", data, pos + 28)
                    target = _wstr(data, pos + uni_local) + _wstr(data, pos + uni_suffix) if uni_local else None
                if not target:
                    target = _astr(data, pos + local_off) + _astr(data, pos + suffix_off)
            pos += info_size
        strings = []
        for bit in (0x04, 0x08, 0x10, 0x20, 0x40):  # name, relative path, working dir, arguments, icon
            if flags & bit:
                count = struct.unpack_from("<H", data, pos)[0]
                size = count * (2 if unicode else 1)
                raw = data[pos + 2 : pos + 2 + size]
                strings.append(raw.decode("utf-16-le" if unicode else "latin-1", errors="replace"))
                pos += 2 + size
            else:
                strings.append("")
        if not target:
            target = _lnk_env_target(data, pos) or (strings[1] or None)
        return target, strings[3]
    except struct.error:
        return None, ""


def _lnk_env_target(data: bytes, pos: int) -> str | None:
    while pos + 8 <= len(data):
        size, sig = struct.unpack_from("<II", data, pos)
        if size < 8:
            return None
        if sig == 0xA0000001 and size >= 0x314:  # EnvironmentVariableDataBlock
            return _wstr(data, pos + 8 + 260) or _astr(data, pos + 8)
        pos += size
    return None


def _astr(data: bytes, at: int) -> str:
    end = data.find(b"\x00", at)
    return data[at : end if end >= 0 else len(data)].decode("latin-1", errors="replace")


def _wstr(data: bytes, at: int) -> str:
    end = at
    while end + 1 < len(data) and data[end : end + 2] != b"\x00\x00":
        end += 2
    return data[at:end].decode("utf-16-le", errors="replace")


# ------------------------------------------------------------------------------------------- crontab
_CRON_SPECIAL = re.compile(r"^@(reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)\s+(.*)$")


def crontab_commands(text: str, *, system: bool) -> Iterator[tuple[int, str, str]]:
    """(line, schedule, command). `system` crontabs (/etc/crontab, cron.d) carry a user field."""
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        special = _CRON_SPECIAL.match(line)
        if special:
            schedule, rest = "@" + special.group(1), special.group(2)
        else:
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            schedule, rest = " ".join(parts[:5]), parts[5]
        if system:
            user, _, rest = rest.partition(" ")
            schedule = f"{schedule} ({user})"
        if rest.strip():
            yield number, schedule, rest.strip()


# -------------------------------------------------------------------------------- systemd / desktop
def systemd_execs(text: str) -> Iterator[tuple[int, str]]:
    section = ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("["):
            section = line
        elif section == "[Service]" and re.match(r"^Exec(Start|StartPre|StartPost|Reload|Stop)\s*=", line):
            value = line.split("=", 1)[1].strip().lstrip("-@:+!")
            if value:
                yield number, value


def desktop_exec(text: str) -> tuple[int, str] | None:
    section = ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("["):
            section = line
        elif section == "[Desktop Entry]" and line.startswith("Exec="):
            return number, re.sub(r"\s%[a-zA-Z]", "", line[5:]).strip()
    return None


# ------------------------------------------------------------------------------------------- launchd
def launchd_command(data: bytes) -> tuple[str | None, str, bool]:
    """(program, full command, runs at load/keepalive) from a launchd plist (XML or binary)."""
    plist = plistlib.loads(data)
    if not isinstance(plist, dict):
        return None, "", False
    args = [str(a) for a in plist.get("ProgramArguments") or []]
    program = plist.get("Program") or (args[0] if args else None)
    eager = bool(plist.get("RunAtLoad")) or bool(plist.get("KeepAlive"))
    return (str(program) if program else None), " ".join(args) or str(program or ""), eager


# --------------------------------------------------------------------------------- Task Scheduler XML
_TASK_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"


def scheduled_tasks(xml_text: str) -> Iterator[tuple[str, str, bool]]:
    """(task path, command line, enabled) from `schtasks /query /xml ONE` output."""
    chunks = re.split(r"<!--\s*(\\[^>]*?)\s*-->", xml_text)
    for name, body in zip(chunks[1::2], chunks[2::2], strict=False):
        start, end = body.find("<Task"), body.rfind("</Task>")
        if start < 0 or end < 0:
            continue
        try:
            task = ElementTree.fromstring(body[start : end + 7])
        except ElementTree.ParseError:
            continue
        enabled = (task.findtext(f"{_TASK_NS}Settings/{_TASK_NS}Enabled") or "true").strip().lower() != "false"
        for action in task.iter(f"{_TASK_NS}Exec"):
            command = (action.findtext(f"{_TASK_NS}Command") or "").strip()
            arguments = (action.findtext(f"{_TASK_NS}Arguments") or "").strip()
            if command:
                # Quote a bare path with spaces; some tasks (Adobe) put arguments inside <Command> itself.
                whole_path = command.lower().endswith(WIN_EXEC_EXTS)
                quoted = f'"{command}"' if " " in command and whole_path and command[0] != '"' else command
                yield name.strip(), f"{quoted} {arguments}".strip(), enabled
