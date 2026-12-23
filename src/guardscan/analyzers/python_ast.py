"""Python analyzer built on the real `ast` module (parse only: target code is never executed).

Tracks import aliases and a light taint of names assigned from decoders, so `exec(payload)`
after `payload = base64.b64decode(...)` is caught, and correlates capabilities module-wide.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from guardscan.analyzers.patterns import EXFIL_DEST, RAW_IP_URL
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

EXTENSIONS = frozenset({".py", ".pyw", ".pyi"})
ENGINE = "python-ast"
MAX_AST_BYTES = 2 * 1024 * 1024

DECODERS = frozenset(
    {
        "base64.b64decode",
        "base64.b32decode",
        "base64.b16decode",
        "base64.b85decode",
        "base64.a85decode",
        "base64.urlsafe_b64decode",
        "base64.decodebytes",
        "zlib.decompress",
        "gzip.decompress",
        "bz2.decompress",
        "lzma.decompress",
        "marshal.loads",
        "codecs.decode",
        "binascii.unhexlify",
        "binascii.a2b_base64",
        "bytes.fromhex",
        "pickle.loads",
    }
)
EXEC_SINKS = frozenset({"exec", "eval", "compile", "builtins.exec", "builtins.eval", "types.FunctionType"})
FETCHERS = frozenset(
    {
        "requests.get",
        "requests.post",
        "httpx.get",
        "urllib.request.urlopen",
        "urllib.urlopen",
        "urllib2.urlopen",
    }
)
SENDERS = frozenset(
    {
        "requests.post",
        "requests.put",
        "httpx.post",
        "httpx.put",
        "urllib.request.urlopen",
        "smtplib.SMTP",
        "smtplib.SMTP_SSL",
        "ftplib.FTP",
    }
)
KEYHOOKS = frozenset(
    {
        "pynput.keyboard.Listener",
        "keyboard.hook",
        "keyboard.on_press",
        "keyboard.on_release",
        "keyboard.record",
    }
)
SCREEN = frozenset({"PIL.ImageGrab.grab", "ImageGrab.grab", "pyautogui.screenshot", "mss.mss"})
CLIPBOARD = frozenset({"pyperclip.paste", "win32clipboard.GetClipboardData"})
SPAWNERS = frozenset(
    {
        "pty.spawn",
        "subprocess.call",
        "subprocess.Popen",
        "subprocess.run",
        "os.system",
        "os.execv",
        "os.execl",
        "os.execvp",
        "os.execlp",
    }
)
WINAPI_KEY = frozenset({"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"})
CRED_STRINGS = re.compile(r"Login Data|Local State|logins\.json|key4\.db|Cookies\b|\.ldb\b")
SHELL_LITERAL = re.compile(
    r"^(?:(?:/usr)?/bin/)?(?:ba|z|da)?sh(?:\s+-i)?$|^cmd(?:\.exe)?$|^powershell(?:\.exe)?$", re.IGNORECASE
)
EXFIL_RE = re.compile(EXFIL_DEST + "|" + RAW_IP_URL, re.IGNORECASE)
PERSIST_RE = re.compile(r"CurrentVersion\\{1,2}Run|Library/LaunchAgents|\.config/autostart|/etc/cron|\.bashrc")


@dataclass
class _Signals:
    hits: dict[str, list[int]] = field(default_factory=dict)

    def add(self, name: str, line: int) -> None:
        self.hits.setdefault(name, []).append(line)

    def first(self, name: str) -> int:
        return self.hits[name][0]

    def has(self, *names: str) -> bool:
        return all(n in self.hits for n in names)


class _Visitor(ast.NodeVisitor):
    def __init__(self, ctx: FileContext) -> None:
        self.ctx = ctx
        self.aliases: dict[str, str] = {}
        self.tainted: set[str] = set()
        self.signals = _Signals()
        self.findings: list[Finding] = []

    # ---- name resolution -------------------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                top = alias.name.split(".")[0]
                self.aliases[top] = top
            if alias.name == "socket":
                self.signals.add("import:socket", node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "socket":
            self.signals.add("import:socket", node.lineno)
        if node.module:
            for alias in node.names:
                self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def dotted(self, node: ast.AST) -> str | None:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Call):
            inner = self.dotted(node.func)
            if inner is None:
                return None
            parts.append(inner)
            return ".".join(reversed(parts))
        if not isinstance(node, ast.Name):
            return None
        parts.append(self.aliases.get(node.id, node.id))
        return ".".join(reversed(parts))

    # ---- taint -----------------------------------------------------------------------------------
    def is_decoded(self, node: ast.AST) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.tainted:
                return True
            if isinstance(sub, ast.Call):
                name = self.dotted(sub.func)
                if name in DECODERS:
                    return True
                if (
                    name == "__import__"
                    and sub.args
                    and _literal(sub.args[0]) in {"base64", "zlib", "marshal", "codecs", "lzma", "bz2", "binascii"}
                ):
                    return True
                if _is_chr_join(sub):
                    return True
        return False

    def is_obfuscated_name(self, node: ast.AST) -> bool:
        """A name built to dodge string matching: decoded, reversed ('cexe'[::-1]) or glued from literals."""
        if self.is_decoded(node):
            return True
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            step = node.slice.step
            return isinstance(step, ast.UnaryOp) and isinstance(step.op, ast.USub)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return all(_literal(part) is not None for part in (node.left, node.right)) or (
                self.is_obfuscated_name(node.left) and _literal(node.right) is not None
            )
        return False

    def is_fetched(self, node: ast.AST) -> bool:
        return any(isinstance(sub, ast.Call) and self.dotted(sub.func) in FETCHERS for sub in ast.walk(node))

    def visit_Assign(self, node: ast.Assign) -> None:
        if self.is_decoded(node.value):
            for target in node.targets:
                for sub in ast.walk(target):
                    if isinstance(sub, ast.Name):
                        self.tainted.add(sub.id)
        self.generic_visit(node)

    # ---- calls -----------------------------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        name = self.dotted(node.func) or ""
        line = node.lineno
        if name in EXEC_SINKS and node.args:
            payload = node.args[0]
            if self.is_fetched(payload):
                self._emit(
                    "GS-PY-003",
                    Severity.CRITICAL,
                    "dropper",
                    line,
                    f"{name}() runs code fetched from the network",
                    "Quarantine; the remote code can change anytime",
                )
            elif self.is_decoded(payload):
                self._emit(
                    "GS-PY-001",
                    Severity.CRITICAL,
                    "obfuscation",
                    line,
                    f"{name}() runs a decoded/decompressed payload",
                    "Quarantine; decode the payload offline",
                )
        elif name == "__import__" and node.args and self.is_decoded(node.args[0]):
            self._emit(
                "GS-PY-002",
                Severity.HIGH,
                "obfuscation",
                line,
                "module imported by a decoded name",
                "Decode the name offline and review",
            )
        elif (
            name in {"getattr", "builtins.getattr"}
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in {"__builtins__", "builtins"}
            and self.is_obfuscated_name(node.args[1])
        ):
            self._emit(
                "GS-PY-004",
                Severity.MEDIUM,
                "obfuscation",
                line,
                "builtin resolved by a computed name (hides exec/eval)",
                "Review what name is computed",
            )
        elif name == "pickle.loads" and node.args and self.is_decoded(node.args[0]):
            self._emit(
                "GS-PY-005",
                Severity.HIGH,
                "obfuscation",
                line,
                "pickle deserialisation of an embedded encoded blob (code execution)",
                "Quarantine",
            )

        if name.endswith(".connect") and "import:socket" in self.signals.hits:
            self.signals.add("sock_connect", line)
        if name in {"os.dup2"}:
            self.signals.add("dup2", line)
        if name in SPAWNERS and (name == "pty.spawn" or any(_shell_arg(a) for a in node.args)):
            self.signals.add("spawn_shell", line)
        if name in KEYHOOKS or name.split(".")[-1] in WINAPI_KEY:
            self.signals.add("keyhook", line)
        if name in SCREEN:
            self.signals.add("screen", line)
        if name in CLIPBOARD or name.endswith(".clipboard_get"):
            self.signals.add("clipboard", line)
        if name in SENDERS or name.endswith((".sendall", ".sendmail", ".send_message")):
            self.signals.add("send", line)
        if name.endswith("CryptUnprotectData"):
            self.signals.add("creds", line)
        if name in {"winreg.SetValueEx", "_winreg.SetValueEx", "plistlib.dump"}:
            self.signals.add("persist_write", line)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            if CRED_STRINGS.search(node.value):
                self.signals.add("creds", node.lineno)
            if EXFIL_RE.search(node.value):
                self.signals.add("exfil_dest", node.lineno)
            if PERSIST_RE.search(node.value):
                self.signals.add("persist_path", node.lineno)

    def _emit(self, rule_id: str, severity: Severity, category: str, line: int, reason: str, action: str) -> None:
        self.findings.append(
            self.ctx.finding(
                rule_id=rule_id,
                severity=severity,
                category=category,
                engine=ENGINE,
                line=line,
                reason=reason,
                action=action,
            )
        )

    # ---- correlation -----------------------------------------------------------------------------
    def correlate(self) -> None:
        s = self.signals
        if s.has("sock_connect", "dup2", "spawn_shell"):
            self._combo(
                "GS-PY-010",
                Severity.CRITICAL,
                "reverse-shell",
                ("sock_connect", "dup2", "spawn_shell"),
                "socket duplicated onto stdio and a shell spawned (reverse shell)",
                "Quarantine",
            )
        capture = [c for c in ("keyhook", "screen", "clipboard") if c in s.hits]
        if capture and s.has("send"):
            exfil = s.has("exfil_dest")
            self._combo(
                "GS-PY-011",
                Severity.CRITICAL if exfil else Severity.HIGH,
                "spyware",
                (*capture, "send", *(("exfil_dest",) if exfil else ())),
                "user input/screen capture combined with network upload",
                "Quarantine; assume captured data has left the machine",
            )
        elif "keyhook" in s.hits:
            self._combo(
                "GS-PY-012",
                Severity.LOW,
                "spyware",
                ("keyhook",),
                "global keystroke hook",
                "Review; legitimate only for hotkey/accessibility tools",
            )
        if s.has("creds", "send"):
            self._combo(
                "GS-PY-013",
                Severity.CRITICAL,
                "stealer",
                ("creds", "send"),
                "browser credential stores read and data sent over the network",
                "Quarantine; rotate browser-saved passwords and sessions",
            )
        elif s.has("creds") and len(s.hits["creds"]) >= 2:
            self._combo(
                "GS-PY-014",
                Severity.MEDIUM,
                "stealer",
                ("creds",),
                "multiple browser credential store paths referenced",
                "Review why browser secrets are accessed",
            )
        if s.has("persist_path", "persist_write"):
            self._combo(
                "GS-PY-015",
                Severity.MEDIUM,
                "persistence",
                ("persist_write", "persist_path"),
                "writes an autostart location (Run key / LaunchAgent / autostart)",
                "Confirm the autostart entry is expected",
            )

    def _combo(
        self, rule_id: str, severity: Severity, category: str, names: tuple[str, ...], text: str, action: str
    ) -> None:
        parts = " + ".join(f"{n}@L{self.signals.first(n)}" for n in names)
        self._emit(rule_id, severity, category, self.signals.first(names[0]), f"{text} ({parts})", action)


def analyze(ctx: FileContext) -> list[Finding]:
    if len(ctx.data) > MAX_AST_BYTES:
        return []
    try:
        tree = ast.parse(ctx.text, filename=ctx.display)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return [_parse_note(ctx, exc)]
    visitor = _Visitor(ctx)
    try:
        visitor.visit(tree)
    except RecursionError:
        return [_parse_note(ctx, RecursionError("AST too deeply nested"))]
    visitor.correlate()
    return visitor.findings


def _parse_note(ctx: FileContext, exc: BaseException) -> Finding:
    line = getattr(exc, "lineno", None)
    return ctx.finding(
        rule_id="GS-PY-000",
        severity=Severity.INFO,
        category="parse",
        engine=ENGINE,
        line=line,
        evidence="" if line is None else None,
        reason=f"Python source not parseable ({type(exc).__name__}); regex rules still applied",
        action="None",
    )


def _literal(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _shell_arg(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Tuple)):
        return bool(node.elts) and _shell_arg(node.elts[0])
    value = _literal(node)
    return value is not None and bool(SHELL_LITERAL.match(value.strip()))


def _is_chr_join(node: ast.Call) -> bool:
    """''.join(chr(x) for x in [...]) / ''.join(map(chr, [...]))"""
    if not (isinstance(node.func, ast.Attribute) and node.func.attr == "join" and node.args):
        return False
    arg = node.args[0]
    for sub in ast.walk(arg):
        if isinstance(sub, ast.Name) and sub.id == "chr":
            return isinstance(arg, (ast.GeneratorExp, ast.ListComp, ast.Call))
    return False
