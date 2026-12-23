"""Static checks on a candidate YARA rule file (gate step 1) and helpers shared with the gate tests."""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from guardscan.quarantine import obfuscate
from guardscan.rules_admin import yara_rule_blocks
from guardscan.yara_engine import REQUIRED_META, collect_sources, yara_x

MIN_ATOM = 4
ENV_RULE = "GUARDSCAN_STAGED_RULE"
ENV_TARGETS = "GUARDSCAN_GATE_TARGETS"
ENV_CUSTOM = "GUARDSCAN_GATE_CUSTOM_DIR"

_STRINGS_SECTION = re.compile(r"\bstrings\s*:(.*?)\bcondition\s*:", re.DOTALL)
_STRING_DEF = re.compile(
    r"""(\$\w*)\s*=\s*(?:"((?:[^"\\\n]|\\.)*)"|\{([^}]*)\}|/((?:[^/\\\n]|\\.)+)/[is]*)""",
)
_FORBIDDEN = re.compile(r"^\s*(include|import)\b|\bglobal\s+rule\b", re.MULTILINE)
_HEX_BYTE = re.compile(r"[0-9A-Fa-f]{2}")


@dataclass(frozen=True)
class Target:
    """A sample the rule must match: still on disk (path) or in the quarantine vault (obfuscated)."""

    sha256: str
    path: str | None = None
    vault: str | None = None

    def read(self) -> bytes:
        """Read-only. The vault copy is de-obfuscated in memory only, never written back to disk."""
        import hashlib

        for source, decode in ((self.path, False), (self.vault, True)):
            if not source:
                continue
            try:
                data = Path(source).read_bytes()
            except OSError:
                continue
            if decode:
                data = obfuscate(data)
            if hashlib.sha256(data).hexdigest() == self.sha256:
                return data
        raise FileNotFoundError(f"sample {self.sha256[:16]} is no longer available unchanged on disk or in the vault")


def dump_targets(targets: list[Target], path: Path) -> None:
    path.write_text(json.dumps([asdict(t) for t in targets]), encoding="utf-8")


def load_targets() -> list[Target]:
    raw = os.environ.get(ENV_TARGETS)
    if not raw:
        return []
    return [Target(**item) for item in json.loads(Path(raw).read_text(encoding="utf-8"))]


def static_problems(text: str, custom_dir: Path | None) -> list[str]:
    """Everything that can be decided without scanning: compile, metadata, unique ids, atom quality."""
    problems: list[str] = []
    if yara_x is None:
        return ["yara-x is not importable"]
    if _FORBIDDEN.search(text):
        problems.append("include/import statements and global rules are not allowed in evolved rules")
    blocks = yara_rule_blocks(text)
    if not blocks:
        problems.append("no rule found")
    try:
        compiler = yara_x.Compiler()
        compiler.add_source(text, origin="staged")
        compiler.build()
        problems.extend(f"compiler warning: {w.get('title', w)}" for w in compiler.warnings())
    except yara_x.CompileError as exc:
        problems.append(f"compile error: {exc}")
    existing = {meta.get("id") for src in collect_sources(custom_dir) for _, meta in yara_rule_blocks(src.text)} - {
        None
    }
    for name, meta in blocks:
        missing = [k for k in REQUIRED_META if k not in meta]
        if missing:
            problems.append(f"rule {name}: missing meta {', '.join(missing)}")
        if meta.get("id") in existing:
            problems.append(f"rule {name}: id {meta['id']} is already used by an active rule")
    for ident, atom in weak_strings(text):
        problems.append(f"string {ident}: longest literal is {atom} bytes (need >= {MIN_ATOM}); too slow and too broad")
    return problems


def weak_strings(text: str) -> list[tuple[str, int]]:
    weak = []
    for section in _STRINGS_SECTION.findall(text):
        for match in _STRING_DEF.finditer(section):
            ident, plain, hexa, regex = match.groups()
            if plain is not None:
                atom = len(_unescape(plain))
            elif hexa is not None:
                atom = _hex_atom(hexa)
            else:
                atom = regex_atom(regex)
            if atom < MIN_ATOM:
                weak.append((ident, atom))
    return weak


def _unescape(text: str) -> bytes:
    out = bytearray()
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt == "x" and i + 3 < len(text):
                out.append(int(text[i + 2 : i + 4], 16))
                i += 4
                continue
            out.extend({"n": b"\n", "t": b"\t", "r": b"\r"}.get(nxt, nxt.encode()))
            i += 2
            continue
        out.extend(ch.encode())
        i += 1
    return bytes(out)


def _hex_atom(body: str) -> int:
    """Longest run of concrete bytes; wildcards, jumps and alternations break a run."""
    compact = re.sub(r"\s+", "", body)
    best = run = i = 0
    while i < len(compact):
        if _HEX_BYTE.fullmatch(compact[i : i + 2] or ""):
            run += 1
            best = max(best, run)
            i += 2
            continue
        run = 0
        if compact[i] == "[":
            i = compact.find("]", i) + 1 or len(compact)
        elif compact[i] == "(":
            i = compact.find(")", i) + 1 or len(compact)
        else:
            i += 2 if compact[i] == "?" or compact[i + 1 : i + 2] == "?" else 1
    return best


def regex_atom(pattern: str) -> int:
    """Lower bound on the longest literal every match must contain (minimum over top-level alternatives)."""
    return min(_branch_atom(branch) for branch in _top_level_branches(pattern))


def _top_level_branches(pattern: str) -> list[str]:
    branches, depth, in_class, start, i = [], 0, False, 0, 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            branches.append(pattern[start:i])
            start = i + 1
        i += 1
    branches.append(pattern[start:])
    return branches


def _branch_atom(branch: str) -> int:
    """Longest run of mandatory literal characters in one alternative (conservative)."""
    tokens: list[str | None] = []  # a literal char, or None for anything that is not a fixed literal
    i = 0
    while i < len(branch):
        ch = branch[i]
        if ch == "\\" and i + 1 < len(branch):
            nxt = branch[i + 1]
            tokens.append(nxt if (not nxt.isalnum() or nxt in "xnrt") else None)
            i += 4 if nxt == "x" else 2
        elif ch in "*?" or (ch == "{" and branch[i + 1 : i + 2] == "0"):
            if tokens:
                tokens[-1] = None  # the previous item is optional
            tokens.append(None)
            i = (branch.find("}", i) + 1 or len(branch)) if ch == "{" else i + 1
        elif ch in "+{":
            tokens.append(None)  # repetition: keep the char, but the run cannot continue across it
            i = (branch.find("}", i) + 1 or len(branch)) if ch == "{" else i + 1
        elif ch == "[":
            tokens.append(None)
            i = branch.find("]", i + 2) + 1 or len(branch)
        elif ch == "(":
            depth, j = 1, i + 1
            while j < len(branch) and depth:
                depth += {"(": 1, ")": -1}.get(branch[j], 0)
                j += 2 if branch[j] == "\\" else 1
            tokens.append(None)
            i = j
        elif ch in ".^$)|":
            tokens.append(None)
            i += 1
        else:
            tokens.append(ch)
            i += 1
    best = run = 0
    for token in tokens:
        run = run + 1 if token is not None else 0
        best = max(best, run)
    return best
