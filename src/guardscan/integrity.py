"""Rule-pack integrity (T5.9): SHA-256 manifests for the bundled rules and the installed community pack.

A rule file that no longer matches its manifest means the detection logic was changed outside guardscan (an
attacker weakening rules, a broken install). The scan still runs, but the report is degraded (exit 3) and says
which file. Custom rules in <HOME>/rules/custom are the user's own and are not checked.

Digests are over the file bytes with CRLF normalised to LF, so a git checkout with autocrlf is not "tampering".
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

MANIFEST_NAME = "MANIFEST.sha256"


def file_digest(path: Path) -> str:
    return text_digest(path.read_bytes())


def text_digest(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def build_manifest(rules_dir: Path) -> str:
    """The manifest text for every *.yar under rules_dir: '<sha256>  <posix relative path>' per line, sorted."""
    lines = [f"{file_digest(p)}  {p.relative_to(rules_dir).as_posix()}" for p in sorted(rules_dir.rglob("*.yar"))]
    return "\n".join(lines) + "\n"


def check_bundled(rules_dir: Path) -> list[str]:
    """Problems with the bundled rules: changed, added or removed files, or a missing manifest."""
    manifest = rules_dir / MANIFEST_NAME
    try:
        expected = dict(
            reversed(line.split("  ", 1)) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()
        )
    except (OSError, ValueError):
        return [f"bundled rule manifest {manifest.name} is missing or unreadable"]
    actual = {p.relative_to(rules_dir).as_posix(): p for p in sorted(rules_dir.rglob("*.yar"))}
    problems = [f"bundled rule file removed: {rel}" for rel in sorted(set(expected) - set(actual))]
    problems += [f"unexpected bundled rule file: {rel}" for rel in sorted(set(actual) - set(expected))]
    for rel in sorted(set(actual) & set(expected)):
        if file_digest(actual[rel]) != expected[rel]:
            problems.append(f"bundled rule file modified: {rel}")
    return problems


def check_community(pack: Path, manifest: Path) -> tuple[list[str], list[str]]:
    """(problems, notes) for an installed community pack. A pack installed before T5.9 has no recorded digest:
    that cannot be verified, so it is a note asking for `rules update`, not a tamper alarm."""
    if not pack.is_file():
        return [], []
    try:
        recorded = str(json.loads(manifest.read_text(encoding="utf-8")).get("rules_sha256") or "")
    except (OSError, ValueError, AttributeError):
        return [f"community pack {pack.name} has no readable manifest.json"], []
    if not recorded:
        return [], [f"community pack {pack.name} predates integrity manifests: run `guardscan rules update`"]
    if file_digest(pack) != recorded:
        return [f"community pack modified after install: {pack.name}"], []
    return [], []


def file_digest_raw(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sidecar(compiled: Path) -> Path:
    return compiled.with_name(compiled.name + ".sha256")


def compiled_ok(compiled: Path) -> bool:
    """A cached compiled ruleset is used only if its bytes match the digest written next to it."""
    try:
        return sidecar(compiled).read_text(encoding="ascii").strip() == file_digest_raw(compiled)
    except OSError:
        return False


if __name__ == "__main__":  # maintainers: `python -m guardscan.integrity` after editing a bundled rule
    from guardscan.yara_engine import BUNDLED_DIR

    (BUNDLED_DIR / MANIFEST_NAME).write_text(build_manifest(BUNDLED_DIR), encoding="utf-8", newline="\n")
    print(f"wrote {BUNDLED_DIR / MANIFEST_NAME}")
