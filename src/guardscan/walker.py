"""Directory traversal: iterative, symlink-loop safe, never opens files, never follows FIFOs/devices."""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

from guardscan.config import DEFAULT_EXCLUDES, IGNORE_FILE


@dataclass(frozen=True, slots=True)
class WalkEntry:
    path: Path
    rel: str  # POSIX-style path relative to the scan root (used for display and ignore matching)
    size: int
    mtime_ns: int
    mode: int


SkipCallback = Callable[[str, str], None]


def load_ignore_file(root: Path) -> tuple[str, ...]:
    ignore = root / IGNORE_FILE
    if not ignore.is_file():
        return ()
    patterns: list[str] = []
    for raw in ignore.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line.rstrip("/"))
    return tuple(patterns)


class Ignorer:
    def __init__(self, patterns: tuple[str, ...]) -> None:
        self._name_patterns = tuple(p for p in patterns if "/" not in p)
        self._path_patterns = tuple(p.lstrip("/") for p in patterns if "/" in p)

    def ignored(self, name: str, rel: str) -> bool:
        if any(fnmatch(name, p) for p in self._name_patterns):
            return True
        return any(fnmatch(rel, p) or fnmatch(rel, p + "/*") for p in self._path_patterns)


def walk(
    root: Path,
    *,
    excludes: tuple[str, ...] = (),
    follow_symlinks: bool = False,
    exclude_dirs: tuple[Path, ...] = (),
    on_skip: SkipCallback | None = None,
) -> Iterator[WalkEntry]:
    """Yield regular files under `root` (or `root` itself if it is a file)."""
    skip = on_skip or (lambda _path, _reason: None)
    root = root.resolve()
    if root.is_file():
        st = root.stat()
        yield WalkEntry(root, root.name, st.st_size, st.st_mtime_ns, st.st_mode)
        return

    ignorer = Ignorer(DEFAULT_EXCLUDES + load_ignore_file(root) + excludes)
    blocked = {d.resolve() for d in exclude_dirs}
    visited: set[tuple[int, int]] = set()
    if follow_symlinks:
        st = root.stat()
        visited.add((st.st_dev, st.st_ino))

    stack: list[Path] = [root]
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            skip(_rel(directory, root), f"unreadable directory: {exc.strerror or exc}")
            continue

        for entry in entries:
            path = Path(entry.path)
            rel = _rel(path, root)
            if ignorer.ignored(entry.name, rel):
                continue
            try:
                is_link = entry.is_symlink() or entry.is_junction()
                if is_link and not follow_symlinks:
                    skip(rel, "symlink not followed (use --follow-symlinks)")
                    continue
                st = entry.stat(follow_symlinks=follow_symlinks)
            except OSError as exc:
                skip(rel, f"stat failed: {exc.strerror or exc}")
                continue

            if stat.S_ISDIR(st.st_mode):
                if path.resolve() in blocked:
                    continue
                if follow_symlinks:
                    try:
                        real = path.stat()  # DirEntry.stat() reports st_ino=0 on Windows; a full stat does not
                    except OSError as exc:
                        skip(rel, f"stat failed: {exc.strerror or exc}")
                        continue
                    key = (real.st_dev, real.st_ino)
                    if key in visited:
                        skip(rel, "directory loop (already visited)")
                        continue
                    visited.add(key)
                stack.append(path)
            elif stat.S_ISREG(st.st_mode):
                yield WalkEntry(path, rel, st.st_size, st.st_mtime_ns, st.st_mode)
            else:
                skip(rel, "not a regular file (device, FIFO or socket)")


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix() or "."
    except ValueError:
        return path.as_posix()
