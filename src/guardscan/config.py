"""Scan configuration and data-directory resolution."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import platformdirs

DEFAULT_EXCLUDES: tuple[str, ...] = (".git", ".hg", ".svn", "__pycache__")
IGNORE_FILE = ".guardscanignore"


def resolve_data_dir(override: Path | None = None) -> Path:
    """--data-dir > GUARDSCAN_HOME > OS-native user data dir. Creates the layout."""
    if override is not None:
        base = override
    elif env := os.environ.get("GUARDSCAN_HOME"):
        base = Path(env)
    else:
        base = platformdirs.user_data_path("guardscan", appauthor=False)
    base = base.expanduser().resolve()
    for sub in ("rules/custom", "rules/staging", "rules/disabled", "quarantine", "backups"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base


@dataclass(frozen=True)
class ScanConfig:
    root: Path
    data_dir: Path
    max_file_mb: float = 50.0
    workers: int = field(default_factory=lambda: min(16, (os.cpu_count() or 4) + 4))
    excludes: tuple[str, ...] = ()
    follow_symlinks: bool = False
    use_cache: bool = True

    @property
    def max_file_bytes(self) -> int:
        return int(self.max_file_mb * 1024 * 1024)
