from __future__ import annotations

from pathlib import Path

import pytest

from guardscan import engine
from guardscan.config import ScanConfig
from guardscan.models import ScanReport
from tests.threats import write_samples

CLEAN_DIR = Path(__file__).parent.parent / "src" / "guardscan" / "gate" / "corpus_clean"


def scan(root: Path, data_dir: Path, **kwargs: object) -> ScanReport:
    return engine.run(ScanConfig(root=root, data_dir=data_dir, **kwargs))  # type: ignore[arg-type]


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    d = tmp_path / "gshome"
    for sub in ("rules/custom", "rules/staging", "rules/disabled", "quarantine", "backups"):
        (d / sub).mkdir(parents=True)
    return d


@pytest.fixture(scope="session")
def threat_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("threats")
    write_samples(root)
    return root


@pytest.fixture(scope="session")
def threat_report(threat_dir: Path, tmp_path_factory: pytest.TempPathFactory) -> ScanReport:
    return scan(threat_dir, tmp_path_factory.mktemp("home"))
