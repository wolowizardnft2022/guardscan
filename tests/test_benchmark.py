"""1,000-file benchmark (~15 MB, mixed clean/threat/binary). Loose CI bounds; local targets are printed."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from guardscan import engine
from guardscan.config import ScanConfig
from guardscan.db import Database
from tests.conftest import CLEAN_DIR
from tests.threats import samples

pytestmark = pytest.mark.bench
CI_COLD_S, CI_WARM_S = 20.0, 4.0
LOCAL_COLD_S, LOCAL_WARM_S = 5.0, 1.0


def build_corpus(root: Path) -> int:
    clean = [(p.name, p.read_bytes()) for p in sorted(CLEAN_DIR.iterdir())]
    threats = list(samples().items())
    planted = 0
    for i in range(1000):
        folder = root / f"pkg{i % 40}"
        folder.mkdir(parents=True, exist_ok=True)
        if i % 25 == 0:
            rel, data = threats[(i // 25) % len(threats)]
            (folder / f"{i}_{Path(rel).name}").write_bytes(data)
            planted += 1
        elif i % 10 == 0:
            (folder / f"blob{i}.bin").write_bytes(os.urandom(128 * 1024))
        else:
            name, data = clean[i % len(clean)]
            (folder / f"{i}_{name}").write_bytes(data * 6)
    return planted


def test_thousand_files(tmp_path: Path, data_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "bench"
    planted = build_corpus(root)
    size_mb = sum(p.stat().st_size for p in root.rglob("*") if p.is_file()) / 1e6
    cfg = ScanConfig(root=root, data_dir=data_dir)
    db = Database(data_dir / "guardscan.db")
    try:
        start = time.perf_counter()
        cold = engine.run(cfg, db=db)
        cold_s = time.perf_counter() - start
        start = time.perf_counter()
        warm = engine.run(cfg, db=db)
        warm_s = time.perf_counter() - start
    finally:
        db.close()
    flagged = {r.path for r in cold.results if r.max_severity is not None and r.max_severity.rank >= 3}
    with capsys.disabled():
        print(
            f"\n[bench] 1000 files / {size_mb:.1f} MB: cold {cold_s:.2f}s (local target < {LOCAL_COLD_S:g}s), "
            f"warm {warm_s:.2f}s (local target < {LOCAL_WARM_S:g}s), {len(flagged)} HIGH+ files of {planted} planted"
        )
    assert cold.files_scanned == 1000 and warm.files_cached == 1000
    assert len(flagged) >= planted - 2, "nearly every planted threat must be HIGH+ (a few samples are MEDIUM by design)"
    assert cold_s < CI_COLD_S and warm_s < CI_WARM_S
