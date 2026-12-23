"""False-positive guard: realistic clean code and real stdlib modules produce zero LOW+ findings."""

from __future__ import annotations

import shutil
import sysconfig
import zlib
from pathlib import Path

from guardscan.gate.corpus import STDLIB_MODULES
from guardscan.models import Severity
from tests.conftest import CLEAN_DIR, scan
from tests.fixtures.builders import build_elf, build_macho, build_pe


def _corpus(dest: Path) -> int:
    shutil.copytree(CLEAN_DIR, dest / "project")
    stdlib = Path(sysconfig.get_paths()["stdlib"])
    count = 0
    for rel in STDLIB_MODULES:
        src = stdlib / rel
        if src.is_file():
            target = dest / "stdlib" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, target)
            count += 1
    bins = dest / "bin"
    bins.mkdir()
    (bins / "app.exe").write_bytes(
        build_pe({"kernel32.dll": ["CreateFileW", "ReadFile", "ExitProcess"], "user32.dll": ["MessageBoxW"]})
    )
    (bins / "libok.so").write_bytes(
        build_elf(imports=["printf", "malloc"], exports=["ok_init"], interp="/lib64/ld-linux-x86-64.so.2")
    )
    (bins / "tool").write_bytes(build_macho(imports=["_printf", "_malloc"], signed=True))
    (bins / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + zlib.compress(bytes(range(256)) * 400, 9) * 3)
    return count


def test_clean_corpus_has_no_findings(tmp_path: Path, data_dir: Path) -> None:
    stdlib_count = _corpus(tmp_path / "corpus")
    assert stdlib_count >= 50
    report = scan(tmp_path / "corpus", data_dir)
    noisy = report.findings(Severity.LOW)
    assert report.files_scanned >= 60
    assert noisy == [], "\n".join(f"{f.location} {f.rule_id} {f.reason}" for f in noisy)
