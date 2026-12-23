"""guardscan fix: source only, strict diff application against the redacted view, backup + atomic write."""

from __future__ import annotations

import json
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from typer.testing import CliRunner

from guardscan import cli
from guardscan.ai import fix as fixer
from guardscan.ai.providers import ProviderChoice, ProviderError
from guardscan.config import ScanConfig
from guardscan.engine import Scanner
from tests.fixtures.builders import build_pe
from tests.threats import J

KEY = J(["AKIA", "Q3ZL7RTW4PXN2M5K"])
LOADER = (
    "import base64\n"
    "\n"
    f"AWS_KEY = '{KEY}'\n"
    "\n"
    "def helper():\n"
    "    return 42\n"
    "\n"
    'payload = base64.b64decode("cHJpbnQoMSk=")\n'
    "exec(payload)\n"
    "print(helper())\n"
)
GOOD_DIFF = (
    "--- a/loader.py\n+++ b/loader.py\n@@ -3,7 +3,7 @@\n"
    " AWS_KEY = 'AKIA...[redacted, 16 chars]'\n \n def helper():\n     return 42\n \n"
    '-payload = base64.b64decode("cHJpbnQoMSk=")\n-exec(payload)\n+# removed: decoded payload execution\n'
    " print(helper())\n"
)


@dataclass
class FakeProvider:
    replies: list[str]
    name: str = "fake"
    model: str = "fake-1"
    remote: bool = False
    users: list[str] = field(default_factory=list)

    def complete(self, system: str, user: str, schema: dict[str, object]) -> str:
        self.users.append(user)
        return self.replies.pop(0)


def reply(diff: str) -> str:
    return json.dumps({"explanation": "Removed the decoded exec.", "diff": diff})


@pytest.fixture
def loader(tmp_path: Path) -> Path:
    path = tmp_path / "loader.py"
    path.write_text(LOADER, newline="\n")
    return path


@pytest.fixture
def scanner(tmp_path: Path, data_dir: Path) -> Scanner:
    return Scanner(ScanConfig(root=tmp_path, data_dir=data_dir))


def test_refuses_non_source(tmp_path: Path) -> None:
    cases = {
        "tool.exe": build_pe(),
        "a.py": b"print(1)\x00\x00",
        "notes.txt": b"hello",
        "b.py": "x = 'é'".encode("latin-1"),
    }
    for name, data in cases.items():
        (tmp_path / name).write_bytes(data)
        with pytest.raises(fixer.FixRefused):
            fixer.load_source(tmp_path / name)
    (tmp_path / "big.py").write_text("x = 1\n" * 2000)
    with pytest.raises(fixer.FixRefused, match="larger"):
        fixer.load_source(tmp_path / "big.py")


def test_secret_never_sent_and_preserved(loader: Path, scanner: Scanner) -> None:
    fake = FakeProvider([reply(GOOD_DIFF)])
    proposal = fixer.propose(fake, scanner, fixer.load_source(loader))
    assert KEY not in fake.users[0] and "[redacted, 16 chars]" in fake.users[0]
    assert KEY in proposal.new_text, "context line keeps the real value"
    assert KEY not in proposal.display_diff and "-exec(payload)" in proposal.display_diff
    assert "exec(" not in proposal.new_text
    assert sorted(f.rule_id for f in proposal.before) == ["GS-PY-001", "GS-SEC-001"]
    assert [f.rule_id for f in proposal.after] == ["GS-SEC-001"], "the hardcoded key is still reported"


def test_rejects_bad_patches_then_retries(loader: Path, scanner: Scanner) -> None:
    placeholder = GOOD_DIFF.replace("+# removed: decoded payload execution", "+KEY = 'AKIA...[redacted, 16 chars]'")
    mismatch = GOOD_DIFF.replace(" def helper():", " def helpr():")
    two_files = GOOD_DIFF + "--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-x\n+y\n"
    syntax = GOOD_DIFF.replace("+# removed: decoded payload execution", "+def broken(:")
    no_gain = GOOD_DIFF.replace(
        "+# removed: decoded payload execution", '+payload = base64.b64decode("cHJpbnQoMSk=")\n+exec(payload)'
    )
    for bad, why in (
        (placeholder, "redaction placeholder"),
        (mismatch, r"expects 'def helpr\(\):'"),
        (two_files, "more than one file"),
        (syntax, "does not parse"),
        (no_gain, "does not reduce"),
    ):
        fake = FakeProvider([reply(bad), reply(bad)])
        with pytest.raises(ProviderError, match=why):
            fixer.propose(fake, scanner, fixer.load_source(loader))
        assert "previous answer was rejected" in fake.users[1]
    fake = FakeProvider(["nonsense", reply(GOOD_DIFF)])
    assert [f.rule_id for f in fixer.propose(fake, scanner, fixer.load_source(loader)).after] == ["GS-SEC-001"]


def test_write_fix_backup_mode_and_race(loader: Path, scanner: Scanner, data_dir: Path) -> None:
    if sys.platform != "win32":
        loader.chmod(0o640)
    mode = stat.S_IMODE(loader.stat().st_mode)
    src = fixer.load_source(loader)
    proposal = fixer.propose(FakeProvider([reply(GOOD_DIFF)]), scanner, src)
    backup = fixer.write_fix(src, proposal.new_text, data_dir / "backups")
    assert backup.read_text() == LOADER and loader.read_text() == proposal.new_text
    assert stat.S_IMODE(loader.stat().st_mode) == mode
    assert backup.name.endswith(f"_{src.sha256[:8]}_loader.py")
    assert [p.name for p in loader.parent.iterdir() if p.name.endswith(".guardscan-tmp")] == []
    with pytest.raises(fixer.PatchError, match="changed since"):
        fixer.write_fix(src, proposal.new_text, data_dir / "backups")


def test_crlf_files_keep_line_endings(tmp_path: Path, scanner: Scanner) -> None:
    path = tmp_path / "loader.py"
    path.write_bytes(LOADER.replace("\n", "\r\n").encode())
    proposal = fixer.propose(FakeProvider([reply(GOOD_DIFF)]), scanner, fixer.load_source(path))
    assert "\r\n" in proposal.new_text and "\n" not in proposal.new_text.replace("\r\n", "")


def test_cli_fix_needs_explicit_approval(loader: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    monkeypatch.setattr(
        cli.providers, "make_provider", lambda *a, **k: ProviderChoice(FakeProvider([reply(GOOD_DIFF)]))
    )
    runner = CliRunner()
    declined = runner.invoke(cli.app, ["fix", str(loader), "--data-dir", str(home), "--ascii"])
    assert declined.exit_code == 1 and "not applied; the file is unchanged" in declined.output
    assert loader.read_text() == LOADER and KEY not in declined.output
    assert "MEDIUM+ findings: 2 (GS-PY-001, GS-SEC-001) -> 1 (GS-SEC-001)" in declined.output

    monkeypatch.setattr(
        cli.providers, "make_provider", lambda *a, **k: ProviderChoice(FakeProvider([reply(GOOD_DIFF)]))
    )
    monkeypatch.setattr(cli, "_confirm", lambda prompt: True)
    applied = runner.invoke(cli.app, ["fix", str(loader), "--data-dir", str(home), "--ascii"])
    assert applied.exit_code == 0 and "patched" in applied.output
    assert "exec(" not in loader.read_text() and len(list((home / "backups").iterdir())) == 1

    exe = tmp_path / "tool.exe"
    exe.write_bytes(build_pe())
    refused = runner.invoke(cli.app, ["fix", str(exe), "--data-dir", str(home)])
    assert refused.exit_code == 2 and "binary" in refused.output
