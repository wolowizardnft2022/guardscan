import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run(cmd: list[str]) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True, cwd=ROOT)


def lint() -> None:
    run([sys.executable, "-m", "ruff", "check", "."])


def test() -> None:
    run([sys.executable, "-m", "pytest", "-q"])


def build_docs() -> None:
    out = ROOT / "site"
    out.mkdir(exist_ok=True)
    template = (ROOT / "docs" / "index.tpl").read_text()
    rendered = eval(compile("f" + repr(template), "<template>", "eval"), {"version": "1.2.0"})
    (out / "index.html").write_text(rendered)


if __name__ == "__main__":
    {"lint": lint, "test": test, "docs": build_docs}[sys.argv[1]]()
