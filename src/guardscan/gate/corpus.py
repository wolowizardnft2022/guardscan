"""Clean corpus shared by the false-positive tests and the rule gate."""

from __future__ import annotations

import sysconfig
from collections.abc import Iterator
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent.parent
CORPUS_DIR = Path(__file__).resolve().parent / "corpus_clean"
# Package parts that *define* detections (patterns, rule text, magic constants) are not "clean code".
_DETECTION_DEFS = frozenset({"analyzers", "rules", "binary", "host", "gate", "__pycache__"})
_DETECTION_FILES = frozenset({"redact.py", "yara_engine.py"})

STDLIB_MODULES = (
    "argparse.py",
    "base64.py",
    "calendar.py",
    "configparser.py",
    "csv.py",
    "dataclasses.py",
    "difflib.py",
    "enum.py",
    "fnmatch.py",
    "fractions.py",
    "functools.py",
    "getpass.py",
    "gettext.py",
    "glob.py",
    "gzip.py",
    "heapq.py",
    "hmac.py",
    "imaplib.py",
    "inspect.py",
    "ipaddress.py",
    "mimetypes.py",
    "netrc.py",
    "pdb.py",
    "pickle.py",
    "platform.py",
    "pprint.py",
    "pty.py",
    "queue.py",
    "random.py",
    "secrets.py",
    "selectors.py",
    "shlex.py",
    "shutil.py",
    "smtplib.py",
    "socket.py",
    "socketserver.py",
    "ssl.py",
    "statistics.py",
    "string.py",
    "subprocess.py",
    "tarfile.py",
    "tempfile.py",
    "textwrap.py",
    "threading.py",
    "timeit.py",
    "tokenize.py",
    "trace.py",
    "typing.py",
    "uuid.py",
    "webbrowser.py",
    "zipapp.py",
    "zipfile/__init__.py",
    "json/__init__.py",
    "logging/__init__.py",
    "http/server.py",
    "http/client.py",
    "email/utils.py",
    "urllib/request.py",
    "asyncio/subprocess.py",
    "multiprocessing/connection.py",
)


def clean_files() -> Iterator[tuple[str, Path]]:
    """(group, path) for every clean sample: shipped corpus, guardscan's own source, real stdlib modules."""
    for path in sorted(CORPUS_DIR.iterdir()):
        if path.is_file():
            yield "corpus_clean", path
    for path in sorted(PACKAGE_DIR.rglob("*.py")):
        rel = path.relative_to(PACKAGE_DIR)
        if rel.parts[0] not in _DETECTION_DEFS and path.name not in _DETECTION_FILES:
            yield "guardscan_source", path
    stdlib = Path(sysconfig.get_paths()["stdlib"])
    for rel_name in STDLIB_MODULES:
        path = stdlib / rel_name
        if path.is_file():
            yield "stdlib", path
