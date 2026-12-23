"""Supply-chain check: lockfile packages against OSV.dev (malicious packages and known vulnerabilities).

Only ecosystem + package name + exact version leave the machine. Packages resolved from a private registry, a git
URL or a local path are never sent (their names can reveal internal projects); they are counted instead.
Lockfiles are parsed as text/JSON/TOML: nothing is installed, imported or executed.
"""

from __future__ import annotations

import json
import math
import os
import re
import tomllib
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from guardscan.models import FileResult, Finding, Severity
from guardscan.walker import Ignorer, load_ignore_file

QUERY_BATCH = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"
BATCH_SIZE = 1000  # OSV querybatch limit
MAX_LOCKFILE = 50 * 1024 * 1024
MAX_DETAILS = 2000
ENGINE = "osv"

LOCKFILES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
}
SKIP_DIRS = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    ".tox",
    ".nox",
    "bower_components",
}
_PUBLIC_NPM = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/", "https://registry.npmmirror.com/")
_PUBLIC_PYPI = ("https://pypi.org/", "https://files.pythonhosted.org/")


class DepsError(Exception):
    pass


@dataclass(frozen=True)
class Package:
    ecosystem: str  # OSV ecosystem: "npm" | "PyPI"
    name: str
    version: str
    lockfile: str  # display path
    line: int | None = None


@dataclass
class Parsed:
    packages: list[Package] = field(default_factory=list)
    private: int = 0  # not sent: private registry / git / path / workspace
    unpinned: int = 0  # requirements lines without an exact == pin


# ------------------------------------------------------------------------------------------ discovery
def find_lockfiles(root: Path, excludes: Iterable[str] = ()) -> list[Path]:
    """Lockfiles under root, honouring --exclude and .guardscanignore exactly like `scan`."""
    if root.is_file():
        return [root]
    ignorer = Ignorer(tuple(excludes) + load_ignore_file(root))
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)

        def rel(name: str, here: Path = here) -> str:
            return (here / name).relative_to(root).as_posix()

        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not ignorer.ignored(d, rel(d)))
        for name in sorted(filenames):
            lockfile = name in LOCKFILES or (name.startswith("requirements") and name.endswith(".txt"))
            if lockfile and not ignorer.ignored(name, rel(name)):
                found.append(here / name)
    return found


def parse(path: Path, display: str) -> Parsed:
    if path.stat().st_size > MAX_LOCKFILE:
        raise DepsError(f"{display}: larger than {MAX_LOCKFILE // 2**20} MB, not parsed")
    text = path.read_text(encoding="utf-8", errors="replace")
    name = path.name
    try:
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            return _npm_lock(text, display)
        if name == "yarn.lock":
            return _yarn_lock(text, display)
        if name == "pnpm-lock.yaml":
            return _pnpm_lock(text, display)
        if name in ("poetry.lock", "uv.lock"):
            return _toml_lock(text, display, uv=name == "uv.lock")
        if name == "Pipfile.lock":
            return _pipfile_lock(text, display)
        return _requirements(text, display)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:  # json/toml errors are ValueError subclasses
        raise DepsError(f"{display}: cannot parse ({type(exc).__name__}: {exc})") from exc


class _Lines:
    """First line number at which a needle appears (1-based), for clickable locations."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def find(self, needle: str) -> int | None:
        at = self.text.find(needle)
        if at < 0:
            return None
        lo, hi = 0, len(self.starts)
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if self.starts[mid] <= at:
                lo = mid
            else:
                hi = mid
        return lo + 1


def _npm_lock(text: str, display: str) -> Parsed:
    data = json.loads(text)
    lines, out = _Lines(text), Parsed()
    if isinstance(data.get("packages"), dict):  # lockfileVersion 2/3
        for key, meta in data["packages"].items():
            if not key or not isinstance(meta, dict):
                continue  # "" is the root project
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            version, resolved = meta.get("version"), str(meta.get("resolved") or "")
            if meta.get("link") or not version or (resolved and not resolved.startswith(_PUBLIC_NPM)):
                out.private += 1
                continue
            out.packages.append(Package("npm", name, version, display, lines.find(f'"{key}"')))
        return out

    def walk(deps: dict) -> None:  # lockfileVersion 1
        for name, meta in deps.items():
            version, resolved = str(meta.get("version") or ""), str(meta.get("resolved") or "")
            if not re.match(r"^\d", version) or (resolved and not resolved.startswith(_PUBLIC_NPM)):
                out.private += 1
            else:
                out.packages.append(Package("npm", name, version, display, lines.find(f'"{name}"')))
            walk(meta.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    return out


_YARN_HEAD = re.compile(r'^(?P<specs>"?[^\s].*?):\s*$')
_YARN_VERSION = re.compile(r'^\s+version:?\s+"?(?P<v>[^"\s]+)"?\s*$')
_YARN_RESOLVED = re.compile(r'^\s+(?:resolved|resolution):?\s+"?(?P<r>[^"\s]+)"?\s*$')


def _spec_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)  # skip the scope's leading "@"
    return spec[:at] if at > 0 else spec


def _yarn_lock(text: str, display: str) -> Parsed:
    out = Parsed()
    block: tuple[str, int] | None = None
    version = resolved = None

    def flush() -> None:
        if block is None or version is None:
            return
        name, line = block
        public = resolved is None or resolved.startswith(_PUBLIC_NPM) or re.search(r"@npm:\d", resolved)
        if "@workspace:" in name or "@patch:" in name or "use.local" in version or not public:
            out.private += 1
        else:
            out.packages.append(Package("npm", name, version, display, line))

    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            flush()
            head = _YARN_HEAD.match(raw)
            first = head.group("specs").split(",")[0] if head else ""
            block = None if not head or first.strip('"') == "__metadata" else (_spec_name(first), number)
            version = resolved = None
            continue
        if (m := _YARN_VERSION.match(raw)) and raw.startswith("  ") and not raw.startswith("   "):
            version = m.group("v")
        elif (m := _YARN_RESOLVED.match(raw)) and raw.startswith("  ") and not raw.startswith("   "):
            resolved = m.group("r")
    flush()
    return out


_PNPM_KEY = re.compile(r"^  '?/?(?P<key>(?:@[^/@\s]+/)?[^/@\s]+[@/]\d[^:'\s]*)'?:\s*$")


def _pnpm_lock(text: str, display: str) -> Parsed:
    out, seen, section = Parsed(), set(), None
    for number, raw in enumerate(text.splitlines(), 1):
        if raw and not raw[0].isspace():
            section = raw.split(":", 1)[0]
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = _PNPM_KEY.match(raw)
        if not m:
            if section == "packages" and raw.startswith("  ") and not raw.startswith("   ") and raw.strip():
                out.private += 1  # top-level key that is not name@semver: link:, file:, git, tarball URL
            continue
        key = re.sub(r"[(_].*$", "", m.group("key"))  # drop peer-dependency suffixes
        at = key.rfind("@") if "@" in key[1:] else -1
        name, version = (key[:at], key[at + 1 :]) if at > 0 else key.rsplit("/", 1)
        if (name, version) not in seen:
            seen.add((name, version))
            out.packages.append(Package("npm", name, version, display, number))
    return out


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _toml_lock(text: str, display: str, *, uv: bool) -> Parsed:
    data, lines, out = tomllib.loads(text), _Lines(text), Parsed()
    for pkg in data.get("package", []):
        name, version, source = pkg.get("name"), pkg.get("version"), pkg.get("source") or {}
        if not name or not version or not _public_source(source, uv=uv):
            out.private += 1
            continue
        out.packages.append(Package("PyPI", _pypi_name(name), version, display, lines.find(f'name = "{name}"')))
    return out


def _public_source(source: dict, *, uv: bool) -> bool:
    """uv: public only with a pypi.org registry. poetry: public when there is no source table at all."""
    if uv:
        return str(source.get("registry") or "").startswith(_PUBLIC_PYPI)
    return not source or str(source.get("url") or "").startswith(_PUBLIC_PYPI)


def _pipfile_lock(text: str, display: str) -> Parsed:
    data, lines, out = json.loads(text), _Lines(text), Parsed()
    for group in ("default", "develop"):
        for name, meta in (data.get(group) or {}).items():
            version = str(meta.get("version") or "")
            if not version.startswith("==") or meta.get("git") or meta.get("path") or meta.get("file"):
                out.private += 1
                continue
            out.packages.append(Package("PyPI", _pypi_name(name), version[2:], display, lines.find(f'"{name}"')))
    return out


_REQ = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*(?P<v>[A-Za-z0-9.+!_-]+)")


def _requirements(text: str, display: str) -> Parsed:
    out = Parsed()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", "--")):
            continue
        m = _REQ.match(line)
        if m:
            out.packages.append(Package("PyPI", _pypi_name(m.group("name")), m.group("v"), display, number))
        elif "://" in line or line.startswith((".", "/")) or " @ " in line:
            out.private += 1
        else:
            out.unpinned += 1
    return out


# ------------------------------------------------------------------------------------------- scoring
_V3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.x base score from a vector string (FIRST specification formula)."""
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _V3["CIA"][m["C"]]) * (1 - _V3["CIA"][m["I"]]) * (1 - _V3["CIA"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        exploit = 8.22 * _V3["AV"][m["AV"]] * _V3["AC"][m["AC"]] * pr * _V3["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    raw = min((1.08 if changed else 1.0) * (impact + exploit), 10.0)
    as_int = round(raw * 100000)
    return as_int / 100000.0 if as_int % 10000 == 0 else (math.floor(as_int / 10000) + 1) / 10.0


def _from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


_LABEL = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


# OSV marks malware three ways. MAL-* (OpenSSF malicious-packages) is only one: the famous real incidents
# (event-stream 3.3.6, ua-parser-js 0.7.29, PyPI ctx 0.2.6) are GHSA records carrying CWE-506 or, for ctx, only a
# GitHub "Embedded Malicious Code in ..." summary. The summary match is anchored so "malware detection bypass" CVEs
# do not count.
_MALWARE_SUMMARY = re.compile(r"^\s*(embedded\s+)?(malicious\s+code|malware)\s+(in|found\s+in)\b", re.IGNORECASE)


def is_malicious(vuln: dict) -> bool:
    ids = [vuln.get("id", ""), *(vuln.get("aliases") or [])]
    cwes = (vuln.get("database_specific") or {}).get("cwe_ids") or []
    return (
        any(i.startswith("MAL-") for i in ids)
        or "CWE-506" in cwes
        or bool(_MALWARE_SUMMARY.match(str(vuln.get("summary") or "")))
    )


def severity_of(vuln: dict) -> tuple[Severity, str]:
    if is_malicious(vuln):
        return Severity.CRITICAL, "malicious package"
    label = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if label in _LABEL:
        return _LABEL[label], label.lower()
    for entry in vuln.get("severity") or []:
        if str(entry.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_score(str(entry.get("score", "")))
            if score is not None:
                return _from_score(score), f"CVSS {score:.1f}"
    return Severity.MEDIUM, "severity not published"


def fixed_versions(vuln: dict, pkg: Package) -> list[str]:
    fixed: list[str] = []
    for affected in vuln.get("affected") or []:
        package = affected.get("package") or {}
        if package.get("ecosystem") != pkg.ecosystem:
            continue
        if _norm(pkg, package.get("name", "")) != _norm(pkg, pkg.name):
            continue
        for rng in affected.get("ranges") or []:
            fixed += [e["fixed"] for e in rng.get("events") or [] if "fixed" in e]
    return sorted(set(fixed))


def _norm(pkg: Package, name: str) -> str:
    return _pypi_name(name) if pkg.ecosystem == "PyPI" else name


# --------------------------------------------------------------------------------------------- OSV
class Osv:
    def __init__(self, client: httpx.Client, cache_dir: Path | None = None) -> None:
        self.client = client
        self.cache_dir = cache_dir

    def query(self, packages: list[Package]) -> dict[Package, list[dict]]:
        """{package: [{id, modified}, ...]} for every package OSV knows something about."""
        hits: dict[Package, list[dict]] = {}
        unique = list(dict.fromkeys(packages))
        for start in range(0, len(unique), BATCH_SIZE):
            chunk = unique[start : start + BATCH_SIZE]
            pending = [
                (p, {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}) for p in chunk
            ]
            while pending:
                results = self._post({"queries": [q for _, q in pending]})
                if len(results) != len(pending):
                    raise DepsError("OSV returned a result count that does not match the query")
                again = []
                for (pkg, q), result in zip(pending, results, strict=True):
                    hits.setdefault(pkg, []).extend(result.get("vulns") or [])
                    if result.get("next_page_token"):
                        again.append((pkg, {**q, "page_token": result["next_page_token"]}))
                pending = again
        return {p: v for p, v in hits.items() if v}

    def details(self, refs: Iterable[dict]) -> dict[str, dict]:
        wanted = {r["id"]: str(r.get("modified", "")) for r in refs}
        if len(wanted) > MAX_DETAILS:
            raise DepsError(f"{len(wanted)} advisories exceed the {MAX_DETAILS} detail limit")
        with ThreadPoolExecutor(max_workers=8) as pool:
            return dict(zip(wanted, pool.map(lambda i: self._vuln(i, wanted[i]), wanted), strict=True))

    def _post(self, body: dict) -> list[dict]:
        try:
            response = self.client.post(QUERY_BATCH, json=body, timeout=60)
            response.raise_for_status()
            return response.json()["results"]
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise DepsError(f"OSV query failed: {exc}") from exc

    def _vuln(self, vuln_id: str, modified: str) -> dict:
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,80}", vuln_id):
            raise DepsError(f"unexpected advisory id from OSV: {vuln_id!r}")
        cached = self.cache_dir / f"{vuln_id}.json" if self.cache_dir else None
        if cached is not None and cached.is_file():
            try:
                data = json.loads(cached.read_text(encoding="utf-8"))
                if data.get("modified") == modified:
                    return data
            except ValueError:
                pass
        try:
            response = self.client.get(VULN_URL.format(vuln_id), timeout=60)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise DepsError(f"OSV advisory {vuln_id} failed: {exc}") from exc
        if cached is not None:
            cached.parent.mkdir(parents=True, exist_ok=True)
            tmp = cached.with_suffix(".tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            tmp.replace(cached)
        return data


# ------------------------------------------------------------------------------------------ findings
def findings_for(pkg: Package, vulns: list[dict]) -> list[Finding]:
    """One finding per distinct issue (OSV often lists the same flaw as GHSA + PYSEC/CVE aliases)."""
    live = [v for v in vulns if not v.get("withdrawn")]
    live.sort(key=lambda v: (not is_malicious(v), not v["id"].startswith("GHSA-"), v["id"]))
    seen: set[str] = set()
    out: list[Finding] = []
    for vuln in live:
        ids = {vuln["id"], *(vuln.get("aliases") or [])}
        if ids & seen:
            continue
        seen |= ids
        severity, basis = severity_of(vuln)
        malicious = is_malicious(vuln)
        fixed = fixed_versions(vuln, pkg)
        summary = str(vuln.get("summary") or vuln.get("details") or "").strip().splitlines()
        aliases = sorted(a for a in vuln.get("aliases") or [] if a.startswith(("CVE-", "MAL-", "GHSA-")))
        if malicious:
            action = (
                "Remove it now; treat machines that installed it as compromised and rotate their secrets and tokens"
            )
        elif fixed:
            action = f"Upgrade to {', '.join(fixed[-3:])} or later"
        else:
            action = "No fixed version published: assess exposure, pin away or replace the package"
        out.append(
            Finding(
                path=pkg.lockfile,
                rule_id=vuln["id"],
                severity=severity,
                category="malicious-package" if malicious else "vulnerable-dependency",
                engine=ENGINE,
                line=pkg.line,
                evidence=f"{pkg.name}@{pkg.version} ({pkg.ecosystem})",
                reason=(summary[0][:200] if summary else "No summary")
                + f" [{basis}{'; ' + ', '.join(aliases[:3]) if aliases else ''}]",
                action=action,
            )
        )
    return out


@dataclass
class DepsResult:
    results: list[FileResult]
    packages: int
    private: int
    unpinned: int
    errors: list[str]


def check(
    root: Path,
    osv: Osv,
    *,
    excludes: Iterable[str] = (),
    on_status: Callable[[str], None] | None = None,
) -> DepsResult:
    base = root if root.is_dir() else root.parent
    parsed: dict[Path, tuple[str, Parsed]] = {}
    errors: list[str] = []
    for path in find_lockfiles(root, excludes):
        display = path.relative_to(base).as_posix() if path.is_relative_to(base) else str(path)
        try:
            parsed[path] = (display, parse(path, display))
        except (DepsError, OSError) as exc:
            errors.append(str(exc))
    packages = [p for _, item in parsed.values() for p in item.packages]
    if on_status:
        on_status(f"querying OSV.dev for {len(set(packages))} package versions (name + version only)...")
    hits = osv.query(packages) if packages else {}
    details = osv.details(ref for refs in hits.values() for ref in refs) if hits else {}
    results = []
    for path, (display, item) in parsed.items():
        findings = [
            f
            for pkg in dict.fromkeys(item.packages)
            for f in findings_for(pkg, [details[r["id"]] for r in hits.get(pkg, [])])
        ]
        results.append(FileResult(path=display, size=path.stat().st_size, findings=findings))
    return DepsResult(
        results=results,
        packages=len(set(packages)),
        private=sum(i.private for _, i in parsed.values()),
        unpinned=sum(i.unpinned for _, i in parsed.values()),
        errors=errors,
    )
