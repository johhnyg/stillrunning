#!/usr/bin/env python3
"""
Manifest file parser for stillrunning.

Parses dependency manifests from various package managers and extracts
package specifications for security checking.

Supported formats:
- requirements.txt (pip, uv pip)
- requirements.in (pip-tools)
- pyproject.toml (poetry, pdm, uv, pip build)
- Pipfile (pipenv)
- package.json (npm, pnpm, yarn, bun)
- package-lock.json (npm ci)
- pnpm-lock.yaml (pnpm)
- environment.yml (conda)
- pixi.toml (pixi)
"""
from __future__ import annotations  # annotations stay strings: Python 3.8/3.9 can import this module

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .claude_hook import included_files

@dataclass
class PackageSpec:
    """A package specification extracted from a manifest."""
    name: str
    version: Optional[str] = None
    ecosystem: str = "pip"
    source: str = "manifest"
    is_local: bool = False
    is_url: bool = False
    is_git: bool = False

@dataclass
class ManifestCheckResult:
    """Result of checking all packages in a manifest."""
    path: Path
    packages: list[PackageSpec]
    blocked: list[tuple[PackageSpec, str]]
    suspicious: list[tuple[PackageSpec, str]]
    clean: list[PackageSpec]
    skipped: list[tuple[PackageSpec, str]]
    error: Optional[str] = None


class ManifestUnreadable(ValueError):
    """Nothing could be read from this manifest. Not the same as "it names no packages"."""


def _read_text(path: Path) -> str:
    """The file's text, without the byte order mark some editors put before the
    first line: pip, npm and the others skip it too (BUG-108)."""
    return path.read_text(encoding="utf-8-sig", errors="ignore")


def _shown(name: str) -> str:
    """A file name taken from a file, safe to print on a terminal."""
    return "".join(c if c.isprintable() else "?" for c in name)


def _parse_requirements_txt(path: Path, problems: list[str], stack: tuple = (),
                            done: Optional[set] = None) -> list[PackageSpec]:
    """Parse requirements.txt format (pip, uv pip, pip-tools). What could not be
    read is added to `problems`. `stack`: the files being read, outermost first;
    `done`: every file read so far (each is read once)."""
    packages = []
    content = _read_text(path)
    done = set() if done is None else done
    stack += (os.path.realpath(path),)
    done.add(stack[-1])

    continues = False
    for number, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        continued, continues = continues, line.endswith("\\")
        if not line or line.startswith("#") or line.startswith("-"):
            where = f"line {number} of {_shown(path.name)}"
            names = included_files(re.split(r"\s#", line, maxsplit=1)[0]) if line.startswith("-") else []
            if names is None:
                problems.append(f"{where} could not be read")
            for name in names or ():
                included = path.parent / name
                try:
                    real = os.path.realpath(included)
                    if real in stack:
                        problems.append(f"{where} includes a file that is already being read (a loop)")
                    elif real not in done:
                        packages.extend(_parse_requirements_txt(included, problems, stack, done))
                except (OSError, ValueError, RecursionError):
                    problems.append(f"{where} includes a file that could not be read")
            continue

        if line.startswith("git+") or line.startswith("https://") or line.startswith("http://"):
            packages.append(PackageSpec(name=line, is_url=True if not line.startswith("git+") else False, is_git=line.startswith("git+")))
            continue

        if line.startswith(".") or line.startswith("/") or line.startswith("~"):
            packages.append(PackageSpec(name=line, is_local=True))
            continue

        match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)(?:\[.*?\])?(?:([<>=!~]+.*))?', line)
        if match:
            name = match.group(1).lower().replace("_", "-")
            version = match.group(2) if match.group(2) else None
            packages.append(PackageSpec(name=name, version=version))
        elif not (continued and line[0] in "=<>!~;,\\"):     # the version of the line before
            problems.append(f"line {number} of {_shown(path.name)} could not be read as a package")

    return packages


def _parse_pyproject_toml(path: Path) -> list[PackageSpec]:
    """Parse pyproject.toml for dependencies."""
    packages = []
    content = _read_text(path)

    try:
        try:
            import tomllib as tomli          # Python 3.11+
        except ImportError:
            import tomli
        data = tomli.loads(content)
    except ImportError:
        deps = re.findall(r'dependencies\s*=\s*\[(.*?)\]', content, re.DOTALL)
        for dep_block in deps:
            for match in re.findall(r'"([^"]+)"', dep_block):
                pkg_match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)', match)
                if pkg_match:
                    packages.append(PackageSpec(name=pkg_match.group(1).lower().replace("_", "-")))
        # no TOML reader (Python 3.10 and older, without tomli): only plain
        # `dependencies = [...]` lists can be read
        rest = re.sub(r"dependencies\s*=\s*\[\s*\]|#.*", "", content).strip()
        if not packages and rest and ("dependencies" in rest or not re.search(r"^\s*\[", rest, re.M)):
            raise ManifestUnreadable("reading it needs Python 3.11 or newer, or the tomli package")
        return packages

    project_deps = data.get("project", {}).get("dependencies", [])
    for dep in project_deps:
        pkg_match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)', dep)
        if pkg_match:
            packages.append(PackageSpec(name=pkg_match.group(1).lower().replace("_", "-")))

    optional = data.get("project", {}).get("optional-dependencies", {})
    for group, deps in optional.items():
        for dep in deps:
            pkg_match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)', dep)
            if pkg_match:
                packages.append(PackageSpec(name=pkg_match.group(1).lower().replace("_", "-")))

    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for name in poetry_deps:
        if name.lower() != "python":
            packages.append(PackageSpec(name=name.lower().replace("_", "-")))

    poetry_dev = data.get("tool", {}).get("poetry", {}).get("dev-dependencies", {})
    for name in poetry_dev:
        packages.append(PackageSpec(name=name.lower().replace("_", "-")))

    pdm_deps = data.get("tool", {}).get("pdm", {}).get("dev-dependencies", {})
    for group, deps in pdm_deps.items() if isinstance(pdm_deps, dict) else []:
        for dep in deps:
            pkg_match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)', dep)
            if pkg_match:
                packages.append(PackageSpec(name=pkg_match.group(1).lower().replace("_", "-")))

    return packages


def _parse_pipfile(path: Path) -> list[PackageSpec]:
    """Parse Pipfile format (pipenv)."""
    packages = []
    content = _read_text(path)

    in_packages = False
    in_dev = False

    for line in content.splitlines():
        line = line.strip()
        if line == "[packages]":
            in_packages = True
            in_dev = False
            continue
        elif line == "[dev-packages]":
            in_dev = True
            in_packages = False
            continue
        elif line.startswith("["):
            in_packages = False
            in_dev = False
            continue

        if in_packages or in_dev:
            match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)\s*=', line)
            if match:
                packages.append(PackageSpec(name=match.group(1).lower().replace("_", "-")))

    return packages


def _parse_package_json(path: Path) -> list[PackageSpec]:
    """Parse package.json format (npm, pnpm, yarn, bun)."""
    packages = []
    data = json.loads(_read_text(path))

    for dep_key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = data.get(dep_key, {})
        for name in deps:
            if name.startswith("file:") or name.startswith("link:"):
                packages.append(PackageSpec(name=name, ecosystem="npm", is_local=True))
            elif name.startswith("git") or "github" in str(deps[name]):
                packages.append(PackageSpec(name=name, ecosystem="npm", is_git=True))
            else:
                # keep the spec: an exact pin ("1.14.1") must be checked as that
                # version, not as whatever is latest today
                spec = deps[name] if isinstance(deps[name], str) else None
                packages.append(PackageSpec(name=name.lower(), version=spec, ecosystem="npm"))

    return packages


def _parse_package_lock_json(path: Path) -> list[PackageSpec]:
    """Parse package-lock.json (npm ci)."""
    packages = []
    data = json.loads(_read_text(path))

    if data.get("dependencies") and not data.get("packages"):
        raise ManifestUnreadable("it is in npm's old format (lockfileVersion 1)")
    deps = data.get("packages", {})
    for pkg_path, info in deps.items():
        if not pkg_path or pkg_path == "":
            continue
        name = pkg_path.split("node_modules/")[-1] if "node_modules/" in pkg_path else pkg_path
        if name and not name.startswith("."):
            packages.append(PackageSpec(name=name.lower(), ecosystem="npm", version=info.get("version")))

    return packages


def _parse_pnpm_lock_yaml(path: Path) -> list[PackageSpec]:
    """Parse pnpm-lock.yaml."""
    packages = []
    content = _read_text(path)

    for line in content.splitlines():
        # '/@scope/name@1.2.3(peer...)': or  name@1.2.3:  — scoped names and
        # the locked version are both kept
        match = re.match(r"^\s+'?/?((?:@[^/@\s']+/)?[^@:\s'/]+)@(\d[^:('\s]*)?", line)
        if match:
            name = match.group(1).strip()
            if name and not name.startswith("."):
                packages.append(PackageSpec(name=name.lower(), ecosystem="npm",
                                            version=match.group(2)))

    return packages


def _parse_environment_yml(path: Path) -> list[PackageSpec]:
    """Parse environment.yml (conda)."""
    packages = []
    content = _read_text(path)

    in_deps = False
    in_pip = False

    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("dependencies:"):
            in_deps = True
            continue
        elif stripped.startswith("- pip:"):
            in_pip = True
            continue
        elif not line.startswith(" ") and not line.startswith("\t"):
            in_deps = False
            in_pip = False
            continue

        if in_pip and stripped.startswith("- "):
            pkg = stripped[2:].strip()
            match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)', pkg)
            if match:
                packages.append(PackageSpec(name=match.group(1).lower().replace("_", "-"), ecosystem="pip"))
        elif in_deps and stripped.startswith("- "):
            pkg = stripped[2:].strip()
            if pkg != "pip" and not pkg.startswith("pip:"):
                match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)', pkg)
                if match:
                    packages.append(PackageSpec(name=match.group(1).lower(), ecosystem="conda"))

    return packages


def _parse_pixi_toml(path: Path) -> list[PackageSpec]:
    """Parse pixi.toml."""
    packages = []
    content = _read_text(path)

    in_deps = False
    in_pypi = False

    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[dependencies]") or stripped.startswith("[target."):
            in_deps = True
            in_pypi = False
            continue
        elif stripped.startswith("[pypi-dependencies]"):
            in_pypi = True
            in_deps = False
            continue
        elif stripped.startswith("["):
            in_deps = False
            in_pypi = False
            continue

        if in_deps or in_pypi:
            match = re.match(r'^([a-zA-Z0-9_-][a-zA-Z0-9._-]*)\s*=', stripped)
            if match:
                ecosystem = "pip" if in_pypi else "conda"
                packages.append(PackageSpec(name=match.group(1).lower().replace("_", "-"), ecosystem=ecosystem))

    return packages


def _parse_toml_lock(path: Path) -> list[PackageSpec]:
    """poetry.lock / uv.lock: every [[package]] block has name and version.
    Read as text — no TOML parser is needed for these two keys."""
    packages = []
    content = _read_text(path)
    for block in re.split(r"^\[\[package\]\]\s*$", content, flags=re.M)[1:]:
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        version = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if name:
            packages.append(PackageSpec(name=name.group(1).lower(),
                                        version=f"=={version.group(1)}" if version else None))
    return packages


_REQUIREMENTS_LIKE = re.compile(r"(requirements|constraints).*\.(txt|in)$|\.(txt|in)$")


def manifest_kind(path: Path) -> Optional[str]:
    """Which parser reads this file, or None when no parser does. `pip -r`
    accepts any file name, so any .txt / .in file is read as a requirements
    file."""
    name = path.name.lower()
    exact = {
        "pyproject.toml": "pyproject", "pipfile": "pipfile", "package.json": "package_json",
        "package-lock.json": "package_lock", "npm-shrinkwrap.json": "package_lock",
        "pnpm-lock.yaml": "pnpm_lock", "environment.yml": "conda", "environment.yaml": "conda",
        "pixi.toml": "pixi", "poetry.lock": "toml_lock", "uv.lock": "toml_lock",
    }
    if name in exact:
        return exact[name]
    if _REQUIREMENTS_LIKE.search(name):
        return "requirements"
    return None


_PARSERS = {
    "requirements": _parse_requirements_txt, "pyproject": _parse_pyproject_toml,
    "pipfile": _parse_pipfile, "package_json": _parse_package_json,
    "package_lock": _parse_package_lock_json, "pnpm_lock": _parse_pnpm_lock_yaml,
    "conda": _parse_environment_yml, "pixi": _parse_pixi_toml, "toml_lock": _parse_toml_lock,
}


def _holds_more(kind: str, content: str) -> bool:
    """The line-by-line parsers found no package. Is that because the file
    names none, or because it is written in a way they do not read?"""
    lines = [line.rstrip() for line in content.splitlines()
             if line.strip() and not line.strip().startswith("#")]
    if not lines:
        return False
    if kind in ("pipfile", "pixi"):
        header = None
        for line in lines:
            if line.strip().startswith("["):
                header = line
            elif header and re.search(r"packages|dependencies", header):
                return True             # an entry in a section of packages
        return header is None
    if kind == "toml_lock":
        return "[[" in content or not any("=" in line for line in lines)
    # YAML: `key:` at the margin, its entries below it or on the same line
    wanted = {"conda": ("dependencies",), "pnpm_lock": ("packages", "snapshots")}.get(kind, ())
    key = None
    for line in lines:
        top = re.match(r"([\w-]+):\s*(.*)$", line)
        if top:
            key, line = top.group(1), top.group(2)
        if key in wanted and line.strip() not in ("", "[]", "{}", "- pip", "- pip:"):
            return True
    return key is None


def read_manifest(path: Path) -> tuple[Optional[list[PackageSpec]], list[str]]:
    """→ (packages, problems). `problems` says in plain words what could not be
    read, so that "nothing was checked" is never mistaken for "nothing to check"
    (BUG-108). packages is None when the file is missing or of a kind no parser
    reads."""
    kind = manifest_kind(path) if path.exists() else None
    if kind is None:
        return None, []
    problems: list[str] = []
    try:
        if kind == "requirements":
            return _parse_requirements_txt(path, problems), problems
        specs = _PARSERS[kind](path)
        if not specs and kind not in ("pyproject", "package_json", "package_lock") \
                and _holds_more(kind, _read_text(path)):
            raise ManifestUnreadable("it is not written in a way stillrunning can read")
        return specs, problems
    except ManifestUnreadable as exc:
        why = str(exc)
    except OSError as exc:
        why = f"it could not be opened ({exc.strerror or type(exc).__name__})"
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        why = "it is damaged or not in the format its name says"
    return [], problems + [f"{_shown(path.name)}: {why}"]


def parse_manifest(path: Path) -> list[PackageSpec]:
    """Detect the manifest type and extract package specs. An unknown or
    unreadable file gives [] here; callers that must tell that from "no
    packages" use read_manifest()."""
    return read_manifest(path)[0] or []


def parse_manifest_strict(path: Path) -> Optional[list[PackageSpec]]:
    """Like parse_manifest, but None when the file is missing or of a kind no
    parser reads, and ManifestUnreadable when nothing in it could be read."""
    specs, problems = read_manifest(path)
    if problems and not specs:
        raise ManifestUnreadable("; ".join(problems))
    return specs


def check_manifest(path: Path, check_fn=None) -> ManifestCheckResult:
    """
    Parse manifest and check each package against blocklist.

    Args:
        path: Path to the manifest file
        check_fn: Optional function(name, ecosystem) -> (status, reason)
                  If None, returns packages without checking

    Returns:
        ManifestCheckResult with per-package verdicts
    """
    specs, problems = read_manifest(path)
    packages = specs or []
    error = "; ".join(problems) or None

    blocked = []
    suspicious = []
    clean = []
    skipped = []

    if check_fn is None:
        return ManifestCheckResult(
            path=path,
            packages=packages,
            blocked=[],
            suspicious=[],
            clean=packages,
            skipped=[],
            error=error
        )

    for pkg in packages:
        if pkg.is_local or pkg.is_url or pkg.is_git:
            skipped.append((pkg, "local/url/git dependency - not checked"))
            continue

        try:
            status, reason = check_fn(pkg.name, pkg.ecosystem)
            if status == "BLOCKED":
                blocked.append((pkg, reason))
            elif status == "WARN" or status == "SUSPICIOUS":
                suspicious.append((pkg, reason))
            else:
                clean.append(pkg)
        except Exception as e:
            skipped.append((pkg, f"check failed: {e}"))

    return ManifestCheckResult(
        path=path,
        packages=packages,
        blocked=blocked,
        suspicious=suspicious,
        clean=clean,
        skipped=skipped,
        error=error
    )


def find_manifest_in_dir(directory: Path) -> Optional[Path]:
    """Find the most relevant manifest file in a directory."""
    priority = [
        "requirements.txt",
        "pyproject.toml",
        "Pipfile",
        "package.json",
        "environment.yml",
        "pixi.toml",
    ]

    for name in priority:
        candidate = directory / name
        if candidate.exists():
            return candidate

    return None
