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

from . import reqfile
from .claude_hook import is_default_index, locally_listed, normalize, split_pip_version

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


def _parse_requirements_txt(path: Path, problems: list[str], constraint: bool = False,
                            named: tuple = ()) -> list[PackageSpec]:
    """Parse requirements.txt format (pip, uv pip, pip-tools). What could not be
    read is added to `problems`. With `constraint` it is a constraints file:
    its pins install nothing, the files it names with `-r` do. `named`: what the
    same command installs besides this file."""
    pins: list[tuple[str, str]] = []
    packages = _read_requirements(path, problems, constraint, (), set(), pins)
    return packages + _pinned(pins, packages, named)


def _pinned(pins: list[tuple[str, str]], packages: list[PackageSpec], named: tuple) -> list[PackageSpec]:
    """What the constraints files of a command add to check."""
    # a constraint decides which version of a package named here is installed
    known = {normalize("pip", name) for name in named} | {normalize("pip", p.name) for p in packages}
    found = [pin for pin in pins if normalize("pip", pin[0]) in known]
    # a pin nobody names may still be installed, as a dependency: held against
    # this machine's own blocklist only, a constraints file can be very long
    others = [(name, split_pip_version(version)[0]) for name, version in pins
              if normalize("pip", name) not in known]
    found += [(name, "==" + version) for name, version in
              locally_listed([(name, version) for name, version in others if version])]
    return [PackageSpec(name=name, version=version) for name, version in dict.fromkeys(found)]


# a name, its extras, and what follows them
_REQUIREMENT = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


def _read_utf8(path: Path, problems: list[str]) -> str:
    """The file's text. That it is in another encoding is added to `problems`."""
    try:
        return path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        problems.append(f"{_shown(path.name)} is not written in UTF-8")
        content = _read_text(path)
        return "" if "\0" in content else content   # UTF-16 or UTF-32: no line of it can be read


def _read_requirements(path: Path, problems: list[str], constraint: bool, stack: tuple, done: set,
                       pins: list[tuple[str, str]], strict: bool = False) -> list[PackageSpec]:
    """`stack`: the files being read, outermost first; `done`: every file read so
    far (each is read once); `pins`: (name, version) lines of constraints files;
    `strict`: an environment.yml leads here, see _read_lines."""
    return _read_lines(_read_utf8(path, problems), path, problems, constraint, stack, done, pins, strict)


def _address(requirement: str) -> Optional[str]:
    """The web or git address in a requirement, None when it has none. As it may be
    shown: without user name, password, query and fragment."""
    at = requirement.find("://")
    if at >= 0:
        kind = re.search(r"[\w.+-]*$", requirement[max(0, at - 20):at]).group() + "://"
        rest, port = requirement[at + 3:], r"(:\d{1,5})?"
    else:                                   # git@host:me/repo.git
        found = re.search(r"(?:^|[\s@])git\+|(?=@[\w.-]+:)", requirement, re.I)
        if not found:
            return None
        kind, rest, port = "", requirement[found.end():], r"(:.*)?"
    whole = (rest.split() or [""])[0]
    first, slash, path = re.split(r"[?#]", whole)[0].partition("/")
    host = first.rpartition("@")[2]
    # a password with a "/", "?" or "#" in it: what looks like the host is not it
    if not re.fullmatch(r"[\w.-]*" + port, host) or ("." not in host and "@" in whole[len(first):]):
        return kind + "..."
    return _shown((kind + host + slash + path)[:200])


def _read_lines(content: str, path: Path, problems: list[str], constraint: bool, stack: tuple, done: set,
                pins: list[tuple[str, str]], strict: bool = False, numbers: tuple = ()) -> list[PackageSpec]:
    """`strict`: for an environment.yml and the files it names. Web and git addresses
    and options that change what gets installed are problems too (BUG-150).
    `numbers`: the line of `path` each line of `content` comes from, when not the same."""
    packages: list[PackageSpec] = []
    shown = _shown(path.name)
    stack += (os.path.realpath(path),)
    done.add((stack[-1], constraint))

    read = set()
    for item in reqfile.read(content):
        read.add(item.line)
        where, value = f"line {numbers[item.line - 1] if numbers else item.line} of {shown}", item.value
        if item.kind == "problem":
            problems.append(f"{where} could not be read: it {value}")
        elif item.kind == "index":
            if not is_default_index(value):
                problems.append(f"{where} uses a custom package index (another download server). Its names "
                                "cannot be checked against the public registry. If your organisation or a "
                                "project you trust runs that server, review those packages yourself; "
                                "this file never gets a full pass")
        elif item.kind in ("file", "constraints"):
            if "://" in value or value.lower().startswith("file:"):
                problems.append(f"{where} includes a file from a web address")
                continue
            included, nested = path.parent / value, item.kind == "constraints"
            try:
                real = os.path.realpath(included)
                if real in stack:
                    problems.append(f"{where} includes a file that is already being read (a loop)")
                elif (real, nested) not in done:
                    packages.extend(_read_requirements(included, problems, nested, stack, done, pins, strict))
            except (OSError, ValueError, RecursionError):
                problems.append(f"{where} includes a file that could not be read")
        elif item.kind in ("require", "editable"):
            address = re.match(r"[\w.+-]+://|git\+", value)
            outside = _address(value) if strict else None
            if outside is not None:
                problems.append(f"{where} installs from a web or git address, which cannot be checked: {outside}")
                if address or item.kind == "editable":
                    continue                # no name to look up; `name @ address` has one
            match = None if address or item.kind == "editable" else _REQUIREMENT.match(value)
            rest = match.group(2).split(";", 1)[0].strip() if match else ""
            if constraint and (address or rest.startswith("@")):
                problems.append(f"{where} takes a package from a web address")
            elif address:
                packages.append(PackageSpec(name=value, is_url=not value.startswith("git+"),
                                            is_git=value.startswith("git+")))
            elif item.kind == "editable" or value[0] in "./~" or reqfile.is_path(value):
                packages.append(PackageSpec(name=value, is_local=True))
            elif not match or not re.match(r"$|[@(<>=!~]", rest):
                problems.append(f"{where} could not be read as a package")
            else:
                name = match.group(1).lower().replace("_", "-")
                version = rest.strip("()").strip() if rest and rest[0] != "@" else None
                if not constraint:
                    packages.append(PackageSpec(name=name, version=version))
                elif version or strict:
                    pins.append((name, version))
        elif strict:
            # not the line itself: an address in it can hold a password
            problems.append(f"{where} has an option that changes what gets installed, such as --pre or --trusted-host")
    for number, _ in reqfile.joined_lines(content) if strict else ():
        if number not in read:              # `--no-binary x`: the reader has nothing to say about it
            problems.append(f"line {numbers[number - 1] if numbers else number} of {shown} has an option "
                            "stillrunning does not check, such as --no-binary")
    return packages


def _toml_reader():
    try:
        import tomllib                      # Python 3.11+
        return tomllib
    except ImportError:
        import tomli                        # a dependency on older Pythons
        return tomli


def _named(requirement: str) -> Optional[PackageSpec]:
    """`name[extra]==1.0; marker` → the package with its version (BUG-141)."""
    match = _REQUIREMENT.match(requirement.strip())
    if not match:
        return None
    rest = match.group(2).split(";", 1)[0].split(" #", 1)[0].strip()
    version = rest.strip("()").strip() if rest and rest[0] != "@" else None
    return PackageSpec(name=match.group(1).lower().replace("_", "-"), version=version or None)


def _entries(names: dict) -> list[PackageSpec]:
    """A table `name = "version"` of Poetry or pipenv. The value can also be a table
    with a `version`, or (Poetry) a list of those. A bare `1.0` is exactly that."""
    packages = []
    for name, value in names.items():
        for one in value if isinstance(value, list) and value else [value]:
            version = one.get("version") if isinstance(one, dict) else one
            version = version.strip() if isinstance(version, str) else ""
            if version[:1].isdigit() and re.fullmatch(r"[\w.+!-]+", version):
                version = "==" + version
            elif version == "*":
                version = ""
            elif version and version[0] not in "<>=!~":
                version = "~=" + version            # `^1.0`, `1.*`, `>=1 || 2`: some range
            packages.append(PackageSpec(name=name.lower().replace("_", "-"), version=version or None))
    return packages


def _parse_pyproject_toml(path: Path, problems: list[str]) -> list[PackageSpec]:
    """Every table of pyproject.toml that names packages. One that is not in the
    form its name asks for is added to `problems` (BUG-124, BUG-125)."""
    packages: list[PackageSpec] = []
    shown = _shown(path.name)
    content = _read_text(path)

    def add(names, where):
        """names: a list of requirements."""
        if not isinstance(names, list):
            problems.append(f"{shown}: {where} is not a list")
            return
        for dep in names:
            found = _named(dep) if isinstance(dep, str) else None
            if found:
                packages.append(found)
            else:
                problems.append(f"{shown}: an entry of {where} could not be read as a package")

    def table(parent, key, where):
        """→ the table parent[key], {} when there is none."""
        found = parent.get(key, {})
        if isinstance(found, dict):
            return found
        problems.append(f"{shown}: {where} is not a table")
        return {}

    try:
        data = _toml_reader().loads(content)
    except ImportError:
        for block in re.findall(r"dependencies\s*=\s*\[(.*?)\]", content, re.DOTALL):
            packages += [_named(dep) for dep in re.findall(r'"([A-Za-z0-9_][^"]*)"', block)]
        # without a TOML reader (Python 3.10 and older, tomli not installed)
        # only plain `dependencies = [...]` lists can be read
        rest = re.sub(r"(?:^|(?<=\s))dependencies\s*=\s*\[[^\[\]{}]*\]|#.*", "", content).strip()
        if re.search(r"dependencies|dependency-groups|\brequires\s*=", rest) \
                or (rest and not packages and not re.search(r"^\s*\[", rest, re.M)):
            problems.append(f"{shown}: reading it needs Python 3.11 or newer, or the tomli package")
        return packages

    project = table(data, "project", "[project]")
    add(project.get("dependencies", []), "[project] dependencies")
    for deps in table(project, "optional-dependencies", "[project.optional-dependencies]").values():
        add(deps, "[project.optional-dependencies]")

    add(table(data, "build-system", "[build-system]").get("requires", []), "[build-system] requires")

    def same(name):                         # as PEP 735 compares group names
        return re.sub(r"[-_.]+", "-", name).lower()

    groups = table(data, "dependency-groups", "[dependency-groups]")
    known = {same(name) for name in groups}
    for deps in groups.values():
        if isinstance(deps, list):
            # {include-group = "x"}: the packages of a group that is read here too
            deps = [dep for dep in deps if not (
                isinstance(dep, dict) and set(dep) == {"include-group"}
                and isinstance(dep["include-group"], str) and same(dep["include-group"]) in known)]
        add(deps, "[dependency-groups]")

    tool = table(data, "tool", "[tool]")
    poetry = table(tool, "poetry", "[tool.poetry]")
    tables = [table(poetry, key, f"[tool.poetry] {key}") for key in ("dependencies", "dev-dependencies")]
    grouped = table(poetry, "group", "[tool.poetry.group]")
    for name in grouped:
        group = table(grouped, name, "a group in [tool.poetry.group]")
        tables.append(table(group, "dependencies", "a group in [tool.poetry.group]"))
    for names in tables:
        packages += _entries({name: value for name, value in names.items() if name.lower() != "python"})

    add(table(tool, "uv", "[tool.uv]").get("dev-dependencies", []), "[tool.uv] dev-dependencies")
    pdm = table(tool, "pdm", "[tool.pdm]")
    for deps in table(pdm, "dev-dependencies", "[tool.pdm] dev-dependencies").values():
        add(deps, "[tool.pdm] dev-dependencies")
    return packages


def _parse_pipfile(path: Path) -> list[PackageSpec]:
    """Parse Pipfile format (pipenv)."""
    packages = []
    content = _read_text(path)
    try:
        data = _toml_reader().loads(content)
    except ImportError:                     # line by line, below
        data = None
    if data is not None:
        # every table but pipenv's own names packages: [docs] is a category
        for name, table in data.items():
            if name not in ("source", "requires", "scripts", "pipenv", "pipfile") and isinstance(table, dict):
                packages += _entries(table)
        return packages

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
            match = re.match(r'''^["']?([a-zA-Z0-9_-][a-zA-Z0-9._-]*)["']?\s*=\s*(.*)$''', line)
            if match:
                version = re.search(r'''^["']([^"']*)["']|\bversion\s*=\s*["']([^"']*)["']''', match.group(2))
                packages += _entries({match.group(1): (version.group(1) or version.group(2)) if version else None})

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


def _parse_environment_yml(path: Path, problems: list[str], named: tuple = ()) -> list[PackageSpec]:
    """Parse environment.yml (conda). conda writes the list under `pip:` to a
    requirements file in the same folder and gives that to pip, so it is read as
    one. What could not be read is added to `problems` (BUG-150)."""
    shown = _shown(path.name)
    content = _read_utf8(path, problems)
    try:
        import yaml
    except ImportError:
        problems.append(f"{shown}: reading it needs the PyYAML package")
        return []
    try:
        # the nodes, not the values: they have line numbers, and show a key that is there twice
        root = yaml.compose(content, Loader=yaml.SafeLoader)
    except yaml.YAMLError:
        problems.append(f"{shown} is not valid YAML")
        return []

    def unread(node):
        problems.append(f"line {node.start_mark.line + 1} of {shown} could not be read as a package")

    taken = set()                           # the same list under two names (`*alias`) is read once

    def entries(node, kind=yaml.SequenceNode):
        if isinstance(node, kind):
            again = id(node) in taken
            taken.add(id(node))
            return [] if again else node.value
        if node is not None and node.value and node.tag != "tag:yaml.org,2002:null":
            unread(node)
        return []

    packages: list[PackageSpec] = []
    pip_list = []
    for key, value in entries(root, yaml.MappingNode):
        if key.value == "<<":               # takes its keys from elsewhere in the file
            unread(key)
        for node in entries(value) if key.value == "dependencies" else ():
            if isinstance(node, yaml.MappingNode):
                for name, listed in node.value:
                    if name.value == "pip":
                        pip_list += entries(listed)
                    else:
                        unread(name)
                continue
            match = re.match(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*", node.value) if isinstance(node, yaml.ScalarNode) else None
            if match and "://" in node.value:
                problems.append(f"line {node.start_mark.line + 1} of {shown} installs from a web address, "
                                f"which cannot be checked: {_address(node.value)}")
            elif not match:
                unread(node)
            elif node.value != "pip":
                packages.append(PackageSpec(name=match.group().lower(), ecosystem="conda"))

    lines, numbers = [], []
    for node in pip_list:
        if isinstance(node, yaml.ScalarNode):
            parts = node.value.splitlines() or [""]
            lines += parts
            numbers += [node.start_mark.line + 1] * len(parts)
        else:
            unread(node)
    if lines:
        pins: list[tuple[str, str]] = []
        packages += _read_lines("\n".join(lines), path, problems, False, (), set(), pins, True, tuple(numbers))
        # every pin is looked up, as if it were named: it may come in as a dependency
        packages += _pinned(pins, packages, named + tuple(name for name, _ in pins))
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
    "pipfile": _parse_pipfile, "package_json": _parse_package_json,
    "package_lock": _parse_package_lock_json, "pnpm_lock": _parse_pnpm_lock_yaml,
    "pixi": _parse_pixi_toml, "toml_lock": _parse_toml_lock,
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
    wanted = {"pnpm_lock": ("packages", "snapshots")}.get(kind, ())
    key = None
    for line in lines:
        top = re.match(r"([\w-]+):\s*(.*)$", line)
        if top:
            key, line = top.group(1), top.group(2)
        if key in wanted and line.strip() not in ("", "[]", "{}"):
            return True
    return key is None


def names_in(path: Path, kind: Optional[str] = None) -> list[str]:
    """The names a file installs, for the constraints of the command it is part of."""
    return [spec.name for spec in read_manifest(path, kind)[0] or []
            if not (spec.is_local or spec.is_url or spec.is_git)]


def read_manifest(path: Path, kind: Optional[str] = None,
                  named: tuple = ()) -> tuple[Optional[list[PackageSpec]], list[str]]:
    """→ (packages, problems). `problems` says in plain words what could not be
    read, so that "nothing was checked" is never mistaken for "nothing to check"
    (BUG-108). packages is None when the file is missing or of a kind no parser
    reads. `kind`: read it as "requirements" or "constraints", whatever its name
    (pip does so with a file named after `-r` or `-c`). `named`: what the same
    command installs besides it; a constraints file decides their versions too."""
    kind = (kind or manifest_kind(path)) if path.exists() else None
    if kind is None:
        return None, []
    problems: list[str] = []
    try:
        if kind in ("requirements", "constraints"):
            return _parse_requirements_txt(path, problems, kind == "constraints", named), problems
        if kind == "pyproject":
            return _parse_pyproject_toml(path, problems), problems
        if kind == "conda":
            return _parse_environment_yml(path, problems, named), problems
        specs = _PARSERS[kind](path)
        if not specs and kind not in ("package_json", "package_lock") \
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
