#!/usr/bin/env python3
"""
npm_pip_intercept.py — Supply chain attack protection.
Intercepts npm/pip installs, checks against known-bad list, verifies hashes.

Usage:
  stillrunning-intercept pip install <package>
  stillrunning-intercept npm install <package>

Called automatically when stillrunning wraps pip/npm.

v2.4.0: Added support for poetry, pdm, pipenv, conda, pixi, bun, pnpm.
        Added manifest file parsing for requirements.txt, pyproject.toml, etc.
"""
from __future__ import annotations  # annotations stay strings: Python 3.8/3.9 can import this module

from stillrunning.apibase import api_base, api_url
from stillrunning._statedir import ensure_dir
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

# ─── Constants ───────────────────────────────────────────────────────────────

STILLRUNNING_DIR = Path.home() / ".stillrunning"      # created when first written (BUG-45)

_server_env = Path.home() / "my-app" / ".env"
_server_known_bad = Path.home() / "my-app" / "known_bad_packages.json"
ENV_FILE = _server_env if _server_env.exists() else STILLRUNNING_DIR / ".env"
KNOWN_BAD_JSON = _server_known_bad if _server_known_bad.exists() else STILLRUNNING_DIR / "known_bad_packages.json"

KNOWN_BAD_PIP = {
    "logutilkit": ["any"],
    "apachelicense": ["any"],
    "fluxhttp": ["any"],
    "license-utils-kit": ["any"],
    "logkitx": ["any"],
    "pino-debugger": ["any"],
    "dev-log-core": ["any"],
    "logger-base": ["any"],
}

KNOWN_BAD_NPM = {
    "dev-log-core": ["any"],
    "logger-base": ["any"],
    "logkitx": ["any"],
    "pino-debugger": ["any"],
    "log-utils-js": ["any"],
    "node-log-helper": ["any"],
}

# v2.4.0: All supported package managers
SUPPORTED_MANAGERS = {
    "pip", "pip3", "npm", "yarn", "pnpm", "uv", "bun",
    "poetry", "pdm", "pipenv", "conda", "pixi"
}

INSTALL_COMMANDS = {
    "pip": ("install",),
    "pip3": ("install",),
    "npm": ("install", "i", "add", "ci"),
    "yarn": ("add", "install"),
    "pnpm": ("add", "install", "i"),
    "bun": ("add", "install", "i"),
    "uv": ("pip", "add", "install"),
    "poetry": ("add", "install"),
    "pdm": ("add", "install"),
    "pipenv": ("install",),
    "conda": ("install", "create"),
    "pixi": ("add", "install"),
}

MANAGER_ECOSYSTEM = {
    "pip": "pip", "pip3": "pip", "uv": "pip", "poetry": "pip",
    "pdm": "pip", "pipenv": "pip", "pixi": "pip",
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm",
    "conda": "conda",
}


def _load_auto_synced_known_bad() -> tuple[dict, dict]:
    """Load auto-synced known-bad packages from threat_feed."""
    pip_extra = {}
    npm_extra = {}
    try:
        if KNOWN_BAD_JSON.exists():
            with open(KNOWN_BAD_JSON) as f:
                data = json.load(f)
            pip_extra = {k: ["any"] for k in data.get("pip", {}).keys()}
            npm_extra = {k: ["any"] for k in data.get("npm", {}).keys()}
    except Exception:
        pass
    return pip_extra, npm_extra


_server_cache = Path.home() / "my-app" / "threat_cache.json"
THREAT_CACHE_JSON = _server_cache if _server_cache.exists() else STILLRUNNING_DIR / "threat_cache.json"
THREAT_CACHE_TTL_SECONDS = 3600

SCAN_USAGE_FILE = STILLRUNNING_DIR / "scan_usage.json"
FREE_DAILY_LIMIT = 10

RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
BOLD = "\033[1m"
RESET = "\033[0m"


def _get_scan_usage() -> dict:
    from datetime import date
    today = str(date.today())
    try:
        if SCAN_USAGE_FILE.exists():
            with open(SCAN_USAGE_FILE) as f:
                data = json.load(f)
            if data.get("date") == today:
                return {"date": today, "count": data.get("count", 0)}
    except Exception:
        pass
    return {"date": today, "count": 0}


def _increment_scan_usage(pkg_count: int = 1) -> int:
    usage = _get_scan_usage()
    usage["count"] += pkg_count
    if not ensure_dir(SCAN_USAGE_FILE.parent):
        return usage["count"]                   # counted for this run only (BUG-45)
    tmp = SCAN_USAGE_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(usage, f)
    os.replace(tmp, SCAN_USAGE_FILE)
    return usage["count"]


def _show_upgrade_prompt(scans_used: int) -> None:
    remaining = FREE_DAILY_LIMIT - scans_used
    if remaining <= 3 and remaining > 0:
        print(f"\n{YELLOW}Scans remaining today: {remaining}/{FREE_DAILY_LIMIT}{RESET}")
        print(f"   Upgrade for unlimited: https://stillrunning.io/pricing")
    elif remaining <= 0:
        print(f"\n{RED}Free scan limit reached ({FREE_DAILY_LIMIT}/day){RESET}")
        print(f"   Packages checked against blocklist only (no AI review)")
        print(f"   Upgrade for unlimited: https://stillrunning.io/pricing")


def _load_threat_cache():
    try:
        if THREAT_CACHE_JSON.exists():
            with open(THREAT_CACHE_JSON) as f:
                data = json.load(f)
            cached_at = data.get("cached_at", 0)
            if time.time() - cached_at < THREAT_CACHE_TTL_SECONDS:
                return data.get("packages", {})
    except Exception:
        pass
    return None


def _fetch_threat_rules_from_api():
    token = None
    if ENV_FILE.exists():
        with open(ENV_FILE) as f:
            for line in f:
                line = line.strip()
                if line.startswith("STILLRUNNING_TOKEN="):
                    token = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break

    if not token:
        return None
    from stillrunning.apibase import token_allowed
    if not token_allowed():      # the account token only goes to the default server
        return None

    try:
        url = api_url("/api/threats/rules")
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode())
                packages = data.get("packages", {})
                cache_data = {"packages": packages, "cached_at": time.time(), "version": data.get("version")}
                try:
                    if not ensure_dir(THREAT_CACHE_JSON.parent):
                        return packages
                    tmp_path = str(THREAT_CACHE_JSON) + ".tmp"
                    with open(tmp_path, "w") as f:
                        json.dump(cache_data, f, indent=2)
                    os.replace(tmp_path, THREAT_CACHE_JSON)
                except Exception:
                    pass
                return packages
    except Exception as e:
        print(f"[intercept] API fetch failed: {e}", file=sys.stderr)
    return None


def _get_api_rules():
    cached = _load_threat_cache()
    if cached:
        return cached
    api_rules = _fetch_threat_rules_from_api()
    if api_rules:
        return api_rules
    return {}


def get_known_bad_pip() -> dict:
    extra_pip, _ = _load_auto_synced_known_bad()
    merged = dict(KNOWN_BAD_PIP)
    merged.update(extra_pip)
    api_rules = _get_api_rules()
    for pkg, info in api_rules.items():
        if info.get("ecosystem") in ("pip", "unknown") and pkg not in merged:
            merged[pkg] = info.get("versions", ["any"])
    return merged


def get_known_bad_npm() -> dict:
    _, extra_npm = _load_auto_synced_known_bad()
    merged = dict(KNOWN_BAD_NPM)
    merged.update(extra_npm)
    api_rules = _get_api_rules()
    for pkg, info in api_rules.items():
        if info.get("ecosystem") in ("npm", "unknown") and pkg not in merged:
            merged[pkg] = info.get("versions", ["any"])
    return merged


def _get_token() -> str:
    from stillrunning.apibase import token_allowed
    if not token_allowed():      # the account token only goes to the default server
        return ""
    # The one token precedence (2.17.0): the package folder's copy moves to
    # ~/.stillrunning/config.json on the first 2.17 run and is then deleted.
    from stillrunning.claude_hook import resolve_token
    token = resolve_token()[0]
    if token:
        return token

    env_file = Path.home() / "stillrunning.yaml"
    if env_file.exists():
        try:
            import yaml
            with open(env_file) as f:
                config = yaml.safe_load(f) or {}
            token = config.get("token", "")
            if token:
                return token
        except Exception:
            pass

    return ""


def call_ai_scan(package: str, ecosystem: str = "pip") -> tuple[str, str] | None:
    token = _get_token()
    if not token:
        return None

    try:
        url = api_url("/api/scan")
        payload = json.dumps({
            "token": token,
            "package": package,
            "ecosystem": ecosystem
        }).encode()

        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "stillrunning-intercept/2.4.0"
            }
        )

        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode())

        if "error" in result:
            return None

        # v2.13.7: a missing verdict is UNKNOWN, never CLEAN; BLOCKED is acted on.
        verdict = str(result.get("verdict") or "UNKNOWN").upper()
        score = result.get("score", 0)
        reasons = result.get("reasons", [])

        if verdict in ("DANGEROUS", "BLOCKED"):
            reason = reasons[0] if reasons else f"AI review: dangerous (score {score})"
            return "BLOCKED", reason
        elif verdict == "SUSPICIOUS":
            reason = reasons[0] if reasons else f"AI review: suspicious (score {score})"
            return "WARN", reason

        return None

    except Exception:
        return None


def _engine_verdict(ecosystem: str, package: str, version: str = None) -> tuple[str, str]:
    """One package through the same engine as the Claude Code hook and
    `stillrunning scan`. → ("BLOCKED" | "WARN" | "UNVERIFIED" | "OK", plain reason).
    "OK" means "not on the blocklist" and every check ran — it is not a statement
    that the package is harmless. Anything that could not be checked is
    UNVERIFIED (STILLRUNNING_ALLOW_UNVERIFIED=1 may let it through); WARN is a
    finding a person must look at (never waved through), never OK."""
    from . import claude_hook as ch
    exact = version if version and ch._SAFE_VERSION.match(str(version)) else None
    ranged = None
    if version and (ecosystem == "npm" or not exact):       # `==1.0`, `<2`, `^1.2.3` (BUG-141)
        exact, ranged = (ch.split_npm_version if ecosystem == "npm" else ch.split_pip_version)(str(version))
    pkg = {"eco": ecosystem, "name": package.strip().lower(), "version": exact, "spec": ranged}
    # BUG-48: the vulnerability check runs alongside the lookup, as in the hook
    from concurrent.futures import ThreadPoolExecutor
    cve_pool = ThreadPoolExecutor(max_workers=1)
    cve_future = cve_pool.submit(ch.cve_finding, dict(pkg))
    try:
        outcome = ch.lookup(pkg, token=ch.resolve_token()[0])
    except Exception as exc:
        print(f"[stillrunning] WARNING: lookup for {package} failed ({type(exc).__name__}: {exc})",
              file=sys.stderr)
        return "UNVERIFIED", f"'{package}' was NOT checked (lookup failed)"
    finally:
        # the check never outlives this call, whatever the lookup said (PR #23)
        cve_pool.shutdown(wait=True)
    status = outcome.get("status")
    registry = ch.REGISTRY_NAME.get(ecosystem, "the public registry")
    kind, reason = _engine_findings(ch, ecosystem, package, status, outcome, cve_future, registry)
    # BUG-3: a look-alike of a popular name is a finding a person decides on,
    # whatever else was found — unless it is blocked anyway or the user's own
    # override allows it. Never waved through by STILLRUNNING_ALLOW_UNVERIFIED.
    twin = (ch.held_lookalike(ecosystem, package)
            if status not in ("blocked", "suspicious", "override", "override_blocked") else None)
    if twin and kind != "BLOCKED":
        text = ch.explain("lookalike", name=package, lookalike=twin)
        return "WARN", text if kind == "OK" else f"{text} Also: {reason}"
    return kind, reason


def _engine_findings(ch, ecosystem, package, status, outcome, cve_future, registry):
    if status == "blocked":
        advisory = outcome.get("advisory")
        return "BLOCKED", (f"Package '{package}' is in known-malicious list"
                           + (f" ({advisory})" if advisory else ""))
    if status == "override_blocked":
        return "WARN", (f"'{package}' is ON THE BLOCKLIST and only a local override on this "
                        f"machine allows it — continue only if you added that override yourself")
    if status == "suspicious":
        return "WARN", f"'{package}' is on an older watch list with no public report behind it"
    if status == "not_found":
        # BUG-51: the registry answered "no such package" — a finding, not a
        # check that could not run (typo, invented name or a private package)
        return "WARN", (f"Package '{package}' not found on {registry} — check the spelling; "
                        f"approve only if it comes from your own private index")
    note = ""
    if status in ("ok", "override"):
        # BUG-48: the vulnerability check, with the Claude Code hook's rules
        try:
            finding = cve_future.result()   # bounded by the check's own timeouts
        except Exception as exc:            # a crash is "could not run", never a pass
            print(f"[stillrunning] WARNING: vulnerability check for {package} crashed "
                  f"({type(exc).__name__})", file=sys.stderr)
            finding = ("unverified", "Known vulnerabilities (OSV.dev): not checked "
                                     "(the check hit an internal error)")
        kind, text = finding or (None, "")
        if kind == "held":          # a person decides; the unverified opt-out does not apply
            return "WARN", text
        if kind == "unverified":
            return "UNVERIFIED", (f"'{package}' was NOT fully checked — it is not on the blocklist, "
                                  f"but that is all that could be verified: {text}")
        if kind == "note":
            note = f" · {text} — not held"
        return "OK", "Not on the blocklist (this is not a guarantee)" + note
    if outcome.get("why") == "version_range":
        # some versions are listed and this range may reach them: as `stillrunning scan`, a finding
        bad = ", ".join(v for v in outcome.get("affected") or [] if isinstance(v, str))
        return "WARN", ch.explain("version_range", name=package, affected=bad)
    why = ch.CHECK_FAILED_WHY.get(outcome.get("why", "server"), ch.CHECK_FAILED_WHY["server"])
    return "UNVERIFIED", f"'{package}' was NOT checked — {why}"


def check_pypi_package(package: str, version: str = None) -> tuple[str, str]:
    status, reason = _engine_verdict("pip", package, version)
    if status != "OK":
        return status, reason
    ai_result = call_ai_scan(package, "pip")     # paid tier only; None otherwise
    return ai_result if ai_result else (status, reason)


def check_npm_package(package: str, version: str = None) -> tuple[str, str]:
    status, reason = _engine_verdict("npm", package, version)
    if status != "OK":
        return status, reason
    ai_result = call_ai_scan(package, "npm")     # paid tier only; None otherwise
    return ai_result if ai_result else (status, reason)


# ─── Main Logic ──────────────────────────────────────────────────────────────

_PIP_LIKE = ("pip", "pip3", "uv", "pipenv")      # their -r, -c and -i mean what pip's do


def _pip_options(args: list, pip: bool = True) -> tuple[list, list, list, list, list]:
    """The options of a pip-like command that name a constraints file, another
    package server or, for pip itself, a dependency group or a script. → (the
    other arguments, constraints files, server addresses, groups, scripts)"""
    from stillrunning.claude_hook import full_pip_flag, is_default_index, names_other_list
    left, constraints, servers, groups, scripts = [], [], [], [], []
    at = 0
    while at < len(args):
        arg = args[at]
        at += 1
        flag, attached, value = arg.partition("=")
        # pip's short options, also with its switches written before them: `-Ui URL`
        short = re.match(r"-[UqvIhVy]*([cif])(.*)", arg)
        if short:
            flag, value = "-" + short.group(1), short.group(2)
            attached = value
        elif arg.startswith("--"):
            flag = full_pip_flag(flag)
            following = value or (args[at] if at < len(args) else "")
            if flag == "--extra" and re.search(r"[/:.]", following):
                flag = "--extra-index-url"      # pip: cut short. uv: the name of an extra
        other = names_other_list(flag) if pip and arg.startswith("--") else None
        into = groups if other == "group" else scripts if other == "script" else constraints if flag in ("-c", "--constraint", "--constraints", "--build-constraint") else \
            servers if flag in ("-i", "-f", "--index-url", "--extra-index-url", "--find-links", "--index",
                                "--default-index") else None
        if into is None:
            left.append(arg)
            continue
        if not attached and at < len(args):
            value = args[at]
            at += 1
        into.append(value)
    return left, constraints, [url for url in servers if not is_default_index(url)], groups, scripts


def extract_packages_and_manifests(args: list, manager: str) -> tuple[list, list]:
    """Extract package names and manifest files from command args."""
    packages = []
    manifests = []
    skip_next = False
    editable_next = False
    from stillrunning.claude_hook import full_pip_flag

    for i, arg in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if editable_next:
            editable_next = False
            continue

        if arg.startswith("-"):
            flag, _, value = arg.partition("=")
            # `-r FILE`, `-rFILE`, and with pip's switches written before it: `-Ur FILE`
            short = re.match(r"-[UqvIhVy]*r(.*)" if manager in ("pip", "pip3", "uv") else r"-r(.*)", arg)
            if short or full_pip_flag(flag) in ("--requirement", "--requirements"):
                value = short.group(1) if short else value
                skip_next = not value
                if value or i + 1 < len(args):
                    manifests.append(Path(value or args[i + 1]))
            elif arg in ("-e", "--editable"):
                editable_next = True
            continue

        if arg in ("install", "i", "add", "ci", "create", "pip"):
            continue

        if arg.startswith("git+") or arg.startswith("https://") or arg.startswith("http://"):
            continue
        if arg.startswith(".") or arg.startswith("/") or arg.startswith("~"):
            continue

        packages.append(arg)            # with its version: _names() takes it apart

    return packages, manifests


def _conda_env(args: list):
    """`conda env create` and `conda env update` install what a file names (BUG-164).
    → (the files, what else is named: a web address or somebody's shared environment),
    or None for any other command."""
    plain = [at for at, arg in enumerate(args) if not arg.startswith("-")]
    if [args[at] for at in plain[:1]] != ["env"] or [args[at] for at in plain[1:2]] not in (["create"], ["update"]) \
            or "-h" in args or "--help" in args:
        return None
    files, others, at = [], [], plain[1] + 1
    while at < len(args):
        arg = args[at]
        at += 1
        flag, attached, value = arg.partition("=")
        short = re.match(r"-[qvydk]*([fnp])(.*)", arg)
        if short:
            flag, attached = "-" + short.group(1), short.group(2)
            value = attached.lstrip("=")
        elif not arg.startswith("--"):
            others += [] if arg.startswith("-") else [arg]
            continue
        # a long option may be cut short: `--fi FILE`
        if flag == "-f" or (len(flag) > 2 and "--file".startswith(flag)):
            into = files
        elif flag in ("-n", "-p") or (len(flag) > 3 and any(
                full.startswith(flag) for full in ("--name", "--prefix", "--solver", "--subdir", "--platform",
                                                   "--console", "--environment-specifier", "--env-spec"))):
            into = []
        else:
            continue
        if not attached and at < len(args):
            value = args[at]
            at += 1
        into.append(value)
    others += [name for name in files if "://" in name]
    files = [name for name in files if "://" not in name]
    return files or ([] if others else ["environment.yml"]), others


def _names(specs: list, manager: str, unread: list) -> list:
    """`pkg==1.0`, `@scope/pkg@1.0`, `alias@npm:pkg@1.0` … → (name, version part),
    read as the Claude Code hook reads them (BUG-141, BUG-145). What names no
    package of the registry is printed and added to `unread`."""
    from stillrunning import claude_hook as ch
    npm = MANAGER_ECOSYSTEM.get(manager, "pip") == "npm"
    found = []
    for spec in specs:
        if manager in ("conda", "pixi"):
            name, version = re.match(r"([^=<>!~\s\[]*)(.*)", spec).groups()
            found.append((name.lower(), version or None))
            continue
        res = ch._Result()
        res.exists = os.path.exists
        (ch._parse_npm_spec if npm else ch._parse_pip_requirement)(spec, res, spec)
        for pkg in res.packages:
            version = ("" if npm else "==") + pkg["version"] if pkg["version"] else pkg["spec"]
            found.append((pkg["name"].lower(), version))
        if res.unverifiable:
            reason = "it does not name a package of the registry that can be looked up"
            unread.append((spec, reason, "UNVERIFIED"))
            print(f"{YELLOW}⚠ NOT CHECKED{RESET} — {spec}: {reason}")
    return found


def _read_manifest(path: Path, unread: list, kind: str = None, named: tuple = ()) -> list:
    """The packages a manifest names. What could not be read is printed and
    added to `unread`, in the form of a _check_packages warning. `kind`: read it
    as "requirements" or "constraints", whatever its name (BUG-127). `named`:
    what the command installs besides it (BUG-139)."""
    from stillrunning.manifest import read_manifest
    specs, problems = read_manifest(path, kind, named)
    if specs is None and kind:
        problems = [f"{path.name}: there is no such file here to read"]
    elif specs is None:
        problems = [f"{path.name}: not a kind of file stillrunning can read"]
    if problems:
        reason = "; ".join(problems)
        unread.append((path.name, reason, "UNVERIFIED"))
        print(f"{YELLOW}⚠ NOT CHECKED{RESET} — {reason}")
    return specs or []


def _check_packages(packages: list, ecosystem: str) -> tuple[list, list]:
    """Check packages, (name, version part or None), and return (blocked, warnings).
    A warning is (pkg, reason, kind): kind "UNVERIFIED" (could not be checked) or
    "WARN" (a finding)."""
    blocked = []
    warnings = []

    for name, version in packages:
        pkg = name + ("@" if ecosystem == "npm" and version else "") + (version or "")
        check = check_pypi_package if ecosystem in ("pip", "conda") else check_npm_package
        status, reason = check(name, version) if version else check(name)

        if status == "BLOCKED":
            blocked.append((pkg, reason))
            print(f"{RED}{BOLD}\U0001F6A8 BLOCKED{RESET} — {pkg}")
            print(f"   {reason}")
        elif status in ("WARN", "UNVERIFIED"):
            warnings.append((pkg, reason, status))
            print(f"{YELLOW}⚠ {'NOT CHECKED' if status == 'UNVERIFIED' else 'WARNING'}{RESET} — {pkg}")
            print(f"   {reason}")
        else:
            # never "CLEAN" (BUG-48): only that no known report matches
            print(f"{GREEN}✓{RESET} {pkg} — not on the blocklist (this is not a guarantee)")
            if reason and reason != "Not on the blocklist (this is not a guarantee)":
                print(f"   {reason}")

    return blocked, warnings


def main():
    from ._stdio import make_output_safe
    make_output_safe()   # never crash on a non-UTF-8 console (Windows code pages)
    import shutil

    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <manager> <command> [args...]")
        print("Supported: pip, npm, uv, poetry, pdm, pipenv, conda, pixi, bun, pnpm")
        sys.exit(1)

    manager = sys.argv[1].lower()
    args = sys.argv[2:]

    if manager not in SUPPORTED_MANAGERS:
        print(f"{RED}[intercept]{RESET} Unknown manager: {manager}")
        sys.exit(1)

    manager_path = shutil.which(manager)
    if not manager_path:
        print(f"{RED}[intercept]{RESET} Package manager not found: {manager}")
        sys.exit(1)

    ecosystem = MANAGER_ECOSYSTEM.get(manager, "pip")
    original_args = args[:]

    is_uv_pip = False
    if manager == "uv" and args and args[0] == "pip":
        is_uv_pip = True
        args = args[1:]

    if not args:
        result = subprocess.run([manager_path] + original_args)
        sys.exit(result.returncode)

    install_cmds = INSTALL_COMMANDS.get(manager, ("install",))
    conda_env = _conda_env(args) if manager == "conda" else None
    if args[0] not in install_cmds and not conda_env:
        result = subprocess.run([manager_path] + original_args)
        sys.exit(result.returncode)

    constraints, servers, groups, scripts = [], [], [], []
    pip_like = manager in _PIP_LIKE
    if pip_like:
        args, constraints, servers, groups, scripts = _pip_options(
            args, pip=manager in ("pip", "pip3") or is_uv_pip)
    packages, manifests = ([], []) if conda_env else extract_packages_and_manifests(args, manager)
    unread = []     # manifests that could not be (fully) read: a person decides (BUG-108)
    packages = _names(packages, manager, unread)
    if servers:
        reason = "a custom package index is in use, so the names cannot be trusted to mean the public packages"
        unread.append(("this install", reason, "UNVERIFIED"))
        print(f"{YELLOW}⚠ NOT CHECKED{RESET} — {reason}")
    if pip_like and manager != "uv":
        # pip reads these files too
        constraints += os.environ.get("PIP_CONSTRAINT", "").split()
        manifests += [Path(name) for name in os.environ.get("PIP_REQUIREMENT", "").split()]
        groups += [name for name in [os.environ.get("PIP_GROUP")] if name]
        scripts += os.environ.get("PIP_REQUIREMENTS_FROM_SCRIPT", "").split()
    for name in scripts:
        reason = "it is a script that names its own packages, and stillrunning does not read those"
        unread.append((name, reason, "UNVERIFIED"))
        print(f"{YELLOW}⚠ NOT CHECKED{RESET} — {name}: {reason}")
    files = [(path, "requirements" if pip_like else None) for path in manifests]
    if manager == "uv":
        # uv reads a pyproject.toml named after -r as what it is
        files = [(path, None if path.name == "pyproject.toml" else kind) for path, kind in files]
    # `--group [FILE:]NAME`: every table of that pyproject.toml is read
    files += [(path, "pyproject") for path in dict.fromkeys(
        Path(name.split(":", 1)[0] if ":" in name else "pyproject.toml") for name in groups)]
    files += [(Path(name), "constraints") for name in constraints]
    if conda_env:
        from stillrunning.manifest import _address, _shown
        files = [(Path(name).expanduser(), "requirements" if name.lower().endswith(".txt") else "conda")
                 for name in conda_env[0]]
        for name in conda_env[1]:
            name = _address(name) or _shown(name)       # never a password in it
            reason = "it is an environment from the web, which cannot be looked up"
            unread.append((name, reason, "UNVERIFIED"))
            print(f"{YELLOW}⚠ NOT CHECKED{RESET} — {name}: {reason}")

    if files:
        try:
            # a constraints file decides the versions of everything in the command
            from stillrunning.manifest import names_in
            named = tuple(name for name, _ in packages)
            if len(files) > 1 or named:
                named += tuple(name for path, kind in files for name in names_in(path, kind))
            for manifest_path, kind in files:
                if manifest_path.exists() or pip_like or conda_env:
                    print(f"[stillrunning] Scanning {manifest_path}...")
                    specs = _read_manifest(manifest_path, unread, kind, named)
                    for spec in specs:
                        if not spec.is_local and not spec.is_url and not spec.is_git:
                            packages.append((spec.name, spec.version))
        except ImportError:
            print(f"{YELLOW}[intercept] Manifest parsing unavailable{RESET}")

    if not packages and not files and not unread:
        cwd = Path.cwd()
        try:
            from stillrunning.manifest import find_manifest_in_dir
            manifest = find_manifest_in_dir(cwd)
            if manifest:
                print(f"[stillrunning] Scanning {manifest}...")
                specs = _read_manifest(manifest, unread)
                for spec in specs:
                    if not spec.is_local and not spec.is_url and not spec.is_git:
                        packages.append((spec.name, spec.version))
        except ImportError:
            pass

    if not packages and not unread:
        result = subprocess.run([manager_path] + original_args)
        sys.exit(result.returncode)

    packages = list(dict.fromkeys(packages))

    if len(packages) > 50:
        print(f"[stillrunning] Checking {len(packages)} packages...")

    blocked, warnings = _check_packages(packages, ecosystem)
    warnings += unread

    scans_used = _increment_scan_usage(len(packages))
    _show_upgrade_prompt(scans_used)

    if blocked:
        print()
        print(f"{RED}{BOLD}Installation blocked.{RESET} {len(blocked)} malicious package(s) detected.")
        sys.exit(1)

    if warnings:
        # BUG-48: the same policy as the shell wrappers (cli._WRAPPER_VERDICT_FN).
        # STILLRUNNING_FAIL_CLOSED=1 always stops; STILLRUNNING_ALLOW_UNVERIFIED=1
        # lets through what could not be checked (with a warning), never a finding;
        # otherwise a person at a terminal decides, and with nobody there it stops.
        print()
        names = ", ".join(pkg for pkg, _reason, _kind in warnings)
        held = any(kind != "UNVERIFIED" for _pkg, _reason, kind in warnings)
        if os.environ.get("STILLRUNNING_FAIL_CLOSED", "0") == "1":
            print(f"Installation stopped — {names} needs a person's approval, and "
                  f"STILLRUNNING_FAIL_CLOSED=1 is set.")
            sys.exit(1)
        if not held and os.environ.get("STILLRUNNING_ALLOW_UNVERIFIED", "0") == "1":
            print(f"{YELLOW}WARNING — {names} NOT fully checked. Installing anyway "
                  f"(STILLRUNNING_ALLOW_UNVERIFIED=1).{RESET}")
        else:
            try:
                if sys.stdin.isatty():
                    response = input(f"{YELLOW}Install anyway? [y/N]{RESET} ")
                    if response.lower() != "y":
                        print("Installation cancelled.")
                        sys.exit(1)
                else:
                    print(f"Installation stopped — nobody is at the keyboard to approve {names}"
                          + ("." if held else " (set STILLRUNNING_ALLOW_UNVERIFIED=1 to install "
                                              "packages that could not be checked anyway)."))
                    sys.exit(1)
            except (EOFError, KeyboardInterrupt):
                print("\nInstallation cancelled.")
                sys.exit(1)

    print()
    print(f"{GREEN}Proceeding with install...{RESET}")
    result = subprocess.run([manager_path] + original_args)
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
