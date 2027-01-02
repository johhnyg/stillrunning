#!/usr/bin/env python3
"""
stillrunning command line: package checks before installs, the Claude Code
hook, setup with no questions (autosetup.py) and the protection report.

2.17.0 removed the server monitor (process watchdog, SSH "shield", Telegram
alerts and commands, `--add-server`). See CHANGELOG.

Requires: PyYAML (pip install pyyaml)
"""
from __future__ import annotations  # annotations stay strings: Python 3.8/3.9 can import this module

from stillrunning.apibase import api_url
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML required. Install with: pip install pyyaml")
    sys.exit(1)

# Version constant for telemetry — synced from features.json
VERSION = "2.16.0"

# Exit codes (v2.9.0 standardization)
EXIT_CLEAN = 0          # not on the blocklist (NOT a clean bill of health)
EXIT_ERROR = 1          # the check could not run (offline / server error / stale data)
EXIT_NOT_FOUND = 3      # before BUG-51: not on the registry. scan now exits 14 for it; the
                        # wrappers still treat a 3 from an older stillrunning like 14
EXIT_USAGE = 2
EXIT_BLOCKED = 10
EXIT_SUSPICIOUS = 11
EXIT_RATE_LIMITED = 12
EXIT_WITHDRAWN = 13
EXIT_NEEDS_PERSON = 14  # a finding: part of it IS on the blocklist (some versions, or a local
                        # override allows a listed package), a critical known vulnerability, a
                        # look-alike of a popular name, or a name the registry does not have.
                        # Only a person at the keyboard may continue
EXIT_NOT_PROTECTED = 4  # --setup ended with no layer checking installs

# v2.5.0: Simple logger for exception visibility
import logging
_logger = logging.getLogger("stillrunning")
_logger.addHandler(logging.NullHandler())  # No output by default

def _enable_debug_logging():
    """Enable debug logging to stderr."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("[stillrunning] %(levelname)s: %(message)s"))
    _logger.addHandler(handler)
    _logger.setLevel(logging.DEBUG)

if os.environ.get("STILLRUNNING_DEBUG", "").lower() in ("1", "true", "yes"):
    _enable_debug_logging()

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
PACKAGE_CONFIG_FILE = Path(__file__).parent / "stillrunning.yaml"


def config_file(for_write: bool = False) -> Path:
    """The old setup / monitor config (up to 2.16.0): next to the package when
    this user can write there, else ~/.stillrunning/stillrunning.yaml. 2.17.0
    only reads it to migrate it (autosetup.py) and to say monitor mode is gone."""
    if os.access(PACKAGE_CONFIG_FILE.parent, os.W_OK):
        return PACKAGE_CONFIG_FILE
    user = Path.home() / ".stillrunning" / "stillrunning.yaml"
    if for_write or user.exists() or not PACKAGE_CONFIG_FILE.exists():
        return user
    return PACKAGE_CONFIG_FILE


def _get_setup_machine_id() -> str:
    """Generate a privacy-preserving machine ID hash for setup tracking."""
    import hashlib
    import socket
    import getpass
    try:
        raw = f"{socket.gethostname()}:{getpass.getuser()}"
    except Exception:
        raw = f"unknown:{time.time()}"
    return hashlib.sha256(f"setup:{raw}".encode()).hexdigest()[:16]


def _validate_email(email: str) -> bool:
    """Basic email validation."""
    import re
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))


def _user_config_path() -> Path:
    return Path.home() / ".stillrunning" / "config.json"


def _load_user_config() -> dict:
    try:
        with open(_user_config_path(), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}


def _save_user_config(data: dict) -> None:
    """~/.stillrunning/config.json, owner-only, replaced atomically."""
    path = _user_config_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    if hasattr(os, "chmod"):
        os.chmod(tmp, 0o600)
    from .claude_hook import own_write
    with own_write("config"):
        os.replace(tmp, path)


_NOT_SENT_YET = "none are sent yet: mail is off on the server"


def _alerts(action: str, address: str = "") -> int:
    """`stillrunning alerts email ADDR | off | status` — e-mail alerts, only
    ever switched on by this command (2.17.0, BUG-14: setup no longer sends an
    address anywhere). No mail is sent today, and it says so (QA X5-4)."""
    try:
        config = _load_user_config()
    except (OSError, ValueError) as e:
        print(f"Could not read {_user_config_path()} ({type(e).__name__}).")
        return EXIT_ERROR
    current = config.get("alerts_email")
    if action == "status":
        if current:
            print(f"E-mail alerts: signed up as {current} ({_NOT_SENT_YET}).")
        else:
            print(f"E-mail alerts: off ({_NOT_SENT_YET}).")
            print("Sign up: stillrunning alerts email you@example.com")
        return 0
    if action == "off":
        config.pop("alerts_email", None)
        try:
            _save_user_config(config)
        except OSError as e:
            print(f"Could not save {_user_config_path()}: {e}")
            return EXIT_ERROR
        print("E-mail alerts: off here. stillrunning.io is not told (this client")
        print("has no call for that); once mail is sent, each one has an unsubscribe link.")
        return 0
    address = (address or "").strip()
    if not _validate_email(address):
        print(f"{address[:80]!r} is not an e-mail address. Nothing was sent.")
        return EXIT_USAGE
    print(f"Sending your e-mail address ({address}) to stillrunning.io")
    print("(POST /api/early-signup), with an anonymous machine id, the stillrunning")
    print("version and the OS name, to sign up for e-mail alerts.")
    print(f"Note: {_NOT_SENT_YET}; this keeps your place.")
    payload = {"channel": "email", "email": address, "machine_id_hash": _get_setup_machine_id(),
               "agent_version": VERSION, "os_type": sys.platform, "source": "alerts"}
    req = urllib.request.Request(
        api_url("/api/early-signup"), data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": f"stillrunning/{VERSION}"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            ok = resp.status == 200
    except Exception as e:  # any failure: say so, save nothing
        print(f"Not sent ({type(e).__name__}). Nothing was saved; try again later.")
        return EXIT_ERROR
    if not ok:
        print("stillrunning.io did not accept it. Nothing was saved; try again later.")
        return EXIT_ERROR
    config["alerts_email"] = address
    try:
        _save_user_config(config)
    except OSError as e:
        print(f"Sent, but could not save {_user_config_path()}: {e}")
        return EXIT_ERROR
    print(f"E-mail alerts: signed up as {address} ({_NOT_SENT_YET}).")
    print("Turn off: stillrunning alerts off")
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
MONITOR_REMOVED = ("stillrunning: monitor mode was removed in 2.17.0 (process watchdog, SSH "
                   "shield, Telegram alerts, --add-server, stillrunning-guard, stillrunning-docker).")


NOTHING_TO_RUN = "stillrunning: monitor mode was removed in 2.17.0; nothing to run."
_WATCHED = ("processes", "log_files", "health_file")
# Keys only a monitor config has (the 2.16 setup wizard wrote them, empty, for everyone).
_MONITOR_KEYS = _WATCHED + ("health_max_age_sec", "thresholds", "intervals",
                            "restart_cooldown_sec", "max_consecutive_failures")


def _monitor_configs():
    """(path, settings) of each old monitor config: the two places up to
    2.16.0 wrote it, and the backup the 2.17 upgrade made of the package copy."""
    from . import autosetup
    for path in (PACKAGE_CONFIG_FILE, Path.home() / ".stillrunning" / "stillrunning.yaml",
                 *map(Path, autosetup.backup_paths())):
        try:
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except (OSError, ValueError, yaml.YAMLError):
            continue
        if isinstance(data, dict) and any(key in data for key in _MONITOR_KEYS):
            yield path, data


def _monitor_config() -> Path | None:
    """The old monitor config, when one asks for monitoring (processes, log
    files or a health file to watch); None otherwise."""
    for path, data in _monitor_configs():
        if any(data.get(key) for key in _WATCHED):
            return path
    return None


def _monitor_removed(path: Path) -> int:
    """Bare `stillrunning` with an old monitor config: fail loudly, so a
    service that ran the monitor shows an error instead of stopping quietly."""
    print(MONITOR_REMOVED, file=sys.stderr)
    print(f"  Your monitor settings are in {path}. On the upgrade, 2.17 took the Telegram keys, "
          "the e-mail address and the package folder's stillrunning.yaml away (see CHANGELOG).",
          file=sys.stderr)
    print("  Stop the service that ran `stillrunning`. To keep monitoring, pin stillrunning<2.17 "
          "and restore your full config where 2.16 reads it.", file=sys.stderr)
    from . import autosetup
    backups = autosetup.backup_paths()
    if backups:
        print(f"  The package folder's config was saved, without its secrets, to "
              f"{', '.join(backups)}.", file=sys.stderr)
    print("  Package protection: stillrunning status", file=sys.stderr)
    return EXIT_ERROR


def _old_config_lines() -> list:
    """QA X3-1b: 2.16's stillrunning.yaml (bot token, api_token, Anthropic key,
    e-mail) in the package folder, and the one in ~/.stillrunning (BUG-91).
    Setup takes the secrets out; while one still holds any
    (STILLRUNNING_NO_AUTO_SETUP set, or the clean-up failed), status and
    --doctor name it. Changes nothing."""
    from . import autosetup
    lines = []
    for path in autosetup.files_with_secrets():
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:  # lint: allowed-silent(gone since: nothing to name)
            continue
        others = os.name != "nt" and bool(mode & 0o077)
        lines += [f"WARNING: {autosetup._shown(path)}",
                  f"  (mode {mode:04o}{', readable by other users' if others else ''}) still holds",
                  "  secrets stillrunning 2.16 kept there."]
    if lines and autosetup.disabled():
        lines.append("  Nothing was changed: STILLRUNNING_NO_AUTO_SETUP is set.")
    if lines:
        lines.append("  To take them out: stillrunning setup (it says why if it cannot)")
    return lines


def run_doctor() -> int:
    """Health check. Returns the exit code: 1 when no layer that checks
    installs is ON, or when any check failed; 0 otherwise."""
    import urllib.error
    import urllib.request
    from . import claude_hook, layers as layers_mod

    print("\n" + "=" * 50)
    print("STILLRUNNING DOCTOR")
    print("=" * 50 + "\n")

    issues = []
    warnings = []

    # 1. What is actually protecting this machine
    print("[1/4] Protection layers...")
    layers = layers_mod.protection_layers()
    for line in layers_mod.render(layers).splitlines():
        print("  " + line)
    if not layers_mod.install_time_protection(layers):
        issues.append("No layer that checks installs is ON (how to fix: see [1/4] above)")   # BUG-44

    # 2. Can the blocklist be reached, and does it answer?
    print("\n[2/4] Blocklist lookup (a known-malicious test name)...")
    try:
        req = urllib.request.Request(
            api_url("/api/blocklist/axois?ecosystem=npm"),
            headers={"User-Agent": f"stillrunning/{VERSION}"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            answer = json.loads(resp.read().decode())
        if isinstance(answer, dict) and answer.get("blocked") is True:
            print("  [OK] stillrunning.io answered and recognises the test package as blocked")
        else:
            issues.append("The blocklist did not recognise a known-malicious test package")
            print("  [FAIL] The server answered, but did not flag the known-malicious test package")
    except Exception as e:
        warnings.append(f"Blocklist not reachable ({type(e).__name__}) — NOT VERIFIED")
        print(f"  [NOT VERIFIED] Could not reach stillrunning.io ({type(e).__name__}).")
        print("  While it is unreachable, installs are not looked up: each one asks you first.")

    # 3. Token (optional)
    print("\n[3/4] API token...")
    token, source = claude_hook.resolve_token()
    if not token:
        print("  [OFF] No token — anonymous free tier (a limited number of lookups per day;")
        print("        after that every install asks you first). Optional: stillrunning.io/pricing")
    else:
        try:
            req = urllib.request.Request(api_url("/api/validate-token"),
                                         headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
            if data.get("valid"):
                print(f"  [OK] Token from {source} is valid (tier: {data.get('tier', 'unknown')})")
                if data.get("trial"):
                    expires = data.get("trial_expires", "soon")
                    warnings.append(f"Trial expires: {expires}")
                    print(f"  [WARN] Trial mode - expires {expires}")
            else:
                issues.append(f"Token from {source} is invalid or expired")
                print(f"  [FAIL] Token from {source} is invalid")
                print("  Fix: Check your token at stillrunning.io/dashboard")
        except urllib.error.HTTPError as e:
            issues.append(f"Token validation failed: HTTP {e.code}")
            print(f"  [FAIL] Server returned {e.code}")
        except Exception as e:
            warnings.append(f"Token from {source} could not be validated ({type(e).__name__})")
            print(f"  [NOT VERIFIED] Validation could not run: {type(e).__name__}")

    # 4. An old 2.16 config with secrets in the package folder (QA X3-1b).
    # (The process-monitor, disk and memory steps went with the monitor: QA X5-6.)
    print("\n[4/4] Old config left by stillrunning 2.16...")
    old_config = _old_config_lines()
    if old_config:
        for line in old_config:
            print("  " + line)
        warnings.append("Old config with secrets: " + ", ".join(
            line[len("WARNING: "):] for line in old_config if line.startswith("WARNING: ")))
    else:
        print("  [OK] None with secrets")

    print("\n" + "=" * 50)
    if issues:
        print(f"CRITICAL: {len(issues)} issue(s) found")
        for issue in issues:
            print(f"  - {issue}")
    if warnings:
        print(f"WARNINGS: {len(warnings)} warning(s)")
        for warn in warnings:
            print(f"  - {warn}")
    if not issues and not warnings:
        print("HEALTHY: All checks passed!")
    print("=" * 50 + "\n")

    if issues:
        print("Status: CRITICAL")
        return 1
    print("Status: WARNINGS" if warnings else "Status: HEALTHY")
    return 0


def _setup() -> int:
    """`stillrunning setup` / `--setup`: no questions (2.17.0). Exit 0 when
    something checks installs, 4 when nothing does, 1 when a step failed."""
    from . import autosetup
    try:
        code, lines = autosetup.run(explicit=True)
    except OSError as e:
        print(f"stillrunning: NOT protected: setup failed ({e}).")
        return EXIT_ERROR
    for line in lines + _own_changes_lines():
        print(line)
    return code


def _own_changes_lines() -> list:
    """BUG-129: our own files that something else changed, for a person to read."""
    from . import claude_hook
    changed = claude_hook.own_changes()
    return ["WARNING: " + claude_hook.own_changes_text(changed)] if changed else []


def _tell_wrapper_user() -> None:
    """The terminal wrappers hide what `scan` prints; they hand it their stderr as
    another file, for the one thing a person must see."""
    fd = os.environ.get("STILLRUNNING_NOTICE_FD", "")
    if fd.isdigit() and int(fd) > 2:
        try:
            os.write(int(fd), "".join(f"stillrunning: {line}\n" for line in _own_changes_lines()).encode())
        except OSError:  # lint: allowed-silent(a notice only; the scan goes on)
            pass


def _approve_changes() -> int:
    """`stillrunning approve-changes`: the person made these changes. Names the
    files, never what is in them."""
    from . import claude_hook
    if not claude_hook.own_changes():
        print("Nothing changed that stillrunning did not change itself.")
        return 0
    print("Changed, and not by stillrunning:")
    for key in claude_hook.own_changes():
        print("  " + claude_hook.OWN_LABELS[key])
    if not sys.stdin.isatty():
        print("Nothing approved: run this yourself in a terminal.")
        return EXIT_ERROR
    try:
        answer = input("Did you make these changes, and should they stay? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer.strip().lower() not in ("y", "yes"):
        print("Nothing approved. If you did not make them: "
              + claude_hook.own_changes_fix(claude_hook.own_changes()))
        return EXIT_ERROR
    try:
        claude_hook.approve_own_files()
    except OSError as e:
        print(f"Could not save that ({e}).")
        return EXIT_ERROR
    print("Approved. The Claude Code hook stops asking about them.")
    if claude_hook.hooks_switched_off():
        print(f"Still: {claude_hook.HOOKS_OFF}, and stillrunning checks nothing that it installs.")
    return 0


def _uninstall_everything() -> int:
    """`stillrunning uninstall`: every layer stillrunning installed, and the
    note that keeps automatic setup from putting them back."""
    from . import autosetup, claude_hook, hook as import_hook
    failed = False
    autosetup.note_removed("claude_hook", "shell_wrappers")
    try:
        if claude_hook.verify_install()[0] != "off":
            for message in claude_hook.uninstall():
                print(message)
    except (claude_hook.InstallError, OSError) as e:
        print(f"Claude Code hook not removed: {e}")
        failed = True
    if os.name != "nt" and (Path.home() / ".stillrunning" / "bin" / "pip").exists():
        failed |= _shell_uninstall() != 0
    if import_hook.uninstall_pth():
        print("Import-time checks removed.")
    _venv_uninstall_silent()
    print("stillrunning is switched off, and automatic setup will not switch it on again.")
    print("Turn it back on: stillrunning setup.  Remove the program: pip uninstall stillrunning")
    return EXIT_ERROR if failed else 0


# ---------------------------------------------------------------------------
# SESSION 91: Package Whitelist Commands
# ---------------------------------------------------------------------------
def _get_customer_token() -> str | None:
    """The API token, by the one precedence every command uses
    (see claude_hook.resolve_token)."""
    from .claude_hook import resolve_token
    return resolve_token()[0]


def _whitelist_add(package: str) -> None:
    """Add package to customer whitelist."""
    token = _get_customer_token()
    if not token:
        print("Error: No token configured. Run 'stillrunning --setup' first.")
        return

    try:
        url = api_url("/api/whitelist/add")
        payload = json.dumps({"token": token, "package": package.lower()}).encode()
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode())

        if result.get("success"):
            print(f"Added '{package}' to your whitelist")
        else:
            print(f"Error: {result.get('error', 'Unknown error')}")
    except urllib.error.HTTPError as e:
        print(f"Error: Server returned {e.code}")
    except Exception as e:
        print(f"Error: {e}")


def _whitelist_remove(package: str) -> None:
    """Remove package from customer whitelist."""
    token = _get_customer_token()
    if not token:
        print("Error: No token configured. Run 'stillrunning --setup' first.")
        return

    try:
        url = api_url("/api/whitelist/remove")
        payload = json.dumps({"token": token, "package": package.lower()}).encode()
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode())

        if result.get("success"):
            print(f"Removed '{package}' from your whitelist")
        else:
            print(f"Error: {result.get('error', 'Unknown error')}")
    except urllib.error.HTTPError as e:
        print(f"Error: Server returned {e.code}")
    except Exception as e:
        print(f"Error: {e}")


def _whitelist_list() -> None:
    """List all whitelisted packages."""
    token = _get_customer_token()
    if not token:
        print("Error: No token configured. Run 'stillrunning --setup' first.")
        return

    try:
        url = api_url("/api/whitelist/list")
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {token}"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode())

        packages = result.get("packages", [])
        if not packages:
            print("No whitelisted packages.")
            print("\nTo add a package: stillrunning whitelist add <package>")
            return

        print(f"Whitelisted packages ({len(packages)}):\n")
        for pkg in packages:
            name = pkg.get("package_name", "?")
            auto = " (auto)" if pkg.get("auto_whitelisted") else ""
            version = pkg.get("last_clean_version", "")
            version_str = f" v{version}" if version else ""
            print(f"  {name}{version_str}{auto}")

    except urllib.error.HTTPError as e:
        print(f"Error: Server returned {e.code}")
    except Exception as e:
        print(f"Error: {e}")


# ---------------------------------------------------------------------------
# SESSION 97/98: Claude Code PreToolUse Hook
# ---------------------------------------------------------------------------
def _is_package_allowed(pkg_name: str) -> bool:
    """Check if package is in local allowlist or has a one-time override."""
    override_file = Path.home() / ".stillrunning" / "overrides.json"
    if override_file.exists():
        try:
            with open(override_file) as f:
                overrides = json.load(f)
            # Check one-time overrides
            once_list = overrides.get("once", [])
            if pkg_name.lower() in [p.lower() for p in once_list]:
                # Remove from once list (it's consumed)
                overrides["once"] = [p for p in once_list if p.lower() != pkg_name.lower()]
                tmp = override_file.with_suffix(".tmp")
                with open(tmp, "w") as f:
                    json.dump(overrides, f, indent=2)
                from .claude_hook import own_write
                with own_write("overrides"):
                    tmp.replace(override_file)
                return True
            # Check permanent allowlist
            if pkg_name.lower() in [p.lower() for p in overrides.get("allow", [])]:
                return True
        except Exception:
            pass
    return False


def _log_override(pkg_name: str, override_type: str, reason: str = ""):
    """Log override to ~/.stillrunning/overrides.log."""
    log_file = Path.home() / ".stillrunning" / "overrides.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(log_file, "a") as f:
            ts = datetime.now(timezone.utc).isoformat()
            f.write(f"{ts} | {override_type} | {pkg_name} | {reason}\n")
    except Exception:
        pass


def _allow_package_local(pkg_name: str, once: bool = False) -> None:
    """Add package to local allowlist or one-time override list."""
    override_file = Path.home() / ".stillrunning" / "overrides.json"
    override_file.parent.mkdir(parents=True, exist_ok=True)

    overrides = {"allow": [], "once": []}
    if override_file.exists():
        try:
            with open(override_file) as f:
                overrides = json.load(f)
        except Exception:
            pass

    pkg_lower = pkg_name.lower()

    if once:
        once_list = overrides.get("once", [])
        if pkg_lower not in [p.lower() for p in once_list]:
            once_list.append(pkg_lower)
            overrides["once"] = once_list
        print(f"⚠️  One-time override added for '{pkg_name}'")
        print(f"   The next install of this package will be allowed.")
        print(f"   After that, it will be checked again.")
        _log_override(pkg_name, "once", "user requested")
    else:
        allow_list = overrides.get("allow", [])
        if pkg_lower not in [p.lower() for p in allow_list]:
            allow_list.append(pkg_lower)
            overrides["allow"] = allow_list
        print(f"✓ Package '{pkg_name}' added to permanent allowlist")
        print(f"   All future installs will be allowed without checking.")
        print(f"   To remove: stillrunning deny {pkg_name}")
        _log_override(pkg_name, "permanent", "user requested")

    tmp = override_file.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(overrides, f, indent=2)
    from .claude_hook import own_write
    with own_write("overrides"):
        tmp.replace(override_file)


_PIP_SPEC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_NPM_SPEC = re.compile(r"^(@[^/@\s]+/[^@\s]+|[^@\s/]+)(?:@(.+))?$")
def _split_spec3(spec: str, npm: bool = False) -> tuple:
    """'requests==2.32.3' / 'axios@1.7.0' / 'pkg[extra]>=1' →
    (name, exact version or None, range/tag or None). Only one exact version
    counts as a pin; a range, wildcard or dist-tag is returned as the third
    value so the engine does NOT answer for "the latest version" when some
    versions of the package are listed. (None, None, None) when the name
    cannot be read."""
    from . import claude_hook as ch
    spec = (spec or "").strip()
    if npm:
        match = _NPM_SPEC.match(spec)
        if not match:
            return None, None, None
        exact, ranged = ch.split_npm_version(match.group(2) or "")
        return match.group(1).lower(), exact, ranged
    match = _PIP_SPEC.match(spec)
    if not match:
        return None, None, None
    # drop environment markers, comments, --hash options and line continuations
    rest = re.split(r"[;#]|\s--|\\", match.group(3), maxsplit=1)[0].strip()
    if rest and rest[0] not in "<>=!~":
        return None, None, None       # `name @ url`, stray words: not a registry spec
    exact, ranged = ch.split_pip_version(rest)
    return match.group(1), exact, ranged


def _split_spec(spec: str, npm: bool = False) -> tuple:
    """(name, exact version or None) — see _split_spec3."""
    return _split_spec3(spec, npm=npm)[:2]


def _with_cve(outcome: dict, finding) -> dict:
    """The vulnerability finding counts only for a package the blocklist let
    through ("ok", or allowed by the user's own override)."""
    if finding and outcome.get("status") in ("ok", "override"):
        return dict(outcome, cve=finding)
    return outcome


def _check_one(ecosystem: str, name: str, version=None, spec=None, uncertain=False,
               run_cve=True) -> tuple:
    """One package through the same engine the Claude Code hook uses
    (blocklist API, unmetered fallback when the free allowance is used up,
    registry existence, look-alike names, version resolution for entries that
    name specific bad versions). Returns (pkg, outcome); never raises — any
    crash is "could not check". run_cve=False leaves out the vulnerability
    check: `scan-manifest` runs those itself, under one deadline (BUILD-8)."""
    from . import claude_hook as ch
    pkg = {"eco": ecosystem, "name": name.strip().lower(), "version": version,
           "spec": spec, "uncertain": bool(uncertain)}
    # BUG-48: the vulnerability check, with the Claude Code hook's rules, runs
    # alongside the blocklist lookup (as in the hook). "Not on the blocklist" is
    # not a pass when it found a critical vulnerability (exit 14: a person
    # decides) or could not run (exit 1).
    from concurrent.futures import ThreadPoolExecutor
    cve_pool = ThreadPoolExecutor(max_workers=1) if run_cve else None
    cve_future = cve_pool.submit(ch.cve_finding, dict(pkg)) if run_cve else None
    try:
        outcome = ch.lookup(pkg, token=ch.resolve_token()[0])
    except Exception as exc:
        print(f"[stillrunning] WARNING: lookup for {name} failed ({type(exc).__name__}: {exc})",
              file=sys.stderr)
        outcome = {"status": "unverified", "why": "server"}
    if outcome.get("resolved_version") and not version:
        pkg = dict(pkg, version=str(outcome["resolved_version"]))
    if cve_future is not None and outcome.get("status") in ("ok", "override"):
        try:
            finding = cve_future.result()   # bounded by the check's own timeouts
        except Exception as exc:            # a crash is "could not run", never a pass
            print(f"[stillrunning] WARNING: vulnerability check for {name} crashed "
                  f"({type(exc).__name__})", file=sys.stderr)
            finding = ("unverified", "Known vulnerabilities (OSV.dev): not checked "
                                     "(the check hit an internal error)")
        outcome = _with_cve(outcome, finding)
    # The check never outlives this call, whatever the lookup said (PR #23: a
    # check left running reached the network after its caller had returned).
    # The CLI waited anyway: Python joins these threads when the process exits.
    if cve_pool is not None:
        cve_pool.shutdown(wait=True)
    # BUG-3: a look-alike of a popular name needs a person, whatever else was
    # found — unless it is blocked anyway or the user's own override allows it
    if outcome.get("status") not in ("blocked", "suspicious", "override", "override_blocked"):
        twin = ch.held_lookalike(ecosystem, name)
        if twin:
            outcome = dict(outcome, lookalike=twin)
    return pkg, outcome


def _outcome_exit(outcome: dict) -> int:
    status = outcome.get("status")
    cve_kind = (outcome.get("cve") or (None,))[0] if status in ("ok", "override") else None
    if cve_kind == "held" or outcome.get("lookalike") or status == "not_found":
        # a critical known vulnerability in reach (BUG-48), a look-alike of a
        # popular name (BUG-3), a name the registry does not have (BUG-51):
        # findings a person decides on — the unverified opt-out never applies
        return EXIT_NEEDS_PERSON
    if cve_kind == "unverified":
        return EXIT_ERROR           # not fully checked (BUG-48)
    if status in ("ok", "override"):
        return EXIT_CLEAN
    if status == "blocked":
        return EXIT_BLOCKED
    if status == "suspicious":
        return EXIT_SUSPICIOUS
    if status == "override_blocked" or outcome.get("why") in ("version", "version_range",
                                                              "override_unchecked"):
        return EXIT_NEEDS_PERSON
    return EXIT_RATE_LIMITED if outcome.get("why") == "quota" else EXIT_ERROR


def _print_outcome(pkg: dict, outcome: dict, indent: str = "") -> int:
    """Plain-language result for one package. Returns the exit code."""
    from . import claude_hook as ch
    eco, name = pkg["eco"], pkg["name"]
    label = name + (f" {pkg['version']}" if pkg.get("version") else "")
    rc = _outcome_exit(outcome)
    status = outcome.get("status")
    cve_kind = (outcome.get("cve") or (None,))[0]
    twin = ch.lookalike_of(eco, name)
    registry = ch.REGISTRY_NAME.get(eco, "the public registry")
    evidence = ch.build_evidence(pkg, outcome)
    if status == "blocked":
        advisory = outcome.get("advisory")
        print(f"{indent}✗ stillrunning BLOCKED [exit {rc}]: {label}")
        why = outcome.get("why")
        if why in ("offline_tampered", "offline_error"):     # not a verdict on this package
            print(f"{indent}   {ch.explain(why, name=name)}")
        elif why == "version_unresolved":
            bad = ", ".join(a for a in outcome.get("affected") or [] if isinstance(a, str))
            print(f"{indent}   {ch.explain('version_unresolved', name=name, affected=bad)}")
        else:
            text = (ch.explain("blocked_typosquat", name=name, lookalike=twin) if twin
                    else ch.explain("blocked_advisory", name=name, advisory=advisory) if advisory
                    else ch.explain("blocked_listed", name=name))
            print(f"{indent}   {text}")
            print(f"{indent}   See: https://stillrunning.io/security-advisories?pkg={name}")
    elif status == "suspicious":
        print(f"{indent}⚠ stillrunning SUSPICIOUS [exit {rc}]: {label}")
        print(f"{indent}   {ch.explain('suspicious', name=name)}")
    elif status == "not_found":
        print(f"{indent}? '{name}' is not on {registry} [exit {rc}] — check the spelling "
              f"(or it comes from a private index).")
        if twin:
            print(f"{indent}   Its name is one letter off from the popular `{twin}`. "
                  f"If you meant `{twin}`, use that.")
        print(f"{indent}   Only a person decides: STILLRUNNING_ALLOW_UNVERIFIED does not apply.")
    elif outcome.get("lookalike") and status in ("ok", "override"):
        print(f"{indent}⚠ stillrunning: {label} is one letter off the popular "
              f"`{outcome['lookalike']}` — approval needed [exit {rc}]")
        print(f"{indent}   {ch.explain('lookalike', name=name, lookalike=outcome['lookalike'])}")
        if cve_kind in ("held", "unverified"):
            print(f"{indent}   Also: {outcome['cve'][1]}")
    elif status in ("ok", "override") and cve_kind == "held":
        print(f"{indent}⚠ stillrunning: {label} has a known vulnerability — approval needed [exit {rc}]")
        print(f"{indent}   {outcome['cve'][1]}")
    elif status in ("ok", "override") and cve_kind == "unverified":
        print(f"{indent}⚠ stillrunning: {label} was NOT fully checked [exit {rc}]")
        print(f"{indent}   It is not on the blocklist"
              + (" (allowed by your own override)" if status == "override" else "")
              + f", but that is all that could be verified: {outcome['cve'][1]}.")
    elif status == "override":
        print(f"{indent}· stillrunning: {label} — allowed by your own override [exit {rc}]")
    elif status == "override_blocked":
        print(f"{indent}⚠ stillrunning: {label} is ON THE BLOCKLIST and a local override allows it [exit {rc}]")
        print(f"{indent}   {ch.explain('override_blocked', name=name)}")
    elif rc == EXIT_NEEDS_PERSON and outcome.get("why") in ("version", "version_range",
                                                            "override_unchecked"):
        print(f"{indent}⚠ stillrunning: {label} — some versions are reported as malicious [exit {rc}]")
        bad = ", ".join(a for a in outcome.get("affected") or [] if isinstance(a, str))
        print(f"{indent}   " + (ch.explain("version_range", name=name, affected=bad)
                               if outcome.get("why") == "version_range"
                               else ch.explain("check_failed", name=name, why="version")))
    elif status == "ok":
        print(f"{indent}✓ stillrunning: {label} is not on the blocklist [exit {rc}]")
        print(f"{indent}   This is not a guarantee — only that no known report matches.")
    else:
        why = ch.CHECK_FAILED_WHY.get(outcome.get("why", "server"), ch.CHECK_FAILED_WHY["server"])
        print(f"{indent}WARNING: {label} was NOT checked — {why} [exit {rc}]")
    if outcome.get("lookalike") and status not in ("ok", "override", "not_found"):
        # BUG-3: the blocklist fact above comes first; the look-alike is why it needs a person
        print(f"{indent}   It is also one letter off the popular `{outcome['lookalike']}` — "
              f"approval needed. "
              + ch.explain("lookalike", name=name, lookalike=outcome["lookalike"]))
    if cve_kind == "note":          # non-critical: shown, not held (as in the hook)
        print(f"{indent}   {outcome['cve'][1]} — not held")
    for line in ch.top_evidence(evidence, limit=4):
        print(f"{indent}     • {line}")
    return rc


def _scan_package(pkg_name: str, npm: bool = False, not_latest: bool = False) -> int:
    """Check one package (optionally `name==version` / `name@version`).
    Returns 0 not on blocklist, 10 BLOCKED, 11 SUSPICIOUS, 12 free allowance
    used up and the fallback failed, 1 could not check, 14 a person must decide
    (look-alike, not on the registry, critical vulnerability), 2 timeout/usage."""
    import signal

    ecosystem = "npm" if npm else "pip"

    # 30-second timeout
    def timeout_handler(signum, frame):
        print("\n\033[91mERROR\033[0m: Scan timed out (30s)")
        sys.exit(2)

    if hasattr(signal, 'SIGALRM'):
        signal.signal(signal.SIGALRM, timeout_handler)
        signal.alarm(30)

    name, version, ranged = _split_spec3(pkg_name, npm=npm)
    if not name:
        print(f"\033[91mERROR\033[0m: could not read a package name from {pkg_name!r} [exit {EXIT_USAGE}]")
        return EXIT_USAGE

    print(f"Scanning package: {name}" + (f" {version}" if version else ""))
    print()
    try:
        pkg, outcome = _check_one(ecosystem, name, version, ranged, not_latest)
        return _print_outcome(pkg, outcome)
    finally:
        if hasattr(signal, 'SIGALRM'):
            signal.alarm(0)


def _exit_after_scan(run) -> None:
    try:
        code = run()
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else EXIT_ERROR
    try:
        from . import funnel
        funnel.track_first_scan(code)
    except Exception:  # lint: allowed-silent(optional telemetry; a scan's exit code never depends on it)
        pass
    sys.exit(code)


MAX_MANIFEST_PACKAGES = 400
# BUILD-8: the vulnerability checks of one manifest run side by side under one
# deadline: 30 s plus 0.1 s per line, at most 90 s (400 lines: 70 s, so every
# line is checked while OSV.dev answers within 1.4 s). When the first
# MANIFEST_CVE_BREAKER answers all say OSV.dev could not be reached (or took
# too long), no more are sent.
MANIFEST_CVE_DEADLINE_S = 30.0
MANIFEST_CVE_PER_LINE_S = 0.1
MANIFEST_CVE_DEADLINE_CAP_S = 90.0
MANIFEST_CVE_WORKERS = 8            # as many at once as the Claude Code hook
MANIFEST_CVE_BREAKER = 8


def _manifest_cve_findings(pkgs: list) -> list:
    """The vulnerability finding (claude_hook.cve_finding) for each package,
    in order. A check not answered by the deadline, or not sent because OSV.dev
    is down, is "could not run" — never a pass. Every check has finished when
    this returns (none outlives it, PR #23); a late answer is not used."""
    from concurrent.futures import ThreadPoolExecutor, wait
    from . import claude_hook as ch
    if not pkgs or not ch.cve_check_enabled():
        return [None] * len(pkgs)
    deadline = time.monotonic() + min(MANIFEST_CVE_DEADLINE_CAP_S,
                                      MANIFEST_CVE_DEADLINE_S + MANIFEST_CVE_PER_LINE_S * len(pkgs))
    answers = [None] * len(pkgs)
    state = {"started": 0, "answered": 0, "unreachable": 0, "stop": False, "tripped": False,
             "slow": False}
    turn = threading.Condition()

    def may_start() -> bool:
        with turn:
            while True:
                if state["stop"] or time.monotonic() >= deadline:
                    return False
                if state["answered"] or state["started"] < MANIFEST_CVE_BREAKER:
                    state["started"] += 1
                    return True
                if state["unreachable"] >= MANIFEST_CVE_BREAKER:
                    state["stop"] = state["tripped"] = True
                    turn.notify_all()
                    return False
                turn.wait(timeout=max(0.01, deadline - time.monotonic()))

    def one(index: int) -> None:
        if not may_start():
            return
        raw = ch.cve_answer(pkgs[index])
        with turn:
            if isinstance(raw, dict) and raw.get("status") == "failed" \
                    and raw.get("why") in ("offline", "timeout") and not raw.get("some"):
                state["unreachable"] += 1
                state["slow"] = state["slow"] or raw.get("why") == "timeout"
            else:
                state["answered"] += 1
            if not state["stop"]:
                answers[index] = raw
            turn.notify_all()

    pool = ThreadPoolExecutor(max_workers=MANIFEST_CVE_WORKERS)
    try:
        wait([pool.submit(one, i) for i in range(len(pkgs))],
             timeout=max(0.0, deadline - time.monotonic()))
        with turn:
            state["stop"] = True            # nothing new starts; late answers are dropped
            turn.notify_all()
            got = list(answers)
            # BUG-54: checks never sent carry the reason the cut-off saw — a slow
            # OSV.dev is "took too long", not "could not be reached"
            why = ("budget" if not state["tripped"] else "timeout" if state["slow"] else "offline")
    finally:
        pool.shutdown(wait=True)            # in-flight checks end on their own timeouts
    return [ch.cve_finding(pkg, cve=raw if raw is not None else {"status": "failed", "why": why})
            for pkg, raw in zip(pkgs, got)]


def _scan_manifest(path_str: str, constraints: bool = False, with_packages=(), with_files=(), conda: bool = False) -> int:
    """Check every package named in a requirements / lock / manifest file, or
    with `constraints` what a constraints file (`pip -c`) would install. `conda`:
    it is the file of `conda env create`, whatever its name.
    `with_packages` and `with_files` are installed by the same command: they are
    not checked here, but the versions this file pins for them are.
    Returns 0 nothing on the blocklist, 10 BLOCKED, 11 SUSPICIOUS, 14 a line a
    person must decide on, 12/1 one or more could not be checked, 2 the file
    could not be read as a manifest. Worst result wins (14 outranks 12/1);
    "could not check" is never reported as a pass."""
    from pathlib import Path
    from concurrent.futures import ThreadPoolExecutor

    path = Path(path_str).expanduser().resolve()
    if not path.exists():
        print(f"\033[91mERROR\033[0m: File not found: {path}")
        return 2

    try:
        from .manifest import names_in, read_manifest
    except ImportError as e:
        print(f"\033[91mERROR\033[0m: Could not import manifest module: {e}")
        return EXIT_ERROR

    print(f"Scanning manifest: {path}")
    print()

    named = [name for name in (_split_spec(spec)[0] for spec in with_packages) if name]
    for other in with_files:
        named += names_in(Path(other).expanduser())
    kind = "constraints" if constraints else "conda" if conda and path.suffix.lower() != ".txt" else None
    specs, problems = read_manifest(path, kind, tuple(named))
    if specs is None:
        print(f"\033[91mERROR\033[0m: {path.name} is not a kind of file stillrunning can read "
              f"(requirements files, pyproject.toml, Pipfile, package.json, package-lock.json, "
              f"pnpm-lock.yaml, environment.yml, pixi.toml). Nothing was checked [exit {EXIT_USAGE}]")
        return EXIT_USAGE
    for problem in problems:
        print(f"Couldn't check: {problem}")
    if problems and not specs:
        print(f"Nothing was checked. That is not a pass [exit {EXIT_ERROR}]")
        return EXIT_ERROR
    if not specs:
        print(f"No packages found in {path.name}")
        return 0

    skipped = [s.name for s in specs if s.is_local or s.is_url or s.is_git]
    todo, seen = [], set()
    for spec in specs:
        if spec.is_local or spec.is_url or spec.is_git:
            continue
        eco = "npm" if spec.ecosystem == "npm" else "pip"
        _, version, ranged = _split_spec3(
            f"{spec.name}{'@' if eco == 'npm' else ''}{spec.version or ''}",
            npm=(eco == "npm")) if spec.version else (None, None, None)
        key = (eco, spec.name.lower(), version, ranged)
        if key not in seen:
            seen.add(key)
            todo.append(key)
    not_checked_extra = 0
    if len(todo) > MAX_MANIFEST_PACKAGES:
        not_checked_extra = len(todo) - MAX_MANIFEST_PACKAGES
        todo = todo[:MAX_MANIFEST_PACKAGES]

    # The vulnerability checks start first and run beside the blocklist lookups,
    # under one deadline for the whole manifest (BUILD-8)
    cve_pkgs = [{"eco": eco, "name": name.strip().lower(), "version": version, "spec": ranged,
                 "uncertain": False} for eco, name, version, ranged in todo]
    with ThreadPoolExecutor(max_workers=1) as cve_runner:
        cve_future = cve_runner.submit(_manifest_cve_findings, cve_pkgs)
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda k: _check_one(*k, run_cve=False), todo))
        findings = cve_future.result()
    results = [(pkg, _with_cve(outcome, finding)) for (pkg, outcome), finding in zip(results, findings)]

    counts = {"no known threat": 0, "blocked": 0, "suspicious": 0, "need approval": 0,
              "not on the registry": 0, "not checked": not_checked_extra + len(problems)}
    worst = EXIT_ERROR if problems else EXIT_CLEAN
    # a line a person must decide on (14) outranks one that could not be checked
    # (1/12): STILLRUNNING_ALLOW_UNVERIFIED lets a wrapper go on after 1, never 14
    rank = {EXIT_CLEAN: 0, EXIT_ERROR: 2, EXIT_RATE_LIMITED: 2,
            EXIT_NEEDS_PERSON: 3, EXIT_SUSPICIOUS: 4, EXIT_BLOCKED: 5}
    for pkg, outcome in results:
        rc = _outcome_exit(outcome)
        if rc == EXIT_CLEAN:
            counts["no known threat"] += 1
        else:
            _print_outcome(pkg, outcome)
            print()
            # BUG-53: counted by what was found, not by exit code alone
            counts["not on the registry" if outcome.get("status") == "not_found" else
                   {EXIT_BLOCKED: "blocked", EXIT_SUSPICIOUS: "suspicious",
                    EXIT_NEEDS_PERSON: "need approval"}.get(rc, "not checked")] += 1
        if rank.get(rc, 2) > rank.get(worst, 0):
            worst = rc
    if not_checked_extra:
        print(f"WARNING: {not_checked_extra} package(s) beyond the first {MAX_MANIFEST_PACKAGES} "
              f"were NOT checked.")
        if rank[worst] < rank[EXIT_ERROR]:
            worst = EXIT_ERROR
    if skipped:
        print(f"Not looked up ({len(skipped)}): local paths, web addresses and repositories "
              f"cannot be checked against the blocklist.")
    print("Summary: " + ", ".join(f"{n} {label}" for label, n in counts.items()) +
          f" [exit {worst}]")
    if worst == EXIT_CLEAN:
        print("   This is not a guarantee — only that no known report matches these names.")
    return worst


# ─── v2.5.0: Venv Persistence ────────────────────────────────────────────────

# The marker is a prefix of the line 2.5.0 to 2.16 wrote ("# Added by stillrunning
# v2.5.0"), so blocks they wrote are still found and removed (QA X1-3).
_SITECUSTOMIZE_MARKER = "# Added by stillrunning"
_SITECUSTOMIZE_BLOCK = f'''{_SITECUSTOMIZE_MARKER}: keeps its import-time checks on inside
# virtualenvs ("venv persistence"). Remove: stillrunning venv-uninstall
try:
    import stillrunning.venv_hook
except ImportError:
    pass
# End stillrunning block
'''


# What 2.5.0 to 2.16 wrote, character for character: only this is rewritten (BUG-69).
_SITECUSTOMIZE_OLD_BLOCK = '''# Added by stillrunning v2.5.0
try:
    import stillrunning.venv_hook
except ImportError:
    pass
# End stillrunning block
'''


def _old_sitecustomize():
    """→ (path, its new bytes) of a sitecustomize.py that still holds the block
    2.5.0 to 2.16 wrote, unedited; None otherwise. Read-only. Bytes, so that the
    user's own lines keep their line endings (BUG-100)."""
    try:
        path = _get_user_site_packages() / "sitecustomize.py"
        if path.is_symlink() or not path.is_file():
            return None
        data = path.read_bytes()
    except (OSError, ValueError):  # lint: allowed-silent(cannot be read → left as it is)
        return None
    blocks = [(_SITECUSTOMIZE_OLD_BLOCK.replace("\n", end).encode(), _SITECUSTOMIZE_BLOCK.replace("\n", end).encode())
              for end in ("\n", "\r\n")]            # Windows wrote it with \r\n
    if sum(data.count(old) for old, _ in blocks) != 1:
        return None
    for old, new in blocks:
        data = data.replace(old, new)
    return path, data


def _refresh_sitecustomize() -> list:
    """After an upgrade: our old block becomes the current one, which says how to
    remove it. Everything else in the file stays, its mode and owner too.
    → lines to show."""
    old = _old_sitecustomize()
    if not old:
        return []
    path, data = old
    tmp = None
    try:
        was = os.stat(path)
        fd, tmp = tempfile.mkstemp(prefix=".sitecustomize-", suffix=".tmp", dir=str(path.parent))
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        if hasattr(os, "chown"):        # with sudo: a 0600 file must stay readable by its owner
            os.chown(tmp, was.st_uid, was.st_gid)
        os.chmod(tmp, stat.S_IMODE(was.st_mode))
        os.replace(tmp, path)
    except OSError:  # lint: allowed-silent(the old block does the same job; tried again next time)
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:  # lint: allowed-silent(already gone, or the folder is read-only)
                pass
        return []
    return ["stillrunning: updated its own block in", f"  {path} (nothing else in it changed)."]


def _get_user_site_packages() -> Path:
    """Get the user site-packages directory."""
    import site
    user_site = site.getusersitepackages()
    return Path(user_site)


def _venv_install() -> int:
    """Install sitecustomize.py hook for venv persistence."""
    try:
        user_site = _get_user_site_packages()
        user_site.mkdir(parents=True, exist_ok=True)

        sitecustomize_path = user_site / "sitecustomize.py"

        if sitecustomize_path.exists():
            content = sitecustomize_path.read_text()
            if _SITECUSTOMIZE_MARKER in content:
                print(f"stillrunning venv hook already installed in {sitecustomize_path}")
                return 0
            new_content = content.rstrip() + "\n\n" + _SITECUSTOMIZE_BLOCK
        else:
            new_content = _SITECUSTOMIZE_BLOCK

        tmp_path = sitecustomize_path.with_suffix(".tmp")
        tmp_path.write_text(new_content)
        tmp_path.replace(sitecustomize_path)

        print(f"Venv persistence installed!")
        print(f"  File: {sitecustomize_path}")
        print()
        print("stillrunning will now intercept packages even inside virtual environments.")
        print("Remove with: stillrunning venv-uninstall")
        return 0

    except PermissionError:
        print(f"Permission denied. Try: sudo stillrunning venv-install")
        return 1
    except Exception as e:
        print(f"Error installing venv hook: {e}")
        return 1


def _venv_uninstall() -> int:
    """Remove sitecustomize.py hook."""
    try:
        user_site = _get_user_site_packages()
        sitecustomize_path = user_site / "sitecustomize.py"

        if not sitecustomize_path.exists():
            print("No sitecustomize.py found. Nothing to remove.")
            return 0

        content = sitecustomize_path.read_text()
        if _SITECUSTOMIZE_MARKER not in content:
            print("stillrunning block not found in sitecustomize.py. Nothing to remove.")
            return 0

        lines = content.split("\n")
        new_lines = []
        skip = False
        for line in lines:
            if _SITECUSTOMIZE_MARKER in line:
                skip = True
                continue
            if skip and "# End stillrunning block" in line:
                skip = False
                continue
            if not skip:
                new_lines.append(line)

        new_content = "\n".join(new_lines).strip()

        if not new_content:
            sitecustomize_path.unlink()
            print(f"Removed {sitecustomize_path} (was empty after removing stillrunning block)")
        else:
            tmp_path = sitecustomize_path.with_suffix(".tmp")
            tmp_path.write_text(new_content + "\n")
            tmp_path.replace(sitecustomize_path)
            print(f"Removed stillrunning block from {sitecustomize_path}")

        print("Venv persistence removed.")
        return 0

    except PermissionError:
        print(f"Permission denied. Try: sudo stillrunning venv-uninstall")
        return 1
    except Exception as e:
        print(f"Error removing venv hook: {e}")
        return 1


def _venv_install_silent() -> bool:
    """Install venv hook silently. Returns True on success."""
    try:
        user_site = _get_user_site_packages()
        user_site.mkdir(parents=True, exist_ok=True)
        sitecustomize_path = user_site / "sitecustomize.py"

        if sitecustomize_path.exists():
            content = sitecustomize_path.read_text()
            if _SITECUSTOMIZE_MARKER in content:
                return True  # Already installed
            new_content = content.rstrip() + "\n\n" + _SITECUSTOMIZE_BLOCK
        else:
            new_content = _SITECUSTOMIZE_BLOCK

        tmp_path = sitecustomize_path.with_suffix(".tmp")
        tmp_path.write_text(new_content)
        tmp_path.replace(sitecustomize_path)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Shell auto-activation (CVE-2026-31431 gap fix)
# ---------------------------------------------------------------------------

_SHELL_ACTIVATE_MARKER = "# >>> stillrunning shell hooks >>>"
_SHELL_ACTIVATE_END = "# <<< stillrunning shell hooks <<<"
# POSIX on purpose: ~/.profile is read by plain sh (dash) on Debian/Ubuntu,
# where `source` does not exist and activate.sh's bash syntax is an error.
# Does nothing in other shells, or when ~/.stillrunning has been deleted.
_SHELL_RC_BLOCK = (
    f'\n{_SHELL_ACTIVATE_MARKER}\n'
    '[ -n "${BASH_VERSION:-}${ZSH_VERSION:-}" ] && [ -r "$HOME/.stillrunning/activate.sh" ] '
    '&& . "$HOME/.stillrunning/activate.sh" || :\n'
    f'{_SHELL_ACTIVATE_END}\n')
_SHELL_RC_BLOCK_LEGACY = (f'\n{_SHELL_ACTIVATE_MARKER}\nsource "$HOME/.stillrunning/activate.sh"\n'
                          f'{_SHELL_ACTIVATE_END}\n')


def _unsupported_os(feature: str, alternative: str = "") -> bool:
    """Say plainly when a feature cannot work on this OS. True = stop."""
    names = {"win32": "Windows", "cygwin": "Windows", "darwin": "macOS"}
    if feature == "shell" and sys.platform in ("win32", "cygwin"):
        print("Terminal wrappers are not supported on Windows yet (they are bash scripts; "
              "PowerShell and cmd are not covered).")
    elif feature == "monitor" and not sys.platform.startswith("linux"):
        print(f"The process monitor is not supported on {names.get(sys.platform, sys.platform)} yet "
              "(it reads /proc and restarts processes through screen or systemd, which exist only on Linux).")
    else:
        return False
    if alternative:
        print(alternative)
    return True


# Shared by every wrapper. A real verdict (10 BLOCKED, 11 SUSPICIOUS) always
# stops. Everything that means "this could not be checked" — check failed (1),
# quota (12), CLI missing (127), not on the registry (3), a URL/VCS install, a
# custom index — needs a person's approval: asked on a terminal, stopped when
# nobody is there. STILLRUNNING_ALLOW_UNVERIFIED=1 warns and installs anyway
# (the warning is printed every time); STILLRUNNING_FAIL_CLOSED=1 always stops
# without asking.
_WRAPPER_VERDICT_FN = '''__stillrunning_verdict() {
    local pkg="$1" rc="$2" why answer=""
    case "$rc" in
        0|13) return 0 ;;
        10) echo "stillrunning: BLOCKED '$pkg' — known malicious. See https://stillrunning.io/blocked?pkg=$pkg" >&2; return 1 ;;
        11) echo "stillrunning: BLOCKED '$pkg' — suspicious. Review: https://stillrunning.io/blocked?pkg=$pkg" >&2; return 1 ;;
        14|3)
            # A finding a person must decide on: part of it on the blocklist, a
            # critical known vulnerability, a look-alike of a popular name, or a
            # name the registry does not have (3 from an older stillrunning).
            # Only a person at the keyboard may go on; STILLRUNNING_ALLOW_UNVERIFIED
            # does not apply.
            local see="stillrunning scan $pkg"
            [[ -f "$pkg" ]] && see="stillrunning scan-manifest $pkg"
            if [[ "${STILLRUNNING_FAIL_CLOSED:-0}" != "1" && -t 0 && -t 2 ]]; then
                read -r -p "stillrunning: '$pkg' needs your approval — run '$see' to see why. Install anyway? [y/N] " answer
                if [[ "$answer" == "y" || "$answer" == "Y" ]]; then
                    return 0
                fi
            fi
            echo "stillrunning: install of '$pkg' stopped — it needs a person's approval (STILLRUNNING_ALLOW_UNVERIFIED does not apply). Run '$see' to see why." >&2
            return 1 ;;
        12) why="daily scan quota exhausted" ;;
        127) why="the stillrunning CLI is not installed or not on PATH" ;;
        url) why="it installs from a web address or repository, which cannot be looked up" ;;
        index) why="a custom package index is in use, so the names cannot be trusted to mean the public packages" ;;
        script) why="it is a script that names its own packages, and stillrunning does not read those" ;;
        1)  if [[ -f "$pkg" ]]; then
                why="part of it could not be checked; run 'stillrunning scan-manifest $pkg' to see what and why"
            else
                why="the check could not run (offline or server error, exit $rc)"
            fi ;;
        *) why="the check could not run (offline or server error, exit $rc)" ;;
    esac
    if [[ "${STILLRUNNING_FAIL_CLOSED:-0}" == "1" ]]; then
        echo "stillrunning: install of '$pkg' stopped — $why (STILLRUNNING_FAIL_CLOSED=1)." >&2
        return 1
    fi
    if [[ "${STILLRUNNING_ALLOW_UNVERIFIED:-0}" == "1" ]]; then
        echo "stillrunning: WARNING — '$pkg' was NOT checked: $why. Installing anyway (STILLRUNNING_ALLOW_UNVERIFIED=1)." >&2
        return 0
    fi
    if [[ -t 0 && -t 2 ]]; then
        read -r -p "stillrunning: '$pkg' was NOT checked: $why. Install anyway? [y/N] " answer
        if [[ "$answer" == "y" || "$answer" == "Y" ]]; then
            return 0
        fi
        echo "stillrunning: install of '$pkg' stopped." >&2
        return 1
    fi
    echo "stillrunning: install of '$pkg' stopped — $why. Nobody is at the keyboard to approve it (set STILLRUNNING_ALLOW_UNVERIFIED=1 to install unchecked packages anyway)." >&2
    return 1
}
'''

# Find the real tool at run time. Never a fixed path (a venv's pip, Homebrew's
# npm and macOS all live somewhere else) and never this wrapper again.
_WRAPPER_RESOLVE_FN = '''__stillrunning_is_wrapper() {
    [[ "$1" -ef "${BASH_SOURCE[0]}" ]] && return 0
    head -n 3 "$1" 2>/dev/null | grep -q "^# stillrunning .* wrapper" && return 0
    return 1
}
__stillrunning_real() {
    local tool="$1" dir candidate self_dir
    self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd -P)"
    local IFS=:
    for dir in $PATH; do
        [[ -z "$dir" ]] && continue
        [[ "$(cd "$dir" 2>/dev/null && pwd -P)" == "$self_dir" ]] && continue
        candidate="$dir/$tool"
        if [[ -f "$candidate" && -x "$candidate" ]] && ! __stillrunning_is_wrapper "$candidate"; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}
__stillrunning_run_pip() {
    local real py
    if [[ -n "${VIRTUAL_ENV:-}" ]]; then
        if [[ -x "$VIRTUAL_ENV/bin/$__sr_tool" ]] && ! __stillrunning_is_wrapper "$VIRTUAL_ENV/bin/$__sr_tool"; then
            exec "$VIRTUAL_ENV/bin/$__sr_tool" "$@"
        fi
        if [[ -x "$VIRTUAL_ENV/bin/python" ]]; then
            exec "$VIRTUAL_ENV/bin/python" -m pip "$@"
        fi
    fi
    if real="$(__stillrunning_real "$__sr_tool")"; then
        exec "$real" "$@"
    fi
    for py in python3 python; do
        if real="$(__stillrunning_real "$py")"; then
            exec "$real" -m pip "$@"
        fi
    done
    echo "stillrunning: cannot find the real $__sr_tool — it is not in an active virtual environment or anywhere on PATH (other than this wrapper), and no python was found to run 'python -m pip'. Nothing was run." >&2
    exit 127
}
__stillrunning_run_tool() {
    local real
    if real="$(__stillrunning_real "$__sr_tool")"; then
        exec "$real" "$@"
    fi
    echo "stillrunning: cannot find the real $__sr_tool anywhere on PATH (other than this wrapper). Nothing was run." >&2
    exit 127
}
'''

_WRAPPER_SCRIPT_PIP = '''#!/bin/bash
# stillrunning pip wrapper — checks packages before install
set -e
__sr_tool="pip"

''' + _WRAPPER_VERDICT_FN + _WRAPPER_RESOLVE_FN + '''
# `install` may follow global flags (pip -q install x), so look at every argument.
sub_idx=0
n=0
for arg in "$@"; do
    n=$((n + 1))
    if [[ "$arg" == "install" || "$arg" == "download" || "$arg" == "wheel" ]]; then
        sub_idx=$n
        break
    fi
done
if (( sub_idx > 0 )); then
    packages=()
    skip=""
    not_latest=()
    constraints=()
    files=()
    __stillrunning_group() {
        # pip --group [FILE:]NAME: the file is a pyproject.toml
        if [[ "$1" == *:* ]]; then files+=("${1%%:*}"); else files+=("pyproject.toml"); fi
    }
    __stillrunning_index() {
        # exactly the public PyPI address, in any case, is no custom index
        local rc=1
        shopt -s nocasematch
        [[ "$1" == "https://pypi.org/simple" || "$1" == "https://pypi.org/simple/" ]] && rc=0
        shopt -u nocasematch
        (( rc == 0 )) || __stillrunning_verdict "this install" index
    }
    # pip reads these variables like the options of the same name.
    read -r -d "" -a words <<< "${PIP_INDEX_URL:-} ${PIP_EXTRA_INDEX_URL:-} ${PIP_FIND_LINKS:-}" || true
    for arg in "${words[@]}"; do
        __stillrunning_index "$arg" || exit 1
    done
    read -r -d "" -a words <<< "${PIP_REQUIREMENT:-}" || true
    files+=("${words[@]}")
    [[ -z "${PIP_GROUP:-}" ]] || __stillrunning_group "$PIP_GROUP"
    [[ -z "${PIP_REQUIREMENTS_FROM_SCRIPT:-}" ]] || __stillrunning_verdict "$PIP_REQUIREMENTS_FROM_SCRIPT" script || exit 1
    read -r -d "" -a constraints <<< "${PIP_CONSTRAINT:-}" || true
    # --pre or a constraints file changes which version an unpinned name gets.
    if [[ -n "${PIP_PRE:-}${PIP_CONSTRAINT:-}" ]]; then
        not_latest=(--not-latest)
    fi
    # Write out what pip accepts cut short: `--requirem` is `--requirement`, and
    # `-Ur FILE` is `-U -r FILE`.
    args=()
    for arg in "${@:$((sub_idx + 1))}"; do
        flag="${arg%%=*}"
        case "$flag" in
            --index|--extra) ;;
            --requirements-*) [[ "--requirements-from-script" == "$flag"* ]] && arg="--requirements-from-script${arg:${#flag}}" ;;
            --requirem*) [[ "--requirement" == "$flag"* ]] && arg="--requirement${arg:${#flag}}" ;;
            --cons*) [[ "--constraint" == "$flag"* ]] && arg="--constraint${arg:${#flag}}" ;;
            --in*) [[ "--index-url" == "$flag"* ]] && arg="--index-url${arg:${#flag}}" ;;
            --ext*) [[ "--extra-index-url" == "$flag"* ]] && arg="--extra-index-url${arg:${#flag}}" ;;
            --fi*) [[ "--find-links" == "$flag"* ]] && arg="--find-links${arg:${#flag}}" ;;
            --pyp*) [[ "--pypi-url" == "$flag"* ]] && arg="--index-url${arg:${#flag}}" ;;
            --ed*) [[ "--editable" == "$flag"* ]] && arg="--editable${arg:${#flag}}" ;;
            --g|--gr*) [[ "--group" == "$flag"* ]] && arg="--group${arg:${#flag}}" ;;
            -[!-]*) [[ "$arg" =~ ^-[UqvIhVy]+([rceif].*)$ ]] && arg="-${BASH_REMATCH[1]}" ;;
        esac
        args+=("$arg")
        case "$arg" in
            --pre|-c|-c?*|--constraint|--constraint=*|--build-constraint|--build-constraint=*) not_latest=(--not-latest) ;;
        esac
    done
    for arg in "${args[@]}"; do
        if [[ -n "$skip" ]]; then
            kind="$skip"
            skip=""
            if [[ "$kind" == "req" ]]; then
                files+=("$arg")
            elif [[ "$kind" == "group" ]]; then
                __stillrunning_group "$arg"
            elif [[ "$kind" == "script" ]]; then
                __stillrunning_verdict "$arg" script || exit 1
            elif [[ "$kind" == "con" ]]; then
                constraints+=("$arg")
            elif [[ "$kind" == "index" ]]; then
                __stillrunning_index "$arg" || exit 1
            elif [[ "$kind" == "edit" && ( "$arg" == *://* || "$arg" == git+* ) ]]; then
                __stillrunning_verdict "$arg" url || exit 1
            fi
            continue
        fi
        case "$arg" in
            -r|--requirement|--requirements) skip="req"; continue ;;
            --group) skip="group"; continue ;;
            --group=*) __stillrunning_group "${arg#*=}"; continue ;;
            --requirements-from-script) skip="script"; continue ;;
            --requirements-from-script=*) __stillrunning_verdict "${arg#*=}" script || exit 1; continue ;;
            -e|--editable) skip="edit"; continue ;;
            -c|--constraint|--build-constraint) skip="con"; continue ;;
            --constraint=*|--build-constraint=*) constraints+=("${arg#*=}"); continue ;;
            -c?*) constraints+=("${arg#-c}"); continue ;;
            # --extra: pip's --extra-index-url cut short (uv has an --extra of its own; this is pip)
            -i|--index-url|--extra-index-url|--extra|-f|--find-links|--index|--default-index)
                skip="index"; continue ;;
            --index-url=*|--extra-index-url=*|--extra=*|--find-links=*|--index=*|--default-index=*)
                __stillrunning_index "${arg#*=}" || exit 1
                continue ;;
            --requirement=*) files+=("${arg#*=}"); continue ;;
            -t|--target|--prefix|--root|--python|--platform|--python-version|--implementation|--abi|--src|--upgrade-strategy|-C|--config-settings|--global-option|--no-binary|--only-binary|--progress-bar|--report|--cert|--client-cert|--proxy|--retries|--timeout|--trusted-host|--cache-dir|--log|--use-feature|--use-deprecated|--exists-action|--root-user-action|--keyring-provider|--hash|-d|--dest|-w|--wheel-dir)
                skip="val"; continue ;;
            --requirements=*|-r?*)
                # value attached to the flag: -rreq.txt, -r=req.txt
                if [[ "$arg" == --* ]]; then pkg="${arg#*=}"; else pkg="${arg#-r}"; pkg="${pkg#=}"; fi
                files+=("$pkg")
                continue ;;
            -i?*|-f?*)
                pkg="${arg:2}"
                __stillrunning_index "${pkg#=}" || exit 1
                continue ;;
            --editable=*|-e?*)
                if [[ "$arg" == --* ]]; then pkg="${arg#*=}"; else pkg="${arg#-e}"; pkg="${pkg#=}"; fi
                if [[ "$pkg" == *://* || "$pkg" == git+* ]]; then
                    __stillrunning_verdict "$pkg" url || exit 1
                fi
                continue ;;
            -*) continue ;;
            *://*|git+*)
                __stillrunning_verdict "$arg" url || exit 1
                continue ;;
            .*|/*|~*|*/*|*.whl|*.tar.gz|*.zip) continue ;;  # local path: nothing to look up
        esac
        pkg="${arg%%[]<>=!~;@ []*}"       # name only, for messages
        [[ -n "$pkg" ]] && packages+=("$arg")   # full spec: an exact pin is checked as that version
    done
    # A constraints file decides the versions of everything in the command, also
    # when a requirements file names it: each file is scanned knowing the rest.
    also=()
    for spec in "${packages[@]}"; do also+=("--with=$spec"); done
    (( ${#files[@]} + ${#constraints[@]} < 2 )) || for pkg in "${files[@]}"; do also+=("--with-file=$pkg"); done
    for pkg in "${files[@]}"; do
        rc=0
        stillrunning scan-manifest "$pkg" "${also[@]}" >/dev/null 2>&1 || rc=$?
        __stillrunning_verdict "$pkg" "$rc" || exit 1
    done
    notice=3        # the first scan says on fd 3 when stillrunning's own files were changed
    for spec in "${packages[@]}"; do
        pkg="${spec%%[]<>=!~;@ []*}"
        rc=0
        STILLRUNNING_NOTICE_FD="$notice" stillrunning scan "$spec" "${not_latest[@]}" 3>&2 >/dev/null 2>&1 || rc=$?
        notice=""
        __stillrunning_verdict "$pkg" "$rc" || exit 1
    done
    # Its other pins install nothing by themselves, but a `-r` line in it does.
    for pkg in "${constraints[@]}"; do
        rc=0
        stillrunning scan-manifest --constraints "$pkg" "${also[@]}" >/dev/null 2>&1 || rc=$?
        __stillrunning_verdict "$pkg" "$rc" || exit 1
    done
fi
__stillrunning_run_pip "$@"
'''

_WRAPPER_SCRIPT_NPM = '''#!/bin/bash
# stillrunning npm wrapper — checks packages before install
set -e
__sr_tool="npm"

''' + _WRAPPER_VERDICT_FN + _WRAPPER_RESOLVE_FN + '''
# `install` may follow global flags (npm --silent install x), so look at every argument.
sub_idx=0
n=0
for arg in "$@"; do
    n=$((n + 1))
    case "$arg" in
        install|i|add|update|up|upgrade|install-test|it|link|ln)
            sub_idx=$n
            break ;;
    esac
done
if (( sub_idx > 0 )); then
    packages=()
    skip=""
    not_latest=()
    if [[ -n "${NPM_CONFIG_TAG:-}${npm_config_tag:-}${NPM_CONFIG_BEFORE:-}${npm_config_before:-}" ]]; then
        not_latest=(--not-latest)
    fi
    for arg in "$@"; do
        case "$arg" in
            --tag|--tag=*|--before|--before=*) not_latest=(--not-latest) ;;
        esac
    done
    if [[ -n "${NPM_CONFIG_REGISTRY:-}${npm_config_registry:-}" ]]; then
        __stillrunning_verdict "this install" index || exit 1
    fi
    for arg in "$@"; do
        if [[ "$arg" == "--registry" || "$arg" == --registry=* ]]; then
            __stillrunning_verdict "this install" index || exit 1
        fi
    done
    for arg in "${@:$((sub_idx + 1))}"; do
        if [[ -n "$skip" ]]; then
            skip=""
            continue
        fi
        case "$arg" in
            --registry|--prefix|-C|-w|--workspace|--tag|--cache|--userconfig|--loglevel|--omit|--include|--install-strategy|--otp)
                skip="val"; continue ;;
            -*) continue ;;
            *://*|git+*|git@*|github:*|gitlab:*|bitbucket:*|gist:*)
                __stillrunning_verdict "$arg" url || exit 1
                continue ;;
            .*|/*|~*|file:*) continue ;;  # local path: nothing to look up
        esac
        arg="${arg#npm:}"
        [[ "$arg" == *@npm:* ]] && arg="${arg#*@npm:}"
        if [[ "$arg" == @* ]]; then
            rest="${arg#@}"
            pkg="@${rest%%@*}"
        else
            pkg="${arg%%@*}"
            if [[ "$pkg" == */* ]]; then
                __stillrunning_verdict "$arg" url || exit 1   # user/repo shorthand
                continue
            fi
        fi
        [[ -n "$pkg" ]] && packages+=("$arg")   # full spec: an exact pin is checked as that version
    done
    notice=3        # the first scan says on fd 3 when stillrunning's own files were changed
    for spec in "${packages[@]}"; do
        if [[ "$spec" == @* ]]; then
            rest="${spec#@}"
            pkg="@${rest%%@*}"
        else
            pkg="${spec%%@*}"
        fi
        rc=0
        STILLRUNNING_NOTICE_FD="$notice" stillrunning scan "$spec" --npm "${not_latest[@]}" 3>&2 >/dev/null 2>&1 || rc=$?
        notice=""
        __stillrunning_verdict "$pkg" "$rc" || exit 1
    done
fi
__stillrunning_run_tool "$@"
'''

_ACTIVATE_SCRIPT = '''#!/bin/bash
# stillrunning shell hooks — auto-loaded on shell init (bash and zsh)
# Remove with: stillrunning shell-uninstall

export STILLRUNNING_SHELL_ACTIVE=1
# Once only: a shell that sources its rc file twice must not grow PATH.
case ":$PATH:" in
    *":$HOME/.stillrunning/bin:"*) ;;
    *) export PATH="$HOME/.stillrunning/bin:$PATH" ;;
esac

# Functions, not only PATH: activating a virtual environment afterwards puts
# its bin/ ahead of ours on PATH, and `pip install` would then skip the check.
# The wrapper itself runs the environment's own pip (see __stillrunning_run_pip).
function pip() { "$HOME/.stillrunning/bin/pip" "$@"; }
function pip3() { "$HOME/.stillrunning/bin/pip3" "$@"; }
function npm() { "$HOME/.stillrunning/bin/npm" "$@"; }

# python -m pip intercept. Everything else runs the python the shell would
# have run anyway (`command` skips this function, so a venv's python stays
# the venv's python — never a fixed /usr/bin path).
# Interpreter flags may come first (python3 -W ignore -m pip install x).
function __stillrunning_python() {
    local tool="$1"
    shift
    local idx=0 n=0 skip=0 a
    for a in "$@"; do
        n=$((n + 1))
        if [[ "$skip" == "1" ]]; then skip=0; continue; fi
        case "$a" in
            -m) idx=$n; break ;;
            -W|-X) skip=1 ;;
            -c) break ;;
            -*) ;;
            *) break ;;
        esac
    done
    if [[ "$idx" -gt 0 ]]; then
        local rest=("${@:$((idx + 1))}")
        if [[ "${rest[@]:0:1}" == "pip" ]]; then
            "$HOME/.stillrunning/bin/pip" "${rest[@]:1}"
            return $?
        fi
    fi
    command "$tool" "$@"
}

function python3() { __stillrunning_python python3 "$@"; }

function python() { __stillrunning_python python "$@"; }

# bash can hand functions to the scripts it starts; zsh has no `export -f`.
if [[ -n "${BASH_VERSION:-}" ]]; then
    export -f pip pip3 npm python3 python __stillrunning_python
fi

# Source conda hook if present
[[ -f "$HOME/.stillrunning/conda_hook.sh" ]] && source "$HOME/.stillrunning/conda_hook.sh"
'''

_CONDA_ACTIVATE_SCRIPT = '''#!/bin/bash
# stillrunning conda hook — wraps conda install
''' + _WRAPPER_VERDICT_FN + '''
# Auto-installed by stillrunning shell-install

_original_conda=$(which -a conda 2>/dev/null | grep -v stillrunning | head -1)
[[ -z "$_original_conda" ]] && _original_conda="/opt/conda/bin/conda"

# `conda env create` and `conda env update` install what a file names.
__stillrunning_conda_env() {
    local arg verb="" want="" found="" file rc
    for arg in "$@"; do
        case "$arg" in -h|--help) return 0 ;; esac
    done
    for arg in "$@"; do
        if [[ -n "$want" ]]; then
            file="$arg"
            [[ "$want" == "file" ]] || file=""
            want=""
            [[ -n "$file" ]] || continue
        elif [[ "$verb" != "create" && "$verb" != "update" ]]; then
            case "$arg" in
                -*) ;;
                env) [[ -z "$verb" ]] || return 0; verb="env" ;;
                create|update) [[ "$verb" == "env" ]] || return 0; verb="$arg" ;;
                *) return 0 ;;
            esac
            continue
        else
            # a long option may be cut short: `--fi FILE`
            case "$arg" in
                --f=*|--fi=*|--fil=*|--file=*) file="${arg#*=}" ;;
                --f|--fi|--fil|--file) want="file"; continue ;;
                --n|--na*|--p|--pre*|--so*|--su*|--pl*|--co*|--en*)
                    [[ "$arg" == *=* ]] || want="other"
                    continue ;;
                --*) continue ;;
                *)
                    if [[ "$arg" =~ ^-[qvydk]*([fnp])(.*)$ ]]; then
                        want="other"
                        [[ "$arg" =~ ^-[qvydk]*f ]] && want="file"
                        file="${arg#"${arg%%[fnp]*}"}"
                        file="${file#?}"
                        file="${file#=}"
                        [[ -n "$file" ]] || continue
                        [[ "$want" == "file" ]] || file=""
                        want=""
                        [[ -n "$file" ]] || continue
                    elif [[ "$arg" == -* ]]; then
                        continue
                    else
                        found=1
                        __stillrunning_verdict "$arg" url || return 1
                        continue
                    fi ;;
            esac
        fi
        found=1
        if [[ "$file" == *://* ]]; then
            __stillrunning_verdict "the environment" url || return 1
            continue
        fi
        rc=0
        stillrunning scan-manifest --conda "$file" >/dev/null 2>&1 || rc=$?
        __stillrunning_verdict "$file" "$rc" || return 1
    done
    [[ "$verb" == "create" || "$verb" == "update" ]] || return 0
    [[ -z "$found" ]] || return 0
    rc=0
    stillrunning scan-manifest --conda environment.yml >/dev/null 2>&1 || rc=$?
    __stillrunning_verdict environment.yml "$rc"
}

function conda() {
    __stillrunning_conda_env "$@" || return 1
    if [[ "$1" == "install" || "$1" == "create" ]]; then
        local cmd="$1"
        shift
        local packages=()
        for arg in "$@"; do
            [[ "$arg" == -* ]] && continue
            [[ "$arg" == *=* ]] && arg="${arg%%=*}"
            packages+=("$arg")
        done
        for pkg in "${packages[@]}"; do
            rc=0
            stillrunning scan "$pkg" >/dev/null 2>&1 || rc=$?
            __stillrunning_verdict "$pkg" "$rc" || return 1
        done
        "$_original_conda" "$cmd" "$@"
    else
        "$_original_conda" "$@"
    fi
}
export -f conda __stillrunning_conda_env __stillrunning_verdict
'''


def _venv_uninstall_silent() -> None:
    """Remove the sitecustomize block shell-install added, without output."""
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        _venv_uninstall()


def _shell_install() -> int:
    """Install shell hooks for auto-activation."""
    if _unsupported_os("shell", "What works on Windows today: stillrunning --hook-claude-code "
                                "(checks every install Claude Code runs) and stillrunning scan <package>."):
        return 1
    sr_dir = Path.home() / ".stillrunning"
    bin_dir = sr_dir / "bin"

    try:
        bin_dir.mkdir(parents=True, exist_ok=True)

        # Create wrapper scripts
        pip_wrapper = bin_dir / "pip"
        pip3_wrapper = bin_dir / "pip3"
        npm_wrapper = bin_dir / "npm"
        activate_script = sr_dir / "activate.sh"

        pip_wrapper.write_text(_WRAPPER_SCRIPT_PIP)
        pip_wrapper.chmod(0o755)
        pip3_wrapper.write_text(_WRAPPER_SCRIPT_PIP.replace('__sr_tool="pip"', '__sr_tool="pip3"'))
        pip3_wrapper.chmod(0o755)
        npm_wrapper.write_text(_WRAPPER_SCRIPT_NPM)
        npm_wrapper.chmod(0o755)
        activate_script.write_text(_ACTIVATE_SCRIPT)
        activate_script.chmod(0o755)

        # Conda hook (sourced by activate.sh if conda is present)
        conda_hook = sr_dir / "conda_hook.sh"
        conda_hook.write_text(_CONDA_ACTIVATE_SCRIPT)
        conda_hook.chmod(0o755)

        # Detect and update shell rc files
        rc_files = []
        home = Path.home()

        # Check which shells exist
        if (home / ".bashrc").exists() or shutil.which("bash"):
            rc_files.append(home / ".bashrc")
        if (home / ".zshrc").exists() or shutil.which("zsh"):
            rc_files.append(home / ".zshrc")
        if (home / ".profile").exists():
            rc_files.append(home / ".profile")

        source_line = _SHELL_RC_BLOCK

        updated = []
        for rc_file in rc_files:
            try:
                content = rc_file.read_text() if rc_file.exists() else ""
                if _SHELL_ACTIVATE_MARKER in content:
                    continue  # Already installed

                # Append idempotently
                with open(rc_file, "a") as f:
                    f.write(source_line)
                updated.append(str(rc_file))
            except PermissionError:
                continue

        # Also install venv hook for Python-level coverage
        venv_ok = _venv_install_silent()

        print("stillrunning shell hooks installed!")
        print()
        print("Created:")
        print(f"  {bin_dir}/pip, pip3, npm — wrapper scripts")
        print(f"  {activate_script} — shell activation")
        print(f"  {sr_dir}/conda_hook.sh — conda intercept")
        if venv_ok:
            print(f"  sitecustomize.py — venv persistence")
        print()
        if updated:
            print(f"Updated: {', '.join(updated)}")
            print()
        print("stillrunning hooks now active in all new shells.")
        print("Open a new terminal, or run: source ~/.stillrunning/activate.sh")
        print("(bash and zsh. Other shells such as fish are not covered yet.)")
        print()
        print("Verify with: stillrunning status")
        return 0

    except Exception as e:
        print(f"Error installing shell hooks: {e}")
        return 1


def _shell_uninstall() -> int:
    """Remove shell hooks."""
    sr_dir = Path.home() / ".stillrunning"
    bin_dir = sr_dir / "bin"

    try:
        # Remove wrapper scripts
        for script in ["pip", "pip3", "npm"]:
            script_path = bin_dir / script
            if script_path.exists():
                script_path.unlink()
        if bin_dir.is_dir() and not any(bin_dir.iterdir()):
            bin_dir.rmdir()

        for name in ("activate.sh", "conda_hook.sh"):
            leftover = sr_dir / name
            if leftover.exists():
                leftover.unlink()

        # Clean up rc files
        home = Path.home()
        for rc_name in [".bashrc", ".zshrc", ".profile"]:
            rc_file = home / rc_name
            if not rc_file.exists():
                continue

            content = rc_file.read_text()
            if _SHELL_ACTIVATE_MARKER not in content:
                continue

            # The exact text install appended → the file is byte for byte
            # what it was (and is removed if install created it).
            exact = next((b for b in (_SHELL_RC_BLOCK, _SHELL_RC_BLOCK_LEGACY) if b in content), None)
            if exact is not None:
                restored = content.replace(exact, "", 1)
                if restored == "":
                    rc_file.unlink()
                else:
                    tmp_path = rc_file.with_name(rc_file.name + ".stillrunning-tmp")
                    tmp_path.write_text(restored)
                    shutil.copymode(rc_file, tmp_path)
                    tmp_path.replace(rc_file)
                continue

            # Remove the stillrunning block
            lines = content.split("\n")
            new_lines = []
            skip = False
            for line in lines:
                if _SHELL_ACTIVATE_MARKER in line:
                    skip = True
                    continue
                if _SHELL_ACTIVATE_END in line:
                    skip = False
                    continue
                if not skip:
                    new_lines.append(line)

            new_content = "\n".join(new_lines).rstrip() + "\n"
            tmp_path = rc_file.with_suffix(".tmp")
            tmp_path.write_text(new_content)
            tmp_path.replace(rc_file)

        _venv_uninstall_silent()
        print("stillrunning shell hooks removed.")
        print("Open a new terminal for changes to take effect (this one still has the")
        print("pip / npm functions loaded; they stop working here, so open a new one).")
        return 0

    except Exception as e:
        print(f"Error removing shell hooks: {e}")
        return 1


def _status() -> int:
    """Show every protection layer as ON / OFF / NOT VERIFIED, with the reason."""
    from . import layers as layers_mod
    print("stillrunning protection status")
    print("=" * 40)
    print()
    old_config = _old_config_lines()        # QA X3-1b
    if old_config:
        print("\n".join(old_config))
        print()
    for line in _own_changes_lines():
        print(line + "\n")
    print(layers_mod.render(layers_mod.protection_layers()))
    print()
    try:
        import site
        sitecustomize = Path(site.getusersitepackages()) / "sitecustomize.py"
        if sitecustomize.exists() and _SITECUSTOMIZE_MARKER in sitecustomize.read_text():
            print("[ON] Venv persistence (keeps the import checks on inside virtualenvs)")
        else:
            print("[OFF] Venv persistence (optional): stillrunning venv-install")
    except Exception as e:
        print(f"[NOT VERIFIED] Venv persistence: could not check ({type(e).__name__})")
    print()
    return 0


def _run_claude_code_hook() -> None:
    """Run as the Claude Code PreToolUse hook (reads the tool call on stdin)."""
    from . import claude_hook
    claude_hook.main()


def _install_claude_code_hook(statusline: bool = False, panel: bool = True) -> None:
    """Register the PreToolUse hook in ~/.claude/settings.json."""
    from . import claude_hook
    try:
        messages = claude_hook.install(statusline=statusline, panel=panel)
    except (claude_hook.InstallError, OSError) as e:
        print(f"Claude Code hook NOT installed: {e}")
        sys.exit(1)
    for message in messages:
        print(message)
    print()
    if claude_hook.hooks_switched_off():
        print(f"NOT protected yet: {claude_hook.HOOKS_OFF}. To fix it, {claude_hook.HOOKS_OFF_FIX}.")
        sys.exit(1)
    print("Every pip / npm / uv / yarn / pnpm install Claude Code runs is now looked up first.")
    print("You will see one line per package, for example:")
    print("  " + claude_hook.status_line("ok", "requests 2.32.3 (pip)", "no known threat", 140))
    print("Known-malicious packages are blocked; anything that cannot be checked asks you first.")
    print("Report card: stillrunning shield (in a terminal) or /shield (side panel in Claude Code)")
    if not panel:
        print("Optional side panel in Claude Code: stillrunning --hook-claude-code")
    if not statusline:
        print("Optional status line with today's counts: stillrunning --hook-claude-code --statusline")
    print("Remove: stillrunning --uninstall-hook-claude-code")


def _uninstall_claude_code_hook() -> None:
    """Remove the hook (and our status line, if we installed it)."""
    from . import claude_hook
    try:
        messages = claude_hook.uninstall()
    except (claude_hook.InstallError, OSError) as e:
        print(f"Claude Code hook not removed: {e}")
        sys.exit(1)
    for message in messages:
        print(message)


def main_cli() -> None:
    """Entry point for the stillrunning command."""
    from ._stdio import make_output_safe
    make_output_safe()   # never crash on a non-UTF-8 console (Windows code pages)
    import argparse
    parser = argparse.ArgumentParser(
        description="stillrunning: checks packages before your AI agent installs them"
    )
    parser.add_argument(
        "--setup", action="store_true",
        help="Same as `stillrunning setup`: protect what can be protected here, no questions"
    )
    # Removed in 2.17.0; kept only to say what replaced them.
    parser.add_argument("--autonomous", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--add-server", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--doctor", action="store_true",
        help="Run comprehensive health check on the agent"
    )
    parser.add_argument(
        "--diagnose", action="store_true",
        help="Same as --doctor"
    )
    parser.add_argument("--reconfigure", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--version", action="version", version=f"stillrunning {VERSION}")
    parser.add_argument("--token", help=argparse.SUPPRESS)   # went with --add-server (2.17.0)
    parser.add_argument("--name", help=argparse.SUPPRESS)
    # SESSION 93: Import hook commands
    parser.add_argument(
        "--install-hook", action="store_true",
        help="Install always-on import protection (.pth file)"
    )
    parser.add_argument(
        "--uninstall-hook", action="store_true",
        help="Remove always-on import protection"
    )
    parser.add_argument(
        "--allow",
        help="Allow a previously blocked package"
    )
    parser.add_argument(
        "--once", action="store_true",
        help="Single-use override (use with --allow)"
    )
    parser.add_argument(
        "--block",
        help="Manually block a package"
    )
    # SESSION 97: Claude Code PreToolUse hook
    parser.add_argument(
        "--hook-claude-code", action="store_true",
        help="Install Claude Code PreToolUse hook"
    )
    parser.add_argument(
        "--uninstall-hook-claude-code", action="store_true",
        help="Remove Claude Code PreToolUse hook"
    )
    parser.add_argument(
        "--statusline", action="store_true",
        help="With --hook-claude-code: also add the shield status line "
             "(never replaces a status line you already have)"
    )
    parser.add_argument(
        "--no-panel", action="store_true",
        help="With --hook-claude-code: do not add the stillrunning shield side panel"
    )

    # SESSION 91: Whitelist subcommand
    subparsers = parser.add_subparsers(dest="command")
    whitelist_parser = subparsers.add_parser("whitelist", help="Manage package whitelist")
    whitelist_sub = whitelist_parser.add_subparsers(dest="whitelist_action")
    whitelist_add = whitelist_sub.add_parser("add", help="Add package to whitelist")
    whitelist_add.add_argument("package", help="Package name to whitelist")
    whitelist_remove = whitelist_sub.add_parser("remove", help="Remove package from whitelist")
    whitelist_remove.add_argument("package", help="Package name to remove")
    whitelist_sub.add_parser("list", help="List all whitelisted packages")

    # SESSION 97: Hook subcommand for Claude Code PreToolUse
    subparsers.add_parser("hook", help="Run as Claude Code PreToolUse hook (reads stdin)")
    subparsers.add_parser("statusline", help="Print the Claude Code status line")
    shield_parser = subparsers.add_parser(
        "shield", help="Report card: what the Claude Code hook checked, blocked and why")
    shield_parser.add_argument("--json", action="store_true",
                               help="Print the report as JSON (stable schema, see shield.py)")
    shield_parser.add_argument("-n", "--last", type=int, default=8,
                               help="How many recent decisions to show (default 8)")

    remember_parser = subparsers.add_parser(
        "remember", help="Don't ask again for one exact command (last | <id> | --list)")
    remember_parser.add_argument("which", nargs="?", help="'last' or the id shown in the panel")
    remember_parser.add_argument("--list", action="store_true", help="Show remembered commands")
    remember_parser.add_argument("--json", action="store_true", help="Print as JSON")
    forget_parser = subparsers.add_parser("forget", help="Stop remembering a command (<id> | --all)")
    forget_parser.add_argument("which", nargs="?", help="The id from `stillrunning remember --list`")
    forget_parser.add_argument("--all", action="store_true", help="Forget every remembered command")
    forget_parser.add_argument("--json", action="store_true", help="Print as JSON")

    panel_parser = subparsers.add_parser(
        "panel", help="Data for the Claude Code side panel: protection state and a project scan")
    panel_parser.add_argument("--json", action="store_true", help="Print as JSON")
    panel_parser.add_argument("--scan", action="store_true",
                              help="Check this project's and this machine's packages now (network)")
    panel_parser.add_argument("--cwd", default=None, help="Project folder (default: current)")

    blocklist_parser = subparsers.add_parser(
        "blocklist", help="Offline blocklist of known-malicious packages (OSV.dev), so the "
                          "Claude Code hook blocks them without a network call")
    blocklist_parser.add_argument("--refresh", action="store_true",
                                  help="Download OSV.dev's malicious-package data and rebuild it now")
    blocklist_parser.add_argument("--status", action="store_true", help="Show what is installed")
    blocklist_parser.add_argument("--schedule", action="store_true",
                                  help="Add one crontab line that runs --refresh daily, low priority")
    blocklist_parser.add_argument("--unschedule", action="store_true", help="Remove that crontab line")
    blocklist_parser.add_argument("--force", action="store_true",
                                  help="With --refresh: accept a list that drops an ecosystem or shrinks a lot")

    cve_parser = subparsers.add_parser(
        "cve", help="Known vulnerabilities in packages you already use (OSV.dev); "
                    "shortens the time to patch, does not detect malware")
    cve_parser.add_argument("--json", action="store_true",
                            help="Print the saved state as JSON (local only, no network)")
    cve_parser.add_argument("--refresh", action="store_true",
                            help="Inventory this project and machine and check OSV.dev now")
    cve_parser.add_argument("--schedule", action="store_true",
                            help="Add one crontab line that runs --refresh every 6 hours")
    cve_parser.add_argument("--unschedule", action="store_true",
                            help="Remove that crontab line")
    cve_parser.add_argument("--cwd", default=None, help="Project folder (default: current)")

    # SESSION 98: Allow subcommand with --once support
    subparsers.add_parser(
        "approve-changes", help="You changed stillrunning's own files yourself: stop asking about it")
    allow_parser = subparsers.add_parser("allow", help="Allow a blocked package")
    allow_parser.add_argument("package", help="Package name to allow")
    allow_parser.add_argument("--once", action="store_true", help="Single-use override")

    # v2.3.0: Scan subcommand — check if a package is safe
    scan_parser = subparsers.add_parser("scan", help="Look a package up in the blocklist before installing (name, name==version, or name@version with --npm)")
    scan_parser.add_argument("package", help="Package name to scan")
    scan_parser.add_argument("--not-latest", action="store_true", dest="not_latest",
                             help="The install uses a flag that changes which version resolves "
                                  "(--pre, a constraints file, --tag): do not assume the latest version")
    scan_parser.add_argument("--npm", action="store_true",
                             help="Scan an npm package (default: PyPI). Used by the npm wrapper.")

    # v2.4.0: Scan-manifest subcommand — check all packages in a manifest file
    manifest_parser = subparsers.add_parser("scan-manifest", help="Scan a requirements.txt or similar file")
    manifest_parser.add_argument("path", help="Path to manifest file")
    manifest_parser.add_argument("--constraints", action="store_true",
                                 help="Read it as a pip constraints file (-c): its pins are not installs")
    manifest_parser.add_argument("--conda", action="store_true",
                                 help="Read it as a conda environment file, whatever its name")
    manifest_parser.add_argument("--with", action="append", default=[], dest="with_packages", metavar="PACKAGE",
                                 help="The same command also installs this package: check the version the file pins for it")
    manifest_parser.add_argument("--with-file", action="append", default=[], dest="with_files", metavar="FILE",
                                 help="As --with, for every package this file names")

    # v2.5.0: Venv persistence commands
    subparsers.add_parser("venv-install", help="Install sitecustomize.py hook for venv persistence")
    subparsers.add_parser("venv-uninstall", help="Remove sitecustomize.py hook")

    # CVE-2026-31431: Shell auto-activation
    subparsers.add_parser("shell-install", help="Install shell hooks for auto-activation")
    subparsers.add_parser("shell-uninstall", help="Remove shell hooks")
    subparsers.add_parser("status", help="Show status of all protection layers")
    subparsers.add_parser("setup", help="Protect what can be protected here (no questions); "
                                        "runs by itself the first time any command runs")
    subparsers.add_parser("uninstall", help="Remove every protection layer stillrunning installed, "
                                            "and keep automatic setup from adding them back")
    alerts_parser = subparsers.add_parser(
        "alerts", help="E-mail alerts (off unless you sign up; " + _NOT_SENT_YET + ")",
        description="E-mail alerts about what stillrunning caught. Off unless you sign up. "
                    "Note: " + _NOT_SENT_YET + ".")
    alerts_sub = alerts_parser.add_subparsers(dest="alerts_action")
    alerts_email = alerts_sub.add_parser(
        "email", help="Send your address to stillrunning.io to sign up (" + _NOT_SENT_YET + ")")
    alerts_email.add_argument("address")
    alerts_sub.add_parser("off", help="Stop: forget the address here")
    alerts_sub.add_parser("status", help="Show whether e-mail alerts are on")

    # Sent before parse_args so --help and usage errors still count.
    # The Claude Code hook and status line run on every tool call / redraw:
    # they must stay fast and make no network call of their own.
    # `cve` talks only to api.osv.dev (and only with --refresh).
    if sys.argv[1:2] not in (["hook"], ["statusline"], ["shield"], ["cve"], ["blocklist"]):
        from .heartbeat import send_cli_ping, command_label
        known = set(subparsers.choices) | set(parser._option_string_actions)
        send_cli_ping(VERSION, command_label(sys.argv[1:], known))

    # QA X5-7: before argparse, so `--add-server NAME` is not read as a command.
    # Any abbreviation argparse accepts counts: `--ad` already names only it.
    if any(len(a.split("=", 1)[0]) >= 4 and "--add-server".startswith(a.split("=", 1)[0])
           for a in sys.argv[1:]):
        print("--add-server was removed in 2.17.0 with the server monitor (" + MONITOR_REMOVED
              .split("(", 1)[1], file=sys.stderr)
        sys.exit(EXIT_USAGE)
    args = parser.parse_args()
    if args.autonomous or args.reconfigure:
        flag = "--autonomous" if args.autonomous else "--reconfigure"
        print(f"{flag} was removed in 2.17.0: setup has no questions now. It runs by itself the "
              "first time any stillrunning command runs; to run it again: stillrunning setup")
        print("In CI or scripts nothing is needed; to skip it there, set STILLRUNNING_NO_AUTO_SETUP=1.")
        sys.exit(EXIT_USAGE)

    from . import autosetup
    autosetup.run_automatic(sys.argv[1:])

    if args.command == "setup":
        sys.exit(_setup())
    if args.command == "uninstall":
        sys.exit(_uninstall_everything())
    if args.command == "alerts":
        if args.alerts_action is None:
            sys.exit(_alerts("status"))
        sys.exit(_alerts(args.alerts_action, getattr(args, "address", "")))

    # Handle whitelist commands
    if args.command == "whitelist":
        if args.whitelist_action == "add":
            _whitelist_add(args.package)
        elif args.whitelist_action == "remove":
            _whitelist_remove(args.package)
        elif args.whitelist_action == "list":
            _whitelist_list()
        else:
            whitelist_parser.print_help()
        return

    # SESSION 97: Handle hook command (Claude Code PreToolUse)
    if args.command == "hook":
        _run_claude_code_hook()
        return
    if args.command == "statusline":
        from . import statusline
        print(statusline.render())
        return
    if args.command == "shield":
        from . import shield
        sys.exit(shield.main((["--json"] if args.json else []) + ["-n", str(args.last)]))

    if args.command in ("remember", "forget"):
        from . import remembered
        extra = ([args.which] if args.which else []) + (["--json"] if args.json else [])
        extra += ["--list"] if getattr(args, "list", False) else []
        extra += ["--all"] if getattr(args, "all", False) else []
        sys.exit(remembered.main([args.command] + extra))

    if args.command == "panel":
        from . import panel
        sys.exit(panel.main((["--json"] if args.json else []) + (["--scan"] if args.scan else [])
                            + (["--cwd", args.cwd] if args.cwd else [])))

    if args.command == "blocklist":
        from . import offline_blocklist
        sys.exit(offline_blocklist.main([flag for flag, on in (
            ("--refresh", args.refresh), ("--status", args.status), ("--schedule", args.schedule),
            ("--unschedule", args.unschedule), ("--force", args.force)) if on]))

    if args.command == "cve":
        from . import cve
        sys.exit(cve.main([flag for flag, on in (("--json", args.json), ("--refresh", args.refresh),
                                                 ("--schedule", args.schedule),
                                                 ("--unschedule", args.unschedule)) if on]
                          + (["--cwd", args.cwd] if args.cwd else [])))

    # SESSION 98: Handle allow subcommand
    if args.command == "approve-changes":
        sys.exit(_approve_changes())
    if args.command == "allow":
        _allow_package_local(args.package, once=args.once)
        return

    # v2.3.0: Handle scan subcommand (v2.13.2: --npm)
    if args.command == "scan":
        _tell_wrapper_user()
        _exit_after_scan(lambda: _scan_package(args.package, npm=args.npm,
                                               not_latest=getattr(args, "not_latest", False)))

    # v2.4.0: Handle scan-manifest subcommand
    if args.command == "scan-manifest":
        _exit_after_scan(lambda: _scan_manifest(args.path, args.constraints, args.with_packages, args.with_files, args.conda))

    # v2.5.0: Handle venv-install/uninstall
    if args.command == "venv-install":
        sys.exit(_venv_install())
    if args.command == "venv-uninstall":
        sys.exit(_venv_uninstall())

    # CVE-2026-31431: Shell auto-activation
    if args.command == "shell-install":
        autosetup.note_added("shell_wrappers")
        sys.exit(_shell_install())
    if args.command == "shell-uninstall":
        autosetup.note_removed("shell_wrappers")
        sys.exit(_shell_uninstall())
    if args.command == "status":
        sys.exit(_status())

    # SESSION 97: Handle Claude Code hook install/uninstall
    if args.hook_claude_code:
        autosetup.note_added("claude_hook")
        _install_claude_code_hook(statusline=args.statusline, panel=not args.no_panel)
        return
    elif args.uninstall_hook_claude_code:
        autosetup.note_removed("claude_hook")
        _uninstall_claude_code_hook()
        return

    # SESSION 93: Handle import hook commands
    if args.install_hook:
        from . import hook
        pth_path = hook.install_pth()
        print(f"Always-on import protection installed.")
        print(f"All Python imports will now be checked for malicious packages.")
        return
    elif args.uninstall_hook:
        from . import hook
        if hook.uninstall_pth():
            print("Always-on import protection removed.")
        else:
            print("No .pth file found to remove.")
        return
    elif args.allow:
        _allow_package_local(args.allow, once=getattr(args, 'once', False))
        return
    elif args.block:
        from . import hook
        hook.block_package(args.block, "Manually blocked via CLI")
        print(f"Package '{args.block}' is now blocked.")
        return

    if args.doctor or args.diagnose:
        sys.exit(run_doctor())
    elif args.setup:
        sys.exit(_setup())
    else:
        # No command: automatic setup has run above; show what is protected.
        monitor = _monitor_config()
        if monitor is not None:
            sys.exit(_monitor_removed(monitor))
        if next(_monitor_configs(), None) is not None:
            # a monitor config with nothing to watch: say so, then show status
            print(NOTHING_TO_RUN, file=sys.stderr)
        sys.exit(_status())


if __name__ == "__main__":
    main_cli()
