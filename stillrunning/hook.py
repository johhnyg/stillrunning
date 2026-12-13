#!/usr/bin/env python3
"""
stillrunning Import Hook — Intercepts Python imports for supply chain security.

DESIGN (SESSION 93):
- sys.meta_path finder intercepts every import
- Cache check is SYNC and instant (<1ms) — never blocks imports
- Unknown packages: allow import, scan in BACKGROUND thread
- Flag on NEXT import if background scan found issues
- DANGEROUS packages: hard block (ImportError), no override
- SUSPICIOUS/UNKNOWN: Telegram prompt with 60s auto-deny (install-time only)

Usage:
    import stillrunning.hook  # Activates hook for this session

Always-on:
    stillrunning --install-hook  # Creates .pth file in site-packages
"""

from stillrunning.apibase import api_base, api_url
from stillrunning._statedir import ensure_dir
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

# ─── Constants ───────────────────────────────────────────────────────────────

# XDG-compliant paths with fallbacks
_STILLRUNNING_DIR = Path(os.environ.get("STILLRUNNING_DIR", "")) if os.environ.get("STILLRUNNING_DIR") else Path.home() / ".stillrunning"
# Created when first written (BUG-45); parents only for a folder the user named.
_STATE_DIR_NAMED = bool(os.environ.get("STILLRUNNING_DIR"))

# Database path — user's local cache
DB_PATH = _STILLRUNNING_DIR / "package_security.db"
FALLBACK_DB_PATH = DB_PATH  # Same location now

# Config file for token
CONFIG_PATH = _STILLRUNNING_DIR / "stillrunning.yaml"
PTH_NAME = "stillrunning-hook.pth"   # same constant as layers.PTH_NAME (status looks for this)
ENV_PATH = _STILLRUNNING_DIR / ".env"

# Cache for instant lookups (populated from SQLite)
_import_cache: dict = {}  # {package_name: {"status": "CLEAN/DANGEROUS/SUSPICIOUS", "score": int, "reason": str}}
_cache_lock = threading.Lock()

# Background scan queue
_scan_queue: set = set()  # Packages currently being scanned
_scan_queue_lock = threading.Lock()

# Flagged packages (found bad during background scan)
_flagged_packages: dict = {}  # {package_name: {"status": str, "reason": str}}
_flagged_lock = threading.Lock()

# Track what we've already scanned this session to avoid spam
_scanned_this_session: set = set()

# Trusted core packages — never scan, always allow
TRUSTED_CORE_PACKAGES = {
    # Python packaging infrastructure
    "pip", "setuptools", "wheel", "distutils", "packaging", "pyparsing",
    # Standard library adjacent
    "typing_extensions", "typing", "collections", "functools", "itertools",
    # AWS ecosystem
    "boto3", "botocore", "s3transfer", "aiobotocore", "awscli",
    # HTTP/network fundamentals
    "urllib3", "requests", "certifi", "charset_normalizer", "idna",
    # Type checking and validation
    "pydantic", "pydantic_core", "annotated_types", "attrs",
    # Flask/web ecosystem
    "flask", "werkzeug", "jinja2", "click", "itsdangerous", "markupsafe",
    "starlette", "uvicorn", "fastapi",
    # Cryptography
    "cryptography", "cffi", "pycparser", "pyjwt", "rsa", "pyasn1",
    # Testing
    "pytest", "pluggy", "coverage", "iniconfig", "mypy", "black", "flake8",
    # gRPC/protobuf
    "grpcio", "grpcio_status", "protobuf", "googleapis_common_protos",
    # Data science
    "pandas", "numpy", "scipy", "matplotlib", "pillow", "imageio", "pyarrow",
    # Database
    "sqlalchemy", "alembic", "greenlet", "sqlite3",
    # Date/time
    "python_dateutil", "pytz", "tzdata",
    # Async
    "aiohttp", "httpx", "httpcore", "anyio", "sniffio",
    # JSON/data
    "jsonschema", "jmespath", "pyyaml", "toml", "tomli", "dotenv",
    # Utilities
    "six", "tqdm", "rich", "pygments", "colorama", "wrapt",
    # AI SDKs
    "anthropic", "openai", "tiktoken", "google_genai",
    # stillrunning itself
    "stillrunning",
}

# v2.3.0: Namespace blocklist — blocks full dotted paths (e.g., azure.storage.blob attack)
# These are checked at every level: import azure.storage.blob checks azure, azure.storage, azure.storage.blob
NAMESPACE_BLOCKLIST: set = set()
# Add known malicious namespace packages here, e.g.:
# NAMESPACE_BLOCKLIST.add("malicious.namespace.package")


# ─── Database Functions ──────────────────────────────────────────────────────

def _get_db_path() -> Path:
    """Get the database path."""
    return DB_PATH


def _init_local_db():
    """Initialize local database if needed."""
    db_path = _get_db_path()
    if not db_path.exists():
        if not ensure_dir(db_path.parent, parents=_STATE_DIR_NAMED):
            return                              # checks run without the local database
        conn = sqlite3.connect(str(db_path))
        conn.execute("""
            CREATE TABLE IF NOT EXISTS packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                score INTEGER NOT NULL,
                classification TEXT NOT NULL,
                reasons TEXT,
                source TEXT DEFAULT 'hook',
                scanned_at TEXT NOT NULL,
                UNIQUE(name, version, ecosystem)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS flagged_imports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL,
                reason TEXT,
                flagged_at TEXT NOT NULL
            )
        """)
        conn.commit()
        conn.close()


def _lookup_package(name: str) -> Optional[dict]:
    """Look up package in cache or database. Returns None if not found."""
    name_lower = name.lower().replace("-", "_")

    # Check memory cache first (instant)
    with _cache_lock:
        if name_lower in _import_cache:
            return _import_cache[name_lower]

    # Check database
    try:
        db_path = _get_db_path()
        if not db_path.exists():
            return None

        conn = sqlite3.connect(str(db_path), timeout=1.0)
        conn.row_factory = sqlite3.Row

        # Query for any version of this package
        row = conn.execute(
            "SELECT * FROM packages WHERE name=? AND ecosystem='pip' ORDER BY scanned_at DESC LIMIT 1",
            (name_lower,)
        ).fetchone()
        conn.close()

        if row:
            result = {
                "status": row["classification"],
                "score": row["score"],
                "reason": row["reasons"] or "",
            }
            # Cache it
            with _cache_lock:
                _import_cache[name_lower] = result
            return result
    except Exception:
        pass

    return None


def _check_flagged(name: str) -> Optional[dict]:
    """Check if package was flagged by background scan."""
    name_lower = name.lower().replace("-", "_")

    with _flagged_lock:
        if name_lower in _flagged_packages:
            return _flagged_packages[name_lower]

    # Also check database for flagged imports
    try:
        db_path = _get_db_path()
        if db_path.exists():
            conn = sqlite3.connect(str(db_path), timeout=1.0)
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM flagged_imports WHERE name=?",
                (name_lower,)
            ).fetchone()
            conn.close()

            if row:
                return {"status": row["status"], "reason": row["reason"]}
    except Exception:
        pass

    return None


def _save_flagged(name: str, status: str, reason: str):
    """Save flagged package to database."""
    name_lower = name.lower().replace("-", "_")

    with _flagged_lock:
        _flagged_packages[name_lower] = {"status": status, "reason": reason}

    try:
        from datetime import datetime, timezone
        db_path = _get_db_path()
        _init_local_db()

        conn = sqlite3.connect(str(db_path), timeout=5.0)
        conn.execute("""
            INSERT OR REPLACE INTO flagged_imports (name, status, reason, flagged_at)
            VALUES (?, ?, ?, ?)
        """, (name_lower, status, reason, datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()
    except Exception:
        pass


def _clear_flagged(name: str):
    """Clear flagged status after user acknowledges."""
    name_lower = name.lower().replace("-", "_")

    with _flagged_lock:
        _flagged_packages.pop(name_lower, None)

    try:
        db_path = _get_db_path()
        if db_path.exists():
            conn = sqlite3.connect(str(db_path), timeout=5.0)
            conn.execute("DELETE FROM flagged_imports WHERE name=?", (name_lower,))
            conn.commit()
            conn.close()
    except Exception:
        pass


# ─── Background Scanning ─────────────────────────────────────────────────────

def _get_api_token() -> Optional[str]:
    """The API token, by the one precedence every command uses
    (see claude_hook.resolve_token)."""
    from .claude_hook import resolve_token
    return resolve_token()[0]


def _background_scan(package_name: str):
    """Scan package in background thread. Results flagged for next import."""
    name_lower = package_name.lower().replace("-", "_")

    # Already scanning?
    with _scan_queue_lock:
        if name_lower in _scan_queue:
            return
        _scan_queue.add(name_lower)

    def scan_worker():
        try:
            # v2.13.7: no token is no longer a SILENT skip — warn once.
            token = _get_api_token()
            if not token:
                # Never spend the anonymous per-IP quota on imports: the
                # pip/npm wrappers need it for install-time checks.
                _warn_once("no_token", "import-time checks are OFF — no API token. Set "
                           "STILLRUNNING_TOKEN or add a token to "
                           "~/.stillrunning/config.json.")
                return
            dist = _distribution_for(package_name)
            if dist is None:
                return                      # local / stdlib / vendored module: nothing to look up
            if _recently_checked(dist):
                return                      # once per machine per day, not once per process

            # v2.13.7: /api/check-package is GET-only; the old POST got HTTP 405
            # on every call, so import-time scanning never worked.
            url = api_url("/api/check-package?") + urllib.parse.urlencode(
                {"name": dist, "ecosystem": "pip", "source": "import_hook"})
            headers = {"User-Agent": "stillrunning-hook/2.1"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            req = urllib.request.Request(url, headers=headers, method="GET")

            answered = False
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    result = json.loads(resp.read().decode())
                answered = True
            except urllib.error.HTTPError as e:
                # 429 quota / 503 stale-data or scanner error: the body still
                # carries an honest verdict (UNKNOWN/ERROR) — never "clean".
                if e.code == 429:
                    _warn_once("quota", "daily scan quota exhausted — imports are NOT being checked")
                try:
                    result = json.loads(e.read().decode())
                except Exception:
                    result = {"verdict": "UNKNOWN", "reason": f"HTTP {e.code}"}

            # v2.13.7: the API answers BLOCKED / SUSPICIOUS / UNKNOWN. BLOCKED
            # used to fall through (only DANGEROUS was acted on) and a missing
            # verdict was read as CLEAN.
            raw = str(result.get("verdict") or "UNKNOWN").upper()
            status = {"BLOCKED": "DANGEROUS", "DANGEROUS": "DANGEROUS",
                      "SUSPICIOUS": "SUSPICIOUS"}.get(raw, "UNKNOWN")
            score = result.get("score", 0) or 0
            reason = result.get("reason", "") or result.get("agent_message", "")
            if answered:
                # only a real 200 answer counts as "checked" for 24 h — a 429
                # or 503 must not silence the dist until tomorrow
                _remember_checked(dist, status)

            # Cache the result
            with _cache_lock:
                _import_cache[name_lower] = {
                    "status": status,
                    "score": score,
                    "reason": reason
                }

            # If suspicious or dangerous, flag for next import
            if status in ("DANGEROUS", "SUSPICIOUS"):
                _save_flagged(name_lower, status, reason)
                _send_alert(package_name, status, score, reason)

        except Exception as e:
            # Scan failed — don't block, just log
            print(f"[stillrunning] Background scan failed for {package_name}: {e}", file=sys.stderr)
        finally:
            with _scan_queue_lock:
                _scan_queue.discard(name_lower)

    # Start background thread
    thread = threading.Thread(target=scan_worker, daemon=True)
    thread.start()


_warned: set = set()
_warn_lock = threading.Lock()
SEEN_PATH = Path.home() / ".stillrunning" / "import_checks.json"
SEEN_TTL = 24 * 3600


def _warn_once(key: str, message: str) -> None:
    """Print a protection warning once per process (never silent, never spammy)."""
    with _warn_lock:
        if key in _warned:
            return
        _warned.add(key)
    print(f"[stillrunning] WARNING: {message}", file=sys.stderr)


_PD_FALLBACK = None              # Python 3.8/3.9: the map, built once per process
_PD_LOCK = threading.Lock()


def _packages_distributions(md) -> dict:
    """{top-level import name: [distribution names]}.

    importlib.metadata.packages_distributions() exists only from Python 3.10;
    without it the import checks were skipped on 3.8/3.9. This fallback is the
    standard library's own algorithm (Python 3.11's, plus 3.12's rule dropping
    dotted names; 3.10 read only top_level.txt)
    on top of distributions(), which 3.8 has: the names a distribution declares
    in top_level.txt, otherwise the top folders / modules of the .py files it
    installed. It is built once per process: on 3.8/3.9 every first import of a
    stdlib module asks, and rescanning each time slowed the host program's own
    imports badly. A distribution installed later in the same process is seen
    after a restart."""
    global _PD_FALLBACK
    native = getattr(md, "packages_distributions", None)
    if native is not None:
        return native()
    with _PD_LOCK:
        if _PD_FALLBACK is None:
            pkg_to_dist = {}
            for dist in md.distributions():
                declared = (dist.read_text("top_level.txt") or "").split()
                if declared:
                    names = declared
                else:
                    names = {f.parts[0] if len(f.parts) > 1 else f.with_suffix("").name
                             for f in (dist.files or ()) if f.suffix == ".py"}
                for pkg in (n for n in names if n and "." not in n):
                    pkg_to_dist.setdefault(pkg, []).append(dist.metadata["Name"])
            _PD_FALLBACK = pkg_to_dist
        return _PD_FALLBACK


def _distribution_for(import_name: str) -> Optional[str]:
    """Installed distribution that provides this top-level import (None = not
    an installed distribution: stdlib, local or vendored code)."""
    try:
        import importlib.metadata as md
        dists = _packages_distributions(md).get(import_name) or []
        return dists[0] if dists else None
    except Exception as exc:
        _warn_once("dist_map", f"cannot map imports to distributions ({type(exc).__name__}: {exc}); "
                               f"import checks skipped")
        return None


def _load_seen() -> dict:
    try:
        return json.loads(SEEN_PATH.read_text())
    except FileNotFoundError:  # lint: allowed-silent(first run: nothing checked yet)
        return {}
    except Exception as exc:
        _warn_once("seen_read", f"import-check cache unreadable ({exc}); re-checking")
        return {}


def _recently_checked(dist: str) -> bool:
    entry = _load_seen().get(dist.lower())
    return bool(entry) and time.time() - entry.get("ts", 0) < SEEN_TTL


def _remember_checked(dist: str, status: str) -> None:
    """Persist per machine (24 h) so each distribution costs one API call a day."""
    try:
        with _cache_lock:
            seen = _load_seen()
            now = time.time()
            seen = {k: v for k, v in seen.items() if now - v.get("ts", 0) < SEEN_TTL}
            seen[dist.lower()] = {"status": status, "ts": now}
            if not ensure_dir(SEEN_PATH.parent):            # never creates a missing HOME (BUG-45)
                return
            tmp = SEEN_PATH.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(seen))
            os.replace(tmp, SEEN_PATH)
    except Exception as exc:
        _warn_once("seen_write", f"import-check cache not writable ({exc})")


def _send_alert(package: str, status: str, score: int, reason: str):
    """Send Telegram alert for flagged package."""
    try:
        # Read telegram config from .env
        bot_token = None
        chat_id = None

        if ENV_PATH.exists():
            with open(ENV_PATH) as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("TELEGRAM_BOT_TOKEN="):
                        bot_token = line.split("=", 1)[1].strip().strip('"').strip("'")
                    elif line.startswith("TELEGRAM_CHAT_ID="):
                        chat_id = line.split("=", 1)[1].strip().strip('"').strip("'")

        if not bot_token or not chat_id:
            return

        emoji = "\U0001F6A8" if status == "DANGEROUS" else "\U0001F7E1"
        msg = (
            f"{emoji} [import hook] {status} package detected\n\n"
            f"Package: {package}\n"
            f"Score: {score}/100\n"
            f"Reason: {reason}\n\n"
            f"This package will be blocked on next import."
        )

        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        data = urllib.parse.urlencode({"chat_id": chat_id, "text": msg}).encode()
        req = urllib.request.Request(url, data=data)
        urllib.request.urlopen(req, timeout=10)
    except Exception:
        pass


# ─── Import Hook ─────────────────────────────────────────────────────────────

class StillRunningFinder(importlib.abc.MetaPathFinder):
    """
    Meta path finder that intercepts imports for security scanning.

    Design principles:
    1. NEVER block the import thread — cache lookups only
    2. Unknown packages: allow now, scan in background, flag for next time
    3. DANGEROUS packages (cached): hard block with ImportError
    4. SUSPICIOUS packages (cached): block with warning
    """

    def find_spec(self, fullname: str, path, target=None):
        """Called for every import. Must be fast."""
        # v2.3.0: Check full namespace path for blocked packages (azure.storage.blob attack vector)
        parts = fullname.split(".")
        top_level = parts[0]

        # Check ALL namespace prefixes against blocklist (e.g., azure, azure.storage, azure.storage.blob)
        for i in range(len(parts), 0, -1):
            namespace = ".".join(parts[:i]).lower().replace("-", "_")
            if namespace in NAMESPACE_BLOCKLIST:
                raise ImportError(
                    f"\n\n\U0001F6A8 IMPORT BLOCKED by stillrunning\n"
                    f"Package: {fullname}\n"
                    f"Blocked namespace: {namespace}\n"
                    f"Reason: Known malicious namespace package\n"
                )

        # Skip trusted packages (instant)
        if top_level.lower().replace("-", "_") in TRUSTED_CORE_PACKAGES:
            return None

        # Skip standard library
        if top_level in sys.stdlib_module_names if hasattr(sys, 'stdlib_module_names') else False:
            return None

        # Skip if already in sys.modules (already imported)
        if fullname in sys.modules:
            return None

        name_lower = top_level.lower().replace("-", "_")

        # Check if flagged by previous background scan
        flagged = _check_flagged(name_lower)
        if flagged:
            status = flagged["status"]
            reason = flagged["reason"]

            if status == "DANGEROUS":
                # Hard block — no override
                raise ImportError(
                    f"\n\n"
                    f"\U0001F6A8 IMPORT BLOCKED by stillrunning\n"
                    f"Package: {top_level}\n"
                    f"Status: DANGEROUS\n"
                    f"Reason: {reason}\n\n"
                    f"This package was flagged as malicious during background scanning.\n"
                    f"No override available for DANGEROUS packages.\n"
                    f"Report false positive: security@stillrunning.io\n"
                )
            elif status == "SUSPICIOUS":
                # Block with warning — can be cleared
                raise ImportError(
                    f"\n\n"
                    f"\U0001F7E1 IMPORT BLOCKED by stillrunning\n"
                    f"Package: {top_level}\n"
                    f"Status: SUSPICIOUS\n"
                    f"Reason: {reason}\n\n"
                    f"This package behaves unusually.\n"
                    f"Review at: https://pypi.org/project/{top_level}\n"
                    f"To allow: stillrunning --allow {top_level}\n"
                    f"Upgrade for AI analysis: https://stillrunning.io/pricing\n"
                )

        # Check cache/database (instant lookup)
        cached = _lookup_package(name_lower)
        if cached:
            status = cached["status"]
            score = cached.get("score", 0)
            reason = cached.get("reason", "")

            if status == "DANGEROUS" or score >= 80:
                raise ImportError(
                    f"\n\n"
                    f"\U0001F6A8 IMPORT BLOCKED by stillrunning\n"
                    f"Package: {top_level}\n"
                    f"Score: {score}/100 — DANGEROUS\n"
                    f"Reason: {reason}\n\n"
                    f"No override available for DANGEROUS packages.\n"
                    f"Report false positive: security@stillrunning.io\n"
                )
            elif status == "SUSPICIOUS" or score >= 50:
                raise ImportError(
                    f"\n\n"
                    f"\U0001F7E1 IMPORT BLOCKED by stillrunning\n"
                    f"Package: {top_level}\n"
                    f"Score: {score}/100 — SUSPICIOUS\n"
                    f"Reason: {reason}\n\n"
                    f"To allow: stillrunning --allow {top_level}\n"
                    f"Upgrade for AI analysis: https://stillrunning.io/pricing\n"
                )
            # CLEAN — allow (return None to continue normal import)
            return None

        # Not in cache — allow import but scan in background
        if name_lower not in _scanned_this_session:
            _scanned_this_session.add(name_lower)
            _background_scan(top_level)

        # Return None to allow normal import mechanism to proceed
        return None


# ─── Hook Installation ───────────────────────────────────────────────────────

_hook_installed = False
_finder_instance = None


def install():
    """Install the import hook."""
    global _hook_installed, _finder_instance

    if _hook_installed:
        return

    # The local database is created by its first write (_save_flagged), not here:
    # importing stillrunning must not touch the disk (BUG-45). Readers skip a missing one.
    _finder_instance = StillRunningFinder()

    # Insert at the beginning to intercept before other finders
    sys.meta_path.insert(0, _finder_instance)
    _hook_installed = True

    # Not announced: this runs on every `import stillrunning` (so on every
    # CLI command), and "installed" read as "you are protected" even when
    # import-time checks were off for lack of a token. `stillrunning status`
    # reports the real state.
    if os.environ.get("STILLRUNNING_DEBUG", "").lower() in ("1", "true", "yes"):
        print("[stillrunning] import finder active for this process", file=sys.stderr)


def uninstall():
    """Uninstall the import hook."""
    global _hook_installed, _finder_instance

    if not _hook_installed or _finder_instance is None:
        return

    try:
        sys.meta_path.remove(_finder_instance)
    except ValueError:
        pass

    _hook_installed = False
    _finder_instance = None
    print("[stillrunning] Import hook uninstalled", file=sys.stderr)


def is_installed() -> bool:
    """Check if hook is installed."""
    return _hook_installed


# ─── .pth File Support ───────────────────────────────────────────────────────

# One line, because site.py only executes .pth lines that start with "import".
# It checks that the package still exists first: `pip uninstall stillrunning`
# does not remove this file (pip did not create it), and a bare
# `import stillrunning.hook` then printed a traceback at every Python start.
# (Both lookups: an uninstall can leave an empty `stillrunning/` directory
# behind — config written by --setup, __pycache__ — which still resolves as a
# package but has no hook module.)
PTH_LINE = ("import importlib.util as _sr_u; _sr_u.find_spec('stillrunning') "
            "and _sr_u.find_spec('stillrunning.hook') and __import__('stillrunning.hook')")


def install_pth():
    """Install .pth file for always-on import protection."""
    import site

    # Find site-packages directory
    site_packages = None
    for path in site.getsitepackages():
        if "site-packages" in path and os.path.isdir(path):
            site_packages = path
            break

    if not site_packages:
        # Fallback to user site-packages
        site_packages = site.getusersitepackages()
        os.makedirs(site_packages, exist_ok=True)

    pth_path = os.path.join(site_packages, PTH_NAME)

    # Write .pth file that imports the hook
    with open(pth_path, "w") as f:
        f.write(PTH_LINE + "\n")

    print(f"[stillrunning] Installed .pth file: {pth_path}")
    return pth_path


def uninstall_pth():
    """Remove .pth file."""
    import site

    for path in site.getsitepackages() + [site.getusersitepackages()]:
        pth_path = os.path.join(path, PTH_NAME)
        if os.path.exists(pth_path):
            os.remove(pth_path)
            print(f"[stillrunning] Removed .pth file: {pth_path}")
            return True

    return False


# ─── CLI Support ─────────────────────────────────────────────────────────────

def allow_package(package_name: str):
    """Allow a previously blocked package."""
    name_lower = package_name.lower().replace("-", "_")

    # Clear from flagged
    _clear_flagged(name_lower)

    # Remove from cache if suspicious
    with _cache_lock:
        if name_lower in _import_cache:
            cached = _import_cache[name_lower]
            if cached.get("status") == "SUSPICIOUS":
                del _import_cache[name_lower]

    print(f"[stillrunning] Allowed package: {package_name}")


def block_package(package_name: str, reason: str = "Manually blocked"):
    """Manually block a package."""
    name_lower = package_name.lower().replace("-", "_")

    _save_flagged(name_lower, "DANGEROUS", reason)

    with _cache_lock:
        _import_cache[name_lower] = {
            "status": "DANGEROUS",
            "score": 100,
            "reason": reason
        }

    print(f"[stillrunning] Blocked package: {package_name}")


# ─── Auto-install on import ──────────────────────────────────────────────────

# Install hook when this module is imported
install()
