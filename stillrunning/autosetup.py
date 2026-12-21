"""Zero-question setup (2.17.0, replaces the setup wizard).

The first run of any stillrunning command, and `stillrunning setup`, installs
what it can with no questions and no network:

- the Claude Code hook, when Claude Code is on this machine;
- the pip/npm terminal wrappers (POSIX), only with a terminal or an explicit
  `stillrunning setup`, so a script or CI job never has its shell files edited.

It then checks what is really ON (layers.py, the same report as `status`),
says so in one line with how to undo it, names the coding agents it found but
does NOT cover, and never claims protection it cannot verify. What the user
removed stays removed: the uninstall commands record it in the marker.

STILLRUNNING_NO_AUTO_SETUP=1 turns the automatic run off (CI, images).
Output of the automatic run goes to stderr only, so a command's own stdout
(`cve --json`, `scan`, …) and exit code are unchanged.
"""
import io
import json
import os
import shutil
import sys
import time
from contextlib import contextmanager, redirect_stdout

from . import claude_hook

MARKER = "setup.json"
LOCK = "setup.lock"

PROTECTED, NOT_PROTECTED, FAILED = "protected", "not_protected", "failed"

# Commands Claude Code runs by itself, or that take protection away: never set up.
_SKIP_COMMANDS = {"hook", "statusline", "shield", "panel", "uninstall", "venv-uninstall",
                  "shell-uninstall", "setup"}
_SKIP_FLAGS = {"--uninstall-hook-claude-code", "--uninstall-hook", "--version", "-h", "--help",
               "--autonomous", "--reconfigure", "--setup"}

# (key, name, folders in the home folder, programs on PATH, VS Code extension prefixes)
AGENTS = [
    ("claude_code", "Claude Code", [".claude"], ["claude"], []),
    ("cursor", "Cursor", [".cursor"], ["cursor"], []),
    ("codex", "Codex", [".codex"], ["codex"], []),
    ("windsurf", "Windsurf", [os.path.join(".codeium", "windsurf")], ["windsurf"], []),
    ("gemini", "Gemini CLI", [".gemini"], ["gemini"], []),
    ("aider", "Aider", [], ["aider"], []),
    ("vscode", "Cline / Roo Code / Copilot agent in VS Code", [], [],
     ["saoudrizwan.claude-dev-", "rooveterinaryinc.roo-cline-", "github.copilot-chat-"]),
]


def disabled():
    return os.environ.get("STILLRUNNING_NO_AUTO_SETUP", "").strip().lower() in ("1", "true", "yes")


def detect_agents():
    """→ [(key, name)] of the coding agents found here. Local checks only."""
    home = claude_hook._home()
    found = []
    try:
        extensions = os.listdir(os.path.join(home, ".vscode", "extensions"))
    except OSError:
        extensions = []
    for key, name, folders, programs, prefixes in AGENTS:
        if (any(os.path.isdir(os.path.join(home, f)) for f in folders)
                or any(shutil.which(p) for p in programs)
                or any(e.lower().startswith(p) for e in extensions for p in prefixes)):
            found.append((key, name))
    return found


# ── the marker: ~/.stillrunning/setup.json ──

def _marker_path():
    return os.path.join(claude_hook._state_dir(), MARKER)


def load_marker():
    try:
        with open(_marker_path(), encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_marker(data):
    folder = claude_hook._state_dir()
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = _marker_path()
    tmp = "%s.%d.tmp" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    os.replace(tmp, path)


def note_removed(*keys):
    """The user took these layers away: auto-setup must not put them back."""
    _change_removed(add=keys)


def note_added(*keys):
    """The user installed these again by hand."""
    _change_removed(drop=keys)


def _change_removed(add=(), drop=()):
    data = load_marker()
    data.pop("outcome", None)           # what is protected changed: look again next run
    removed = [k for k in data.get("removed", []) if isinstance(k, str) and k not in drop]
    removed += [k for k in add if k not in removed]
    data["removed"] = removed
    data.setdefault("version", 1)
    try:
        _save_marker(data)
    except OSError as exc:
        sys.stderr.write(f"stillrunning: could not record this in {_marker_path()} ({exc})\n")


@contextmanager
def _locked():
    """One setup at a time (two first runs at once). No lock when the state
    folder cannot be created: setup then reports that failure itself."""
    handle = None
    try:
        folder = claude_hook._state_dir()
        os.makedirs(folder, mode=0o700, exist_ok=True)
        handle = open(os.path.join(folder, LOCK), "a+b")
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            for _ in range(60):
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.5)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    except OSError:
        if handle:
            handle.close()
        handle = None
    try:
        yield
    finally:
        if handle:
            handle.close()


# ── when the automatic run happens ──

def wanted(argv):
    """Should this command line run the automatic setup first?"""
    if disabled():
        return False
    args = list(argv)
    if any(a in _SKIP_FLAGS for a in args):
        return False
    command = next((a for a in args if not a.startswith("-")), None)
    if command in _SKIP_COMMANDS:
        return False
    return load_marker().get("outcome") != PROTECTED


def _has_terminal():
    try:
        return bool(sys.stdin) and sys.stdin.isatty()
    except (ValueError, OSError):
        return False


_RC_FILES = (".bashrc", ".zshrc", ".profile")


def _wrappers_installed():
    """The wrapper scripts exist AND a shell startup file loads them: only then
    does a new terminal run pip/npm through them."""
    from .cli import _SHELL_ACTIVATE_MARKER
    if not os.path.exists(os.path.join(claude_hook._state_dir(), "bin", "pip")):
        return False
    for name in _RC_FILES:
        try:
            with open(os.path.join(claude_hook._home(), name), encoding="utf-8", errors="replace") as handle:
                if _SHELL_ACTIVATE_MARKER in handle.read():
                    return True
        except OSError:  # lint: allowed-silent(no such startup file → the next one)
            continue
    return False


def _a_shell_to_hook():
    home = claude_hook._home()
    return any(os.path.exists(os.path.join(home, n)) for n in (".bashrc", ".zshrc")) \
        or bool(shutil.which("bash") or shutil.which("zsh"))


def _copy_legacy_token(notes):
    """A token found only in an older place (stillrunning.yaml, …) is copied to
    ~/.stillrunning/config.json (0600), the one place every command reads."""
    token, source = claude_hook.resolve_token()
    if not token or source.startswith(("~/.stillrunning/config.json", "the STILLRUNNING_TOKEN")):
        return
    canonical = os.path.join(claude_hook._state_dir(), "config.json")
    try:
        data = {}
        if os.path.exists(canonical):
            with open(canonical, encoding="utf-8") as handle:
                data = json.load(handle)
        if isinstance(data, dict) and not data.get("token"):
            data["token"] = token
            os.makedirs(os.path.dirname(canonical), mode=0o700, exist_ok=True)
            tmp = "%s.%d.tmp" % (canonical, os.getpid())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
            os.replace(tmp, canonical)
            notes.append(f"  Token copied from {source} to ~/.stillrunning/config.json "
                         "(the one place every command reads it from).")
    except (OSError, ValueError) as exc:
        notes.append(f"  Could not copy the token to ~/.stillrunning/config.json ({exc}).")


def run(explicit=False):
    """Set up what can be set up. → (exit code, lines to show).
    exit code: 0 protected, 4 not protected, 1 something failed."""
    from . import layers as layers_mod
    from .cli import EXIT_ERROR, EXIT_NOT_PROTECTED, _shell_install
    with _locked():
        marker = load_marker()
        if not explicit and marker.get("outcome") == PROTECTED:
            return 0, []                    # another run finished first
        removed = set() if explicit else {k for k in marker.get("removed", []) if isinstance(k, str)}
        agents = detect_agents()
        keys = {key for key, _ in agents}
        problems, notes = [], []
        claude_new = False
        _copy_legacy_token(notes)

        if "claude_code" in keys and "claude_hook" not in removed:
            if claude_hook.verify_install()[0] != "on":
                try:
                    claude_hook.install(panel=True)
                    claude_new = True
                except (claude_hook.InstallError, OSError) as exc:
                    problems.append(f"the Claude Code hook could not be installed ({exc})")

        posix = os.name != "nt"
        wrappers_new = False
        if posix and "shell_wrappers" not in removed and not _wrappers_installed():
            if not _a_shell_to_hook():
                notes.append("  pip/npm terminal wrappers were not added: no bash or zsh found")
            elif explicit or _has_terminal():
                with redirect_stdout(io.StringIO()):
                    code = _shell_install()
                if code == 0 and _wrappers_installed():
                    wrappers_new = True
                else:
                    problems.append("the pip/npm wrappers could not be installed")
            else:
                notes.append("  pip/npm terminal wrappers were not added (no terminal here); "
                             "add them with: stillrunning setup")

        layers = layers_mod.protection_layers()
        hook_on = any(l["key"] == "claude_hook" and l["state"] == layers_mod.ON for l in layers)
        wrappers = posix and _wrappers_installed()
        covered = []
        if hook_on:
            covered.append("Claude Code (hook%s)" % (", from its next session" if claude_new else ""))
        if wrappers:
            covered.append("pip/npm typed in %sbash/zsh terminals" % ("new " if wrappers_new else ""))

        if covered:
            outcome, code = PROTECTED, 0
            head = "stillrunning: protected " + " + ".join(covered) + ". Undo: stillrunning uninstall"
        elif problems:
            outcome, code = FAILED, EXIT_ERROR
            head = "stillrunning: NOT protected: " + "; ".join(problems) + "."
        else:
            outcome, code = NOT_PROTECTED, EXIT_NOT_PROTECTED
            why = []
            if "claude_code" not in keys:
                why.append("Claude Code was not found")
            elif "claude_hook" in removed:
                why.append("you removed the Claude Code hook")
            if not posix:
                why.append("the pip/npm wrappers do not run on Windows")
            elif "shell_wrappers" in removed:
                why.append("you removed the pip/npm wrappers")
            head = ("stillrunning: NOT protected: nothing checks the packages you install ("
                    + "; ".join(why or ["no layer could be switched on"]) + "). "
                    "Run `stillrunning setup` in a terminal, or see `stillrunning status`.")
        if problems and covered:
            notes.insert(0, "  Not done: " + "; ".join(problems))
        for key, name in agents:
            if key != "claude_code":
                notes.append(f"  {name}: found, NOT covered (stillrunning has no hook for it yet; "
                             "the pip/npm wrappers reach it only if its shell loads ~/.bashrc or "
                             "~/.zshrc, which is not verified)")

        changed = claude_new or wrappers_new or marker.get("outcome") != outcome
        try:
            _save_marker({"version": 1, "outcome": outcome, "at": int(time.time()),
                          "agents": sorted(keys), "removed": sorted(removed)})
        except OSError as exc:
            if outcome == PROTECTED:
                notes.append(f"  (could not save {_marker_path()}: {exc}; this check runs again next time)")
        if changed:
            from . import funnel
            funnel.track_step("auto_setup_" + outcome)
        lines = [head] + notes if (explicit or changed) else []
        return code, lines


def run_automatic(argv):
    """Before a command: set up once, quietly, on stderr. Never changes the
    command's own output or exit code."""
    if not wanted(argv):
        return
    try:
        _code, lines = run(explicit=False)
    except Exception as exc:  # setup must never stop the command the user ran
        lines = [f"stillrunning: automatic setup failed ({type(exc).__name__}: {exc}); "
                 "run `stillrunning setup` to see why"]
    for line in lines:
        sys.stderr.write(line + "\n")
    sys.stderr.flush()
