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
import hashlib
import io
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
from contextlib import contextmanager, redirect_stdout

from . import claude_hook

MARKER = "setup.json"
LOCK = "setup.lock"

PROTECTED, NOT_PROTECTED, FAILED = "protected", "not_protected", "failed"
# Something is on, but a detected agent's layer failed (QA X1-1): not "protected",
# so the next command tries again (quietly unless something changes).
PARTIAL = "partial"
ACTIVATE = "source ~/.stillrunning/activate.sh"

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


def _make_folder(folder):
    """Create ~/.stillrunning (0700) but never a missing home folder (BUG-45)."""
    if os.path.isdir(folder):
        return
    parent = os.path.dirname(os.path.abspath(folder))
    if not os.path.isdir(parent):
        raise FileNotFoundError(2, "the home folder does not exist", parent)
    os.makedirs(folder, mode=0o700, exist_ok=True)


def _home_exists():
    return os.path.isdir(claude_hook._home())


def load_marker():
    try:
        with open(_marker_path(), encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_marker(data):
    _make_folder(claude_hook._state_dir())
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
        _make_folder(folder)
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

def _skipped(argv):
    if disabled():
        return True
    args = list(argv)
    if any(a in _SKIP_FLAGS for a in args):
        return True
    command = next((a for a in args if not a.startswith("-")), None)
    return command in _SKIP_COMMANDS


def wanted(argv):
    """Should this command line run the automatic setup first?"""
    if _skipped(argv):
        return False
    marker = load_marker()
    return marker.get("outcome") != PROTECTED or _dead_hook(marker)


def _dead_hook(marker):
    """BUG-92: the registered hook runs a Python or script that is gone, and the
    user did not take the hook away."""
    removed = marker.get("removed")
    return not (isinstance(removed, list) and "claude_hook" in removed) \
        and claude_hook.hook_files_gone()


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
            _make_folder(os.path.dirname(canonical))
            tmp = "%s.%d.tmp" % (canonical, os.getpid())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
            with claude_hook.own_write("config"):
                os.replace(tmp, canonical)
            notes.append(f"  Token copied from {source} to ~/.stillrunning/config.json "
                         "(the one place every command reads it from).")
    except (OSError, ValueError) as exc:
        notes.append(f"  Could not copy the token to ~/.stillrunning/config.json ({exc}).")


# ── the 2.17.0 upgrade: Telegram and the monitor are gone (D2) ──

_BOT_KEYS = ("telegram_bot_token", "telegram_chat_id")
# Keys only the removed monitor used that hold secrets or an address.
_DROPPED_KEYS = _BOT_KEYS + ("email",)
# Left out of the backup of the package folder's config (and of the configs the
# upgrade keeps): the dropped keys, any key, at any depth, whose name holds a
# secret word, and any value that carries a secret (QA X3-2). Names are split
# into words (`_`, `-`, `.`, camelCase), so `monkey` and `capital` stay.
_SECRET_WORDS = {"token", "key", "keys", "secret", "secrets", "password", "passwords", "passwd",
                 "pwd", "pass", "passphrase", "credential", "credentials", "private", "dsn",
                 "cookie", "cookies", "apikey"}
_SECRET_ENDINGS = ("token", "secret", "password", "passwd", "apikey")
_SECRET_VALUE = re.compile(
    r"://[^/\s:@]+:[^/\s@]+@"                       # a URL with user:password@
    r"|api\.telegram\.org/bot|\bbot\d+:[\w-]{8,}"   # a Telegram bot token
    r"|\bbearer\s+\S"                               # an Authorization header
    r"|[?&](?:access_?token|token|key|api_?key|apikey|secret|password|passwd|pwd|auth|sig|signature)=",
    re.I)


def _name_words(name):
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name))
    return [word for word in re.split(r"[_\-.\s]+", spaced.lower()) if word]


def _secret_name(name):
    """Does this key name say it holds a secret? Whole words only."""
    return any(word in _SECRET_WORDS or word.endswith(_SECRET_ENDINGS)
               or (word.startswith("auth") and word not in ("author", "authors"))
               for word in _name_words(name))


def _secret_value(value):
    return isinstance(value, str) and bool(_SECRET_VALUE.search(value))


def _take(taken, path, value):
    """Remember a value that is left out, under a name of its own."""
    if taken is not None:
        name, number = path, 1
        while name in taken:            # `a.b:` and `a: {b: …}` in one file
            number += 1
            name = f"{path} ({number})"
        taken[name] = value


def _without_secrets(value, where, removed, taken=None):
    """A copy of value without the secrets stillrunning recognises; the paths
    of what was left out (never the values) go in removed. A section this
    empties goes too (BUG-89), and so does `alert_channel: telegram` (BUG-81).
    taken: a dict that gets everything left out, path → value (BUG-104)."""
    if isinstance(value, dict):
        kept = {}
        for key, item in value.items():
            path = f"{where}.{key}" if where else str(key)
            if key in _DROPPED_KEYS or _secret_name(key) or _secret_value(item):
                removed.append(path)
                _take(taken, path, item)
            elif not where and key == "alert_channel" and item == "telegram":
                _take(taken, path, item)
            else:
                rest = _without_secrets(item, path, removed, taken)
                if not _emptied(item, rest):
                    kept[key] = rest
        return kept
    if isinstance(value, list):
        kept = []
        for i, item in enumerate(value):
            if _secret_value(item):
                removed.append(f"{where}[{i}]")
                _take(taken, f"{where}[{i}]", item)
            else:
                rest = _without_secrets(item, f"{where}[{i}]", removed, taken)
                if not _emptied(item, rest):
                    kept.append(rest)
        return kept
    return value


def _emptied(before, after):
    return isinstance(before, (dict, list)) and bool(before) and not after


_TOKEN_KEYS = ("api_token", "token")
CANONICAL = "~/.stillrunning/config.json"


def _rotate_lines(removed, data, saved, where):
    """Notice lines for keys left out: a token that now sits in config.json is
    "moved", never "rotate" (QA X3-3). Names only, never values."""
    moved = [k for k in _TOKEN_KEYS if k in removed and saved
             and str(data.get(k) or "").strip() == saved]
    rest = [k for k in removed if k not in moved]
    # BUG-89: a chat id or an e-mail address is no secret to rotate
    plain = [k for k in rest if k.rpartition(".")[2] in ("telegram_chat_id", "email")]
    rest = [k for k in rest if k not in plain]
    lines = []
    if moved:
        lines.append("  " + ", ".join(f"{k} (moved to {CANONICAL})" for k in moved) + ".")
    if rest:
        lines.append(f"  Left out of {where}: " + ", ".join(rest)
                     + "; rotate these if you no longer use them.")
    if plain:
        lines.append(f"  Also left out of {where} (nothing to rotate): " + ", ".join(plain) + ".")
    return lines


def backup_path():
    """Where the package folder's config is copied before it is deleted. A second
    virtualenv's goes beside it: stillrunning-2.16-2.yaml, … (BUG-91)."""
    return os.path.join(claude_hook._state_dir(), "backup", "stillrunning-2.16.yaml")


def backup_paths():
    """The backups that exist, oldest name first."""
    found, base = [], backup_path()
    number = 1
    path = base
    while os.path.exists(path):
        found.append(path)
        number += 1
        path = f"{base[:-len('.yaml')]}-{number}.yaml"
    return found


def _free_backup_path(kept):
    """A backup that already says the same, or the first name not in use: one
    virtualenv's settings never overwrite another's."""
    import yaml
    taken = backup_paths()
    for path in taken:
        try:
            if _read_yaml(path) == kept:
                return path
        except (OSError, ValueError, yaml.YAMLError):  # lint: allowed-silent(not ours to overwrite → the next name)
            continue
    return f"{backup_path()[:-len('.yaml')]}-{len(taken) + 1}.yaml" if taken else backup_path()


class _BackupFailed(Exception):
    pass


def _back_up(data):
    """Save a copy of the package folder's config (0600) without its secrets
    and read it back. → (its path, the key paths left out; never values)."""
    import yaml
    removed = []
    kept = _without_secrets(data, "", removed)
    path = _free_backup_path(kept)
    try:
        _write_private(path, yaml.safe_dump(kept, sort_keys=False))
        if _read_yaml(path) != kept:
            raise ValueError("the copy reads back different")
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise _BackupFailed(f"{path}: {getattr(exc, 'strerror', None) or exc}") from exc
    return path, removed


def _read_yaml(path):
    import yaml
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return data if isinstance(data, dict) else {}


def _write_private(path, text):
    _make_folder(os.path.dirname(path))
    # a name of its own (0600), and gone after a failure: the folder may be the user's
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        _discard(tmp)
        raise


def _keep_token(token, source, notes):
    """Put the token in ~/.stillrunning/config.json (0600) and read it back.
    → the token config.json holds afterwards (this one, or a different one it
    already had, which is said: QA X3-3), or None when that failed."""
    canonical = os.path.join(claude_hook._state_dir(), "config.json")
    try:
        data = {}
        if os.path.exists(canonical):
            with open(canonical, encoding="utf-8") as handle:
                data = json.load(handle)
        if not isinstance(data, dict):
            raise ValueError("config.json is not a JSON object")
        if not data.get("token"):
            data["token"] = token
            with claude_hook.own_write("config"):
                _write_private(canonical, json.dumps(data, indent=2))      # _rotate_lines says it
        with open(canonical, encoding="utf-8") as handle:
            saved = str(json.load(handle).get("token") or "").strip() or None
        if saved and saved != token:
            notes.append(f"  {CANONICAL} already had a different token;")
            notes.append(f"  the one in {source} was not moved there.")
        return saved
    except (OSError, ValueError) as exc:
        notes.append(f"  Could not copy the token from {source} to {CANONICAL} "
                     f"({exc}); it stays in {source}.")
        return None


class _Cleaned:
    """What one clean-up of one file did. `failed` names the reason in a way
    that stays the same from run to run ("" = nothing failed)."""

    def __init__(self):
        self.notes, self.failed, self.changed, self.had_bot = [], "", False, False
        self.where = None       # the file the secrets were in, when the config is a link to it
        self.unlinked = False   # the package folder's config was a link, and it is gone

    def fail(self, reason, note):
        self.failed = reason
        self.notes.append(note)


def _home_yaml():
    return os.path.join(claude_hook._state_dir(), "stillrunning.yaml")


def _reason(exc):
    return f"{type(exc).__name__} {getattr(exc, 'errno', None) or ''}".strip()


def _clean_home_config(path):
    """~/.stillrunning/stillrunning.yaml: a token goes to config.json, the
    secrets 2.17 never reads leave (QA X3-6), the rest stays."""
    import yaml
    done = _Cleaned()
    try:
        data = _read_yaml(path)
        done.had_bot = any(data.get(k) for k in _BOT_KEYS)
        removed = []
        kept = _without_secrets(data, "", removed)
        if kept == data:
            return done
        token = str(data.get("api_token") or data.get("token") or "").strip()
        saved = _keep_token(token, path, done.notes) if token else None
        stay = ()
        if token and saved is None:     # the token could not go elsewhere: it stays
            done.failed = "token"
            stay = tuple(key for key in _TOKEN_KEYS if key in data)
            removed = [key for key in removed if key not in stay]
        # BUG-94: a link is followed, or the clean copy would only replace the link
        taken, lines = _take_secrets_out(os.path.realpath(path), stay)
        if taken:
            done.changed = True
            done.notes += _rotate_lines(removed, data, saved, path) + lines
            if os.path.islink(path):
                done.notes.append(f"  {path} is a link; the file cleaned is")
                done.notes.append(f"  {os.path.realpath(path)}. If that folder is in git, its history "
                                  "still has the old values.")
    except (OSError, ValueError, yaml.YAMLError) as exc:
        real = f" (a link to {os.path.realpath(path)})" if os.path.islink(path) else ""
        done.fail(_reason(exc), f"  Could not clean {path}{real} ({type(exc).__name__}: {exc}). "
                                "It may still hold secrets.")
    return done


def _shown(path):
    """The path for a message; a link with the file it leads to."""
    return f"{path} (a link to {os.path.realpath(path)})" if os.path.islink(path) else path


_SAVED_HEADER = ("# Values stillrunning took out of %s\n"
                 "# Move what you still need to your own secret store, then delete this file.\n")


def _save_removed(taken, source):
    """Every value about to leave a file of the user's, in a file of ours. → its path."""
    import yaml
    text = _SAVED_HEADER % ascii(source) + yaml.safe_dump(taken, sort_keys=False)
    if yaml.safe_load(text) != taken:
        raise ValueError("the saved values read back different")
    return _save_new("removed-secrets", text.encode("utf-8"))


def _save_new(name, data):
    """data (bytes) in a new 0600 file ~/.stillrunning/<name>-<date>.yaml, read
    back. Never one that exists. → its path."""
    folder = claude_hook._state_dir()
    _make_folder(folder)
    base = os.path.join(folder, name + time.strftime("-%Y-%m-%d"))
    number = 1
    while True:
        path = f"{base}.yaml" if number == 1 else f"{base}-{number}.yaml"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            number += 1
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        with open(path, "rb") as handle:
            if handle.read() != data:
                raise ValueError(f"{path} reads back different")
    except BaseException:
        _discard(path)
        raise
    return path


def _discard(path):
    try:
        os.unlink(path)
    except OSError:  # lint: allowed-silent(already gone, or a 0600 file of ours stays: nothing is lost)
        pass


def _entry_end(node):
    """Where the text of a YAML node ends, without the comments after it."""
    if getattr(node, "flow_style", None) is False:      # a block of lines: where its last entry ends
        inner = [n for item in node.value for n in (item if isinstance(item, tuple) else (item,))]
        return max(map(_entry_end, inner), default=node.end_mark.index)
    return node.end_mark.index


def _texts(node):
    """The (start, end) of every key and value in a YAML node: a # in there is no comment."""
    if not isinstance(node.value, list):
        return [(node.start_mark.index, node.end_mark.index)]
    return [span for item in node.value for n in (item if isinstance(item, tuple) else (item,))
            for span in _texts(n)]


def _comment_lines(text, start, stop, nodes):
    """The lines of text[start:stop] that are only a comment."""
    spans, lines = [span for node in nodes for span in _texts(node)], ""
    while start < stop:
        end = text.find("\n", start, stop) + 1 or stop
        line = text[start:end]
        at = start + len(line) - len(line.lstrip())
        if line.lstrip().startswith("#") and not any(a <= at < b for a, b in spans):
            lines += line
        start = end
    return lines


def _cut_entries(text, node, top=False, stay=()):
    """→ (the (start, end, comment lines inside) of every entry _without_secrets
    leaves out, whole lines each, None for one that shares a line; was that
    everything in this node?) stay: top-level keys that are not cut."""
    mapping = node.id == "mapping"
    if not isinstance(node.value, list) or not node.value:
        return [], False
    cuts, left = [], 0
    for entry in node.value:
        key, item = entry if mapping else (None, entry)
        if mapping and top and key.value in stay:
            left += 1
            continue
        out = isinstance(item.value, str) and _secret_value(item.value)
        if mapping:
            out = (out or key.value in _DROPPED_KEYS or _secret_name(key.value)
                   or (top and key.value == "alert_channel" and item.value == "telegram"))
        if not out:
            inner, out = _cut_entries(text, item)
        if not out:
            left += 1
            cuts += inner
            continue
        first = (key or item).start_mark.index
        start = text.rfind("\n", 0, first) + 1
        end = max(_entry_end(item), _entry_end(key) if key else 0)
        end = len(text[:end].rstrip())
        stop = text.find("\n", end) + 1 or len(text)
        rest = text[end:stop].strip()
        # another entry on the same line, before or after it
        if text[start:first].strip() != ("" if mapping else "-") or (rest and not rest.startswith("#")):
            cuts.append(None)
        else:
            cuts.append((start, stop, _comment_lines(text, start, stop, entry if mapping else (item,))))
    return cuts, not left


def _cut_by_line(text, kept, stay=(), comments=True):
    """text without the lines of the entries that hold secrets; the comment lines
    inside those entries stay in place (comments=False: they go too), and every
    other line. None when that does not give exactly the settings in kept."""
    import yaml
    try:
        cuts, _all = _cut_entries(text, yaml.compose(text, Loader=yaml.SafeLoader), True, stay)
        if None in cuts:
            return None
        for start, stop, inside in sorted(set(cuts), reverse=True):
            text = text[:start] + (inside if comments else "") + text[stop:]
        return text if (yaml.safe_load(text) or {}) == kept else None
    except (ValueError, yaml.YAMLError):  # lint: allowed-silent(the caller rewrites the file and says so)
        return None


def _copy_beside(path, data):
    """data (bytes) in a temp file beside path, with path's mode and owner:
    ready to take its place. → the temp file."""
    was = os.stat(path)
    # by its mode too: with sudo every file is writable
    if not was.st_mode & stat.S_IWUSR or not os.access(path, os.W_OK):
        raise PermissionError(13, "it is read-only")
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if hasattr(os, "chown"):        # with sudo, the file stays its owner's
            os.chown(tmp, was.st_uid, was.st_gid)
        os.chmod(tmp, stat.S_IMODE(was.st_mode))
    except BaseException:
        _discard(tmp)
        raise
    return tmp


def _save_copies(before, taken, source):
    """The whole file as it was (bytes) and the values taken out of it, both or
    neither. → their paths."""
    original = _save_new("original-config", before)
    try:
        return [original, _save_removed(taken, source)]
    except BaseException:
        _discard(original)
        raise


def _copies_lines(copies, said=()):
    original, store = copies
    return [f"  The values taken out are saved, readable only by you, in {store}.",
            f"  The whole file as it was is saved, readable only by you, in {original}.",
            *said,
            "  Move what you still need to your own secret store, then delete those two files."]


def _take_secrets_out(real, stay=()):
    """Take the secrets out of a config file that stays, and nothing else, after
    saving the values and the whole file as it was (BUG-104, BUG-106). stay:
    top-level keys left in. → (what was taken out, notice lines)."""
    import yaml
    with open(real, "rb") as handle:
        before = handle.read()
    text = before.decode("utf-8")
    data = yaml.safe_load(text)
    data = data if isinstance(data, dict) else {}
    taken = {}
    kept = _without_secrets(data, "", [], taken)
    for key in stay:
        kept[key] = data[key]
        taken.pop(key, None)
    if not taken:
        return taken, []
    after = _cut_by_line(text, kept, stay)
    said = ["  The cleaned file's other settings and comment lines did not change;",
            "  check its comments for old secrets yourself.",
            "  A comment on the same line as a removed setting is only in that copy."]
    if after is None:       # a comment left in place would become part of the text above it
        after = _cut_by_line(text, kept, stay, comments=False)
        said = ["  The cleaned file's other settings did not change. Comments inside a removed block are only in that copy;",
                "  check its comments for old secrets yourself."]
    if after is None:
        after = yaml.safe_dump(kept, sort_keys=False)
        said = ["  It had to be rewritten: its comments are only in that copy."]
    tmp, copies = _copy_beside(real, after.encode("utf-8")), []
    try:
        copies = _save_copies(before, taken, real)
        os.replace(tmp, real)
    except BaseException:
        if os.path.lexists(tmp):    # not swapped (Ctrl-C can come just after): the values are where they were
            for each in copies + [tmp]:
                _discard(each)
        raise
    return taken, _copies_lines(copies, said)


def _clean_linked_file(path, saved, done):
    """The package folder's config is a link: clean the user's own file it leads
    to (BUG-104)."""
    real = os.path.realpath(path)
    taken, lines = _take_secrets_out(real)
    if not taken:
        return
    done.changed, done.where = True, real
    moved = [k for k in _TOKEN_KEYS if saved and str(taken.get(k) or "").strip() == saved]
    done.notes.append(f"  {path} was a link to {real}.")
    done.notes.append("  Taken out of that file: " + ", ".join(
        f"{k} (also moved to {CANONICAL})" if k in moved else k for k in taken) + ".")
    done.notes += lines
    done.notes.append("  If the cleaned file is in git, its history still has the old values.")


def _earlier_copies(notes):
    """Notice lines for the saved copies the notes do not name yet: a run that was
    interrupted after the swap never told anyone about its own (QA N2)."""
    folder = claude_hook._state_dir()
    try:
        names = sorted(os.listdir(folder))
    except OSError:  # lint: allowed-silent(a hint only: the link is gone and the file is clean)
        return []
    copies = [os.path.join(folder, name) for name in names
              if re.fullmatch(r"(original-config|removed-secrets)-\d{4}-\d\d-\d\d(-\d+)?\.yaml", name)]
    copies = [path for path in copies if not os.path.islink(path)       # a link is never ours
              and not any(path in note for note in notes)]
    if not copies:
        return []
    return ["  Also saved earlier, with old secrets in them (delete them once you have what you need):"] + [
        f"    {path}" for path in copies]


# stillrunning.yaml.example as shipped (sha256): 1.1.0, and 1.9.0 to 2.16.0
_SHIPPED_CONFIGS = {"da9b9d76b5308446d4676f5f70880c076d0086ba7c3d213bec2344ec686f95a0",
                    "7363e9170a9c4e68ee1f12edaddc0286d0bf0bb6e1f387f4628782ca18cc35bc"}


def _is_shipped_config(path):
    """Is this file, byte for byte, the example config? Nothing in it is the user's."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest() in _SHIPPED_CONFIGS


def _delete_saved(path, taken):
    """Delete the package folder's config, after saving the whole file (BUG-119)
    and the values taken out, if any (BUG-106). → notice lines."""
    import yaml
    try:
        with open(path, "rb") as handle:
            before = handle.read()
        copies = _save_copies(before, taken, path) if taken else [_save_new("original-config", before)]
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise _BackupFailed(getattr(exc, "strerror", None) or exc) from exc
    try:
        os.remove(path)
    except BaseException:
        if os.path.lexists(path):       # still there, and everything in it
            for each in copies:
                _discard(each)
        raise
    if not taken:
        return [f"  The whole file as it was is saved, readable only by you, in {copies[0]}.",
                "  stillrunning recognised no secret in it: check it yourself, its comments too,",
                "  then delete that file."]
    return _copies_lines(copies)


def _clean_package_config(path):
    """stillrunning.yaml in the package folder: token out, then the file goes
    (BUG-34). Of a link, the file it leads to is cleaned and the link goes."""
    import yaml
    done, home_yaml = _Cleaned(), _home_yaml()
    link, clean = os.path.islink(path), False
    shown = _shown(path)
    try:
        if not link and _is_shipped_config(path):
            os.remove(path)
            done.changed = True
            done.notes.append(f"  Deleted {path}: it was the unchanged example config")
            done.notes.append("  that came with stillrunning, so no copy was made.")
            return done
        data = _read_yaml(path)
        done.had_bot = any(data.get(k) for k in _BOT_KEYS)
        token = str(data.get("api_token") or data.get("token") or "").strip()
        saved = _keep_token(token, path, done.notes) if token else None
        if token and saved is None:
            raise OSError("its token could not be kept elsewhere first")
        taken, lines = {}, []
        monitor = _without_secrets(data, "", [], taken)
        if any(monitor.get(k) for k in ("processes", "log_files", "health_file")) \
                and not os.path.exists(home_yaml):
            # keep the monitor settings (no secrets) where `stillrunning` still finds them
            _write_private(home_yaml, yaml.safe_dump(monitor, sort_keys=False))
            done.notes.append(f"  Your monitor settings (no secrets) were kept in {home_yaml}.")
        backup, removed = _back_up(data)
        if link:
            _clean_linked_file(path, saved, done)
            clean = True
        if link:
            os.remove(path)
        else:
            lines = _delete_saved(path, taken)
        done.changed, done.unlinked = True, link
        done.notes.append(f"  Deleted the link {path}." if link else
                          f"  Deleted {path} (it kept secrets in the package folder)." if taken else
                          f"  Deleted {path} (2.17 reads no config there).")
        done.notes.append("  A copy without the secrets stillrunning recognises,")
        done.notes.append(f"  readable only by you: {backup}")
        if not link:
            done.notes += _rotate_lines(removed, data, saved, "that copy") + lines
    except _BackupFailed as exc:
        done.fail("backup", f"  Could not back up {shown} ({exc}), so it was not deleted. "
                            "It is still there and may hold secrets.")
    except (OSError, ValueError, yaml.YAMLError) as exc:
        why = getattr(exc, "strerror", None) or str(exc)
        if clean:
            done.fail(_reason(exc), f"  Could not delete the link {path} ({why}). "
                                    "The file it leads to holds none of those secrets any more.")
        elif link:
            done.fail(_reason(exc), f"  Could not clean {shown} ({why}). Nothing was taken out of "
                                    "that file, and it may hold secrets.")
        else:
            done.fail(_reason(exc), f"  Could not delete {path} ({why}). It is still there and may "
                                    "hold secrets: delete it yourself.")
    return done


def _old_configs():
    """→ [(path, its clean-up)] of 2.16's config files that exist here. The
    package folder's belongs to this virtualenv: another one has its own (BUG-91)."""
    from . import cli
    both = [(_home_yaml(), _clean_home_config), (str(cli.PACKAGE_CONFIG_FILE), _clean_package_config)]
    return [(path, clean) for path, clean in both if os.path.exists(path)]


def _needs_cleaning(path, clean):
    """The package folder's file always goes; the home folder's stays once it is clean."""
    if clean is _clean_package_config:
        return True
    import yaml
    try:
        data = _read_yaml(path)
        return _without_secrets(data, "", []) != data
    except (OSError, ValueError, yaml.YAMLError):
        return True


def files_with_secrets():
    """The old config files that still hold something the clean-up takes out, or
    that cannot be read, so they may. Read-only."""
    import yaml
    left = []
    for path, _clean in _old_configs():
        removed = []
        try:
            _without_secrets(_read_yaml(path), "", removed)
        except (OSError, ValueError, yaml.YAMLError):
            removed = [path]
        if removed:
            left.append(path)
    return left


def _migrate(explicit=False, unsaved=None):
    """Take the Telegram keys, the e-mail address and every secret out of
    stillrunning's own 2.16 config files, move a token to config.json and delete
    the package folder's copy. The files decide, on every run: a second
    virtualenv, a repaired failure or a second upgrade is cleaned too (BUG-91).
    A failure is said in full when it is new, and always by `setup`. `.env`
    files are never opened for writing. Call with the lock held. → lines to show.
    unsaved: a list that gets the files still there because no copy could be made."""
    marker = load_marker()
    known = marker.get("cleanup_failed")
    known = known if isinstance(known, dict) else {}
    failed = {path: why for path, why in known.items() if os.path.exists(path)}
    notes, bot_gone, bot_left = [], [], []      # files the bot token left / is still in
    for path, clean in _old_configs():
        failed.pop(path, None)
        if not _needs_cleaning(path, clean):
            continue
        done = clean(path)
        if done.failed:
            failed[path] = done.failed
            if done.failed == "backup" and unsaved is not None:
                unsaved.append(path)
            if not explicit and not done.changed and known.get(path) == done.failed:
                continue                        # said before; `status` keeps naming the file
        notes += done.notes
        if done.unlinked:
            notes += _earlier_copies(notes)     # all notes: the home config's copies are named there
        if done.had_bot:
            (bot_gone if done.changed else bot_left).append(done.where or path)

    if bot_gone or bot_left:
        said = ["stillrunning: Telegram alerts were removed in 2.17.0."]
        if bot_gone:
            said.append("The bot token and chat id were deleted from " + " and ".join(bot_gone) + ".")
        if bot_left:
            said.append("They are still in " + " and ".join(bot_left) + ".")
        said.append("If you no longer use that bot, revoke its token with @BotFather (/revoke). "
                    ".env files were not touched.")
        notes.insert(0, " ".join(said))
    elif notes:
        notes.insert(0, "stillrunning: 2.17.0 tidied its config files:")
    if failed != known:
        marker["cleanup_failed"] = failed
        marker.setdefault("version", 1)
        try:
            _save_marker(marker)
        except OSError as exc:
            notes.append(f"  (could not save {_marker_path()}: {exc}; this is said again next time)")
    return notes


def _refresh_launcher(explicit=False):
    """After an upgrade: this version's hook launcher over an older one (BUG-58).
    Call with the lock held. → lines to show."""
    try:
        if claude_hook.refresh_launcher():
            return ["stillrunning: refreshed the Claude Code hook's launcher",
                    f"  ({claude_hook.launcher_path()}); settings.json was not changed."]
    except OSError as exc:
        if explicit:
            return [f"stillrunning: could not refresh {claude_hook.launcher_path()}",
                    f"  ({exc.strerror or exc}); the older one still works."]
        # Not on every command: the older launcher still works, and `status` names it.
    return []


def _refresh_own_files(explicit=False):
    """After an upgrade: what an older version wrote and this one writes better."""
    from . import cli
    return _refresh_launcher(explicit) + cli._refresh_sitecustomize()


def _own_files_outdated():
    from . import cli
    return claude_hook._launcher_outdated() or bool(cli._old_sitecustomize())


def run(explicit=False):
    """Set up what can be set up. → (exit code, lines to show).
    exit code: 0 protected, 4 not protected, 1 something failed."""
    from . import layers as layers_mod
    from .cli import EXIT_ERROR, EXIT_NOT_PROTECTED, _shell_install
    if not _home_exists():
        return EXIT_ERROR, [f"stillrunning: NOT protected: the home folder {claude_hook._home()} "
                            "does not exist. Set HOME to a writable folder and run "
                            "`stillrunning setup` again."]
    with _locked():
        unsaved = []
        upgrade = _migrate(explicit, unsaved) + _refresh_own_files(explicit)
        marker = load_marker()
        # set up before, and only the hook died: put back that, nothing else (BUG-92)
        repair = not explicit and marker.get("outcome") == PROTECTED
        if repair and not _dead_hook(marker):
            return 0, upgrade               # another run finished first
        removed = set() if explicit else {k for k in marker.get("removed", []) if isinstance(k, str)}
        agents = detect_agents()
        keys = {key for key, _ in agents}
        problems, notes = [], []
        hook_problem = "its hook is off"
        claude_new = False
        _copy_legacy_token(notes)

        if "claude_code" in keys and "claude_hook" not in removed:
            # `setup` also puts back an entry or hook file that something else changed (BUG-129)
            if claude_hook.verify_install()[0] != "on" or (
                    explicit and {"hook_entry", "hook_file"} & set(claude_hook.own_changes())):
                try:
                    claude_hook.install(panel=True)
                    claude_new = True
                except (claude_hook.InstallError, OSError) as exc:
                    problems.append(f"the Claude Code hook could not be installed ({exc})")
                    # BUG-88: the reason alone; the headline below gives the one next step
                    hook_problem = str(exc).split(". stillrunning did not touch it")[0].rstrip(".")

        if "claude_code" in keys and claude_hook.hooks_switched_off():
            hook_problem = f"{claude_hook.HOOKS_OFF}: {claude_hook.HOOKS_OFF_FIX}"
            problems.append(hook_problem)       # the hook is registered, and never run (BUG-147)

        posix = os.name != "nt"
        wrappers_new = False
        if posix and not repair and "shell_wrappers" not in removed and not _wrappers_installed():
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
            covered.append("Claude Code (hook%s%s)" % (
                " repaired: the Python or script it ran was gone" if claude_new and repair else "",
                ", from its next session" if claude_new else ""))
        if wrappers:
            # QA X1-2: this terminal is not covered yet; say how to cover it
            covered.append("pip/npm typed in new bash/zsh terminals (open one, or run: "
                           + ACTIVATE + ")" if wrappers_new else "pip/npm typed in bash/zsh terminals")
        hook_failed = "claude_code" in keys and "claude_hook" not in removed and not hook_on

        if covered and hook_failed:
            outcome, code = PARTIAL, EXIT_ERROR
            # BUG-88: what is on; what is not and why; the one next step
            head = "stillrunning: partly protected: " + " + ".join(covered) + "."
            notes[:0] = ["  NOT protected: Claude Code (" + hook_problem + ").",
                         "  Fix that, then run any stillrunning command. "
                         "Undo: stillrunning uninstall"]
            problems = []
        elif covered:
            outcome, code = PROTECTED, 0
            head = "stillrunning: protected " + " + ".join(covered) + ". Undo: stillrunning uninstall"
            left = files_with_secrets()
            head_left = "secrets from an older version are still in"
            if not left and unsaved:    # BUG-119: no secret recognised in it, but it may hold one
                left, head_left = unsaved, "an old config could not be saved, so it was not deleted:"
            if left:
                # BUG-91: the layers are on, but setup has not done its job: never "protected"
                code = EXIT_ERROR
                head = f"stillrunning: setup is not finished: {head_left}"
                notes[:0] = [f"  {_shown(path)}" for path in left] + [
                    "  The reason is above. Fix that (or delete the file"
                    + (" itself, not only the link" if any(map(os.path.islink, left)) else "")
                    + "), then run: stillrunning setup",
                    "  Installs are checked by: " + " + ".join(covered)
                    + ". Undo: stillrunning uninstall"]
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
            if key != "claude_code" and not repair:
                notes.append(f"  {name}: found, NOT covered (stillrunning has no hook for it yet; "
                             "the pip/npm wrappers reach it only if its shell loads ~/.bashrc or "
                             "~/.zshrc, which is not verified)")

        changed = claude_new or wrappers_new or marker.get("outcome") != outcome
        try:
            _save_marker({"version": 1, "outcome": outcome, "at": int(time.time()),
                          "agents": sorted(keys), "removed": sorted(removed),
                          "cleanup_failed": load_marker().get("cleanup_failed") or {}})
        except OSError as exc:
            if outcome in (PROTECTED, PARTIAL):
                notes.append(f"  (could not save {_marker_path()}: {exc}; this check runs again next time)")
        if changed:
            from . import funnel
            funnel.track_step("auto_setup_" + outcome)
        lines = [head] + notes if (explicit or changed) else []
        return code, upgrade + lines


def run_automatic(argv):
    """Before a command: set up once, quietly, on stderr. Never changes the
    command's own output or exit code."""
    if _skipped(argv) or not _home_exists():      # no home folder: nothing to set up (BUG-45)
        return
    try:
        if wanted(argv):
            _code, lines = run(explicit=False)          # migrates first
        elif any(_needs_cleaning(*old) for old in _old_configs()) or _own_files_outdated():
            with _locked():
                lines = _migrate() + _refresh_own_files()
        else:
            return
    except Exception as exc:  # setup must never stop the command the user ran
        lines = [f"stillrunning: automatic setup failed ({type(exc).__name__}: {exc}); "
                 "run `stillrunning setup` to see why"]
    for line in lines:
        sys.stderr.write(line + "\n")
    sys.stderr.flush()
