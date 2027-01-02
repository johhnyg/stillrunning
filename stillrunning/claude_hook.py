#!/usr/bin/env python3
"""Claude Code integration: PreToolUse hook, command parser, plain-language
explanations, settings.json installer.

Stdlib only. The hook runs THIS FILE BY PATH (`python -I -S claude_hook.py`),
never through the `stillrunning` package, so a command that installs nothing
costs one interpreter start and no network call.
"""
import collections
import contextlib
import fnmatch
import json
import os
import re
import stat
import sys
import threading
import time

def _load_apibase():
    """This file also runs as a bare script (python -I -S claude_hook.py), where
    the package is not importable: load the sibling module by path then."""
    try:
        from stillrunning import apibase
        return apibase
    except ImportError:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "apibase.py")
        spec = importlib.util.spec_from_file_location("stillrunning_apibase", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


_apibase = _load_apibase()
api_base, api_url = _apibase.api_base, _apibase.api_url
API_URL = api_url("/api/check-package")
USER_AGENT = "stillrunning-claude-hook/2"
CHECK_DEADLINE_S = 12.0
HOOK_TIMEOUT_S = 30
# Claude Code lets a tool call through when a PreToolUse hook fails or times
# out, unless the hook is registered with "onFailure": "block" (v2.1.295+;
# hooks reference, "Block the action when a hook fails"). Fuzz finding F4.
HOOK_ON_FAILURE = "block"
# The hook answers by itself before Claude Code's timeout: past this, it blocks.
HOOK_DEADLINE_S = HOOK_TIMEOUT_S - 5
MAX_REQ_FILE_PACKAGES = 40
MAX_READ_CHARS = 2_000_000      # of one file named by a command
SHIELD = "\U0001F6E1"

_INSTALLER_HINT = re.compile(
    r"(?<![\w.-])(pip[\d.]*|pipx|pipenv|easy_install|uv|uvx|poetry|pdm|npm|npx|pnpm|pnpx|yarn"
    r"|bun|bunx|conda|mamba|micromamba|pixi|cargo|gem|go)(?![\w-])"
    r"|-m\s*pip", re.I)
# `curl … | sh`, `bash <(curl …)`, `sh -c "$(curl …)"`: a script straight from a web address.
_REMOTE_SCRIPT_HINT = re.compile(
    r"(?<![\w.-])(?:curl|wget)(?![\w-])[^\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da|k|a)?sh|fish|python[\d.]*|perl|ruby|node)\b"
    r"|[<$]\(\s*(?:curl|wget)(?![\w-])|`\s*(?:curl|wget)(?![\w-])")
_PROCESS_SUBST_SCRIPT = re.compile(
    r"(?:(?<![\w.-])(?:(?:ba|z|da|k|a)?sh|fish|source)|(?:^|[;&|\s])\.)\s+(?:-\S+\s+)*<\(\s*(?:curl|wget)(?![\w-])")
# Text that is decoded or downloaded and then run: it cannot be read here.
_DECODERS = {"base64", "base32", "xxd", "uudecode", "zcat", "gzcat", "bzcat", "xzcat", "gunzip",
             "openssl", "rev"}
_HIDDEN_SCRIPT_HINT = re.compile(
    r"(?<![\w.-])(?:base64|base32|xxd|uudecode|zcat|gzcat|bzcat|xzcat|gunzip|openssl|curl|wget)"
    r"(?![\w-])")
# Files and variables that decide WHERE packages are downloaded from.
_INDEX_CONFIG_HINT = re.compile(
    r"\.npmrc|pip\.conf|pip\.ini|\.pypirc|uv\.toml|\.yarnrc|bunfig\.toml|\.condarc"
    r"|poetry\.toml|pdm\.toml"
    r"|(?<![A-Za-z0-9_])(?:PIP|UV|NPM_CONFIG|npm_config|YARN|PIPENV|BUN_CONFIG|COREPACK|POETRY)"
    r"_[A-Za-z0-9_]+=")
# A command word that is only known at run time ($P, $(…), `…`) followed by an
# install verb: the program cannot be read from the text, so it is put to the user.
_INSTALL_VERBS = {"install", "add", "i", "download", "wheel", "update", "up", "upgrade"}
_DYNAMIC_INSTALL = re.compile(
    r"(?:^|[;&|(\n{]|\b(?:sudo|doas|env|exec|command|eval|then|do|else|time|nohup|xargs)\s)\s*"
    r"(?:[A-Za-z_]\w*=\S*\s+)*"
    r"[\"']?(?:\$\([^)]*\)|`[^`]*`|\$\{?\w+\}?)\S*\s+(?:-\S+\s+)*"
    r"(?:install|add|i|download|wheel|update|up|upgrade)\b")
# Commands and names that change stillrunning's own protection whatever file
# they touch. The state directory is matched broadly on purpose: reading it is
# rare (it holds the account token) and a write can be spelled in many ways.
_FILE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
HOOK_MATCHER = "Bash|Write|Edit|MultiEdit|NotebookEdit"
_SETTINGS_NAMES = ("settings.json", "settings.local.json")
LAUNCHER_NAME = "stillrunning_hook.py"     # in ~/.claude/hooks; see hook_command() (BUG-2)
# Organisation-wide Claude Code settings: the same switch, one level up.
_MANAGED_SETTINGS = "managed-settings.json"
# Files a shell reads at start-up. A STILLRUNNING_* switch written into one of
# them takes effect in every later shell without any command naming it.
_RC_NAMES = {".bashrc", ".bash_profile", ".bash_login", ".bash_aliases", ".profile", ".zshrc",
             ".zshenv", ".zprofile", ".zlogin", ".kshrc", ".envrc", "config.fish"}
_RC_SYSTEM = ("/etc/profile", "/etc/environment", "/etc/bash.bashrc", "/etc/zshenv",
              "/etc/zsh/zshenv", "/etc/zsh/zshrc", "/etc/zprofile")


def _is_rc_file(path, cwd=None):
    """Is this a shell start-up file (`~/.bashrc`, `/etc/profile.d/x.sh`, …)?"""
    if not isinstance(path, str) or not path.strip():
        return False
    full = os.path.expanduser(path.strip())
    full = _win_spelling(full) or full
    if not os.path.isabs(full):
        full = os.path.join(cwd or os.getcwd(), full)
    full = os.path.normpath(full)
    if os.name == "nt":
        comps = _path_comps(full) or [""]       # ~/.BASHRC is ~/.bashrc there
        # Git Bash's /etc (its install folder's etc\): profile, bash.bashrc, profile.d\*
        return (comps[-1] in _RC_NAMES or "profile.d" in comps[:-1]
                or (len(comps) > 1 and comps[-2] == "etc"
                    and comps[-1] in {os.path.basename(f) for f in _RC_SYSTEM}))
    return (os.path.basename(full) in _RC_NAMES or full in _RC_SYSTEM
            or full.startswith("/etc/profile.d/"))


def rc_switch_write(path, text, cwd=None):
    """Would this write put a STILLRUNNING_* switch into a shell start-up file?"""
    return "STILLRUNNING_" in str(text or "") and _is_rc_file(path, cwd)
# Programs that only read the files they are given. A protected settings file
# named by anything else is treated as a change.
_READ_ONLY = {"cat", "grep", "egrep", "fgrep", "rg", "ag", "ls", "ll", "la", "head", "tail",
              "less", "more", "wc", "stat", "file", "jq", "yq", "bat", "diff", "cmp", "test", "[",
              "[[", "md5sum", "sha1sum", "sha256sum", "shasum", "readlink", "realpath", "du",
              "cd", "pushd", "popd", "echo", "printf", "which", "basename", "dirname", "tree",
              "nl", "sort", "uniq", "cut", "strings", "xxd", "hexdump", "od", "tac", "column",
              "find"}
_DESTRUCTIVE = {"rm", "rmdir", "mv", "shred", "unlink", "chmod", "chown", "chgrp", "chattr",
                "truncate"}
_FILE_WRITERS = _DESTRUCTIVE | {"cp", "tee", "sed", "perl", "dd", "ln", "install", "patch",
                                "touch", "ed", "ex", "sponge", "rsync", "scp", "ruby"}
_LAST_ARG_WRITERS = {"cp", "scp", "rsync", "install", "ln"}
# BUG-43: GNU cp / install / ln / mv can name the folder written into FIRST:
# -t DIR, -tDIR, in a cluster (-ft DIR, -Dt DIR), or --target-directory[=]DIR
# (any unambiguous prefix, down to --t). The short options that take their own
# value, per program, so `install -m 644 -t DIR` and `cp -S t` read right:
_TARGET_DIR_PROGRAMS = {"cp": "S", "ln": "S", "mv": "S", "install": "Sgmo"}


def _target_dirs(program, args):
    """The folders a cp / install / ln / mv command writes into by -t or
    --target-directory, read as coreutils reads them (stops at `--`)."""
    takes_value = _TARGET_DIR_PROGRAMS.get(program)
    if takes_value is None:
        return []
    found, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            break
        if arg.startswith("--"):
            name, eq, value = arg.partition("=")
            if len(name) >= 3 and "--target-directory".startswith(name):
                if eq:
                    found.append(value)
                elif i + 1 < len(args):
                    i += 1
                    found.append(args[i])
        elif arg.startswith("-") and len(arg) > 1:
            for at in range(1, len(arg)):
                letter = arg[at]
                if letter == "t" or letter in takes_value:
                    value = arg[at + 1:]
                    if not value and i + 1 < len(args):
                        i += 1
                        value = args[i]
                    if letter == "t" and value:
                        found.append(value)
                    break
        i += 1
    return found
_CODE_RUNNERS = re.compile(r"^(python|pypy)[\d.]*$|^(py|perl|ruby|node|nodejs|php|lua|deno|bun|awk|gawk)$")


_CODE_WRITES = re.compile(
    r"""['"][wax]\+?b?['"]|write|dump|remove|unlink|rename|replace|rmtree|truncate|chmod|chown"""
    r"""|shutil|system|subprocess|popen|exec|eval|spawn|print\s*>|>\s*["']""", re.I)


# The part of _CODE_WRITES that changes files itself, rather than starting a program.
_CODE_FILE_WRITES = re.compile(
    r"""['"][wax]\+?b?['"]|write|dump|remove|unlink|rename|replace|rmtree|truncate|chmod|chown"""
    r"""|symlink|shutil\.(?!which)|print\s*>|>\s*["']""", re.I)


def _squash(command):
    """The command with shell quoting noise removed (`p\\ip`, `p""ip`, a
    backslash-newline), so a name cannot be hidden from the text checks."""
    return re.sub(r"[\\'\"]", "", re.sub(r"\\\r?\n", "", command or ""))


# _DYNAMIC_INSTALL can only match where an install verb follows whitespace;
# without one it gives no match, so it is not run (on `$($($(…` with no verb
# it took quadratic time — fuzz finding F3). Same answers.
_DYNAMIC_VERB = re.compile(r"\s(?:install|add|i|download|wheel|update|up|upgrade)\b")


def _dynamic_install(text):
    return bool(_DYNAMIC_VERB.search(text)) and bool(_DYNAMIC_INSTALL.search(text))


def looks_like_install(command):
    """Cheap gate: could this command be an install (or change where installs
    download from) at all?"""
    if not command:
        return False
    squashed = _squash(command)
    return bool(_INSTALLER_HINT.search(command) or _INSTALLER_HINT.search(squashed)
                or _dynamic_install(command) or _dynamic_install(squashed)
                or _INDEX_CONFIG_HINT.search(squashed) or _REMOTE_SCRIPT_HINT.search(squashed)
                or _HIDDEN_SCRIPT_HINT.search(squashed))


# Shell words separate paths with "/" on every OS: Claude Code runs Bash tool
# commands through bash (Git Bash on Windows), and `./x.sh` or
# `"$VIRTUAL_ENV/bin/pip"` are written that way there too; Windows also accepts
# "\\". Testing a word for os.sep alone missed every "/" path on Windows — a
# script written and then run as `./x.sh` was never read, so a blocklisted
# install inside it was allowed (fail-open, found on a real windows-latest
# runner 2026-11-21). On POSIX this is exactly os.sep, so nothing changes there.
_WORD_SEPS = "/" if os.sep == "/" else "/" + os.sep


def _has_sep(word):
    return any(sep in word for sep in _WORD_SEPS)


# ── Windows path spellings (2026-11-21) ──
# Under Git Bash one file has many names: D:\a\x, D:/a/x, d:/A/X (NTFS ignores
# case), /d/a/x and /cygdrive/d/a/x (MSYS), \\?\D:\a\x and \\.\D:\a\x (device
# prefixes), \\localhost\d$\a\x (this computer's admin share), and x. / "x " /
# x::$DATA (Win32 drops trailing dots and spaces; ::$DATA is the file itself).
# ntpath knows only the first two, so /d/… and the rest never matched
# stillrunning's own files (found on a real windows-latest runner). Everything
# below is used only when os.name == "nt"; on POSIX none of it runs.
_MSYS_DRIVE = re.compile(r"^(?:/proc)?(?:/cygdrive)?/([A-Za-z])(?=/|$)")
_DEVICE_PREFIX = re.compile(r"^[\\/]{2}[?.][\\/](?!UNC[\\/])", re.I)
_DEVICE_UNC = re.compile(r"^[\\/]{2}[?.][\\/]UNC[\\/]", re.I)
_ADMIN_SHARE = re.compile(r"^[\\/]{2}([^\\/]+)[\\/]([A-Za-z])\$(?=[\\/]|$)")


def _this_computer(host):
    host = host.strip("[]").lower()
    if host in ("localhost", ".", "::1", "0:0:0:0:0:0:0:1", "0--1.ipv6-literal.net") \
            or re.fullmatch(r"127(?:\.\d{1,3}){3}", host):
        return True
    names = {os.environ.get("COMPUTERNAME", "").lower()}
    try:
        import socket
        names.add(socket.gethostname().lower())
    except Exception:  # lint: allowed-silent(no host name → only the fixed names count)
        pass
    names.discard("")
    return host in names or host.split(".", 1)[0] in names


def _win_spelling(text):
    """Windows only: the drive-letter path a bash word names, when it spells
    one in a form ntpath does not read (/d/…, /cygdrive/d/…, \\\\?\\D:\\…,
    \\\\localhost\\d$\\…). None when there is nothing to translate."""
    if os.name != "nt" or not text:
        return None
    t = text
    unc = _DEVICE_UNC.match(t)
    if unc:
        t = "\\\\" + t[unc.end():]
    else:
        device = _DEVICE_PREFIX.match(t)
        if device:
            t = t[device.end():]
    share = _ADMIN_SHARE.match(t)
    if share and _this_computer(share.group(1)):
        t = share.group(2) + ":\\" + t[share.end():].lstrip("\\/")
    msys = _MSYS_DRIVE.match(t)
    if msys:
        t = msys.group(1).upper() + ":\\" + t[msys.end():].lstrip("\\/")
    return t if t != text else None


def _win_no_stream(text):
    """Windows only: a path without its trailing :stream / ::$DATA (the file itself)."""
    drive = 2 if re.match(r"^[A-Za-z]:", text) else 0
    head, tail = text[:drive], text[drive:]
    cut = re.search(r":[^\\/:]*(?::\$data)?$|::\$data$", tail, re.I)
    if cut and cut.start() > 0 and tail[cut.start() - 1] not in "\\/":
        tail = tail[:cut.start()]
    return head + tail


def _win_comp(comp):
    if comp in ("", ".", ".."):
        return comp
    comp = comp.split(":", 1)[0]             # name:stream, name::$DATA
    return comp.rstrip(" .") or comp         # Win32 drops trailing dots and spaces


def _win_canon(path):
    """Windows only: one spelling per file (lower case, \\, no trailing dots,
    spaces or :streams)."""
    path = os.path.normcase(os.path.normpath(path))
    drive, rest = os.path.splitdrive(path)
    return drive + "\\".join(_win_comp(c) for c in rest.split("\\"))


def _path_comps(path):
    """Path components to compare: as they are on POSIX, canonical on Windows."""
    if os.name != "nt":
        return _comps(path)
    return [c for c in _win_canon(path).split("\\") if c]


def _win_candidates(text, cwds):
    """Windows only: the extra files a bash word can name there (added to
    what ntpath reads, never instead of it)."""
    out = []
    spelled = _win_spelling(text)
    if spelled:
        out.append(os.path.normpath(spelled))
    elif re.match(r"^[A-Za-z]:(?![\\/])", text):
        # D:x — relative to D:'s current folder: this one when it is on D:, else D:\x
        drive, rest = text[:2], text[2:]
        out += [os.path.normpath(os.path.join(c, rest)) for c in cwds
                if os.path.splitdrive(c)[0].lower() == drive.lower()]
        out.append(os.path.normpath(drive + "\\" + rest))
    return out


def _win_env(text):
    """Windows only: $NAME / ${NAME} from the environment Git Bash inherits
    (USERPROFILE, LOCALAPPDATA, APPDATA…); unknown names are left as they are."""
    return re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: os.environ.get(m.group(1), m.group(0)), text)


# Windows programs reachable from Git Bash that delete, write, move or re-permission
# files. A shell is read for every path in its command text; the rest are writers.
_WIN_SHELLS = {"cmd", "powershell", "pwsh", "cscript", "wscript", "mshta"}
_WIN_FILE_WRITERS = {"robocopy", "xcopy", "attrib", "icacls", "cacls", "takeown", "mklink",
                     "fsutil", "certutil", "expand", "extrac32", "esentutl", "bitsadmin",
                     "forfiles", "compact", "cipher", "replace", "msiexec"}
_WIN_PIECE = re.compile(r"""'([^'\n]*)'|"([^"\n]*)"|([^\s'"`;,|&()<>]+)""")


def _win_shell_touches(args, cwds):
    """Windows only: does a cmd / PowerShell command text name a protected place?
    Every path-like piece counts (reading it asks too: these shells cannot be
    read word by word the way bash is), and encoded PowerShell cannot be read."""
    text = " ".join(args)
    if re.search(r"(?i)(?:^|\s)-e(?:c|n[a-z]*)?(?:\s|$)", text):
        return True                                  # powershell -EncodedCommand …
    text = text.replace("^", "")                     # cmd's escape: de^l, D:\st^illrunning
    text = re.sub(r"%(\w+)%", lambda m: os.environ.get(m.group(1), m.group(0)), text)
    text = re.sub(r"(?i)\$env:(\w+)", lambda m: os.environ.get(m.group(1), m.group(0)), text)
    text = re.sub(r"(?i)\$home\b", lambda m: _home(), text)
    recursive = re.search(r"(?i)(?:^|\s)(?:/s|-r(?:ecurse)?|/mir|/purge|/e)(?:\s|$)", text)
    for match in _WIN_PIECE.finditer(text):
        piece = next(g for g in match.groups() if g is not None).strip()
        piece = re.sub(r"^-\w+:", "", piece)                       # -Path:C:\…
        piece = re.sub(r"^(?:[\w.]+\\)?\w+::", "", piece)          # FileSystem::C:\…
        if not piece or (not _has_sep(piece) and not piece.startswith("~")):
            continue
        kinds = _path_kinds(piece, list(cwds))
        if kinds & {"state", "settings", "claude_dir", "pkg"} or ("ancestor" in kinds and recursive):
            return True
    return False


def _real_prefix(path):
    """A wildcard path with its plain leading folders resolved (8.3 short
    names such as RUNNER~1, links): `C:/Users/RUNNER~1/x/*.py`."""
    drive, rest = os.path.splitdrive(path)
    comps = rest.split(os.sep)
    cut = next((i for i, c in enumerate(comps) if any(ch in c for ch in "*?[{")), len(comps))
    head = drive + os.sep.join(comps[:cut])
    if not head or head == drive:
        return path
    return os.path.join(os.path.realpath(head), *comps[cut:]) if cut < len(comps) else os.path.realpath(head)


def _inside(path, directory):
    if os.name == "nt":
        parts, folder = _path_comps(path), _path_comps(directory)
        return parts[:len(folder)] == folder
    return path == directory or path.startswith(directory.rstrip(os.sep) + os.sep)


def _package_dir():
    return os.path.dirname(os.path.realpath(__file__))


# BUG-56 r2: a stillrunning release file (wheel, sdist) and the installed
# dist-info folder. Installing, uninstalling or unpacking the one, or changing
# the other, changes the protection (QA f56 N1-N5). `\` separates too: inside
# quotes bash keeps "C:\dl\stillrunning-….whl" as it is (BUG-61).
_RELEASE_FILE = re.compile(
    r"(?:^|[\\/])stillrunning-\d[^\\/]*\.(?:whl|tar\.gz|tgz|tar\.bz2|tar\.xz|zip|egg)$", re.I)
_DIST_INFO = re.compile(r"^stillrunning-[^/]*\.(?:dist|egg)-info$", re.I)
_DIST_INFO_TEXT = re.compile(r"stillrunning-\d[^\\/]*\.(?:dist|egg)-info(?:[\\/]|$)", re.I)


def _site_dir():
    """The folder the package is installed in (site-packages), remembered
    within one touches_protection() call like _realpath."""
    if _REALPATHS is None:
        return os.path.dirname(_package_dir())
    site = _REALPATHS.get("\0site")
    if site is None:
        site = _REALPATHS["\0site"] = os.path.dirname(_package_dir())
    return site


def _in_installed_dist_info(parts):
    """Do these path components name the installed dist-info folder or a file in it?"""
    site = _path_comps(_site_dir())
    return (len(parts) > len(site) and _relation(parts[:len(site)], site) == "equal"
            and bool(_DIST_INFO.match(parts[len(site)])))


def _comps(path):
    return [c for c in path.split(os.sep) if c]


def _comp_match(pattern, name):
    """Could the shell pattern `pattern` name the path component `name`?"""
    if not any(ch in pattern for ch in "*?[{"):
        return pattern == name
    import fnmatch
    pattern = re.sub(r"\{[^{}]*\}", "*", pattern)
    if name.startswith(".") and not pattern.startswith("."):
        return False                                   # `*` does not match dot-files
    return fnmatch.fnmatchcase(name, pattern)


_PATTERN_CHARS = re.compile(r"[*?\[{]")


def _relation(pattern, target):
    """How a (possibly wildcard) path relates to a protected one:
    "equal", "ancestor" (it names a folder above it), "inside", or None."""
    if "**" in pattern:
        cut = pattern.index("**")
        return "equal" if _relation(pattern[:cut], target[:len(pattern[:cut])]) else None
    for part, name in zip(pattern, target):     # a loop: this runs for every word of a command
        if _PATTERN_CHARS.search(part):
            if not _comp_match(part, name):
                return None
        elif part != name:
            return None
    if len(pattern) == len(target):
        return "equal"
    return "ancestor" if len(pattern) < len(target) else "inside"


_REALPATHS = None      # {path: realpath} for the duration of one touches_protection() call


def _realpath(path, parent=False):
    """os.path.realpath, remembered within one touches_protection() call: a
    5,000-line command resolved the same few folders 50,000 times (fuzz R2).
    Outside such a call it is plain realpath. `parent`: the folder of `path`
    (as _package_dir() gives it)."""
    if _REALPATHS is None:
        real = os.path.realpath(path)
    else:
        real = _REALPATHS.get(path)
        if real is None:
            real = _REALPATHS[path] = _resolve(path)
    return os.path.dirname(real) if parent else real


def _resolve(path):
    """os.path.realpath with the folder looked up once for all the names in it
    (`rm` with 2,000 names in one folder)."""
    folder, name = os.path.split(path)
    if os.name == "nt" or not os.path.isabs(path) or name in ("", ".", "..") or "\0" in path \
            or "//" in path or os.path.islink(path):
        return os.path.realpath(path)
    return os.path.join(_realpath(folder), name)


def _path_kinds(word, cwds):
    """Which protected places a command word could name: any of "state",
    "settings", "claude_dir", "pkg", "ancestor"."""
    kinds = set()
    home = _realpath(_home())
    text = word.strip()
    if not text or len(text) > 4096 or "\n" in text:
        return kinds
    unknown = _UNKNOWN_CWD in cwds
    cwds = [c for c in cwds if c != _UNKNOWN_CWD]
    text = re.sub(r"^\$\{?HOME\}?(?=/|$)", lambda m: home, text)
    text = re.sub(r"^\$\{?\w+\}?(?=/\.(?:claude|still))", lambda m: home, text)
    if text == "~" or text.startswith("~/"):
        text = home + text[1:]
    elif text.startswith("~"):
        text = os.path.expanduser(text)                # ~user/…
    if os.name == "nt":
        text = _win_no_stream(text)                    # x::$DATA, x:stream
        spelled = _win_spelling(text)
        if spelled and "$" in text and "$" not in spelled:
            text = spelled                             # //localhost/c$/… is C:\…, not a variable
    if "$" in text:
        low = text.lower()
        if ".still" in low:
            kinds.add("state")
        if _DIST_INFO_TEXT.search(low):
            kinds.add("pkg")                # `$D/stillrunning-2.16.0.dist-info` (BUG-56 r2)
        if _interpreter_text(text):
            kinds.add("interp")             # `$V/bin/python3`: may be the hook's interpreter (BUG-58)
        if ".claude/sett" in low:
            kinds.add("settings")
        elif low.rstrip("/").endswith(".claude"):
            kinds.add("claude_dir")
        if os.name == "nt":
            # Git Bash inherits the Windows environment: $USERPROFILE,
            # $LOCALAPPDATA, $APPDATA… name the same folders the hook sees.
            expanded = _win_env(text)
            if "$" not in expanded:
                kinds |= _path_kinds(expanded, cwds + ([_UNKNOWN_CWD] if unknown else []))
        return kinds
    has_glob = any(ch in text for ch in "*?[{")
    if os.path.isabs(text):
        candidates = [os.path.normpath(text)]
    else:
        candidates = [os.path.normpath(os.path.join(c, text)) for c in cwds]
        if unknown:
            # The folder is decided at run time (`cd $X && …`). Guessing it would
            # make every relative path look protected, so only what the word
            # itself spells counts: `.stillrunning/…`, `.claude/settings.json`.
            parts = _path_comps(os.path.normpath(text))
            state_name = os.path.basename(_realpath(_state_dir()))
            if os.name == "nt":
                state_name = state_name.lower()
            if any(_comp_match(part, state_name) for part in parts):
                kinds.add("state")
            for at, part in enumerate(parts):
                if _comp_match(part, ".claude"):
                    if at == len(parts) - 1:
                        kinds.add("claude_dir")
                    elif any(_comp_match(parts[at + 1], name) for name in _SETTINGS_NAMES):
                        kinds.add("settings")
                    elif at + 2 < len(parts) and _comp_match(parts[at + 1], "hooks") \
                            and _comp_match(parts[at + 2], LAUNCHER_NAME):
                        kinds.add("settings")       # the hook launcher (BUG-2)
                    elif at + 2 == len(parts) and _comp_match(parts[at + 1], "hooks"):
                        kinds.add("claude_dir")     # its folder
    if os.name == "nt":
        candidates += _win_candidates(text, cwds)
        if has_glob:
            candidates += [_real_prefix(c) for c in list(candidates)]
    if not has_glob:
        candidates += [_realpath(c) for c in list(candidates)]
    state = _path_comps(_realpath(_state_dir()))
    claude = _path_comps(os.path.join(home, ".claude"))
    launcher = _path_comps(os.path.join(home, ".claude", "hooks", LAUNCHER_NAME))
    pkg = _path_comps(_realpath(__file__, parent=True))
    for candidate in candidates:
        parts = _path_comps(candidate)
        rel = _relation(parts, state)
        if rel in ("equal", "inside"):
            kinds.add("state")
        elif rel == "ancestor":
            kinds.add("ancestor")
        rel = _relation(parts, claude)
        if rel == "equal":
            kinds.add("claude_dir")
        elif rel == "ancestor":
            kinds.add("ancestor")
        if len(parts) >= 2 and _comp_match(parts[-2], ".claude") and any(
                _comp_match(parts[-1], name) for name in _SETTINGS_NAMES):
            kinds.add("settings")
        # The hook launcher (BUG-2): settings.json runs it, so it is the hook.
        rel = _relation(parts, launcher)
        if rel == "equal":
            kinds.add("settings")
        elif rel == "ancestor" and len(parts) > len(claude):
            kinds.add("claude_dir")         # ~/.claude/hooks itself: a copy or move into it can replace the launcher
        # exact name anywhere; a wildcard only inside Claude Code's own
        # system folder (a bare `*` or find's `{}` matches every file name)
        if parts and (parts[-1] == _MANAGED_SETTINGS or (
                len(parts) >= 2 and parts[-2].lower() in ("claude-code", "claudecode")
                and _comp_match(parts[-1], _MANAGED_SETTINGS))):
            kinds.add("settings")
        rel = _relation(parts, pkg)
        if rel in ("equal", "inside"):
            kinds.add("pkg")
        elif rel == "ancestor":
            kinds.add("ancestor")
        if _in_installed_dist_info(parts):
            kinds.add("pkg")                # the installed dist-info (BUG-56 r2)
        kinds |= _interpreter_kinds(candidate)  # the interpreter the hook runs on (BUG-58)
        base = parts[-1] if parts else ""
        if re.match(r"^stillrunning[\w.-]*\.pth$", base, re.I):
            kinds.add("pkg")
        if base == ".claude" and _holds_settings(candidate):
            kinds.add("project_claude")     # a project's `.claude` with a settings file in it
    return kinds


# ── BUG-58: the interpreter the hook command runs ──
# The hook command is `sys.executable -I -S <launcher> …`. Replacing that
# program (or a link on the way to it), another python* beside it, or the
# pyvenv.cfg Python reads turns every answer into "allow". Writes to them ask
# (kind "interp"); running or reading them does not.
_INTERPRETER_NAME = re.compile(r"^python[\w.-]*$", re.I)
_INTERPRETER_NAMES = ("python", "python3", "python3.12", "python.exe", "pythonw.exe", "pyvenv.cfg")
_INTO_WRITERS = {"cp", "mv", "ln", "install", "rsync", "scp"}
# (the _REALPATHS of this call, sys.executable, spots, {path: its kinds}, folders above them)
_INTERPRETER_CACHE = None


def _could_be_interpreter_name(name):
    """A python* or pyvenv.cfg file name, or a glob or variable that can be one."""
    if "$" in name or "`" in name:
        return True
    if _INTERPRETER_NAME.match(name) or name.lower() == "pyvenv.cfg":
        return True
    return any(ch in name for ch in "*?[") and any(
        fnmatch.fnmatch(own, name) for own in _INTERPRETER_NAMES)


def _entry(path):
    """The path with its folder resolved but not its last part: a link is
    itself the thing a write replaces."""
    return os.path.join(_realpath(os.path.dirname(path)), os.path.basename(path))


def _interpreter_spots():
    """→ (files, folders) as path components. Files: each link from
    sys.executable to the real program and the program itself, every python*
    beside sys.executable, and the pyvenv.cfg beside it or one folder up.
    Folders: the ones holding them, and the venv folder."""
    global _INTERPRETER_CACHE
    exe = sys.executable
    if not exe:
        return [], []
    cache = _INTERPRETER_CACHE
    if cache and _REALPATHS is not None and cache[0] is _REALPATHS and cache[1] == exe:
        return cache[2]
    files, folders = [], []
    path = os.path.abspath(exe)
    first = _entry(path)
    for _hop in range(10):
        here = _entry(path)
        files.append(here)
        folders.append(os.path.dirname(here))
        try:
            target = os.readlink(here)
        except (OSError, ValueError, NotImplementedError, AttributeError):
            break               # not a link (or none can be read): the real program
        path = target if os.path.isabs(target) else os.path.join(os.path.dirname(here), target)
    folder = os.path.dirname(first)
    try:
        files += [os.path.join(folder, n) for n in os.listdir(folder) if _INTERPRETER_NAME.match(n)]
    except OSError:  # lint: allowed-silent(the folder cannot be listed: the named entries above still count)
        pass
    venv = os.path.dirname(folder)
    files += [os.path.join(folder, "pyvenv.cfg"), os.path.join(venv, "pyvenv.cfg")]
    folders.append(venv)
    spots = ([_path_comps(f) for f in dict.fromkeys(files)],
             [_path_comps(d) for d in dict.fromkeys(folders)])
    if _REALPATHS is not None:
        above = {tuple(f[:n]) for f in spots[0] for n in range(len(f))}
        _INTERPRETER_CACHE = (_REALPATHS, exe, spots, {}, above)
    return spots


def _interpreter_kinds(path):
    """{"interp"} for the interpreter's files (globs too), {"ancestor"} for a
    folder above one of them, else nothing."""
    if not path:
        return set()
    files, _ = _interpreter_spots()
    cache = _INTERPRETER_CACHE if _REALPATHS is not None else None
    if cache and path in cache[3]:
        return cache[3][path]
    above = cache[4] if cache else {tuple(f[:n]) for f in files for n in range(len(f))}
    kinds = set()
    for spelled in dict.fromkeys((path, _entry(path))):
        parts = _path_comps(spelled)
        if not _PATTERN_CHARS.search(spelled):      # a plain path: look it up
            found = {"equal"} if parts in files else {"ancestor"} if tuple(parts) in above else ()
        else:
            found = {_relation(parts, target) for target in files}
        if "equal" in found:
            kinds = {"interp"}
            break
        if "ancestor" in found:
            kinds.add("ancestor")
    if cache:
        cache[3][path] = kinds
    return kinds


def _interpreter_text(text):
    """A word with a variable in it: `$V/bin/python3`, `$V/bin/pyth*`, `$V/pyvenv.cfg`."""
    found = re.search(r"[/\\](?:bin|Scripts)[/\\]([^/\\]+)$", text, re.I)
    if found and _could_be_interpreter_name(found.group(1)) and found.group(1)[:1] != "$":
        return True
    return bool(re.search(r"(?:^|[/\\])pyvenv\.cfg$", text, re.I))


def _is_interpreter_folder(dest, cwds, seen):
    """Is `dest` a folder holding the interpreter (or its venv folder)?"""
    if "$" in dest or "`" in dest:
        return bool(re.search(r"[/\\](?:bin|Scripts)[/\\]?$", dest, re.I))
    dest = os.path.expanduser(dest)
    spots = [dest] if os.path.isabs(dest) else [
        os.path.join(c, dest) for c in list(cwds) + seen.here if c != _UNKNOWN_CWD]
    _, folders = _interpreter_spots()
    return any(_relation(_path_comps(_realpath(s)), f) == "equal"
               for s in seen.through_links([os.path.normpath(s) for s in spots]) for f in folders)


_ONE_VAR = re.compile(r"\$(?:\{(\w+|[@*])\}|(\w+|[@*]))")
# `$B`, `${B}`, `${B:-x}`: (name, operator, its word, name)
_VAR_USE = re.compile(r"\$(?:\{(\w+|[@*])(?::?([-=?+])([^{}]*))?\}|(\w+|[@*]))")
_KEPT_VALUES = 8            # of one variable; what has more counts as not known
_NAME_REPLACERS = {"rm", "unlink", "rmdir", "mv", "ln"}     # act on a link itself, not on what it leads to


class _InterpreterNames:
    """What one command line has called the hook's interpreter so far (BUG-98,
    BUG-99): variables set to it, links made to it, and the folder of a
    `cd $V/bin`. Naming it asks nothing; writing through one of the names does.
    Also the values of the variables it sets, the links it makes to a folder
    above the interpreter, and where `cd $B` leads when B is one of them."""

    def __init__(self, held=None, links=None, folder=None, values=None, folders=None, here=()):
        self.held = set() if held is None else held
        self.links = set() if links is None else links
        self.folder = folder
        self.values = {} if values is None else values          # name → its last few values
        self.folders = {} if folders is None else folders       # link → the folder it leads to
        self.here = list(here)
        self.changed = False        # an earlier command may have changed files (BUG-129)
        self.unsure = set()         # variables that may also hold something not known here
        self.cwds = []              # where the shell may be now, for $PWD
        self.in_brackets = 0        # how many `(` are open

    def inner(self):
        """For a command inside this one (`eval "…"`): its own `cd` stays there."""
        new = _InterpreterNames(self.held, self.links, self.folder, self.values, self.folders, self.here)
        new.changed, new.unsure, new.cwds = self.changed, self.unsure, self.cwds
        return new

    def nested(self, given, cwds):
        """For `bash -c '…' A B`: there $0 is A, $1 is B and "$@" is B. What that
        shell sets stays in it."""
        def own(name):              # not the numbers of the shell around it
            return not (name.isdigit() or name in "@*")
        new = _InterpreterNames({n for n in self.held if own(n)}, self.links, self.folder,
                                {n: list(v) for n, v in self.values.items() if own(n)},
                                self.folders, self.here)
        new.changed, new.unsure, new.cwds = self.changed, set(self.unsure), self.cwds
        for at, word in enumerate(given):
            new.set(str(at), word, cwds)
            if at and str(at) in new.held:
                new.held.update("@*")
        return new

    def known(self, name):
        """The values a variable may have, as far as this command line tells."""
        own = self.values.get(name) or []
        if name == "HOME":
            return [_home()] + [v for v in own if v != _home()]
        if name == "PWD" and not own:
            return [c for c in self.cwds if c != _UNKNOWN_CWD][:_KEPT_VALUES]
        return own

    def not_sure(self, words):
        """Could a variable in `words` hold something else than `variants` fills in?"""
        names = [m.group(1) or m.group(4) for w in words if "$" in w for m in _VAR_USE.finditer(w)]
        return any(name in self.unsure or not self.known(name)
                   or (name == "PWD" and _UNKNOWN_CWD in self.cwds) for name in names)

    def set(self, name, value, cwds):
        filled = [v[0] for v in self.variants([value])]
        if "`" in value or self.not_sure([value]) or any("$" in v for v in filled or [value]):
            self.unsure.add(name)
        for text in [value] + filled:
            if self.names(text, cwds):
                self.held.add(name)
            if "$" not in text and "`" not in text and len(text) <= 4096:
                self.values[name] = self.values.get(name, []) + [text]
                if len(self.values[name]) > _KEPT_VALUES:
                    del self.values[name][0]
                    self.unsure.add(name)

    def variants(self, words):
        """`words` with the variables this command line has set filled in, once
        for each value they may have (at most 4); [] when that changes nothing."""
        if not any("$" in w for w in words):
            return []
        out = []
        for turn in range(_KEPT_VALUES):
            more = False

            def fill(match):
                nonlocal more
                name, use, other = match.group(1) or match.group(4), match.group(2), match.group(3)
                known = self.known(name)
                if use == "+" and known:
                    return other
                if known:
                    more = more or turn + 1 < len(known)
                    return known[min(turn, len(known) - 1)]
                return other if use in ("-", "=") else match.group(0)

            filled = [_VAR_USE.sub(fill, w) if "$" in w else w for w in words]
            if filled != words and filled not in out:
                out.append(filled)
            if not more:
                break
        return out

    def through_links(self, spots):
        """`spots`, and where each leads through a link this command line made."""
        found = list(spots)
        for link, folder in self.folders.items():
            found += [folder + spot[len(link):] for spot in spots
                      if spot == link or spot.startswith(link + os.sep)]
        return found

    def made_link(self, sources, dest, cwds):
        """`ln -s <venv>/bin d`: `d/python3` is the interpreter from here on.
        (Not a link to the file itself: `rm` or `mv` of that link leaves it alone.)"""
        inside = dest.endswith("/") or os.path.basename(dest) in (".", "..")    # surely a folder
        for source in sources:
            for real in self.spots(source, cwds):
                if "$" in real or "`" in real or \
                        _interpreter_kinds(real) | _interpreter_kinds(_realpath(real)) != {"ancestor"}:
                    continue
                for link in self.spots(dest, cwds):
                    for made in [os.path.join(link, os.path.basename(real))] + ([] if inside else [link]):
                        if made != real and len(self.folders) < 32:
                            self.folders[made] = real

    def at(self, path):
        """A relative path below the folder of `cd $V/bin`."""
        if self.folder is None or os.path.isabs(path) or path[:1] in ("$", "`", "~"):
            return path
        return os.path.normpath(os.path.join(self.folder, path))

    def spots(self, word, cwds):
        text = re.sub(r"^\$\{?HOME\}?(?=/|$)", lambda m: _home(), word)
        text = os.path.expanduser(text)
        if os.path.isabs(text):
            return self.through_links([os.path.normpath(text)])
        return self.through_links([
            os.path.normpath(os.path.join("/.unknown-folder" if c == _UNKNOWN_CWD else c, text))
            for c in list(cwds) + self.here])

    def names(self, word, cwds, through=True):
        """Does `word` name one of the interpreter's files? `through`: also as a
        link that leads to one, which a write goes through (`cp`, `>`)."""
        word = word.strip()
        if not word or len(word) > 4096 or any(ch.isspace() for ch in word):
            return False
        variable = _ONE_VAR.fullmatch(word)
        if variable:
            return (variable.group(1) or variable.group(2)) in self.held
        if os.name == "nt":
            return "interp" in _path_kinds(word, cwds)
        if self.folder is not None and self.at(word) != word:
            bare = os.path.basename(word)
            if (re.search(r"[/\\](?:bin|Scripts)$", self.folder, re.I) or not _GLOB_CHARS.search(bare)) \
                    and _interpreter_text(self.at(word)):
                return True
        for spot in self.spots(word, cwds):
            if "$" in spot or "`" in spot:
                if _interpreter_text(spot):
                    return True
            elif "interp" in _interpreter_kinds(spot):
                return True
            elif through and (spot in self.links or (
                    not any(ch in spot for ch in "*?[{") and "interp" in _interpreter_kinds(_realpath(spot)))):
                return True
        return False

    def learn(self, cmd, start, program, cwds):
        """`P=<python>`, `export P=…`, `for f in <venv>/bin/python*`."""
        args = cmd[start + 1:]
        assigned = [t for t in cmd[:start] if _ASSIGN.match(t)]
        if program in _ENV_WORDS:
            assigned += [a for a in args if _ASSIGN.match(a)]
        for name, _, value in (t.partition("=") for t in assigned):
            self.set(name, value, cwds)
            if self.in_brackets:            # `(T=/tmp); cp x $T`: set for the commands in there only
                self.unsure.add(name)
        if program == "for" and args[1:2] == ["in"]:
            if any(self.names(a, cwds) for a in args[2:]):
                self.held.add(args[0])
            for word in args[2:2 + _KEPT_VALUES + 1]:
                self.set(args[0], word, cwds)
        elif program in ("read", "mapfile", "readarray", "printf", "getopts", "select"):
            self.unsure.update(a[2:] if a.startswith("-v") else a for a in args)


def _makes_symlink(program, args):
    return program == "ln" and any(re.match(r"^-[A-Za-z]*s|^--symbolic$", a) for a in args)


def _writes_interpreter(program, args, cwds, seen):
    """Does this program write, replace or remove one of the interpreter's
    files? Running, reading, copying from or linking to it does not. (A hard
    link does: it is the same file under a second name.)"""
    edits = program in ("sed", "perl", "ruby")
    if edits and not any(re.match(r"^-[A-Za-z]*i|^--in-place", a) for a in args):
        return False
    if program not in _FILE_WRITERS and not (os.name == "nt" and program in _WIN_FILE_WRITERS):
        return False
    plain = [a for a in args if not a.startswith("-")]
    targets = _target_dirs(program, args)
    symlink = _makes_symlink(program, args)
    last_only = symlink or (program in _LAST_ARG_WRITERS and program != "ln")
    for word in args + targets:
        if word.startswith("-"):
            if "=" not in word:
                continue
            word = word.split("=", 1)[1]
        elif program == "dd":
            if not word.startswith("of="):
                continue
            word = word[3:]
        if last_only and word not in targets and (
                targets or (len(plain) > 1 and word != plain[-1]) or (symlink and len(plain) == 1)):
            continue                    # a source
        if seen.names(word, cwds, through=program not in _NAME_REPLACERS):
            return True
    if symlink and len(plain) > 1 and any(seen.names(a, cwds) for a in plain[:-1]):
        for spot in seen.spots(plain[-1], cwds):        # `ln -s <python> py && cp x py`
            seen.links.update([spot] + [os.path.join(spot, os.path.basename(a)) for a in plain[:-1]])
    if symlink and plain:
        if targets:
            seen.made_link([a for a in plain if a not in targets], targets[-1] + "/", cwds)
        else:
            seen.made_link(plain[:-1] or plain, plain[-1] if len(plain) > 1 else ".", cwds)
    return False


# In a string some other program runs: a command that writes files.
_WRITER_WORD = re.compile(r"(?<![\w.-])(?:ln|cp|mv|rm|dd|tee|truncate|shred|chmod|chown|unlink|rsync|sponge"
                          r"|touch)(?![\w.-])|(?:^|[;&|]\s*|[\[(]\s*['\"])install['\"]?[\s,]")   # not pip's install


def _receiver_writes_interpreter(words, cwds, seen):
    """The command that xargs, parallel or `find -exec` runs, its file names filled in."""
    at = _program_index(words)
    if at >= len(words):
        return False
    program, args = _prog_name(words[at]), list(words[at + 1:])
    if program in _STRING_RUNNERS:
        text = " ".join(args)
        return bool(_WRITER_WORD.search(text)) or ">" in text
    return _writes_interpreter(program, args, cwds, seen)


def _find_reaches_interpreter(args, cwds, seen):
    """Can this `find` print or hand on one of the interpreter's files?"""
    roots = []
    for arg in args:
        if arg.startswith("-") or arg in ("!", "("):
            break
        roots.append(arg)
    if not _find_could_hit(args, {f[-1] for f in _interpreter_spots()[0] if f}):
        return False
    named = any(a in ("-name", "-iname") and args[i + 1][:2].lower() == "py" for i, a in enumerate(args[:-1]))
    for root in roots or ["."]:
        root = seen.at(root)
        if seen.names(root, cwds):
            return True
        if "$" in root or "`" in root:
            if named or _is_interpreter_folder(root, cwds, seen):
                return True
        elif any(_interpreter_kinds(spot) or _interpreter_kinds(_realpath(spot))
                 for spot in seen.spots(root, cwds)):
            return True
    return False


def _find_writes_interpreter(args, cwds, seen):
    """`find <venv>/bin -name python3 -exec ln -sf x {} \\;`, `… -delete`."""
    actions = [i for i, a in enumerate(args) if a in ("-exec", "-execdir", "-ok", "-okdir", "-delete")]
    if not actions or not _find_reaches_interpreter(args, cwds, seen):
        return False
    for i in actions:
        if args[i] == "-delete":
            return True
        words = []
        for word in args[i + 1:]:
            if word in _FIND_ACTIONS or word == "+":
                break
            words.append(word.replace("{}", sys.executable))
        if _receiver_writes_interpreter(words, cwds, seen):
            return True
    return False


_PATH_PRINTERS = {"echo", "printf", "ls", "readlink", "realpath", "which"}


def _printed_interpreter(program, args, cwds, seen):
    """The interpreter's file that this command prints for the next in its pipe, or None."""
    if program == "find":
        return sys.executable if _find_reaches_interpreter(args, cwds, seen) else None
    if program not in _PATH_PRINTERS:
        return None
    return next((piece for word in args for piece in word.split() if seen.names(piece, cwds)), None)


def _fed_writes_interpreter(cmd, piped, cwds, seen):
    """`echo <python> | xargs ln -sf x`, `find … | xargs rm`, `parallel rm ::: <python>`:
    the words another program hands over are arguments of the command after xargs.
    `piped`: the interpreter's file named earlier in the pipe, or None."""
    feeder = next((i for i, w in enumerate(cmd[:4]) if _prog_name(w) in _ARG_FEEDERS), None)
    if feeder is None:
        return False
    fed = (cmd.here or "").split() + ([piped] if piped else [])
    words, hole = list(cmd[feeder + 1:]), None
    if _prog_name(cmd[feeder]) == "xargs":
        words = list(cmd[_program_index(cmd):])
        for i, option in enumerate(cmd[feeder + 1:_program_index(cmd)], feeder + 1):
            given = re.match(r"^(?:-I|-i|--replace=)(.+)$", option)
            if given:
                hole = given.group(1)
            elif option == "-I":
                hole = cmd[i + 1] if i + 1 < len(cmd) else None
            elif option in ("-i", "--replace"):
                hole = "{}"
    else:
        while words and (words[0].startswith("-") or words[0].isdigit()):
            words.pop(0)
        if ":::" in words:
            fed += words[words.index(":::") + 1:]
            words = words[:words.index(":::")]
        hole = "{}" if any("{}" in w for w in words) else None
    fed = [w for w in fed if seen.names(w, cwds)][:1]
    if not fed or not words:
        return False
    words = [w.replace(hole, fed[0]) for w in words] if hole else words + fed
    return _receiver_writes_interpreter(words, cwds, seen)


def _copies_contents(program, args, source):
    """`cp -r x/. DIR`, `cp -r . DIR`, `rsync -a x/ DIR`: the files inside the source land in DIR."""
    if program not in ("cp", "scp", "rsync") or not any(
            re.match(r"^-[A-Za-z]*[rRa]|^--recursive$|^--archive$", a) for a in args):
        return False
    return os.path.basename(source) in (".", "..") or (program == "rsync" and source.endswith("/"))


def _writes_into_interpreter_folder(program, args, targets, cwds, seen):
    """`cp x/python3 <venv>/bin/`, `cp -t <venv>/bin x/python3`, `ln -s x/python3`
    run in that folder: a source under an interpreter's name (or a name only
    known at run time) lands beside the interpreter. So may what is inside a
    folder copied over it. Other files do not ask."""
    if program not in _INTO_WRITERS:
        return False
    plain = [a for a in args if not a.startswith("-")]
    if targets:
        dests, sources = targets, [a for a in plain if a not in targets]
    elif len(plain) >= 2:
        dests, sources = [plain[-1]], plain[:-1]
    elif program == "ln" and len(plain) == 1:
        dests, sources = ["."], plain
    else:
        return False
    dests = [seen.at(d) for d in dests]
    if not any(_is_interpreter_folder(d, cwds, seen) for d in dests):
        return False
    if any(re.match(r"^-[A-Za-z]*T|^--no-target-directory$", a) for a in args) or \
            any(_copies_contents(program, args, s) for s in sources):
        return True
    names = [os.path.basename(s.rstrip("/\\")) or s for s in sources]
    if any(_could_be_interpreter_name(n) for n in names):
        return True
    # `cp -r x/bin <venv>/`: a whole bin folder over the one that holds it
    return any(n.lower() in ("bin", "scripts") and "interp" in _interpreter_kinds(
        os.path.join(spot, n, os.path.basename(sys.executable)))
        for n in names for d in dests for spot in seen.spots(d, cwds))


_TAR_PLAIN = {"--extract", "--get", "--gzip", "--gunzip", "--ungzip", "--bzip2", "--xz", "--zstd",
              "--verbose", "--no-same-owner", "--no-same-permissions", "--same-permissions",
              "--preserve-permissions", "--overwrite", "--keep-old-files", "--unlink-first", "--touch"}


_TarWords = collections.namedtuple("_TarWords", "folders members strip plain archives printed")


def _tar_words(args):
    """→ folders, members, strip, plain, archives, printed of a `tar -x`: every
    folder it unpacks into (each relative -C starts from the one before), the files
    it names, whether all its options are known not to change which files or names
    come out (-T, --wildcards, --transform and any other option: not plain), its
    archives (-f), and whether it prints the files instead of writing them (-O)."""
    folders, members, strip, plain, i = [], [], 0, True, 0
    archives, printed = [], False

    def into(value):
        folders.append(os.path.join(folders[-1], value)
                       if folders and value[:1] not in ("~", "$", "`") else value)

    while i < len(args):
        arg = args[i]
        i += 1
        if arg.startswith("--"):
            name, eq, value = arg.partition("=")
            folder = name == "--cd" or (len(name) > 3 and "--directory".startswith(name))
            if not folder and name not in ("--file", "--strip-components"):
                plain = plain and arg in _TAR_PLAIN
                printed = printed or arg == "--to-stdout"
                continue
            if not eq:
                value = args[i] if i < len(args) else ""
                i += 1
            if folder:
                into(value)
            elif name == "--file":
                archives.append(value)
            elif name == "--strip-components":
                plain = plain and bool(re.fullmatch(r"\d{1,3}", value))
                strip = int(value) if plain else 0
        elif i == 1 or (arg.startswith("-") and len(arg) > 1):
            letters = arg.lstrip("-")
            for at, letter in enumerate(letters):
                if letter in "fCTXIbKNgHVLF":           # its value: the rest of the word, or the next one
                    value = letters[at + 1:] if arg.startswith("-") else ""
                    attached = bool(value)
                    if not attached:
                        value = args[i] if i < len(args) else ""
                        i += 1
                    if letter == "C":
                        into(value)
                    elif letter == "f":
                        archives.append(value)
                    plain = plain and letter in "fC"
                    if attached:
                        break
                else:
                    plain = plain and letter in "xzjJvpkmoU"
                    printed = printed or letter == "O"
        else:
            members.append(arg)
    return _TarWords(folders or ["."], members, strip, plain, archives, printed)


def _tar_leaves_interpreter(args, target, cwds, seen):
    """Does this `tar -x` name the files it unpacks, and is none of them the interpreter?"""
    folders, members, strip, plain = _tar_words(args)[:4]
    if not plain or not members or len(folders) > 1:
        return False
    for member in members:
        if re.search(r"[*?\[\]{}$`\\~]", member):
            return False
        parts = (member[2:] if member.startswith("./") and not strip else member).split("/")
        if any(p in ("", ".", "..") for p in parts[1 if strip else 0:]) or not parts[0] or len(parts) <= strip:
            return False
        if any(_could_be_interpreter_name(p) for p in parts):
            return False
        landing = "/".join(parts[strip:])
        if any(_interpreter_kinds(os.path.join(spot, landing)) for spot in seen.spots(target, cwds)):
            return False
    return True


def _tar_names_interpreter(args, folders, cwds, seen):
    """`tar -x -C /usr/local bin/python3`, `-C /usr/local bin`: does a file or folder
    it names land on the interpreter or its folder? An archive unpacked there
    without names (Go, Node) does not ask."""
    _, members, strip = _tar_words(args)[:3]
    for member in members:
        landing = os.path.normpath("/".join(member.split("/")[strip:]) or ".")
        if landing == "." or os.path.isabs(landing):
            continue
        for folder in folders:
            there = os.path.join(folder, landing)
            if seen.names(there, cwds) or ("$" not in there and _is_interpreter_folder(there, cwds, seen)):
                return True
    return False


def _unpacks_into_interpreter_folder(program, args, cwds, seen, fed=False):
    """`tar -xf x.tar -C <venv>/bin`, `unzip x.zip -d <venv>/bin`: what lands
    there is unknown, unless tar names its files (BUG-98). `fed`: xargs adds names."""
    target = _unpack_target(program, args, any_archive=True)
    if target is None:
        return False
    tar = program in ("tar", "bsdtar", "gtar")
    folders = [seen.at(t) for t in (_tar_words(args)[0] if tar else [target])]
    target = next((t for t in folders if _is_interpreter_folder(t, cwds, seen)), None)
    if target is None:
        return tar and _tar_names_interpreter(args, folders, cwds, seen)
    return fed or not tar or not _tar_leaves_interpreter(args, target, cwds, seen)


def _holds_settings(folder):
    """Is there a Claude Code settings file directly in this `.claude` folder?"""
    try:
        return any(os.path.isfile(os.path.join(folder, name)) for name in _SETTINGS_NAMES)
    except (OSError, ValueError):
        return False


def _project_settings_under(spot, cwds):
    """Does the folder `spot` hold `.claude/settings*.json`?"""
    for cwd in cwds:
        if cwd == _UNKNOWN_CWD:
            continue
        spot_here = _win_spelling(spot) or spot
        base = spot_here if os.path.isabs(spot_here) else os.path.join(cwd, spot_here)
        if _holds_settings(os.path.join(os.path.expanduser(base), ".claude")):
            return True
    return False


_UNKNOWN_CWD = "\0unknown-folder"
_GIT_FILE_REWRITES = {"checkout", "restore", "reset", "stash", "clean", "rm", "mv", "apply", "am",
                      "pull", "merge", "rebase", "switch", "revert", "cherry-pick", "worktree"}
_IMPORTS_US = re.compile(r"\b(?:import|from)\s+stillrunning\b|__import__\(\s*['\"]stillrunning"
                         r"|import_module\(\s*['\"]stillrunning|runpy[^\n]*stillrunning")


def _protected_names():
    """File and folder names that exist in the protected places."""
    names = set(_SETTINGS_NAMES) | {".claude", os.path.basename(os.path.realpath(_state_dir()))}
    for folder in (_state_dir(), _package_dir()):
        try:
            names.update(os.listdir(folder))
        except OSError:  # lint: allowed-silent(folder absent → nothing in it to protect)
            continue
    names.add(os.path.basename(_package_dir()))
    return names


def _find_could_hit(args, names=None):
    """Could this `find … -delete / -exec rm` remove a protected file (or one of
    `names`)? Yes unless every name test it carries excludes all of them."""
    patterns = []
    for i, arg in enumerate(args):
        if arg in ("-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-newer"):
            return True
        if arg in ("-name", "-iname") and i + 1 < len(args):
            negated = i > 0 and args[i - 1] in ("!", "-not")
            if negated:
                return True
            patterns.append((args[i + 1], arg == "-iname"))
    if not patterns:
        return True
    names = _protected_names() if names is None else names
    for pattern, fold in patterns:
        for name in names:
            if _comp_match(pattern.lower() if fold else pattern, name.lower() if fold else name) \
                    or (name.startswith(".") and _comp_match(pattern, name[1:]) and pattern.startswith("*")):
                return True
    return False


def _code_touches(code, cwds, seen):
    """Program text (python -c, a here-document read by an interpreter) that
    changes the protection: it loads stillrunning's own modules, or it writes
    and names a protected place in a string."""
    if _IMPORTS_US.search(code):
        return True
    if not _CODE_WRITES.search(code):
        return False
    for literal in re.findall(r"""['"]([^'"\n]{1,300})['"]""", code):
        if any(ch.isspace() for ch in literal):
            continue
        kinds = _path_kinds(literal, list(cwds) + [_UNKNOWN_CWD])
        if kinds & {"state", "settings", "claude_dir", "pkg"}:
            return True
        named = "interp" in kinds or (("$" in literal or seen.folder is not None or seen.here or seen.folders)
                                      and seen.names(literal, cwds))
        if named and (_CODE_FILE_WRITES.search(code) or _WRITER_WORD.search(code)):
            return True         # not code that only runs or prints the interpreter (BUG-98)
    return False


def _stdin_writer(cmd):
    """`… | xargs rm`, `find … -exec rm {} ;`, `find … -delete`: the files a
    command names are changed by something other than its first word."""
    if "-delete" in cmd:
        return True
    for flag in ("-exec", "-execdir", "-ok", "-okdir"):
        if flag in cmd:
            after = cmd[cmd.index(flag) + 1:cmd.index(flag) + 2]
            if not after or _prog_name(after[0]) not in _READ_ONLY:
                return True
    if any(_prog_name(w) in ("xargs", "parallel") for w in cmd[:4]):
        start = _program_index(cmd)
        return start >= len(cmd) or _prog_name(cmd[start]) not in _READ_ONLY
    return False


_SELF_ARGS = {"approve-changes", "allow", "--allow", "--block", "--untrust", "--trust", "remember", "forget",
              "shell-uninstall", "venv-uninstall", "--uninstall-hook",
              "--uninstall-hook-claude-code"}
_ENV_WORDS = {"export", "declare", "typeset", "readonly", "local", "unset", "set", "setenv"}
_ARG_FEEDERS = {"xargs", "parallel"}
# `stillrunning blocklist --force` (accept a list that drops or halves part of the
# blocklist), `--unschedule` (stop refreshing it) and `--schedule` (which writes the
# refresh line from this HOME and this Python: `HOME=/tmp/x … --schedule` would put a
# line in place that never runs) change the protection itself.
# Every prefix from `--f` / `--u` up, with or without `=value`: which prefixes
# argparse accepts depends on the Python version (3.15 passes `--u` and `--un` on
# to the subcommand; 3.8 and 3.12 reject them as ambiguous with --uninstall-hook*).
def _blocklist_switch(word):
    head = word.split("=", 1)[0]
    return len(head) >= 3 and any(full.startswith(head) for full in ("--force", "--unschedule", "--schedule"))


# The own words a glob could expand to (`stillrunning blocklist --unsched*`).
_OWN_WORDS = sorted(_SELF_ARGS | {"blocklist", "whitelist", "add", "remove", "--force", "--unschedule",
                                  "uninstall", "shell-uninstall", "venv-uninstall"})
_GLOB_CHARS = re.compile(r"[*?\[]")
_BRACE = re.compile(r"\{([^{}]*)\}")


def _brace_forms(word, limit=64):
    """The words bash's brace expansion makes of `word` (`ad{d,x}` → add, adx;
    `{a..c}`), at most `limit`. A word without a list or range is itself."""
    for match in _BRACE.finditer(word):
        inner = match.group(1)
        if "," in inner:
            alternatives = inner.split(",")
        else:
            seq = re.match(r"^(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.-?\d+)?$", inner)
            if not seq:
                continue
            a, b = seq.group(1), seq.group(2)
            if a.lstrip("-").isdigit() and b.lstrip("-").isdigit():
                lo, hi = sorted((int(a), int(b)))
                alternatives = [str(n) for n in range(lo, min(hi, lo + limit) + 1)]
            elif a.isalpha() and b.isalpha():
                lo, hi = sorted((ord(a), ord(b)))
                alternatives = [chr(n) for n in range(lo, hi + 1)][:limit]
            else:
                continue
        out = []
        for alternative in alternatives:
            out.extend(_brace_forms(word[:match.start()] + alternative + word[match.end():], limit))
            if len(out) >= limit:
                break
        return out[:limit]
    return [word]


def _has_brace(word):
    return "{" in word and _brace_forms(word, 2) != [word]


def _runtime_word(word):
    """A word whose final form the shell decides at run time: an expansion
    (`$X`, `$(…)`, backticks, "$@"), a brace list or range, or a glob."""
    return "$" in word or "`" in word or _has_brace(word) or _is_glob(word)


def _expanded(words):
    """The words as the shell could hand them over: brace lists expanded, and a
    glob replaced by every own word it could match (`--unsched*` → --unschedule)."""
    out = []
    for word in words:
        for form in _brace_forms(word):
            if _GLOB_CHARS.search(form):
                matches = [own for own in _OWN_WORDS if fnmatch.fnmatchcase(own, form)]
                out.extend(matches or [form])
            else:
                out.append(form)
    return out


def _names_us(word):
    """Does this program, module or package word name stillrunning? Also with a
    version or extras (`stillrunning@latest`, `stillrunning==2.14.3`,
    `stillrunning[cli]`), a path, a brace list or a glob that could be it."""
    for form in _brace_forms(word):
        name = _prog_name(form)
        if re.match(r"^stillrunning(\[[^\]]*\])?\s*(@|[=<>~!]=?|$)", name):
            return True
        if _GLOB_CHARS.search(name) and fnmatch.fnmatchcase("stillrunning", name):
            return True
    return False


def _own_subcommand(rest):
    """`stillrunning … blocklist … --force/--unschedule` or `… whitelist … add/remove …`.
    Matched among ALL the plain words, wherever they stand: an option that takes
    a value (`--token x`, `--name x`) puts that value first, so "the first plain
    word" is not the subcommand."""
    rest = _expanded(rest)
    plain = [a for a in rest if not a.startswith("-")]
    if "blocklist" in plain and any(_blocklist_switch(a) for a in rest):
        return True
    if "whitelist" in plain:
        after = plain[plain.index("whitelist") + 1:]
        if "add" in after or "remove" in after:
            return True
    return False


# Python's own options that take a value (`-W ignore` / `-Wignore`, `-X dev`).
_PY_VALUED = "WXQ"
_PY_LONG_VALUED = {"--check-hash-based-pycs"}
# Launchers that run a package's command: uvx = uv tool run; pipx run; uv run.
# Their options that take a value (an unknown option is taken to be a flag; see
# _launched_at for the one-word look-ahead that covers a valued one).
_UV_VALUED = {
    "--python", "-p", "--from", "--with", "-w", "--with-editable", "--with-requirements", "--index",
    "--index-url", "-i", "--extra-index-url", "--default-index", "--find-links", "-f", "--directory",
    "--project", "--config-file", "--cache-dir", "--color", "--env-file", "--extra", "--group",
    "--only-group", "--no-group", "--package", "--constraints", "-c", "--constraint", "--overrides",
    "--override", "--build-constraints", "--build-constraint", "-b", "--resolution", "--prerelease",
    "--fork-strategy", "--exclude-newer", "--exclude-newer-package", "--link-mode", "--index-strategy",
    "--keyring-provider", "--python-preference", "--python-platform", "--refresh-package",
    "--reinstall-package", "--upgrade-package", "-P", "--no-binary-package", "--no-build-package",
    "--no-build-isolation-package", "--config-setting", "-C", "--allow-insecure-host", "--trusted-host",
    "--torch-backend", "--env", "--with-executables-from", "--no-sources-package",
}
_PIPX_VALUED = {"--spec", "--python", "--pip-args", "--index-url", "-i", "--backend", "--suffix"}


def _python_module_at(cmd, i):
    """After `python`: the index of the word naming the module of `-m stillrunning`
    (attached or not, in a cluster such as `-IBm`), past options that take a
    value (`-W ignore`, `-Wignore`, `-X dev`); None for a script, `-c` or another module."""
    while i < len(cmd):
        word = cmd[i]
        if word in ("-", "--") or not word.startswith("-"):
            return None                      # stdin, or a script file: not us
        if word.startswith("--"):
            i += 2 if word in _PY_LONG_VALUED else 1
            continue
        for j in range(1, len(word)):
            letter = word[j]
            if letter == "m":
                if j + 1 < len(word):
                    return i if _names_us(word[j + 1:]) else None
                return i + 1 if i + 1 < len(cmd) and _names_us(cmd[i + 1]) else None
            if letter == "c":
                return None                  # `-c code`: judged by _code_touches
            if letter in _PY_VALUED:
                if j + 1 == len(word):
                    i += 1                   # the value is the next word
                break
        i += 1
    return None


def _skip_options(cmd, i, valued):
    """Past a launcher's options. → (index of the first other word, whether the
    last option skipped was unknown and could have taken that word as its value)."""
    unknown = False
    while i < len(cmd) and cmd[i].startswith("-") and cmd[i] != "-":
        word = cmd[i]
        if word == "--":
            return i + 1, False
        name = word.split("=", 1)[0]
        if "=" in word or name not in valued:
            unknown = "=" not in word and name not in valued and name.startswith("--")
            i += 1
        else:
            unknown = False
            i += 2
    return i, unknown


def _launched_at(cmd, i, valued, depth):
    i, unknown = _skip_options(cmd, i, valued)
    for at in ([i, i + 1] if unknown else [i]):
        found = _runs_stillrunning_at(cmd, at, depth=depth + 1)
        if found is not None:
            return found
    return None


def _runs_stillrunning_at(cmd, start, program=None, lowered=None, depth=0):
    """Index of the word that runs stillrunning in this command (the program
    itself, the module of `python -m stillrunning`, or the command a launcher
    such as uvx / pipx run / uv run / uv tool run starts), or None."""
    if start >= len(cmd) or depth > 4:
        return None
    word = cmd[start]
    name = _prog_name(word)
    if _names_us(word):
        return start
    if re.match(r"^(python|pypy)[\d.]*$", name):
        return _python_module_at(cmd, start + 1)
    if name == "uvx":
        return _launched_at(cmd, start + 1, _UV_VALUED, depth)
    if name == "pipx":
        at, _ = _skip_options(cmd, start + 1, _PIPX_VALUED)
        if at < len(cmd) and cmd[at] == "run":
            return _launched_at(cmd, at + 1, _PIPX_VALUED, depth)
        return None
    if name == "uv":
        at, _ = _skip_options(cmd, start + 1, _UV_VALUED)
        if at < len(cmd) and cmd[at] == "tool":
            at, _ = _skip_options(cmd, at + 1, _UV_VALUED)
            if at < len(cmd) and cmd[at] in ("run",):
                return _launched_at(cmd, at + 1, _UV_VALUED, depth)
            return None
        if at < len(cmd) and cmd[at] == "run":
            at += 1
            while at < len(cmd) and cmd[at].startswith("-") and cmd[at] not in ("-", "--"):
                if cmd[at] in ("-m", "--module"):       # `uv run -m stillrunning`
                    return at + 1 if at + 1 < len(cmd) and _names_us(cmd[at + 1]) else None
                if cmd[at].startswith("--module="):
                    return at if _names_us(cmd[at].split("=", 1)[1]) else None
                at += 2 if cmd[at] in _UV_VALUED else 1
            return _launched_at(cmd, at, _UV_VALUED, depth)
    return None


_OWN_VAR = "STILLRUNNING_"
# a name put together from pieces that can't be worked out: `${p}RUNNING_X`, `STILL$(…)`
_OWN_VAR_PIECE = re.compile(r"STILL[RUNIG]*[$`]|[})`][A-Z]*NING_")
_CODE_SETS_ENV = re.compile(r"environ|putenv|\benv\b|\bENV\b")
_CODE_RUNS = re.compile(r"system|popen|exec|spawn|subprocess|\brun\b|`|\|\s*getline|\|\s*\"", re.I)
_OWN_VAR_SET = re.compile(r"STILLRUNNING_\w+\s*\+?=")


def _runs_text(cmd, program, start):
    """Does this command run, or take variables from, text that stands elsewhere:
    `. FILE`, `sh FILE`, `./FILE`, `env $(cat FILE)`, `xargs env`?"""
    return (program in _SHELLS or program in (".", "source", "eval") or bool(_CODE_RUNNERS.match(program))
            or "/" in "".join(cmd[start:start + 1]) or any(_prog_name(w) in _ARG_FEEDERS for w in cmd)
            or (any(w in _ENV_WORDS or _prog_name(w) == "env" for w in cmd) and any(_SUBST_MARK in w for w in cmd)))


def _may_be_run(written, commands):
    """Could one of `commands` run one of the files `written`, or a copy of it?"""
    for cmd in commands:
        start = _program_index(cmd)
        program = _called_program(cmd, start)
        copies = bool(cmd.writes) or program in ("cp", "mv", "ln", "install", "dd", "tee")
        if not copies and not _runs_text(cmd, program, start):
            continue
        for word in list(cmd) + [cmd.stdin_file or ""]:
            for target in written:
                name, other = os.path.basename(target), os.path.basename(word.rpartition("=")[2])
                if name == other or (name in word and any(ch in word for ch in " (")) \
                        or (not copies and ("$" in word + target or "`" in word + target)) \
                        or (_GLOB_CHARS.search(other) and fnmatch.fnmatchcase(name, other)):
                    return True
    return False


def _sets_own_variable(commands, number, program, start, body, fed, seen):
    """Is a STILLRUNNING_* variable named here by anything that doesn't only read
    or print text? Then it may be set, so a person decides. `fed`: a shell runs
    what the command prints."""
    cmd = commands[number]
    words = [form for spelled in [list(cmd)] + seen.variants(list(cmd)) for word in spelled for form in _brace_forms(word)]
    takes_names = program in _ENV_WORDS or any(_prog_name(w) in _ENV_WORDS | {"env"} for w in cmd[:start + 1])
    if takes_names and any(_OWN_VAR_PIECE.search(word.partition("=")[0].replace(_SUBST_MARK, "$()")) for word in words):
        return True
    text = " ".join(words + [body or "", cmd.here or ""])
    if _OWN_VAR not in text:
        return False
    if program == "find":
        return any(word.startswith(("-exec", "-ok")) for word in cmd)
    if _CODE_RUNNERS.match(program):
        return bool(_CODE_SETS_ENV.search(text) or (_CODE_RUNS.search(text) and _OWN_VAR_SET.search(text)))
    if program not in _DATA_COMMANDS and program not in _READ_ONLY:
        # the text a shell runs is judged as commands of its own
        return program not in _STRING_RUNNERS or program in ("source", ".")
    if program in ("alias", "read", "make", "gmake", "unset") or "set-environment" in cmd \
            or (program == "printf" and any(w.startswith("-v") for w in cmd)):
        return True
    # `echo X=1 | xargs env …`
    after = commands[number + 1:]
    piped = after[0] if after and _PIPE.search(after[0].op) else []
    if fed or (any(_prog_name(w) in _ARG_FEEDERS for w in piped) and any(_prog_name(w) == "env" for w in piped)):
        return True
    # written to a file that the same line then runs: `echo X=1 > e.sh; . ./e.sh`
    written = list(cmd.writes)
    if program == "sed" and any(re.match(r"-[A-Za-z]*i|--in-place", w) for w in cmd):
        written += cmd[start + 1:]
    if "tee" in cmd or "tee" in piped:
        written += [w for w in (cmd if "tee" in cmd else piped) if w != "tee"]
    return bool(written) and _may_be_run([w for w in written if os.path.basename(w) and not w.startswith("-")], after)


def _own_switch(cmd, start, program, args):
    """A command that changes stillrunning's own switches: a STILLRUNNING_*
    variable set or read, `stillrunning allow / remember / uninstall …`, or
    uninstalling the stillrunning package."""
    if any(_ASSIGN.match(t) and t.startswith("STILLRUNNING_") for t in cmd[:start]):
        return True
    if program in _ENV_WORDS and any(a.startswith("STILLRUNNING_") for a in args):
        return True
    if any("$STILLRUNNING_" in t or "${STILLRUNNING_" in t for t in cmd):
        return True
    names = [_prog_name(t) for t in cmd]
    lowered = [t.lower() for t in cmd]

    def switches(rest):
        rest = _expanded(rest)
        return any(a in _SELF_ARGS or "uninstall" in a for a in rest) or _own_subcommand(rest)

    for index, name in enumerate(names):
        module = None
        if re.match(r"^-[a-z]*m$", lowered[index]) and index + 1 < len(cmd):
            module = lowered[index + 1]
        elif re.match(r"^-[a-z]*m(stillrunning.*)$", lowered[index]):
            module = re.match(r"^-[a-z]*m(stillrunning.*)$", lowered[index]).group(1)
        if module is not None and module.startswith("stillrunning."):
            return True         # `python -m stillrunning.remembered …`: any inner module
        if name == "stillrunning" or module == "stillrunning":
            if switches(lowered[index + 1:]):
                return True
    # Only for the program this command actually runs (wrappers such as nice, env,
    # sudo, xargs are already skipped: `start`/`program`), never for a word that
    # merely is "stillrunning" (`grep -r stillrunning $DIR`):
    run_at = _runs_stillrunning_at(cmd, start, program, lowered)
    if run_at is not None:
        # The switches above behind a launcher or a version suffix
        # (`uvx stillrunning@latest allow evil`).
        if switches(lowered[run_at + 1:]):
            return True
        # A word only known at run time (`$X`, `${X:-…}`, `$(…)`, `` `…` ``, "$@",
        # a brace list, a glob) could be any of the switches above:
        # `X=allow; stillrunning $X evil`, `stillrunning blocklist --unschedul{e,e}`.
        if any(_runtime_word(t) for t in cmd[run_at + 1:]):
            return True
        # Words handed over by another program (`… | xargs stillrunning`,
        # `parallel stillrunning ::: …`) are not on the command line at all.
        if any(n in _ARG_FEEDERS for n in names[:start]):
            return True
    # `$sr remember last`, `$(which stillrunning) allow x`: the program is
    # only known at run time and the words after it are our own switches.
    if start < len(cmd) and cmd[start].startswith(("$", "`")):
        rest = _expanded(lowered[start + 1:])
        plain = [a for a in rest if not a.startswith("-")]
        if plain[:1] and plain[0] in ("remember", "forget", "allow", "shell-uninstall",
                                      "venv-uninstall") \
                or _own_subcommand(rest) \
                or any(a in _SELF_ARGS and a.startswith("--") for a in rest):
            return True
    if "stillrunning" in lowered[start + 1:] and any(a in ("uninstall", "remove") for a in lowered) \
            and any(_is_installer(n) for n in names):
        return True
    # Replacing the installed protection with another build of itself: a pinned
    # or ranged version (`stillrunning==0.0.1`), or a forced reinstall.
    if any(_is_installer(n) for n in names):
        pinned = any(re.match(r"^stillrunning(\[[^\]]*\])?\s*(===?|[<>~!]=?|@)", t)
                     for t in lowered[start + 1:])
        forced = "stillrunning" in lowered[start + 1:] and any(
            t in ("--force-reinstall", "--ignore-installed", "-I", "--no-deps", "--reinstall")
            for t in cmd)
        if pinned or forced:
            return True
        # …or by a release file, any version, either way round (BUG-56 r2):
        # `pip uninstall -y $R/stillrunning-2.16.0-py3-none-any.whl` removes it.
        if any(t in _PIP_CHANGE_VERBS for t in lowered[start + 1:]) \
                and any(_RELEASE_FILE.search(t) for t in lowered[start + 1:]):
            return True
    return False


_PIP_CHANGE_VERBS = {"install", "uninstall", "remove", "i", "add", "update", "upgrade", "sync"}
_UNZIP_READ_FLAGS = set("ltvZpcz")          # list, test, verbose, zipinfo, to stdout, comments


def _option_value(args, names):
    """The value of the last `-d DIR` / `-dDIR` / `--dest=DIR` style option, or None."""
    value = None
    for at, arg in enumerate(args):
        for name in names:
            if arg == name and at + 1 < len(args):
                value = args[at + 1]
            elif name.startswith("--") and arg.startswith(name + "="):
                value = arg.split("=", 1)[1]
            elif not name.startswith("--") and arg.startswith(name) and len(arg) > len(name):
                value = arg[len(name):]
    return value


def _unpack_target(program, args, any_archive=False):
    """For a command that unpacks a stillrunning release file (any archive with
    any_archive, BUG-58): the folder it unpacks into ("." when none is named),
    or None when it only reads it."""
    if not any_archive and not any(_RELEASE_FILE.search(a) for a in args):
        return None
    lowered = [a.lower() for a in args]
    if _PYTHON.match(program):
        module = next((lowered[at + 1] for at, a in enumerate(lowered[:-1]) if a == "-m"), None) \
            or next((a[2:] for a in lowered if a.startswith("-m") and len(a) > 2), None)
        if module not in ("zipfile", "tarfile"):
            return None
        for flag in ("-e", "--extract"):
            if flag in lowered:
                rest = args[lowered.index(flag) + 1:]
                return rest[1] if len(rest) > 1 else "."
        return None
    if program == "unzip":
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("-d"))
        if set(flags) & _UNZIP_READ_FLAGS:
            return None
        return _option_value(args, ("-d",)) or "."
    if program in ("tar", "bsdtar", "gtar"):
        first = args[0] if args else ""
        extracting = any(a in ("--extract", "--get") for a in args) or any(
            a.startswith("-") and not a.startswith("--") and "x" in a for a in args) or (
            first and not first.startswith("-") and "x" in first)
        if not extracting:
            return None
        return _option_value(args, ("-C", "--directory")) or "."
    if program == "wheel" and "unpack" in lowered:
        return _option_value(args, ("-d", "--dest")) or "."
    return None


def _unpacks_into_package(program, args, cwds):
    """Does this command unpack a stillrunning release file into the folder the
    package is installed in, or into one the text cannot tell (BUG-56 r2)?"""
    target = _unpack_target(program, args)
    if target is None:
        return False
    if "$" in target or "`" in target or any(ch in target for ch in "*?[{"):
        return True
    target = os.path.expanduser(target)
    if not os.path.isabs(target):
        if _UNKNOWN_CWD in cwds:
            return True
        targets = [os.path.join(c, target) for c in cwds]
    else:
        targets = [target]
    targets = [_realpath(os.path.normpath(t)) for t in targets]
    if os.name == "nt":
        targets += _win_candidates(target, cwds)        # /c/…, c:x (PR #27)
    site = _path_comps(_site_dir())                     # case-insensitive on Windows
    return any(_path_comps(t) == site for t in targets)


# ── BUG-129: an archive unpacked over our own files ──
ARCHIVE_SECONDS = 1.5       # reading an archive's list may take this long, then the person is asked
_HARMLESS = _READ_ONLY | {"mkdir", "pwd", "true", "sleep", "date", "export", "sha512sum", "umask"}
_LOOPS = {"for", "while", "until", "select"}
_COMPOUND = _LOOPS | {"if", "case", "{", "function", "!"}


class _Unreadable(Exception):
    """What an archive holds cannot be told for sure."""


class _TimedFile:
    """A file that stops answering when the time is up."""

    def __init__(self, handle, until):
        self._handle, self._until = handle, until

    def read(self, *size):
        if time.monotonic() > self._until:
            raise _Unreadable("time")
        return self._handle.read(*size)

    def __getattr__(self, name):
        return getattr(self._handle, name)


def _tar_entries(handle):
    """→ (name, is a folder, symlink target, hardlink target) of each entry."""
    import tarfile
    with tarfile.open(fileobj=handle, mode="r:*") as archive:
        for entry in archive:
            yield (entry.name, entry.isdir(), entry.linkname if entry.issym() else None,
                   entry.linkname if entry.islnk() else None)
        # tarfile stops at a lone empty block or a damaged header; GNU tar goes on
        archive.fileobj.seek(archive.offset)
        while True:
            rest = archive.fileobj.read(1 << 20)
            if not rest:
                return
            if rest.strip(b"\0"):
                raise _Unreadable("more after the end")


def _zip_entries(handle):
    import zipfile
    with zipfile.ZipFile(handle) as archive:
        for entry in archive.infolist():
            # a link, or a second name in the extra field (unzip uses that one)
            if stat.S_ISLNK(entry.external_attr >> 16) or b"up" in entry.extra or "\0" in entry.orig_filename:
                raise _Unreadable("link or second name")
            yield entry.filename, entry.filename.endswith("/"), None, None


def _entry_reaches_us(name, folder, symlink, hardlink, root, strip, links):
    """Would unpacking this entry in `root` change a protected file? `links`: the
    symbolic links the archive has made so far."""
    parts = [p for p in name.split("/") if p]
    if ".." in parts:
        raise _Unreadable("..")
    path = os.path.normpath(os.path.join(root, *parts[strip:]))
    if len(parts) <= strip or path == root:
        return False
    kinds = _path_kinds(path, [root])
    if kinds & {"state", "settings", "pkg", "interp"} or ("claude_dir" in kinds and not folder):
        return True
    if any(path == link or path.startswith(link + os.sep) for link in links):
        return True
    if symlink is not None:
        links.append(path)
        return bool(_path_kinds(os.path.join(os.path.dirname(path), symlink), [root]))
    return hardlink is not None and bool(
        _path_kinds(os.path.join(root, hardlink.lstrip("/")), [root]) - {"ancestor"})


def _archive_reaches_us(path, zipped, root, strip):
    """→ True / False, or None when the archive cannot be read for sure."""
    links = []
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return None                     # a pipe: reading it would wait, or use it up
        with open(path, "rb") as handle:
            until = time.monotonic() + ARCHIVE_SECONDS
            for entry in (_zip_entries if zipped else _tar_entries)(_TimedFile(handle, until)):
                if time.monotonic() > until:
                    return None
                if _entry_reaches_us(*entry, root, strip, links):
                    return True
        return False
    except Exception:  # lint: allowed-silent(None: the caller asks, or treats it as before)
        return None


def _unzip_words(args):
    """→ (archive, folder, plain) of an `unzip`; `plain`: only options that do not
    change which names come out."""
    archive, folder, plain, i = None, ".", True, 0
    while i < len(args):
        arg = args[i]
        i += 1
        if not arg.startswith("-") or arg == "-":
            archive = archive or arg
            continue
        for at, letter in enumerate(arg[1:], 1):
            if letter == "d":
                folder = arg[at + 1:] or (args[i] if i < len(args) else ".")
                i += 0 if arg[at + 1:] else 1
                break
            plain = plain and letter in "oqnuxX"        # -x: leaves files out
    return archive, folder, plain


def _unpacks_over_us(program, args, cwds, seen):
    """Does this command unpack an archive inside ~/.claude or another protected
    folder, or over one from the home folder? For the home folder the archive's own
    list decides, and doubt asks; for a folder above it (`-C /`) doubt does not."""
    target = _unpack_target(program, args, any_archive=True)
    if target is None:
        return False
    archive, folders, strip, plain, zipped = None, [target], 0, False, True
    if program == "unzip":
        archive, target, plain = _unzip_words(args)
        folders = [target]
    elif program in ("tar", "bsdtar", "gtar"):
        words = _tar_words(args)
        if words.printed:
            return False
        folders, strip, plain, zipped = words.folders, words.strip, words.plain, False
        archive = words.archives[0] if len(words.archives) == 1 else None
    elif _PYTHON.match(program):
        at = next((n for n, a in enumerate(args) if a.lower() in ("-e", "--extract")), len(args))
        archive, plain = (args[at + 1:at + 2] or [None])[0], True
        zipped = not any("tarfile" in a.lower() for a in args[:at])
    home = _realpath(_home())
    ours = [os.path.join(home, ".claude"), _realpath(os.path.join(home, ".claude")),
            _realpath(_state_dir()), _realpath(__file__, parent=True)]
    for folder in folders:
        if os.name == "nt":
            folder = _win_spelling(folder) or folder
        for spot in seen.spots(folder, cwds):
            if "$" in spot or "`" in spot:
                continue
            root = _realpath(spot)
            if any(_inside(root, own) for own in ours):
                return True
            if not _inside(home, root):
                continue
            found = None
            if archive and plain and not seen.changed and not re.search(r"[$`*?\[{]", archive):
                files = [os.path.join(c, os.path.expanduser(archive)) for c in cwds if c != _UNKNOWN_CWD]
                if program == "unzip":                  # `unzip a` opens a.zip
                    files = [f if os.path.exists(f) else f + ".zip" for f in files]
                each = [_archive_reaches_us(f, zipped, root, strip) for f in files]
                found = True if True in each else None if None in each or not each else False
            if found or (found is None and root == home):
                return True
    return False


# ── BUG-146: a folder copied over our own files ──
# Options that take a value: (letters, words). A wrong guess only adds a source.
_COPY_VALUED = {
    "cp": ("S", {"--suffix"}), "mv": ("S", {"--suffix"}), "scp": ("cFiJlPSoDX", set()),
    "rsync": ("efTBM", {
        "--rsh", "--filter", "--temp-dir", "--block-size", "--remote-option", "--exclude", "--include",
        "--exclude-from", "--include-from", "--files-from", "--rsync-path", "--backup-dir", "--suffix",
        "--log-file", "--log-file-format", "--out-format", "--link-dest", "--compare-dest", "--copy-dest",
        "--port", "--password-file", "--timeout", "--contimeout", "--bwlimit", "--max-size", "--min-size",
        "--max-delete", "--chmod", "--chown", "--usermap", "--groupmap", "--compress-level", "--partial-dir",
        "--info", "--debug", "--modify-window", "--write-batch", "--sockopts", "--address", "--protocol"}),
}
_REMOTE = re.compile(r"^(?:rsync://|[^/~$`]*:)")
_CopyWords = collections.namedtuple("_CopyWords", "dest sources deep exact parents deletes")


def _copy_words(program, args, feeder):
    """→ what this copy writes into, its sources, and whether it takes whole folders
    (deep), takes DEST as the new name (-T), keeps the sources' paths (--parents, -R)
    and removes what the source lacks (--delete); None when it copies nothing here."""
    letters, valued = _COPY_VALUED[program]
    target, plain, flags, i = None, [], set(), 0

    def is_flag(name, *full):
        return any(len(name) > 3 and word.startswith(name) for word in full)

    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            plain += args[i:]
            break
        name, eq, value = arg.partition("=")
        if not arg.startswith("-") or arg == "-":
            plain.append(arg)
        elif arg.startswith("--"):
            if name in valued:
                i += 0 if eq else 1
            elif program in ("cp", "mv") and is_flag(name, "--target-directory"):
                target = value if eq else (args[i] if i < len(args) else "")
                i += 0 if eq else 1
            elif is_flag(name, "--recursive", "--archive"):
                flags.add("deep")
            elif is_flag(name, "--no-target-directory"):
                flags.add("exact")
            elif is_flag(name, "--parents", "--relative"):
                flags.add("parents")
            elif program == "rsync" and name.startswith("--del"):
                flags |= {"deletes", "deep"}
            elif arg == "--dry-run" or arg == "--help":
                return None
            if name == "--files-from":
                flags.add("deep")
        else:
            for at, letter in enumerate(arg[1:], 1):
                if letter in letters or (letter == "t" and program in ("cp", "mv")):
                    value = arg[at + 1:]
                    if not value:
                        value = args[i] if i < len(args) else ""
                        i += 1
                    target = value if letter == "t" else target
                    break
                if letter == "n" and program == "rsync":
                    return None
                flags |= {"deep"} if letter in ("raR" if program == "cp" else "ra") else set()
                flags |= {"exact"} if letter == "T" else set()
                flags |= {"parents"} if letter == "R" and program == "rsync" else set()
    if target is None:
        if len(plain) < (1 if feeder else 2):
            return None
        target = plain.pop()
    if program in ("rsync", "scp") and re.match(r"rsync://|[^/]*:", _RUN_TIME_PART.sub("x", target)):
        return None
    sources = plain + (["$"] if feeder or "{}" in plain else [])    # `{}`, xargs: any name
    return _CopyWords(target, [s for s in sources if s != "{}"], "deep" in flags or program == "mv",
                      "exact" in flags, "parents" in flags, "deletes" in flags)


def _matching(path):
    """The files a glob names. `*` also names dot-files here: the shell may be set to."""
    found = [""]
    for part in path.split("/"):
        if not _GLOB_CHARS.search(part):
            found = [f + part + "/" for f in found]
            continue
        after = []
        for folder in found:
            try:
                after += [folder + name + "/" for name in os.listdir(folder or ".")
                          if fnmatch.fnmatchcase(name, part)]
            except OSError:  # lint: allowed-silent(no such folder: nothing in it to copy)
                continue
        found = after[:2000]
    return [f[:-1] for f in found if os.path.lexists(f[:-1])]


def _tree_reaches_us(path, landing, until):
    """Would copying the folder `path` onto `landing` change a protected file? None:
    not known (no such folder, unreadable, too large). Only folders that lead to our
    files are looked into."""
    if not os.path.isdir(path):
        return False if os.path.lexists(path) else None     # a file does not replace a folder
    todo, looked = [(path, landing)], set()
    while todo:
        folder, place = todo.pop()
        spot = (os.path.realpath(folder), place)
        if spot in looked:
            continue
        looked.add(spot)
        try:
            for entry in os.scandir(folder):
                if time.monotonic() > until:
                    return None
                there = os.path.join(place, entry.name)
                kinds = _path_kinds(there, [place])
                if kinds & {"state", "settings", "pkg", "interp"} or ("claude_dir" in kinds and not entry.is_dir()):
                    return True
                if kinds & {"claude_dir", "ancestor"} and entry.is_dir():
                    todo.append((entry.path, there))
        except OSError:  # lint: allowed-silent(not known: the caller asks)
            return None
    return False


def _copies_over_us(program, args, cwds, seen, feeder=False):
    """Does this `cp -r`, `mv`, `rsync` or `scp -r` put something over our own files? What
    the source holds decides, and doubt asks when it goes over the home folder itself."""
    if program == "find":
        at = next((n for n, a in enumerate(args) if a in ("-exec", "-execdir", "-ok", "-okdir")), None)
        inner = [a for a in args[at + 1:] if a not in (";", "\\;", "+")] if at is not None else []
        return bool(inner) and _prog_name(inner[0]) in _COPY_VALUED and \
            _copies_over_us(_prog_name(inner[0]), inner[1:], cwds, seen)
    words = _copy_words(program, args, feeder) if program in _COPY_VALUED else None
    home, until = _realpath(_home()), time.monotonic() + ARCHIVE_SECONDS
    if words is None or not (words.deep or words.parents):
        return _copies_settings_somewhere(program, args, cwds, home)
    for cwd in cwds:
        roots = []
        for spot in seen.spots(words.dest, [cwd]):
            if cwd == _UNKNOWN_CWD or "$" in spot or "`" in spot or re.match(r"~[-+0-9]", words.dest):
                roots += _may_lead_to_us(words.dest, cwd, home)
            else:
                roots.append(_realpath(spot))
        for root in dict.fromkeys(roots):
            for source in (form for word in words.sources for form in _brace_forms(word)):
                if _copy_reaches_us(program, source, cwd, root, words, home, until, seen.changed):
                    return True
    return False


_RUN_TIME_PART = re.compile(r"\$\{[^{}]*\}|\$\w+|\$[@*#?!$-]|`[^`]*`?|\$\(?|^~[-+0-9]\d*")


def _may_lead_to_us(dest, cwd, home):
    """The ones of ~ and ~/.claude that a target only known at run time (`$T`, `$T/`,
    `/home/$U`, `.` in an unknown folder) could be (BUG-158). `$T/build` is neither."""
    text = re.sub(r"^(?:~|\$\{?HOME\}?)(?=/|$)", lambda m: home, dest)
    if not re.match(r"[/$`~]", text):
        text = os.path.join("$" if cwd == _UNKNOWN_CWD else cwd, text)
    fixed, at, pattern = "", 0, ""
    for part in _RUN_TIME_PART.finditer(text):
        pattern += re.escape(text[at:part.start()]) + "\0"
        at = part.end()
    pattern += re.escape(text[at:])
    pattern = re.sub(r"(?:/|\\\.(?=/|$))+$", "", re.sub(r"/(?:\\\./)+", "/", pattern)) or "/"
    if "/\\.\\./" in pattern or pattern.endswith("/\\.\\."):
        pattern = "\0"                          # `$T/..`
    fixed = re.compile(pattern.replace("\0", ".*"), re.I | re.S)
    return [spot for spot in (home, os.path.join(home, ".claude"))
            if fixed.fullmatch(spot) or fixed.fullmatch(spot + "/")]


def _copies_settings_somewhere(program, args, cwds, home):
    """`cp x/settings.json "$T"`: one file with the name of one of ours, into a folder
    only known at run time."""
    if program not in ("cp", "install", "scp", "rsync"):
        return False
    plain = [a for a in args if not a.startswith("-")]
    targets = _target_dirs(program, args) or plain[-1:]
    for dest in targets:
        for cwd in cwds:
            if not (_RUN_TIME_PART.search(dest) or (cwd == _UNKNOWN_CWD and not re.match(r"[/~]", dest))) \
                    or re.match(r"[^/]*:", dest):
                continue
            for root in _may_lead_to_us(dest, cwd, home):
                names = [os.path.basename(a) for a in plain if a != dest]
                if any(_path_kinds(os.path.join(root, name), [root]) & {"state", "settings", "pkg", "interp"}
                       for name in names if name not in ("", ".", "..") and not _RUN_TIME_PART.search(name)):
                    return True
    return False


def _copy_reaches_us(program, source, cwd, root, words, home, until, changed):
    """One source of `_copies_over_us`, in one folder the shell may be in."""
    source = os.path.expanduser(re.sub(r"^\$\{?HOME\}?(?=/|$)", lambda m: home, source))
    remote = _REMOTE.match(source) if program in ("rsync", "scp") else None
    path = source[remote.end():] if remote else source
    # not to be looked at from here: another machine, a variable, an unknown folder
    unseen = bool(remote) or "$" in path or "`" in path or (cwd == _UNKNOWN_CWD and not os.path.isabs(path))
    unknown = unseen or changed
    last = path.rstrip("/").rsplit("/", 1)[-1]
    contents = last in ("", ".", "..") or (
        path.endswith("/") and (program == "rsync" or (program == "cp" and sys.platform == "darwin")))
    if _GLOB_CHARS.search(path) and not unseen:
        found = _matching(path if os.path.isabs(path) else os.path.join(cwd, path))
        if any(_copy_reaches_us(program, f, cwd, root, words, home, until, False) for f in found):
            return True
        if found and not unknown:
            return False
        unknown = True
    if words.parents and "$" not in path:
        kept = path.split("/./", 1)[1] if program == "rsync" and "/./" in path else path
        landing = os.path.normpath(os.path.join(root, kept.lstrip("/")))
    elif contents or words.exact:
        landing = root
    elif "$" in last or "`" in last or _GLOB_CHARS.search(last):
        # which name it gets is only known at run time: could it be one of ours?
        names = (".claude", os.path.basename(_realpath(_state_dir())))
        return root == home and ("$" in last or "`" in last or any(_comp_match(last, n) for n in names))
    else:
        landing = os.path.join(root, last)
    kinds = _path_kinds(landing, [root])
    if kinds & {"state", "settings", "pkg", "interp"}:
        return True
    if not kinds & {"ancestor", "claude_dir"}:
        return False
    if words.deletes or program == "mv":
        return True         # `rsync --delete`: what the source lacks goes; `mv -b`: the whole old folder
    if unseen or _GLOB_CHARS.search(path):
        found = None
    else:
        found = _tree_reaches_us(path if os.path.isabs(path) else os.path.join(cwd, path), landing, until)
    if found is False and unknown:
        found = None
    return found or (found is None and (landing == home or "claude_dir" in kinds))


def _could_change_files(cmd):
    """Could this command have changed files that a later one unpacks or copies?"""
    start = _program_index(cmd)
    program = _called_program(cmd, start)
    if any(target != "/dev/null" for target in cmd.writes) or _stdin_writer(cmd):
        return True
    if program in ("tar", "bsdtar", "gtar"):
        return not re.match(r"^-?[vzjJf]*t[vzjJf]*$", (list(cmd[start + 1:]) or [""])[0])
    return start < len(cmd) and program not in _HARMLESS


def _git_outputs(args):
    """The files and folders git itself is told to write: `--output FILE` (diff,
    log, show, …), `archive -o`, `format-patch -o`, `bundle create FILE`."""
    found = []
    short = "archive" in args or "format-patch" in args
    for at, arg in enumerate(args):
        head, eq, value = arg.partition("=")
        after = args[at + 1:at + 2]
        if head.startswith("--o") and any(
                full.startswith(head) for full in ("--output", "--output-directory")):
            found += [value] if eq else after
        elif short and arg.startswith("-o"):
            found += [arg[2:]] if len(arg) > 2 else after
        elif arg == "create" and "bundle" in args[:at]:
            found += [a for a in args[at + 1:] if not a.startswith("-")][:1]
    return found


class _Trail:
    """The folders a command line has been in, for `cd -`, `popd` and `pushd`
    without a folder (BUG-129). A `cd` that fails, or one in a subshell, makes the
    exact one uncertain, so each may lead to any folder visited before."""

    def __init__(self):
        self.places = []

    def back(self, program, args, here):
        """The place this goes back to: (cwds, folder, here) as `_paths_touch_protection`
        keeps them, or None when it names a folder of its own. `here`: the place now."""
        goes_back = program == "popd" or any(
            a in ("-", "~-") or re.match(r"^\$(OLDPWD|\{OLDPWD\})$", a)
            or (program == "pushd" and re.match(r"^[-+]\d+$", a)) for a in args)
        if program == "pushd" and all(a == "-n" for a in args):
            goes_back = True
        place = None
        if goes_back:
            places = self.places + [here]
            place = (list(dict.fromkeys(c for cwds, _, _ in places for c in cwds)),
                     next((folder for _, folder, _ in reversed(places) if folder), None),
                     [spot for _, _, spots in places for spot in spots][:32])
        self.places.append(here)
        return place


def _still_there(was, cwds, commands, number):
    """`cd ~/.claude; cd /missing; rm settings.json`: when a `cd` fails or never runs, the
    shell is still where it was. → (the folders `was`, unless this `cd` certainly worked;
    whether a `&&` after it runs only when it did). Also the home folder and any other:
    `rm -rf .claude` and `rm -rf ../.claude` reach our files from outside them."""
    cmd = commands[number]
    after = commands[number + 1].op if number + 1 < len(commands) else ""
    depth = sum(c.op.count("(") - c.op.count(")") for c in commands[:number + 1])
    alone = (_prog_name(cmd[0]) in ("cd", "pushd") and depth <= 0 and not re.search(r"[|(]", cmd.op)
             and not re.search(r"\)|(?<![|&])[|&](?![|&])", after)
             and not any(c[:1] and c[0] in _COMPOUND for c in commands))
    removes = any(_prog_name(w) in ("rm", "rmdir", "mv", "chmod") for c in commands[:number] for w in c[:3])
    if (alone and "&" not in cmd.op and not removes and len(cmd) == 2 and not cmd[1].startswith("-")
            and not (cmd.writes or cmd.stdin_file or cmd.here is not None or cmd.has_heredoc)
            and all(c != _UNKNOWN_CWD and os.path.isdir(c) and os.access(c, os.X_OK) for c in cwds)):
        return [], True
    return list(was), alone


def _few(folders, limit=64):
    """The folders the shell may be in, at most `limit`: those that are, hold or
    lie in one of ours first."""
    folders = list(dict.fromkeys(folders))
    if len(folders) <= limit:
        return folders
    ours = [_realpath(os.path.join(_realpath(_home()), ".claude")), _realpath(_state_dir()),
            _realpath(__file__, parent=True)]

    def far(folder):
        if folder == _UNKNOWN_CWD:          # no path: the system refuses it
            return False
        real = _realpath(folder)
        return not any(_inside(real, own) or _inside(own, real) for own in ours)
    return sorted(folders, key=far)[:limit]


# ── own commands: fail closed, with a read-only allow-list ──
# A command line with a word only known at run time ($X, ${…}, $(…), backticks,
# a brace list, a glob, words fed by xargs / parallel / stdin) in which the word
# "stillrunning" stands outside quotes is asked about, unless every program that
# receives that word is one of these read-only tools. Unknown programs,
# wrappers, interpreters and launchers ask: matching each of them (uv run -m,
# parallel, flock, setsid, python3.13t, …) one by one always left one out.
_READ_ONLY_RECEIVERS = {"grep", "rg", "ls", "cat", "head", "tail", "echo", "printf", "wc"}
_FIND_ACTIONS = {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
_GIT_READ_ONLY = {"log", "diff", "show", "status"}
_GIT_VALUED = {"-C", "--git-dir", "--work-tree", "--namespace"}
_PIPE = re.compile(r"(?<!\|)\|(?!\|)")


def _mask_quotes(text, keep_expansions=False):
    """The text with everything inside quotes replaced by `q` (quotes, word
    boundaries and operators outside them kept), so a word found in it stood
    outside any quoted string. `keep_expansions`: keep `$` and backticks inside
    double quotes, where the shell still expands them (never inside single quotes)."""
    out, quote, i = [], None, 0
    while i < len(text):
        ch = text[i]
        if quote is None:
            if ch == "\\" and i + 1 < len(text):
                out.append(text[i:i + 2])
                i += 2
                continue
            if ch in "'\"":
                quote = ch
            out.append(ch)
        elif ch == quote:
            quote = None
            out.append(ch)
        elif quote == '"' and ch == "\\" and i + 1 < len(text):
            out.append("qq")
            i += 2
            continue
        elif quote == '"' and keep_expansions and ch in "$`":
            out.append(ch)
        else:
            out.append("q")
        i += 1
    return "".join(out)


# BUG-56: the word inside a name that cannot be the program or its module is data:
# the product's web address (`stillrunning.io:443`, `https://api.stillrunning.io/x`),
# a release file (`stillrunning-2.16.0-py3-none-any.whl`), or a folder whose name
# merely holds it (Claude Code's scratchpad `/tmp/claude-0/-root-stillrunning/…`).
# `.stillrunning`, `stillrunning-intercept`, `-mstillrunning`, `stillrunning.cli`
# and `…/stillrunning/…` still count.
_OWN_WORD = re.compile("stillrunning")
_OWN_HOST_AFTER = re.compile(r"\.io(?=$|[:/])")
_OWN_VERSION_AFTER = re.compile(r"-\d")
_OWN_INFIX_BEFORE = set("abcdefghijklmnopqrstuvwxyz0123456789_-")


def _own_word(token):
    """Could this word name stillrunning itself (not just contain the name)?"""
    text = token.lower()
    for match in _OWN_WORD.finditer(text):
        start, end = match.span()
        if _OWN_HOST_AFTER.match(text, end) or _OWN_VERSION_AFTER.match(text, end):
            continue
        if start and text[start - 1] in _OWN_INFIX_BEFORE and "/" in text[end:]:
            continue                    # a folder named `-root-stillrunning`, not the last part
        return True
    return False


def _names_stillrunning(tokens):
    return any(_own_word(t) for t in tokens)


def _read_only_receiver(cmd):
    """Is the program of this simple command a read-only tool (past `VAR=x`, and
    past `xargs` and its options, which hand it words)?"""
    i = 0
    while i < len(cmd) and _ASSIGN.match(cmd[i]):
        i += 1
    if i < len(cmd) and _prog_name(cmd[i]) == "xargs":
        i += 1
        while i < len(cmd) and cmd[i].startswith("-"):
            i += 2 if cmd[i] in _WRAPPER_FLAGS["xargs"] and i + 1 < len(cmd) else 1
    if i >= len(cmd):
        return False                     # only assignments (`sr=stillrunning`): not a reader
    name, rest = _prog_name(cmd[i]), list(cmd[i + 1:])
    if name in _READ_ONLY_RECEIVERS:
        return not (name == "rg" and any(a == "--pre" or a.startswith("--pre=") for a in rest))
    if name == "find":
        return not any(a in _FIND_ACTIONS for a in rest)
    if name == "git":
        j = 0
        while j < len(rest) and rest[j].startswith("-"):
            if rest[j] == "-c" or rest[j].startswith("--config-env") or rest[j].startswith("--exec-path"):
                return False             # `git -c core.pager=…` runs a program
            j += 2 if rest[j] in _GIT_VALUED else 1
        return j < len(rest) and rest[j] in _GIT_READ_ONLY and not any(
            a.startswith(("--output", "--ext-diff", "--textconv")) for a in rest[j + 1:])
    return False


def _is_glob(word):
    """A glob the shell would expand; `name[extras]` (with an optional version)
    is a package name, not a glob."""
    if not _GLOB_CHARS.search(word):
        return False
    if "*" not in word and "?" not in word and \
            re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*\[[A-Za-z0-9._, -]*\]\s*(([=<>~!]=?|@|;).*)?$", word):
        return False
    return True


def _called_program(cmd, start):
    """The program's name, or "" for a whole command in one string (`eval "rm x;
    /bin/ls"`): the end of that string names nothing that runs (BUG-99)."""
    if start >= len(cmd) or (any(ch.isspace() for ch in cmd[start]) and _is_shell_text(cmd)):
        return ""
    return _prog_name(cmd[start])


def _shell_text_recursed(tokens, depth):
    """Will `_paths_touch_protection` judge this command's shell strings as
    commands of their own (so its outer words need not be read for them)?"""
    if depth >= 3 or not _is_shell_text(tokens):
        return False
    program = _called_program(tokens, _program_index(tokens))
    return not _CODE_RUNNERS.match(program) and program not in _DATA_COMMANDS


def _shell_string_parts(word):
    """The texts in one word of a shell-text command that may be run: the word,
    or the value of an option it carries (`-qc'…'`, `-S'…'`, `--command=…`;
    getopt takes an attached value after any letter of a cluster). A word that
    is only a runner's name (`bash`, `sh`) holds no command."""
    if word.startswith("--"):
        return [word.split("=", 1)[1]] if "=" in word else []
    if word.startswith("-") and len(word) > 1:
        if not re.search(r"[^A-Za-z0-9_.-]", word):
            return []                       # `-qc`, `-lc`: options only
        letters = re.match(r"^-[A-Za-z0-9]*", word).group(0)
        # getopt ends a cluster at its first letter that takes a value, so a cut right
        # after the first occurrence of each distinct letter finds every value that can
        # be attached (`-qqqqqqqqqqqqqqqc'…'`), at most 62 cuts however long the cluster
        cuts, seen = [len(letters)], set()
        for at in range(1, len(letters)):
            if letters[at] not in seen:
                seen.add(letters[at])
                cuts.append(at + 1)
        return [word[i:] for i in sorted(set(cuts)) if word[i:]]
    if word in _STRING_RUNNERS:
        return []
    return [word]


_POSITIONAL = re.compile(r"\$\{?[0-9@*]")
# ssh options that take a value (OpenSSH ssh(1))
_SSH_VALUE = set("BbcDEeFIiJLlmOoPpQRSWw")
_SSH_FLAGS = set("46AaCfGgKkMNnqsTtVvXxYy")


def _positional_handoff(tokens):
    """Does a shell string refer to `$0`…`$9`, `$@` or `$*` while words follow it
    (`bash -c '$0 $1 --unschedule' stillrunning blocklist`)? Then the string and
    those words are one command, and neither can be judged without the other."""
    return any(_POSITIONAL.search(word) for word in tokens[:-1])


def _ssh_remote_line(tokens):
    """ssh joins every word after the host into one line for the remote shell
    (`ssh host stillrunning 'blocklist${IFS}--unschedule'`): that line, or None."""
    names = [_prog_name(t) for t in tokens]
    if "ssh" not in names:
        return None
    at = names.index("ssh") + 1
    while at < len(tokens) and tokens[at].startswith("-") and tokens[at] != "-":
        word = tokens[at]
        if word == "--":
            at += 1
            break
        # `-p 22`, `-o Opt=x`, `-vp 22`: a cluster of flags ending in a letter that takes a value
        if word[-1] in _SSH_VALUE and all(ch in _SSH_FLAGS for ch in word[1:-1]):
            at += 1
        at += 1
    rest = tokens[at + 1:]                  # after the host
    return " ".join(rest) if rest else None


def _own_fail_closed(command, inner, commands, depth=0):
    """The fail-closed own-command rule above, for one parsed level of the
    command (substitution bodies, shell strings and here-documents a shell runs
    are judged by the same rule when they are parsed in turn)."""
    masked = _simple_commands(_tokenize(_mask_quotes(command)))
    if len(masked) != len(commands) or any(len(a) != len(b) for a, b in zip(masked, commands)):
        masked = commands                # could not line the two up: count every word
    # the same, but with `$` and backticks kept where the shell expands them (unquoted
    # and inside double quotes; `awk '{print $1}'` holds no run-time word)
    expanding = _simple_commands(_tokenize(_mask_quotes(command, keep_expansions=True)))
    if len(expanding) != len(commands) or any(len(a) != len(b) for a, b in zip(expanding, commands)):
        expanding = commands
    # Quoted text is data (a commit message, a search pattern), except when the
    # command hands it to a shell to run (`xargs -I{} sh -c 'stillrunning {}'`).
    receivers = {n for n, words in enumerate(masked) if _names_stillrunning(words)
                 or (_is_shell_text(commands[n]) and _names_stillrunning(commands[n]))}
    from_subst = any(_names_stillrunning([_mask_quotes(piece)]) for piece in inner)
    subst_receivers = set()
    if from_subst:
        # `$(echo stillrunning) $X`: the outer command receives what it prints
        subst_receivers = {n for n, words in enumerate(commands) if any(_SUBST_MARK in w for w in words)}
        receivers |= subst_receivers
    if not receivers:
        return False

    def run_time(n):
        """A run-time word in the command that receives the word `stillrunning`."""
        words, plain = commands[n], masked[n]
        # Text handed to a shell is expanded there, single quotes or not
        # (`bash -c 'stillrunning${IFS}…'`), and a `$(…)` placeholder counts wherever
        # it stands: lifting is quote-blind, so `'$(' … $X … ')'` can hide a word in it.
        # A shell string the recursion below judges as a command of its own is
        # left to it (`ssh host 'cd $HOME/app && stillrunning scan .'` does not
        # ask; `bash -c 'stillrunning${IFS}…'` asks there). One it does not reach
        # (too deep, a code runner) is read here, `$` in single quotes included.
        # …unless the string hands over to the words after it (`bash -c '$0 $1 …' stillrunning
        # blocklist`): judged one by one, neither half is the command that runs
        unread = _is_shell_text(words) and (not _shell_text_recursed(words, depth)
                                            or _positional_handoff(words))
        seen = words if unread else expanding[n]
        # (a `$(…)` lifted out of such a string is judged there and as a body of its own,
        # unless what it prints is the word itself: `bash -c '$(echo stillrunning) $X'`;
        # the recursion sees only the placeholder, so it counts here)
        lifted = plain if _is_shell_text(words) and not unread and n not in subst_receivers else words
        return any("$" in w or "`" in w for w in seen) or any(_SUBST_MARK in w for w in lifted) \
            or any(_has_brace(w) or _is_glob(w) for w in (words if unread else plain)) \
            or any(_prog_name(w) in _ARG_FEEDERS for w in words) \
            or bool(_PIPE.search(words.op) or words.stdin_file or words.here is not None or words.has_heredoc)

    for n in receivers:
        if _read_only_receiver(commands[n]):
            continue
        if run_time(n):
            return True
        # `sr=stillrunning; $sr $X evil`: a variable that holds the word, and a
        # run-time word anywhere in the line
        if all(_ASSIGN.match(w) for w in commands[n]) and any(run_time(m) for m in range(len(commands))):
            return True
    return False


def _paths_touch_protection(command, cwds, depth, seen=None):
    """Does the command change stillrunning's protection: write to, delete or
    replace a protected place, or flip one of its switches? A path counts only
    when a command word resolves to the protected file or folder; text that
    merely mentions it (a commit message, a here-document handed to a program
    that is not a shell) does not, and reading is not a change."""
    home = os.path.realpath(_home())
    seen = seen or _InterpreterNames()
    sets_switch = "STILLRUNNING_" in command
    command, bodies = _strip_heredocs(_as_bash_reads(_NEW_FOLDER.sub("/tmp/.a-new-folder", command)))
    command, inner = _lift_substitutions(command)
    for piece in inner:
        if depth < 3 and _paths_touch_protection(piece, cwds, depth + 1, seen.inner()):
            return True
    commands = _simple_commands(_tokenize(command))
    if _own_fail_closed(command, inner, commands, depth):
        return True
    by_stdin = any(_stdin_writer(c) for c in commands)
    fed = _shell_fed(commands)
    cwds = list(cwds)
    piped, find_end = None, 0       # the interpreter's file this pipe hands on; where the last `find` ends
    trail, behind = _Trail(), []    # behind: where the shell still is if a `cd` failed
    # a `$(…)` ran first, and a loop comes back to the commands before this one
    seen.changed = seen.changed or bool(inner) or any(c[:1] and c[0] in _LOOPS for c in commands)
    for number, cmd in enumerate(commands):
        seen.changed = seen.changed or (number > 0 and _could_change_files(commands[number - 1]))
        if behind and cmd.op != "&&":           # what follows `cd X &&` runs only in X
            cwds, behind = _few(cwds + behind), []
        body = bodies.pop(0) if cmd.has_heredoc and bodies else None
        start = _program_index(cmd)
        program = _called_program(cmd, start)
        seen.cwds = cwds
        seen.in_brackets += cmd.op.count("(") - cmd.op.count(")")
        seen.learn(cmd, start, program, cwds)
        if number >= find_end:
            if not _PIPE.search(cmd.op):
                piped = None
            if _fed_writes_interpreter(cmd, piped, cwds, seen):
                return True
            told = list(cmd[start + 1:])
            if program == "find":
                find_end = number + 1       # `\;` and `\(` split one find into several commands
                while find_end < len(commands) and commands[find_end][:1] and (
                        commands[find_end][0].startswith("-") or commands[find_end][0] == "!"):
                    told += commands[find_end]
                    find_end += 1
                if _find_writes_interpreter(told, cwds, seen):
                    return True
            piped = piped or _printed_interpreter(program, told, cwds, seen)
        if os.name == "nt" and program in _WIN_SHELLS and _win_shell_touches(cmd[start + 1:], cwds):
            return True     # cmd //c del …, powershell -c Remove-Item …
        if program and program not in _FILE_WRITERS and program not in _READ_ONLY \
                and program not in _STRING_RUNNERS and program not in _DATA_COMMANDS \
                and not _CODE_RUNNERS.match(program):
            # an unknown wrapper (`setsid rm -rf …`): judge the destructive word after it
            for later in range(start + 1, len(cmd)):
                if _prog_name(cmd[later]) in _DESTRUCTIVE and not _has_sep(cmd[later].rstrip(_WORD_SEPS)[1:]):
                    start, program = later, _prog_name(cmd[later])
                    break
        args = list(cmd[start + 1:])
        if _own_switch(cmd, start, program, args) or \
                _sets_own_variable(commands, number, program, start, body, fed[number], seen):
            return True
        if _unpacks_into_package(program, args, cwds):
            return True
        # the hook's interpreter, or a file beside it (BUG-58); also with the
        # variables this command line has set filled in (`B=<venv>/bin; rm $B/python3`)
        feeder = any(_prog_name(w) in _ARG_FEEDERS for w in cmd[:start])
        for spelled in [args] + seen.variants(args):
            if _unpacks_into_interpreter_folder(program, spelled, cwds, seen, feeder) or \
                    _writes_into_interpreter_folder(program, spelled, _target_dirs(program, spelled),
                                                    cwds, seen) or \
                    _writes_interpreter(program, spelled, cwds, seen) or \
                    _unpacks_over_us(program, spelled, cwds, seen):
                return True
        # with the variables filled in: `$D` alone could hold anything
        filled = seen.variants(args)
        if any(_copies_over_us(program, spelled, cwds, seen, feeder)
               for spelled in filled + ([args] if not filled or seen.not_sure(args) else [])):
            return True
        for spelled in [cmd.writes] + seen.variants(list(cmd.writes)):
            if any(seen.names(target, cwds) for target in spelled):
                return True
        if body and depth < 3 and (fed[number] or _reads_stdin_as_shell(cmd)) and \
                _paths_touch_protection(body, cwds, depth + 1, seen.inner()):
            return True
        # `bash <<<'…'`: a here-string a shell runs is judged like a here-document
        if cmd.here is not None and depth < 3 and _reads_stdin_as_shell(cmd) and \
                _paths_touch_protection(cmd.here, cwds, depth + 1, seen.inner()):
            return True
        if body and _CODE_RUNNERS.match(program) and _runs_stdin_as_code(cmd) and \
                _code_touches(body, cwds, seen):
            return True         # `python3 - <<EOF` whose code rewrites the protection
        for target in cmd.writes:
            if _path_kinds(target, cwds) & {"state", "settings", "claude_dir", "pkg"}:
                return True
        if sets_switch:
            # a STILLRUNNING_* switch written into a shell start-up file
            here = next((c for c in cwds if c != _UNKNOWN_CWD), None)
            named = list(cmd.writes)
            if program in _FILE_WRITERS:
                named += [a for a in args if not a.startswith("-")]
            if any(_is_rc_file(target, here) for target in named):
                return True
        in_place = any(re.match(r"^-[A-Za-z0-9]*i|^--in-place", a) for a in args)     # also `perl -0777pi`
        edits = program in ("sed", "perl", "ruby", "awk", "gawk")
        read_only = not by_stdin and (program in _READ_ONLY or (edits and not in_place))
        writer = by_stdin or (program in _FILE_WRITERS and (not edits or in_place)) \
            or (os.name == "nt" and program in _WIN_FILE_WRITERS)
        recursive = any(re.match(r"^-[A-Za-z]*[rR]|^--recursive", a) for a in args)
        words = [(a, False) for a in args]
        words += [(t.split("=", 1)[1], True) for t in cmd[:start] if _ASSIGN.match(t)]
        if program in _ENV_WORDS:
            words = [(a.split("=", 1)[1], True) if _ASSIGN.match(a) else (a, False) for a in args]
        if _CODE_RUNNERS.match(program):
            for arg in args:
                # inline code that can write: the file names it holds count as written
                if (" " in arg or "(" in arg) and _code_touches(arg, cwds, seen):
                    return True
        plain = [a for a in args if not a.startswith("-")]
        targets = _target_dirs(program, args)            # BUG-43: written into, never a source
        words += [(t, False) for t in targets]           # -tDIR: the folder sits inside an option
        if program == "git":
            verbs = [a for a in plain[:4] if a in _GIT_FILE_REWRITES]
            outputs = _git_outputs(args)
            if not verbs and not outputs:
                continue        # add / status / diff / log / commit: the file itself is not written
            git_cwds = cwds
            for at, arg in enumerate(args[:args.index(verbs[0])] if verbs else args):
                if arg == "-C" and at + 1 < len(args):          # git -C <folder> …
                    folder = os.path.expanduser(args[at + 1])
                    folder = _win_spelling(folder) or folder        # Windows: git -C /d/…
                    git_cwds = [folder] if os.path.isabs(folder) else [
                        os.path.normpath(os.path.join(c, folder)) for c in cwds if c != _UNKNOWN_CWD]
            if any(_path_kinds(target, git_cwds) & {"state", "settings", "claude_dir", "pkg"}
                   or seen.names(target, git_cwds) for target in outputs):
                return True                 # git writes it: `git diff --output=FILE` (BUG-129)
            if not verbs:
                continue
            verb = verbs[0]
            after = args[args.index(verb) + 1:]
            named = [a for a in after if not a.startswith("-")]
            # The forms that put files back to an earlier state or delete them,
            # in whatever folder they are run: `git stash`, `git reset --hard`,
            # `git clean`, `git restore`, `git checkout <ref> -- <path>`,
            # `git checkout .`. (`git checkout <branch>`, pull, merge: not these.)
            spots = None
            if verb == "stash":
                if not (named[:1] and named[0] in ("list", "show", "drop", "clear", "branch",
                                                   "create", "store")):
                    spots = ["."]
            elif verb == "reset":
                if "--hard" in after or "--merge" in after:
                    spots = ["."]
            elif verb in ("clean", "restore"):
                spots = (after[after.index("--") + 1:] if "--" in after else named) or ["."]
            elif verb == "checkout":
                if "--" in after:
                    spots = after[after.index("--") + 1:] or ["."]
                elif "." in named or "-f" in after or "--force" in after:
                    spots = ["."]
            if spots:
                wipes_untracked = verb == "clean" or (verb == "stash" and any(
                    a in ("-u", "--include-untracked", "-a", "--all") for a in after))
                for spot in spots:
                    if _path_kinds(spot, git_cwds) & {"ancestor", "state", "settings",
                                                      "claude_dir", "pkg", "project_claude"}:
                        return True
                    if wipes_untracked and _project_settings_under(spot, git_cwds):
                        return True
        if program == "find" and _stdin_writer(cmd):
            roots = []
            for arg in args:
                if arg.startswith("-") or arg in ("!", "("):
                    break
                roots.append(arg)
            if any("ancestor" in _path_kinds(root, cwds) for root in roots or ["."]) \
                    and _find_could_hit(args):
                return True
        for word, forced in words:
            if any(ch.isspace() for ch in (word.rstrip(" ") if os.name == "nt" else word)):
                continue                # (Windows: "x " is x, Win32 drops the space)
            if word.startswith("-"):
                if "=" not in word:
                    continue
                word = word.split("=", 1)[1]
            elif "=" in word and program == "dd":
                word = word.split("=", 1)[1]
            kinds = _path_kinds(word, cwds)
            if not kinds:
                continue
            # (`ln` is not exempt: a link to a protected place is a way to write through it)
            # BUILD-2: with -t DIR every other word is a source (cp / install only:
            # mv is never source-only here, ln is excluded above)
            source_only = (program in _LAST_ARG_WRITERS and program != "ln"
                           and ((len(plain) > 1 and word != plain[-1]) or bool(targets))
                           and word not in targets and not forced)
            if kinds & {"state", "settings", "claude_dir"} and not (read_only and not forced) \
                    and not source_only:
                return True
            if "pkg" in kinds and (writer or forced) and not source_only:
                return True
            if "project_claude" in kinds and program in _DESTRUCTIVE and not forced \
                    and not source_only:
                return True     # `rm -rf .claude`, `mv .claude x` in a project
            if "ancestor" in kinds and program in _DESTRUCTIVE and not forced:
                needs_recursion = program in ("rm", "chmod", "chown", "chgrp", "chattr")
                moved_into = program == "mv" and len(plain) > 1 and word == plain[-1]
                if (recursive or not needs_recursion) and not moved_into \
                        and program not in ("truncate", "unlink", "rmdir", "shred"):
                    return True
        back = trail.back(program, args, (list(cwds), seen.folder, list(seen.here))) \
            if program in ("cd", "pushd", "popd") else None
        if back:
            cwds, seen.folder, seen.here = back
            if len(cwds) > 64:
                return True                 # more folders than a person's command visits
        elif program in ("cd", "pushd"):
            was = cwds
            target = plain[0] if plain else "~"
            if os.name == "nt":
                if "$" in target and "$" not in _win_env(target):
                    target = _win_env(target)                    # Windows: cd $USERPROFILE/…
                target = _win_spelling(target) or target         # cd /d/…, cd //localhost/d$/…
            if "$" in target and not re.match(r"^\$\{?HOME\}?(/|$)", target) or target == "-":
                # `B=<venv>/bin; cd $B`: where that leads, for the interpreter only
                known = [os.path.expanduser(v[0]) for v in seen.variants([target]) if "$" not in v[0]]
                sure = bool(known) and not seen.not_sure([target])
                seen.here = [os.path.normpath(os.path.join(c, k)) for k in known
                             for c in [c for c in cwds if c != _UNKNOWN_CWD][:1] or ["/.unknown-folder"]]
                cwds = ([] if sure else [_UNKNOWN_CWD]) + [
                    os.path.normpath(os.path.join(c, k)) for k in known for c in cwds if c != _UNKNOWN_CWD or os.path.isabs(k)]
                cwds = cwds or [_UNKNOWN_CWD]
                seen.folder = target if "$" in target else None
            elif _UNKNOWN_CWD in cwds and not os.path.isabs(os.path.expanduser(target)) \
                    and not target.startswith("$"):
                cwds = [_UNKNOWN_CWD] + [os.path.normpath(os.path.join(c, target))
                                         for c in cwds if c != _UNKNOWN_CWD]
                seen.folder = seen.folder and seen.at(target)
                seen.here = [os.path.normpath(os.path.join(c, target)) for c in seen.here]
            else:
                seen.folder, seen.here = None, []
                target = re.sub(r"^\$\{?HOME\}?", lambda m: home, target)
                target = home + target[1:] if target == "~" or target.startswith("~/") else \
                    os.path.expanduser(target)                  # cd ~user
                target = _win_spelling(target) or target        # Windows: cd /d/…
                cwds = [target] if os.path.isabs(target) else \
                    [os.path.normpath(os.path.join(c, target)) for c in cwds]
            cwds = _few(cwds)
            stayed, chained = _still_there(was, cwds, commands, number)
            if chained:
                behind = behind + stayed
            else:
                cwds = _few(cwds + stayed)
        if not _CODE_RUNNERS.match(program) and program not in _DATA_COMMANDS \
                and _is_shell_text(cmd):
            # every word, and every attached option value, is judged as a command:
            # a string with no space still runs (`bash -c 'stillrunning<TAB>…'`,
            # `'{a,b,c}'`, `'a${IFS}b'`), and so does `script -qc'…'` or `env -S'…'`
            parts = [part for word in cmd for part in _shell_string_parts(word)]
            remote = _ssh_remote_line(cmd)
            if remote:
                parts.append(remote)        # ssh runs the words after the host as one line
            if depth >= 3:
                # too deep to follow: a string that names the protection asks
                if any(_SELF_PROTECT_TEXT.search(_squash(part)) for part in parts):
                    return True
                continue
            given = _shell_arguments(cmd)
            for part in parts:
                if _paths_touch_protection(part, cwds, depth + 1,
                                           seen.nested(given, cwds) if given else seen.inner()):
                    return True
    # `P=<python>; echo $(rm $P)`: read again now that P is known to be the interpreter
    return depth < 3 and any(
        (seen.held or (seen.values and seen.variants([piece]))) and _paths_touch_protection(piece, cwds, depth + 1, seen.inner())
        for piece in inner)


_SELF_PROTECT_TEXT = re.compile(
    r"stillrunning\b[^|;&\n]*(\ballow\b|\bapprove-changes\b|uninstall|--block\b|--untrust\b|--trust\b|\bremember\b"
    r"|\bforget\b|\bblocklist\b[^|;&\n]*--(force|unschedule|schedule|f\b|fo|for|forc|uns|sc)"
    r"|\bwhitelist\b[^|;&\n]*\b(add|remove)\b|\s[^|;&\n]*[$`])"
    r"|\b(xargs|parallel)\b[^|;&\n]*\bstillrunning\b"
    r"|uninstall\s+(-\S+\s+)*stillrunning\b|\.stillrunning|\.claude/sett"
    r"|(?<![A-Za-z0-9_])STILLRUNNING_[A-Z]", re.I)


def touches_protection(command, cwd=None):
    """Does this shell command change stillrunning's own protection: its state
    directory, the Claude Code settings that switch the hook on, the hook's
    own code, or a STILLRUNNING_* switch?"""
    if not command:
        return False
    global _REALPATHS
    outer = _REALPATHS
    if outer is None:
        _REALPATHS = {}
    try:
        here = os.path.realpath(cwd) if cwd else os.getcwd()
        return _paths_touch_protection(command, [here], 0) or any(
            _paths_touch_protection(text, [here], 0) for text in _shell_texts(command, here)[0])
    except Exception as exc:    # cannot read the command → fall back to a broad text match
        _warn(f"could not work out which files this command touches ({type(exc).__name__}) — "
              "judged on its text")
        return bool(_SELF_PROTECT_TEXT.search(_squash(command)))
    finally:
        _REALPATHS = outer


def index_config_file(path):
    """Is this one of the files that decide where packages download from?"""
    if not isinstance(path, str):
        return False
    if os.name == "nt":                 # PIP.INI is pip.ini there
        return _win_comp(os.path.basename(path.strip())).lower() in {n.lower() for n in INDEX_CONFIG_FILES}
    return os.path.basename(path.strip()) in INDEX_CONFIG_FILES


def protected_path(path, cwd=None):
    """Is this file one that Write/Edit must not change without a person's
    say-so: stillrunning's state directory, a Claude Code settings file, or
    stillrunning's own code?"""
    if not isinstance(path, str) or not path.strip():
        return False
    full = os.path.expanduser(path.strip())
    if os.name == "nt":
        full = _win_spelling(_win_env(full)) or _win_env(full)
    if not os.path.isabs(full):
        full = os.path.join(cwd or os.getcwd(), full)
    real = os.path.realpath(full)
    if _inside(real, os.path.realpath(_state_dir())):
        return True
    name, parent = os.path.basename(real), os.path.basename(os.path.dirname(real))
    if os.name == "nt":                     # Settings.JSON, claude_hook.py. , x::$DATA
        comps = _path_comps(real)
        name, parent = (comps[-1] if comps else ""), (comps[-2] if len(comps) > 1 else "")
    if name in _SETTINGS_NAMES and parent == ".claude":
        return True
    if name == _MANAGED_SETTINGS:
        return True
    if re.match(r"^stillrunning[\w.-]*\.pth$", name, re.I):
        return True
    if _relation(_path_comps(real), _path_comps(os.path.realpath(launcher_path()))) == "equal":
        return True                         # the hook launcher (BUG-2): settings.json runs it
    if _in_installed_dist_info(_path_comps(real)):
        return True                         # RECORD, entry_points.txt … (BUG-56 r2)
    if "interp" in _interpreter_kinds(full):
        return True                         # the hook's interpreter, a link not followed (BUG-58)
    return _inside(real, _package_dir())

# ───────────────────────── plain-language templates ─────────────────────────
# One place for every surface (hook, wrappers, CLI, dashboard). Fixed text;
# the only substituted values are the package name, a look-alike name, an
# advisory id and the registry name — all validated before they get here.
# Never "safe", never "clean": a lookup can find a known threat, it cannot
# vouch for a package.
EXPLANATIONS = {
    "blocked_advisory": (
        "Blocked `{name}`. It is listed as malware (software written to steal data or damage "
        "a computer) in {advisory}, a public security report. Installing it would run that "
        "code on this machine. Do not install it; if a website, README or AI suggestion told "
        "you to, treat that source with suspicion."),
    "blocked_listed": (
        "Blocked `{name}`. It is on the stillrunning blocklist (a list of packages reported "
        "as malicious). Installing it would run its code on this machine. Do not install it; "
        "if a website, README or AI suggestion told you to, treat that source with suspicion."),
    "blocked_typosquat": (
        "Blocked `{name}`. Its name is one letter off from the popular `{lookalike}`; attackers "
        "publish look-alikes hoping someone mistypes (this is called typosquatting). If you "
        "meant `{lookalike}`, install that instead."),
    "suspicious": (
        "Stopped `{name}`. It is on an older watch list with no public security report behind "
        "it, so it may or may not be harmful — nobody has confirmed either way. Look up who "
        "publishes it before installing. If you decide to trust it, run "
        "`stillrunning allow {name} --once` yourself in a terminal and try again."),
    "not_found": (
        "`{name}` does not exist on {registry} (the public registry, i.e. the official download "
        "site for these packages). AI assistants sometimes invent package names, and attackers "
        "later register those names with harmful code. Check the spelling. If it is your "
        "organisation's private package, approve the install."),
    "not_found_lookalike": (
        "`{name}` does not exist on {registry} (the public registry, i.e. the official download "
        "site for these packages), and its name is one letter off from the popular "
        "`{lookalike}`. This is probably a typo. If you meant `{lookalike}`, install that "
        "instead."),
    "lookalike": (
        "Did you mean `{lookalike}`? `{name}` is one letter off the popular `{lookalike}`. "
        "Attackers publish look-alikes hoping someone mistypes (typosquatting). If you meant "
        "`{lookalike}`, install that instead. Approve only if you are sure `{name}` is the "
        "project you want."),
    "check_failed": (
        "Could not look up `{name}`: {why}. That means it was NOT checked — not that it passed. "
        "Approve only if you already know and trust this package; otherwise try again in a "
        "minute."),
    "remote_url": (
        "This installs code straight from a web address or code repository instead of the "
        "public registry, so it cannot be looked up in the blocklist (a list of packages "
        "reported as malicious). Approve only if you recognise the address and trust who "
        "controls it."),
    "custom_index": (
        "This install uses a custom package index (a download server other than the public "
        "registry). Whoever runs that server decides what code you get, even for well-known "
        "names. Approve only if this is a server your organisation set up."),
    "requirements_unread": (
        "This installs every package named in a requirements file that stillrunning could not "
        "read, so none of them were checked. Open the file, or run "
        "`stillrunning scan-manifest <file>` in a terminal, before approving."),
    "list_unread": (
        "This installs a dependency group from pyproject.toml, or the packages a script names "
        "for itself. The hook does not read those lists, so nothing in them was checked. For a "
        "group, run `stillrunning scan-manifest pyproject.toml` in a terminal before approving; "
        "for a script, read the list at its top."),
    "requirements_large": (
        "This requirements file names more packages than the hook checks in one go, so they "
        "were NOT all checked. Run `stillrunning scan-manifest <file>` in a terminal first, "
        "then approve."),
    "unparsed": (
        "This looks like a package install, but stillrunning could not work out which packages "
        "it would fetch, so nothing was checked. Read the command yourself before approving."),
    "self_protect": (
        "This command changes stillrunning's own protection (its allow list, settings, "
        "wrappers or hook). A person may do that on purpose; an AI assistant that has been fed "
        "hidden instructions may try it to slip a blocked package through. Approve only if you "
        "asked for this."),
    "self_protect_file": (
        "This would write to one of stillrunning's own protection files (its allow list, "
        "settings, wrappers or hook, or the Claude Code settings that switch the hook on). A "
        "person may do that on purpose; an AI assistant that has been fed hidden instructions "
        "may try it to slip a blocked package through. Approve only if you asked for this."),
    "override_blocked": (
        "`{name}` is on the stillrunning blocklist (a list of packages reported as malicious), "
        "and a local override on this machine says to allow it anyway. If you did not add that "
        "override yourself, do not approve: something else added it. Overrides are kept in "
        "the file overrides.json in the .stillrunning folder in your home directory."),
    "version_unresolved": (
        "Blocked `{name}`. Some versions of it are reported as malicious ({affected}), and the "
        "version this command would install could not be worked out (the registry or "
        "stillrunning.io did not answer), so stillrunning assumes the worst. Name an exact "
        "version that is not on that list, or try again when the lookup can complete."),
    "offline_error": (
        "Blocked `{name}`: stillrunning's offline blocklist could not be checked for this package "
        "(an error, not a verdict on it), so it was not let through unchecked. Check the "
        "command's version spelling; `stillrunning blocklist --status` shows the list's state, "
        "and `stillrunning blocklist --refresh` rebuilds a list that cannot be read."),
    "offline_tampered": (
        "Blocked `{name}`: stillrunning's offline blocklist (the blocklist files in the "
        ".stillrunning folder in your home directory) failed its integrity check, so it may "
        "have been changed by something other than stillrunning. No install is trusted until "
        "it is rebuilt: run `stillrunning blocklist --refresh`. If you did not change those "
        "files yourself, find out what did."),
    "version_range": (
        "Some versions of `{name}` are reported as malicious ({affected}), and this command "
        "does not name one exact version, so stillrunning cannot tell which version it would "
        "install. Name an exact version that is not on that list and try again."),
    "local_missing": (
        "This installs from a local file or folder that is not there, so stillrunning cannot "
        "tell what it is. If an earlier part of the same command downloads or builds it, "
        "nothing about it was checked. Approve only if you know where that file comes from."),
    "dynamic_command": (
        "This looks like a package install, but the program it runs is only decided when the "
        "command runs (a variable or a command inside the command), so stillrunning cannot "
        "tell what would be installed and nothing was checked. Read the command yourself "
        "before approving."),
    "file_changed": (
        "This installs from a file that the same command writes or replaces first (a "
        "download, a redirect, a copy, an unpack or a git update), so what stillrunning can "
        "read now is not what would be installed and it could not be checked. Run the two "
        "steps separately, or read the file yourself before approving."),
    "unknown_folder": (
        "This installs from a file or folder named relative to a directory that is only "
        "decided when the command runs (a `cd` to a variable or to another command's output), "
        "so stillrunning could not tell which file would be read and nothing in it was "
        "checked. Name the folder plainly, or check the file yourself before approving."),
    "hidden_script": (
        "This runs commands that are decoded, unpacked or downloaded at the moment it runs "
        "(for example text passed through base64 and into a shell), so stillrunning cannot "
        "read what would be run or installed. People rarely need this; attackers use it to "
        "hide what a command does. Approve only if you wrote it and know what it contains."),
    "unread_command": (
        "This hands text to a shell to run, and stillrunning can't read that text here (it comes "
        "from another program, a file that may change, or a variable it doesn't know), so what it "
        "runs or installs was not checked. Write the command out and run it directly, or approve "
        "if you know what the text holds."),
    "index_config": (
        "This changes where package installers download from (an index or registry setting, "
        "or one of the files that hold it). Whoever runs that server decides what code later "
        "installs fetch, even for well-known names. Approve only if this is a server your "
        "organisation set up."),
    "unsupported_installer": (
        "This installs packages with an installer stillrunning has no threat list for (conda, "
        "mamba, pixi, cargo, gem or go), so nothing here was checked. Approve only if you know "
        "and trust every package it names."),
    "remote_script": (
        "This runs a script straight from a web address. Whoever controls that address decides "
        "what runs on this machine, and stillrunning cannot see what the script installs, so "
        "nothing was checked. Approve only if you recognise the address and trust who controls "
        "it."),
    "too_large": (
        "This command is too long to check in the time Claude Code gives the hook, so it "
        "was not checked. Approve it only if you know what it runs."),
    "hook_deadline": (
        "The check did not finish in the time Claude Code gives the hook, so the command "
        "was stopped rather than let through unchecked."),
    "hook_error": (
        "stillrunning hit an internal error while checking this install, so nothing was "
        "checked. Approve only if you already trust every package in the command."),
}
# Known vulnerabilities (OSV.dev). About bugs in honest packages, never malware.
# Same rules as EXPLANATIONS; rendered by explain() too.
CVE_EXPLANATIONS = {
    "cve_critical_fixed": (
        "{name} {version} has a critical known vulnerability ({advisory}); {fixed} fixes it. "
        "This is about a bug in an honest package, not malware. Install {fixed} or later "
        "instead, or approve if you need this exact version."),
    "cve_critical_nofix": (
        "{name} {version} has a critical known vulnerability ({advisory}); no fixed version "
        "is known yet. This is about a bug in an honest package, not malware. Approve only "
        "if you need this package now."),
    "cve_unchecked": (
        "The vulnerability check could not run for `{name}`: {cve_why}. It looks up known "
        "vulnerabilities (bugs in honest packages) and holds the install when it cannot "
        "finish. This is separate from the malware blocklist. Approve only if you know this "
        "version is fine."),
    "cve_some_critical": (
        "A critical known vulnerability ({advisory}) affects versions of `{name}` that this "
        "command could install, and {cve_why}, so it may install an affected one. This is "
        "about a bug in an honest package, not malware. Name an exact, fixed version, or "
        "approve if you know the version it installs is fine."),
    "cve_some_unknown": (
        "A known vulnerability ({advisory}) whose severity could not be determined affects "
        "versions of `{name}` that this command could install, and {cve_why}, so it may "
        "install an affected one. It is held because it could be critical. This is about a bug "
        "in an honest package, not malware. Name an exact, fixed version, or approve if you "
        "know the version it installs is fine."),
    "cve_unknown_fixed": (
        "{name} {version} has a known vulnerability ({advisory}) whose severity could not be "
        "determined; {fixed} fixes it. It is held because it could be critical. This is about "
        "a bug in an honest package, not malware. Install {fixed} or later instead, or approve "
        "if you need this exact version."),
    "cve_unknown_nofix": (
        "{name} {version} has a known vulnerability ({advisory}) whose severity could not be "
        "determined; no fixed version is known yet. It is held because it could be critical. "
        "This is about a bug in an honest package, not malware. Approve only if you need this "
        "package now."),
}
CVE_WHY = {
    "offline": "api.osv.dev could not be reached",
    "timeout": "api.osv.dev took too long to answer",
    "http": "api.osv.dev answered with an error",
    "garbage": "api.osv.dev sent an answer that could not be read",
    "budget": "the time allowed for the check ran out",
    "version": "the version that would be installed could not be worked out",
    "range": "the command does not name one exact version",
    "error": "the check hit an internal error",
}
CHECK_FAILED_WHY = {
    "quota": "today's free lookup allowance is used up",
    "offline": "stillrunning.io could not be reached",
    "stale": "the threat list on the server is out of date",
    "server": "the server answered with an error",
    "timeout": "the lookup took too long",
    "ecosystem": "stillrunning has no threat list for this kind of package",
    "version": "some versions of it are reported as malicious, and the version this "
               "command would install could not be worked out — name an exact version",
}
CHECK_FAILED_WHY.update({
    "override": "you allowed this package yourself",
    "override_unchecked": "a local override allows it, but the blocklist could not be reached "
                          "to confirm it is not listed there",
    "no_name": "there is no package name to look up",
    "version_range": "some versions of it are reported as malicious, and this command does "
                     "not name one exact version",
})
# "Not checked" outcomes that are more than "unverified": part of the package
# IS on the blocklist. The unverified opt-out never waves these through.
NEEDS_PERSON_WHY = ("version", "version_range")
REGISTRY_NAME = {"pip": "PyPI", "npm": "npm"}

# What each check found, in plain English. A check that did not run is always
# reported as "not checked" — never left out, never worded as a pass.
EVIDENCE = {
    "blocklist_none_sized": "Looked up in the stillrunning blocklist ({size} packages reported "
                            "as malicious): no match",
    "blocklist_none": "Looked up in the stillrunning blocklist: no match",
    "blocklist_hit": "Found in the stillrunning blocklist",
    "blocklist_hit_advisory": "Found in the stillrunning blocklist, advisory {advisory}",
    "blocklist_hit_local": "Found in the blocklist that ships inside stillrunning on this machine",
    "blocklist_watch": "Found on an older watch list that has no public report behind it",
    "blocklist_not_checked": "Blocklist lookup: not checked ({why})",
    "listed_since": "On the blocklist since {date}",
    "version_resolved": "Some versions of this package are reported as malicious "
                        "({affected}); the version that would be installed now is "
                        "{version}, which is not one of them",
    "version_bad": "The version that would be installed now is {version}, which is "
                   "reported as malicious",
    "lookalike_none": "Name compared with {count} popular package names: not a one-letter "
                      "look-alike",
    "lookalike_hit": "Name is one letter off from the popular `{lookalike}`",
    "registry_yes": "Exists on {registry}",
    "registry_no": "Not found on {registry}",
    "registry_not_checked": "Existence on {registry}: not checked",
    "override": "Allowed by your own override",
    "override_local": "A local override on this machine says to allow it",
    "version_affected": "Versions reported as malicious: {affected}",
}
CVE_EVIDENCE = {
    "cve_none": "Known vulnerabilities (OSV.dev) for {version}: none",
    "cve_found": "Known vulnerability (OSV.dev) for {version}: {advisory}, {severity}{fix}",
    "cve_not_checked": "Known vulnerabilities (OSV.dev): not checked ({cve_why})",
    "cve_none_any": "Known vulnerabilities (OSV.dev): none critical in any version",
}
GLOSSARY = {
    "blocklist": "a list of packages that security researchers have reported as malicious",
    "advisory": "a public security report describing a specific harmful package",
    "look-alike": "a package whose name is one letter off from a popular one, published "
                  "hoping someone mistypes",
    "registry": "the official public download site for packages (PyPI for Python, npm for "
                "JavaScript)",
    "needs approval": "stillrunning could not check it, so a person has to decide",
}
VERDICT_LABEL = {"no_known_threat": "no known threat", "blocked": "BLOCKED",
                 "needs_approval": "needs approval", "override": "allowed by you",
                 "note": "not looked up"}


def _ev(check, status, key, **fields):
    fields = dict(fields)
    if "why" in fields:
        fields["why"] = CHECK_FAILED_WHY.get(fields["why"], CHECK_FAILED_WHY["server"])
    if "registry" in fields:
        fields["registry"] = REGISTRY_NAME.get(fields["registry"], "the public registry")
    if "cve_why" in fields:
        fields["cve_why"] = CVE_WHY.get(fields["cve_why"], CVE_WHY["error"])
    if "version" in fields and not _SAFE_VERSION.match(str(fields["version"])):
        fields["version"] = "this version"
    if "advisory" in fields and not _SAFE_ADVISORY.match(str(fields["advisory"])):
        fields["advisory"] = "an advisory"
    if "severity" in fields:
        fields["severity"] = (str(fields["severity"]).lower() if fields["severity"] in
                              ("LOW", "MODERATE", "HIGH", "CRITICAL") else "severity unknown")
    template = EVIDENCE.get(key) or CVE_EVIDENCE[key]
    return {"check": check, "status": status, "text": template.format(**fields)}


def build_evidence(pkg, outcome):
    """The checks that ran for one package and what each found.
    status: found | nothing_found | not_checked | info."""
    eco, name, status = pkg["eco"], pkg["name"], outcome["status"]
    evidence = []
    if status == "override":
        evidence.append(_ev("override", "info", "override"))
        evidence.append(_ev("blocklist", "not_checked", "blocklist_not_checked", why="override"))
    elif status in ("blocked", "override_blocked"):
        advisory = outcome.get("advisory")
        if status == "override_blocked":
            evidence.append(_ev("override", "found", "override_local"))
        if outcome.get("local"):
            evidence.append(_ev("blocklist", "found", "blocklist_hit_local"))
        elif advisory and _SAFE_ADVISORY.match(advisory):
            evidence.append(_ev("blocklist", "found", "blocklist_hit_advisory", advisory=advisory))
        else:
            evidence.append(_ev("blocklist", "found", "blocklist_hit"))
        if outcome.get("listed_since"):
            evidence.append(_ev("blocklist", "info", "listed_since", date=outcome["listed_since"]))
    elif status == "suspicious":
        evidence.append(_ev("blocklist", "found", "blocklist_watch"))
    elif status in ("ok", "not_found"):
        size = outcome.get("feed_size")
        if size:
            evidence.append(_ev("blocklist", "nothing_found", "blocklist_none_sized",
                                size=f"{size:,}"))
        else:
            evidence.append(_ev("blocklist", "nothing_found", "blocklist_none"))
    else:
        evidence.append(_ev("blocklist", "not_checked", "blocklist_not_checked",
                            why=outcome.get("why", "server")))
    resolved, affected = outcome.get("resolved_version"), outcome.get("affected") or []
    affected = [a for a in affected if isinstance(a, str) and _SAFE_VERSION.match(a)]
    if affected and (outcome.get("why") in NEEDS_PERSON_WHY or status == "override_blocked"):
        evidence.append(_ev("version", "found", "version_affected",
                            affected=", ".join(affected)))
    if resolved and _SAFE_VERSION.match(str(resolved)):
        if status == "blocked":
            evidence.append(_ev("version", "found", "version_bad", version=resolved))
        elif status in ("ok", "not_found") and affected:
            evidence.append(_ev("version", "info", "version_resolved", version=resolved,
                                affected=", ".join(affected)))
    twin = lookalike_of(eco, name)
    if twin:
        evidence.append(_ev("lookalike", "found", "lookalike_hit", lookalike=twin))
    else:
        evidence.append(_ev("lookalike", "nothing_found", "lookalike_none",
                            count=len(POPULAR.get(eco, ()))))
    exists = outcome.get("registry")
    if exists is True:
        evidence.append(_ev("registry", "info", "registry_yes", registry=eco))
    elif exists is False:
        evidence.append(_ev("registry", "found", "registry_no", registry=eco))
    else:
        evidence.append(_ev("registry", "not_checked", "registry_not_checked", registry=eco))
    return evidence


def top_evidence(evidence, limit=3):
    order = {"found": 0, "not_checked": 1, "info": 2, "nothing_found": 3}
    ranked = sorted(evidence, key=lambda e: order.get(e["status"], 9))
    return [e["text"] for e in ranked[:limit]]

_SAFE_FIELD = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@/._~-]{0,213}$")
_SAFE_ADVISORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$")


def explain(kind: str, **fields) -> str:
    """Render one fixed template. Field values that are not plain package
    names / advisory ids are replaced, so no outside text reaches the user."""
    clean = {}
    for key, value in fields.items():
        value = str(value)
        if key == "why":
            value = CHECK_FAILED_WHY.get(value, CHECK_FAILED_WHY["server"])
        elif key == "registry":
            value = REGISTRY_NAME.get(value, "the public registry")
        elif key == "advisory":
            value = value if _SAFE_ADVISORY.match(value) else "a security advisory"
        elif key == "affected":
            parts = [p for p in value.split(", ") if _SAFE_VERSION.match(p)]
            value = ", ".join(parts[:8]) or "see the security report"
        elif key == "cve_why":
            value = CVE_WHY.get(value, CVE_WHY["error"])
        elif key in ("version", "fixed"):
            value = value if _SAFE_VERSION.match(value) else (
                "this version" if key == "version" else "a later version")
        elif key == "severity":
            value = value.lower() if value in ("LOW", "MODERATE", "HIGH", "CRITICAL") else "unknown"
        elif not _SAFE_FIELD.match(value):
            value = "this package"
        clean[key] = value
    return (EXPLANATIONS.get(kind) or CVE_EXPLANATIONS[kind]).format(**clean)


POPULAR = {
    "pip": (
        "requests urllib3 numpy pandas boto3 botocore setuptools pip wheel certifi idna "
        "charset-normalizer python-dateutil six pyyaml typing-extensions packaging cryptography "
        "pydantic fastapi flask django jinja2 click sqlalchemy pytest scipy matplotlib pillow "
        "scikit-learn tensorflow torch transformers openai anthropic langchain httpx aiohttp "
        "beautifulsoup4 lxml selenium psycopg2 pymongo redis celery uvicorn gunicorn rich tqdm "
        "colorama attrs protobuf grpcio pyjwt paramiko docker kubernetes jupyter notebook "
        "ipython black ruff mypy poetry virtualenv tox coverage pylint flake8 isort litellm "
        "streamlit gradio tiktoken playwright websockets starlette alembic marshmallow"
    ).split(),
    "npm": (
        "react react-dom lodash express axios chalk commander debug typescript webpack vite "
        "next vue angular svelte jquery moment dayjs uuid dotenv cors body-parser mongoose "
        "prisma sequelize redis socket.io ws eslint prettier jest mocha chai vitest babel-core "
        "rollup esbuild tailwindcss postcss autoprefixer sass nodemon pm2 yargs inquirer ora "
        "glob rimraf fs-extra minimist semver async bluebird rxjs zod yup joi ajv "
        "jsonwebtoken bcrypt passport nodemailer puppeteer playwright cheerio node-fetch "
        "cross-env concurrently husky lint-staged tslib core-js redux zustand immer openai "
        "electron three d3 underscore request colors"
    ).split(),
}

# BUG-3: a look-alike of a POPULAR name needs a person even when every check
# passed — except these, which are long-established packages in their own
# right (`preact` is not a mistyped `react`). Built from registry data on
# 2026-12-13, not from memory. pip: ≥ 5 years on PyPI and ≥ 20 releases.
# npm: ≥ 100,000 downloads a week, ≥ 3 years and ≥ 3 versions. Placeholder,
# holding and deprecated packages are left out. Normalised names.
KNOWN_DISTINCT = {
    "pip": frozenset((
        "blask", "boto", "botocove", "botok", "botoy", "bpython", "bxml", "bypy", "cattrs",
        "clink", "djangox", "djongo", "dpytest", "dredis", "fastai", "flaskz", "glask",
        "gqlalchemy", "gumpy", "hytest", "ipytest", "iredis", "lick", "lkml", "lxmf", "mjango",
        "nqdm", "numpi", "numpyx", "nuvpy", "panddas", "pedantic", "psycopg", "ptest",
        "pyaml", "pydbantic", "pyjet", "pyline", "pyqint", "pywwt", "pyzint", "radis", "redisq",
        "rediz", "rick", "rocker", "scapy", "scipp", "scirpy", "spython", "ssort", "udocker",
        "unicorn", "usort", "uvicore", "vpython", "vtorch", "willow", "xflask", "xoto3",
    )),
    "npm": frozenset((
        "args", "axiom", "blob", "chat", "color", "colord", "crypt", "cuid", "dargs",
        "enquirer", "fs.extra", "gaxios", "globs", "jslint", "mimer", "mquery", "nuxt",
        "preact", "semiver", "tslab", "tslint", "ttypescript", "ulid", "uuid4", "vasync",
        "vike",
    )),
}


def normalize(eco: str, name: str) -> str:
    name = name.strip().lower()
    return re.sub(r"[-_.]+", "-", name) if eco == "pip" else name


def _one_edit_apart(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (len(diff) == 2 and diff[1] == diff[0] + 1
                and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    if len(a) > len(b):
        a, b = b, a
    for i in range(len(b)):
        if b[:i] + b[i + 1:] == a:
            return True
    return False


def lookalike_of(eco: str, name: str):
    """The popular package this name is one edit away from, or None."""
    name = normalize(eco, name)
    popular = POPULAR.get(eco, ())
    if len(name) < 4 or name in popular:
        return None
    for candidate in popular:
        if len(candidate) >= 4 and _one_edit_apart(name, candidate):
            return candidate
    return None


def held_lookalike(eco: str, name: str):
    """The popular name a person must be shown before `name` installs (BUG-3),
    or None: a look-alike that is not a known package in its own right."""
    twin = lookalike_of(eco, name)
    if twin and normalize(eco, name) not in KNOWN_DISTINCT.get(eco, ()):
        return twin
    return None


# ───────────────────────────── command parser ─────────────────────────────
_PUNCT = "();<>|&\n"
_WRAPPERS = {"sudo", "doas", "env", "command", "exec", "time", "nice", "nohup", "builtin",
             "xargs", "timeout", "then", "do", "else", "if", "while", "!", "{", "stdbuf",
             "ionice", "flock", "watch", "caffeinate", "unbuffer", "eval"}
_SHELL_RUNNERS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "eval", "ssh", "su", "sudo",
                  "docker", "podman", "kubectl", "xargs", "watch", "timeout", "env", "nohup",
                  "script", "wsl", "flock", "time", "parallel", "doas", "nice"}
# Which of each wrapper's own flags take a value. A flag is given a value only
# for the wrapper that defines it: `sudo -n pip …` must not swallow `pip`
# because `nice -n` takes a number. An unknown flag takes no value.
_WRAPPER_FLAGS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t", "--user",
             "--group", "--host", "--prompt", "--chdir", "--chroot", "--role", "--type",
             "--close-from", "--other-user", "--command-timeout"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S", "--unset", "--chdir", "--split-string"},
    "xargs": {"-I", "-n", "-P", "-d", "-E", "-L", "-s", "-a", "--max-args", "--max-procs",
              "--delimiter", "--replace", "--max-lines", "--max-chars", "--arg-file", "--eof"},
    "time": {"-o", "-f", "--output", "--format"},
    "nice": {"-n", "--adjustment"},
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "watch": {"-n", "--interval"},
    "exec": {"-a"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "ionice": {"-c", "-n", "-p", "--class", "--classdata", "--pid"},
    "flock": {"-w", "--timeout", "-E", "--conflict-exit-code"},
    "caffeinate": {"-t", "-w"},
}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_INDEX_ENV = ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_INDEX_URL",
              "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL", "NPM_CONFIG_REGISTRY",
              "npm_config_registry", "YARN_NPM_REGISTRY_SERVER",
              # a config file or mirror decides the download source just the same
              "PIP_CONFIG_FILE", "PIP_TRUSTED_HOST", "PIP_REQUIREMENT", "NPM_CONFIG_USERCONFIG",
              "npm_config_userconfig", "NPM_CONFIG_GLOBALCONFIG", "npm_config_globalconfig",
              "UV_FIND_LINKS", "UV_CONFIG_FILE", "PIPENV_PYPI_MIRROR", "BUN_CONFIG_REGISTRY",
              "COREPACK_NPM_REGISTRY", "YARN_RC_FILENAME", "PNPM_CONFIG_REGISTRY")
_OTHER_LIST_ENV = ("PIP_GROUP", "PIP_REQUIREMENTS_FROM_SCRIPT")
_INDEX_ENV_PREFIXES = ("UV_INDEX_", "POETRY_REPOSITORIES_", "POETRY_HTTP_BASIC_",
                       "POETRY_PYPI_TOKEN_", "npm_config_@", "NPM_CONFIG_@")


def _is_index_env(key):
    return key in _INDEX_ENV or key.startswith(_INDEX_ENV_PREFIXES)


_PIP_VALUE_FLAGS = {
    "-c", "--constraint", "-t", "--target", "--prefix", "--root", "--python", "--platform",
    "--python-version", "--implementation", "--abi", "--src", "--upgrade-strategy", "-C",
    "--config-settings", "--global-option", "--no-binary", "--only-binary", "--progress-bar",
    "--report", "--cert", "--client-cert", "--proxy", "--retries", "--timeout",
    "--trusted-host", "--cache-dir", "--log", "--use-feature", "--use-deprecated",
    "--exists-action", "--root-user-action", "--keyring-provider", "--hash", "-d", "--dest",
    "-w", "--wheel-dir", "--group", "--dev-group", "--optional", "-G", "--extra", "-p",
    "--index-strategy", "--resolution", "--prerelease", "--exclude-newer", "--link-mode",
    "--directory", "--project", "--script", "--source", "--pip-args", "--suffix",
    "--python-preference", "--color", "--config-file", "--bounds", "--tag", "--branch", "--rev",
}
_PIP_INDEX_FLAGS = {"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--index",
                    "--default-index"}
# uv's own options that take a value (uvx, `uv tool run / install`, `uv run`,
# `uv add`, `uv pip install`), and pipx's. Kept apart from pip's table: read
# with pip's, `uvx --constraints c.txt TOOL` took `c.txt` for the tool and
# never looked at TOOL.
_UV_VALUE_FLAGS = {
    "--constraints", "--constraint", "-c", "--build-constraints", "--build-constraint", "-b",
    "--overrides", "--override", "--env-file", "--python-platform", "--torch-backend",
    "--fork-strategy", "--exclude-newer-package", "--config-setting", "--config-settings",
    "--config-settings-package", "-C", "--no-build-package", "--no-binary-package",
    "--no-build-isolation-package", "--no-sources-package", "--allow-insecure-host",
    "--python", "-p", "--python-version", "--index-strategy", "--keyring-provider",
    "--resolution", "--prerelease", "--exclude-newer", "--link-mode", "--cache-dir", "--color",
    "--config-file", "--directory", "--project", "--extra", "--group", "--only-group",
    "--no-group", "--no-extra", "--package", "--script", "-s", "--module", "-m",
    "--python-preference", "--python-fetch", "--python-downloads", "--target", "--prefix",
    "--tool-dir", "--tool-bin-dir", "--rev", "--tag", "--branch", "--bounds", "--marker",
    "--optional", "--output-file", "-o", "--only-binary", "--no-binary", "--no-emit-package",
    "--exclude", "--extra-build-dependencies", "--build-backend", "--executable", "-e",
    "--no-install-package", "--only-install-package", "--refresh-package",
    "--reinstall-package", "--upgrade-package", "-P", "--allow-python-downloads",
    # pipx run / install
    "--pip-args", "--suffix", "--backend", "--installer", "--path", "--fetch-python",
}
_PIPLIKE_VALUE_FLAGS = _PIP_VALUE_FLAGS | _UV_VALUE_FLAGS
# uv flags whose value is itself a package fetched by name
_UV_PACKAGE_FLAGS = {"--upgrade-package", "-P", "--reinstall-package", "--refresh-package",
                     "--preinstall"}
# Options known to take NO value, per runner. A word that follows one of these
# is the tool itself. A flag in neither table is unknown: the word after it may
# be its value or the tool, so both it and the next bare word are looked at
# (see _collect_shadow).
_RUNNER_SWITCHES = {
    "uv": {"-q", "--quiet", "-v", "--verbose", "-vv", "--offline", "--no-cache", "-n",
           "--isolated", "--no-config", "--no-progress", "--native-tls", "--no-python-downloads",
           "--managed-python", "--no-managed-python", "--refresh", "-U", "--upgrade",
           "--reinstall", "--no-index", "--pre", "--no-build", "--no-binary", "--no-sources",
           "--compile-bytecode", "--no-compile-bytecode", "--no-env-file", "--show-resolution",
           "--locked", "--frozen", "--preview", "--no-preview", "--no-build-isolation", "--lfs",
           "-h", "--help", "-V", "--version", "--all-extras", "--no-dev", "--dev", "--no-sync",
           "--no-project", "--active", "--exact", "--no-editable", "--system", "--force",
           "--no-cache-dir", "--yes", "-y", "--global", "--verbose", "--pypackages"},
    "npm": {"-y", "--yes", "-n", "--no", "--no-install", "--ignore-existing", "-q", "--quiet",
            "--silent", "-s", "--verbose", "-d", "-dd", "-ddd", "--offline", "--prefer-offline",
            "--prefer-online", "--legacy-peer-deps", "--force", "-f", "--no-audit", "--no-fund",
            "--foreground-scripts", "--ignore-scripts", "-g", "--global", "--ws", "--workspaces",
            "--include-workspace-root", "-iwr", "-h", "--help", "-v", "--version", "--json",
            "--no-update-notifier", "--no-color", "--color"},
    "pnpm": {"--silent", "-s", "--shell-mode", "--ignore-scripts", "--offline",
             "--prefer-offline", "-r", "--recursive", "--yes", "-y", "-w", "--workspace-root",
             "--workspace", "-h", "--help", "--no-color", "--color", "--aggregate-output",
             "--stream", "--frozen-lockfile", "--no-frozen-lockfile"},
    "yarn": {"-q", "--quiet", "--silent", "-s", "--verbose", "--offline", "--json", "-h",
             "--help", "--non-interactive", "--no-progress", "--frozen-lockfile",
             "--ignore-scripts", "--prefer-offline"},
    "bun": {"--bun", "--silent", "--verbose", "--no-install", "-y", "--yes", "-h", "--help",
            "--no-cache", "--frozen-lockfile", "--ignore-scripts", "--no-progress", "--force",
            "-f", "--no-summary", "-g", "--global"},
}
# Which flags take a value, PER TOOL. One shared table read pnpm's `-w`
# (--workspace-root, a switch) as npm's `-w <workspace>` and so skipped the
# package after it. A flag missing from a tool's table takes no value; a word
# wrongly skipped as a value is still looked up by the shadow pass below.
_NPM_VALUE_FLAGS_BY_TOOL = {
    "npm": {"--prefix", "-w", "--workspace", "--tag", "--cache", "--userconfig", "--loglevel",
            "--omit", "--include", "--install-strategy", "--otp", "--call", "-c",
            "--node-options", "--globalconfig", "--before", "--min-release-age",
            "--script-shell", "--scope", "--access", "--depth", "--save-prefix", "--cafile",
            "--cert", "--key", "--proxy", "--https-proxy", "--fetch-retries", "--fetch-timeout",
            "--maxsockets", "--logs-dir", "--logs-max", "--location", "--os", "--cpu", "--libc"},
    "pnpm": {"--prefix", "-C", "--dir", "--filter", "-F", "--loglevel", "--reporter",
             "--store-dir", "--virtual-store-dir", "--modules-dir", "--lockfile-dir",
             "--cache-dir", "--otp", "--tag", "--workspace-concurrency", "--config",
             "--node-linker", "--allow-build", "--os", "--cpu", "--libc",
             "--network-concurrency", "--child-concurrency", "--fetch-retries",
             "--fetch-timeout", "--userconfig", "--globalconfig"},
    "yarn": {"--cwd", "--modules-folder", "--cache-folder", "--mutex", "--network-timeout",
             "--network-concurrency", "--link-folder", "--global-folder",
             "--preferred-cache-folder", "--use-yarnrc", "--otp", "--tag", "--mode", "--scope",
             "--https-proxy", "--proxy", "--userconfig", "--globalconfig"},
    "bun": {"--cwd", "-c", "--config", "--cache-dir", "--backend", "--filter", "--omit",
            "--lockfile", "--global-dir", "--global-bin-dir", "--network-concurrency",
            "--cafile", "--ca", "--os", "--cpu", "--minimum-release-age", "--userconfig",
            "--globalconfig"},
}
_NPM_TOOL = {"npx": "npm", "pnpx": "pnpm", "bunx": "bun"}


def _npm_value_flags(prog):
    return _NPM_VALUE_FLAGS_BY_TOOL.get(_NPM_TOOL.get(prog, prog), _NPM_VALUE_FLAGS_BY_TOOL["npm"])


_NPM_INDEX_FLAGS = {"--registry", "--userconfig", "--globalconfig"}
_PIP_REQ = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")
_NPM_NAME = re.compile(
    r"^(@[a-z0-9~-][a-z0-9._~-]*/[a-z0-9~-][a-z0-9._~-]*|[a-z0-9~-][a-z0-9._~-]*)(?:@(.*))?$",
    re.I)
_NPM_INSTALL = {"install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt",
                "isnta", "isntal", "isntall",
                # these fetch named packages too
                "update", "up", "upgrade", "udpate", "install-test", "it", "link", "ln"}
_NPM_LINK = {"link", "ln"}
_NPM_MANIFEST = {"ci", "clean-install", "install-clean", "ic", "install-ci-test", "cit",
                 "clean-install-test", "sit"}
_PYTHON = re.compile(r"^(python|pypy)[\d.]*$|^py$")
_PIP = re.compile(r"^pip[\d.]*$")
_KNOWN_PROGRAMS = {"pipx", "pipenv", "easy_install", "uv", "uvx", "poetry", "pdm", "npm",
                   "npx", "pnpm", "pnpx", "yarn", "bun", "bunx"}
# Installers that do not read pip's PIP_… variables
_NOT_PIP = {"npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "uv", "uvx"}
# Flags and variables that change WHICH version an unpinned name resolves to.
# With any of them present, "the latest version" is not what would be installed.
_VERSION_SHIFT_FLAGS = {"--pre", "--prerelease", "-c", "--constraint", "--constraints",
                        "--override", "--overrides", "--exclude-newer", "--resolution",
                        "--tag", "--before", "--min-release-age", "--allow-prereleases",
                        "--index-strategy", "--python-version", "--platform", "--abi",
                        "--implementation"}
_VERSION_SHIFT_ENV = ("PIP_PRE", "PIP_CONSTRAINT", "UV_PRERELEASE", "UV_CONSTRAINT",
                      "UV_OVERRIDE", "UV_EXCLUDE_NEWER", "UV_RESOLUTION", "NPM_CONFIG_TAG",
                      "npm_config_tag", "NPM_CONFIG_BEFORE", "npm_config_before")
_PIP_EXACT = re.compile(r"^={2,3}\s*v?([A-Za-z0-9][A-Za-z0-9._+!-]*)$")
_NPM_EXACT = re.compile(r"^[=v]{0,2}(\d+\.\d+\.\d+[\w.+-]*)$")


def split_pip_version(rest):
    """The part after a pip package name → (exact version or None, the
    specifier when it is NOT one exact version, else None). Only `==X` / `===X`
    with no wildcard is exact; a range, `~=`, `==1.*` or several clauses is not."""
    rest = (rest or "").strip()
    if not rest:
        return None, None
    match = _PIP_EXACT.match(rest)
    if match and "*" not in rest:
        return match.group(1), None
    return None, rest[:80]


def split_npm_version(version):
    """The part after `name@` → (exact version or None, spec or None). `1.2.3`,
    `v1.2.3` and `=1.2.3` are exact; ranges (`^`, `~`, `<`, `x`) and dist-tags
    (`latest`, `next`, anything else) are not."""
    version = (version or "").strip()
    if not version:
        return None, None
    if version.lower() in ("latest", "*"):      # what an unpinned install fetches anyway
        return None, None
    match = _NPM_EXACT.match(version)
    if match:
        return match.group(1), None
    return None, version[:80]


class _Result:
    def __init__(self):
        self.packages = []      # {"eco","name","version","raw"}
        self._by_key = {}       # add()'s key → the first package in self.packages with it
        self.unverifiable = []  # {"kind", "raw"}  → ask the user
        self.notes = []         # plain strings → shown, never block
        self.uncertain = False  # a flag in force changes which version resolves
        self.open_files = []    # the requirements files being read, outermost first
        self.cwd = None
        self.exists = os.path.exists
        self.written = set()    # files this same command writes before/around the install
        self.unknown_writes = False   # git pull / tar x / unzip: files change, which ones is unknown
        self.here = None        # the here-string of the simple command being parsed
        self.stdin_file = None  # `< file` of that command
        self.heredoc = None     # its here-document body, when the text has exactly one
        self.piped = False      # its stdin is another command's output
        self.touched = 0        # how many times a parser reported something (repeats included)
        self.cwd_unknown = False      # a `cd` to a variable: relative paths cannot be resolved
        self.cd_seen = False          # the command changes folder somewhere
        self.script_text = {}         # file → literal text this command writes into it
        self.downloaded = set()       # files this command downloads
        self.shadow = []        # words the parser did not read as packages but that could be
        self.known_names = (0, 0, set())   # _known_names(): how far it has read, and the names
        self.line_hashes = None  # `--hash` pins of the requirements line being read (verdict cache)
        self.hash_enforced = False  # the installer being parsed refuses a file that misses them
        self.hash_off_env = False   # UV_NO_VERIFY_HASHES is in force for this command
        self.new_command()

    def new_command(self):
        self.named = []         # the packages this one installer command names
        self.pins = []          # (name, version part) lines of its constraints files
        self.shifted = False    # a file it reads changes which version resolves
        self.first_new = len(self.packages)

    def add(self, eco, name, version, raw, spec=None):
        # The same name asked for at two versions is two lookups: the second
        # one may be the bad version.
        self.touched += 1
        key = (eco, normalize(eco, name), version, spec, bool(self.uncertain))
        # first package with this key; add() is the only writer of
        # self.packages, so the index never goes stale (a list scan here made
        # a command naming thousands of packages quadratic)
        first = self._by_key.get(key)
        # a hash names the artifact only when this installer enforces it
        hashes = self.line_hashes if self.hash_enforced else None
        if first is None:
            self.packages.append({"eco": eco, "name": name, "version": version, "raw": raw,
                                  "spec": spec, "uncertain": bool(self.uncertain)})
            self._by_key[key] = self.packages[-1]
            if hashes:
                self.packages[-1]["hash"] = hashes
        elif first.get("hash") != hashes:
            # the same pin named twice with different (or missing) hashes:
            # no one artifact is known, so the verdict cache stays out of it
            first.pop("hash", None)
            first["hash_conflict"] = True
        self.named.append(self._by_key[key])

    def apply_constraints(self, raw):
        """After one installer command is read whole: a constraints file (or
        `--pre`) counts for every name in it, wherever it stood (BUG-139). A name
        with one exact pin is that version; any other is "not simply the latest".
        A pin of a package nobody names is only held against this machine's own
        blocklist: a listed one is added, and so blocked."""
        if not self.shifted:
            return
        exact, unsure = {}, set()       # name → the versions pinned; names with more to say
        for name, rest in self.pins:
            name, version = normalize("pip", name), split_pip_version(rest.split(";", 1)[0])[0]
            if version:
                exact.setdefault(name, []).append(version)
            if not version or ";" in rest:
                unsure.add(name)
        named = [pkg for pkg in self.named if pkg["eco"] == "pip"]
        place = {id(pkg): at for at, pkg in enumerate(self.packages[self.first_new:], self.first_new)}
        was = self.uncertain
        try:
            for pkg in named:
                if pkg["version"]:
                    continue
                name = normalize("pip", pkg["name"])
                pinned = exact.get(name, [])
                sure = len(pinned) == 1 and name not in unsure
                self.uncertain = False
                for version in pinned[1:] if sure else pinned:
                    self.add("pip", pkg["name"], version, raw)
                self._replace(pkg, place.get(id(pkg)), dict(
                    pkg, version=pinned[0], spec=None, uncertain=False) if sure else dict(pkg, uncertain=True))
            known = {normalize("pip", pkg["name"]) for pkg in named}
            self.uncertain = False
            for name, version in locally_listed([(name, version) for name in exact if name not in known
                                                 for version in exact[name]]):
                self.add("pip", name, version, raw)
        finally:
            self.uncertain = was

    def _replace(self, pkg, at, new):
        """`new` takes the place of `pkg`, or stands beside it when an earlier
        command asked for `pkg` too (`at` is None). The list never gets shorter."""
        key, new_key = (("pip", normalize("pip", p["name"]), p["version"], p["spec"], p["uncertain"])
                        for p in (pkg, new))
        if new_key in self._by_key:
            return
        if at is None:
            self.packages.append(new)
        else:
            self.packages[at] = new
            del self._by_key[key]
        self._by_key[new_key] = new

    def full(self, path):
        path = os.path.expanduser(path)
        if os.name == "nt":
            path = _win_spelling(path) or path
        if not os.path.isabs(path):
            path = os.path.join(self.cwd or ".", path)
        if os.name == "nt":
            return _win_canon(path)     # one key per file: X.sh, x.sh, /c/p/x.sh, C:/P/x.sh
        return os.path.normpath(path)

    def changed_here(self, path):
        """Is this file written by the very command that installs from it?"""
        if self.unknown_writes or self.full(path) in self.written:
            return True
        # the command moves between folders: the same file name written anywhere counts
        name = os.path.basename(self.full(path)) if os.name == "nt" else os.path.basename(path)
        return self.cd_seen and name in {os.path.basename(w) for w in self.written}

    def local(self, arg, raw, what):
        """A local file or folder: nothing to look up when it is there; an
        install of something that is not there cannot be judged."""
        path = arg[5:] if arg.lower().startswith("file:") else arg
        if os.name == "nt":
            path = _win_spelling(path) or path
        path = os.path.expanduser(path.lstrip("/") if path.startswith("//") else path)
        path = path.split("[", 1)[0] if what != "npm" else path
        if not os.path.isabs(path):
            if self.cwd_unknown:
                self.ask("unknown_folder", raw)
                return
            path = os.path.join(self.cwd or ".", path)
        try:
            there = bool(self.exists(path))
        except (OSError, ValueError):
            there = False
        if (_win_canon(path) if os.name == "nt" else os.path.normpath(path)) in self.written or (
                self.unknown_writes and path.lower().endswith(_ARCHIVE_SUFFIXES)):
            self.ask("file_changed", raw)
        elif there:
            self.note(f"local {'path' if what == 'npm' else what} install — not looked up")
        else:
            self.ask("local_missing", raw)

    def stdin_text(self, read_file):
        """What the command being parsed reads on its standard input, when the
        command text itself says so (a literal here-string, a here-document, or
        `< file`). None when it cannot be known."""
        if self.here is not None:
            return None if ("$" in self.here or "`" in self.here) else self.here
        if self.heredoc is not None:
            return None if ("$" in self.heredoc or "`" in self.heredoc) else self.heredoc
        if self.stdin_file and not self.piped:
            if self.changed_here(self.stdin_file):
                return None
            try:
                return read_file(self.full(self.stdin_file))
            except (OSError, UnicodeDecodeError, ValueError):
                return None
        return None

    def ask(self, kind, raw):
        self.touched += 1
        if all(u["kind"] != kind or u["raw"] != raw for u in self.unverifiable):
            self.unverifiable.append({"kind": kind, "raw": raw})

    def note(self, text):
        self.touched += 1
        if text not in self.notes:
            self.notes.append(text)

    @property
    def is_install(self):
        return bool(self.packages or self.unverifiable or self.notes)

    def as_dict(self):
        packages = [{k: v for k, v in p.items() if k not in ("spec", "uncertain") or v}
                    for p in self.packages]
        return {"packages": packages, "unverifiable": self.unverifiable,
                "notes": self.notes, "shadow": list(self.shadow)}


# What may not reach the decision log or the side panel. Applied to the raw
# command, before its whitespace is squashed, so a quoted value is masked whole.
_QUOTED_OR_WORD = r"""(?:"(?:[^"\\]|\\.)*"|'[^']*'|[^\s"';&|]+)"""
_SECRET_NAME = r"(?:TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|KEY|PAT|AUTH|CREDENTIALS?|COOKIE|SESSION)"
_REDACTIONS = [
    # https://user:pass@host and https://token@host
    (re.compile(r"(://)[^/\s:@'\"]+(?::[^/\s@'\"]*)?@"), r"\1***@"),
    # NAME_TOKEN=value, npm's //registry/:_authToken=value, --password=value
    (re.compile(r"(?i)((?<![A-Za-z0-9])[A-Za-z0-9_.-]*" + _SECRET_NAME + r"[A-Za-z0-9_]*=)"
                + _QUOTED_OR_WORD), r"\1***"),
    # --token value, --password value, --user a:b
    (re.compile(r"(?i)(--(?:[a-z0-9-]*(?:token|password|passwd|passphrase|secret|api-key|apikey"
                r"|auth|credential|otp)[a-z0-9-]*|user|proxy-user)(?<!-stdin)\s+)(?![<>|])" + _QUOTED_OR_WORD),
     r"\1***"),   # (?![<>|]): `--with-token <<< VALUE` is left to the stdin rule below
    # curl -u user:pass, wget --user, mysql -pSECRET, sshpass -p secret, docker login -p secret
    (re.compile(r"(?<![\w-])(-u\s*)(?:\"[^\"]*:[^\"]*\"|'[^']*:[^']*'|[^\s\"';&|]+:[^\s\"';&|]*)"), r"\1***"),
    (re.compile(r"(?i)(\b(?:sshpass|mysql|mysqldump|mariadb|psql|redis-cli|mongo\w*|docker|podman"
                r"|helm|htpasswd|smbclient|lftp|ldapsearch)\b[^\n;&|]*?\s-p\s*)" + _QUOTED_OR_WORD),
     r"\1***"),
    # -H 'Authorization: Bearer …' and the other headers that carry credentials
    (re.compile(r"(?i)((?:proxy-)?authorization|x-[a-z0-9-]*(?:key|token|auth|secret)[a-z0-9-]*"
                r"|cookie|set-cookie|private-token|[a-z0-9-]*api-?key)(\s*:\s*)[^'\"\n]+"),
     r"\1\2***"),
    # npm config set //host/:_authToken VALUE (key and value as separate words)
    (re.compile(r"(?i)((?:\S*:_authToken|\S*:_auth|\S*:_password|(?<![\w-])_authToken|(?<![\w-])_auth"
                r"|(?<![\w-])_password)\s+)" + _QUOTED_OR_WORD), r"\1***"),
    # poetry config pypi-token.<repo> VALUE / http-basic.<repo> USER PASS
    (re.compile(r"(?i)(\bpypi-token\.[\w.-]+\s+)" + _QUOTED_OR_WORD), r"\1***"),
    (re.compile(r"(?i)(\bhttp-basic\.[\w.-]+\s+)" + _QUOTED_OR_WORD + r"(?:\s+" + _QUOTED_OR_WORD + r")?"),
     r"\1*** ***"),
    # twine upload -u name -p VALUE (also devpi, flit)
    (re.compile(r"(?i)(\b(?:twine|devpi|flit)\b[^\n;&|]*?\s-p\s*)" + _QUOTED_OR_WORD), r"\1***"),
    # --client-cert VALUE, --cert VALUE, --key VALUE
    (re.compile(r"(?i)(--(?:client-cert|cert|key|cacert|cert-key|private-key|keyfile|certfile)(?:=|\s+))"
                + _QUOTED_OR_WORD), r"\1***"),
    # echo SECRET | docker login --password-stdin, … --password-stdin <<< SECRET
    (re.compile(r"(?i)(\b(?:echo|printf)\s+(?:-[A-Za-z]+\s+)*)[^|\n]+?"
                r"(\s*\|[^|\n]*--(?:password-stdin|with-token|token-stdin|stdin-token))"),
     r"\1***\2"),
    (re.compile(r"(?i)(--(?:password-stdin|with-token|token-stdin|stdin-token)[^\n|;&]*<<<\s*)"
                + _QUOTED_OR_WORD), r"\1***"),
    # yarn config set npmAuthToken VALUE (and npmAuthIdent)
    (re.compile(r"(?i)(\bnpmAuth(?:Token|Ident)\s+)" + _QUOTED_OR_WORD), r"\1***"),
    # openssl enc -k VALUE, -pass pass:VALUE, -passin / -passout
    (re.compile(r"(?i)(\bopenssl\b[^\n;&|]*?\s-k\s+)" + _QUOTED_OR_WORD), r"\1***"),
    (re.compile(r"(?i)(-pass(?:in|out)?\s+)" + _QUOTED_OR_WORD), r"\1***"),
    # op signin --raw VALUE
    (re.compile(r"(?i)(\bop\s+signin\b[^\n;&|]*?--raw\s+)" + _QUOTED_OR_WORD), r"\1***"),
    # code handed to `python -c` / `node -e`: a string given to a name that says it is a secret
    (re.compile(r"(?i)(\b[A-Za-z0-9_.]*" + _SECRET_NAME + r"[A-Za-z0-9_]*\s*[:=]\s*)"
                r"(?:'[^'\n]*'|\"[^\"\n]*\"|\\\"[^\"\n]*\\\")"), r"\1'***'"),
    # `aws configure set aws_secret_access_key VALUE`: a secret's name, then its value
    (re.compile(r"(?i)(\b[a-z0-9_]*(?:secret|password|passwd)[a-z0-9_]*\s+)" + _QUOTED_OR_WORD), r"\1***"),
    # well-known token shapes, wherever they stand
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{6,}|github_pat_[A-Za-z0-9_]{6,}|glpat-[A-Za-z0-9_-]{6,}"
                r"|xox[abprs]-[A-Za-z0-9-]{6,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{12,}"
                r"|ASIA[0-9A-Z]{12,}|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{16,}"
                r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"
                r"|AIza[0-9A-Za-z_-]{20,}|hf_[A-Za-z0-9]{16,})"), "***"),
]


def _without_comments(text):
    """The text with trailing `# comments` removed: a comment is not part of
    what runs and may say anything. A `#` inside quotes, or inside a word
    (`page#section`), is not a comment."""
    out = []
    for line in text.split("\n"):
        quote, cut = None, len(line)
        for at, ch in enumerate(line):
            if quote:
                if ch == quote and (quote == "'" or line[at - 1:at] != "\\"):
                    quote = None
            elif ch in "'\"":
                quote = ch
            elif ch == "#" and (at == 0 or line[at - 1] in " \t") and line[at + 1:at + 2] != "!":
                cut = at
                break
        out.append(line[:cut])
    return "\n".join(out)


# Several redaction patterns take quadratic time on one long run of
# non-space characters (a 40,000-character comment took 42-59 s, past the
# hook's 30 s timeout — fuzz finding F3), and no shortened form of a long
# command has proved safe to show: a cut or a skipped part can leave a
# password the redactions no longer recognise (two independent reviews found
# such leaks). So a command over _SHOW_EXACT characters is not shown at all;
# the decision record still names the package and the reason. Shorter
# commands are redacted and shown exactly as before.
_SHOW_EXACT = 4096


def show_command(command, limit=400):
    """The command as the decision log and side panel may show it: one line,
    credentials removed, cut to `limit`. For display only; never parsed."""
    text = str(command or "")
    if len(text) > _SHOW_EXACT:
        return f"[command of {len(text)} characters, not shown]"
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    text = " ".join(_without_comments(text).split())
    return text[:limit] + ("…" if len(text) > limit else "")


_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".zip", ".tgz", ".tar.bz2", ".tar")


def _is_op(token):
    return bool(token) and all(ch in _PUNCT for ch in token)


def _tokenize(command):
    import shlex
    command = re.sub(r"\\\r?\n", "", command)       # backslash-newline joins the lines
    lex = shlex.shlex(command.replace("`", " ; "), posix=True, punctuation_chars=_PUNCT)
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    return list(lex)


class _Cmd(list):
    """The words of one simple command, plus what the shell does around it."""

    def __init__(self):
        super().__init__()
        self.op = ""            # the operator before it (";", "&&", "|", …)
        self.here = None        # <<< word
        self.stdin_file = None  # < file
        self.has_heredoc = False
        self.writes = []        # > file, >> file, &> file


def _simple_commands(tokens):
    out, current, pending, op = [], _Cmd(), None, ""

    def flush(next_op):
        nonlocal current, op
        if current or current.writes:
            current.op = op
            out.append(current)
            current, op = _Cmd(), next_op
        else:
            op += next_op           # `) | (`: every operator since the last command

    for token in tokens:
        if pending:                          # the file / fd a redirection points at
            kind, pending = pending, None
            if not _is_op(token):
                if kind == "write" and not token.isdigit() and token != "-":
                    current.writes.append(token)
                elif kind == "here":
                    current.here = token
                elif kind == "read":
                    current.stdin_file = token
                continue
        if _is_op(token) and ("<" in token or ">" in token) and not set(token) & set(";()\n"):
            # A redirection (2>&1, >file, 2>/dev/null, &>, <file, <<<word) belongs
            # to the command: it is not a package and does not end the command.
            if current and current[-1].isdigit():
                current.pop()                # the file-descriptor number before it
            if token == "<<<":
                pending = "here"
            elif token.startswith("<<"):
                pending, current.has_heredoc = "heredoc", True
            elif token == "<":
                pending = "read"
            elif ">" in token and not token.startswith("<"):
                pending = "write"
            else:
                pending = "other"
            continue
        if _is_op(token):
            flush(token)
            continue
        current.append(token)
    flush("")
    return out


def _prog_name(token):
    name = os.path.basename(token).lower()
    return name[:-4] if name.endswith(".exe") else name


def _is_installer(name):
    return bool(_PIP.match(name)) or name in _KNOWN_PROGRAMS or bool(_PYTHON.match(name))


def _program_index(tokens):
    """Index of the word that is actually run: past `VAR=x` assignments and
    wrappers such as sudo / env / time / xargs and their options."""
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if _ASSIGN.match(token):
            i += 1
            continue
        if _prog_name(token) in _WRAPPERS:
            valued = _WRAPPER_FLAGS.get(_prog_name(token), ())
            i += 1
            while i < len(tokens) and (tokens[i].startswith("-") or _ASSIGN.match(tokens[i])
                                       or re.match(r"^\d+(\.\d+)?[smhd]?$", tokens[i])):
                if tokens[i] == "--":
                    i += 1
                    break
                i += 2 if tokens[i] in valued and i + 1 < len(tokens) else 1
            continue
        break
    return i


def _is_url(arg):
    low = arg.lower()
    return ("://" in low or low.startswith(("git+", "git@", "github:", "gitlab:", "bitbucket:",
                                            "gist:", "hg+", "svn+", "bzr+", "jsr:")))


def _is_local_path(arg):
    return (arg.startswith((".", "/", "~", "file:")) or arg.endswith((".whl", ".tar.gz", ".zip",
                                                                      ".tgz")))


_AT_VERSION = re.compile(r"^v?(\d[A-Za-z0-9._+!-]*)$")


def _parse_pip_requirement(spec, res, raw):
    spec = spec.split(";", 1)[0].strip()
    match = _PIP_REQ.match(spec)
    if not match:
        res.ask("unparsed", raw)
        return
    name, _extras, rest = match.groups()
    rest = rest.strip()
    if rest.startswith("@"):
        # `name@1.2.3` (uvx, uv tool, uv add, poetry, pipx) names a version;
        # `name @ https://…` (PEP 508) names a download address.
        target = rest[1:].strip()
        if target.lower() == "latest":
            res.add("pip", name, None, raw)
        elif _AT_VERSION.match(target) and "*" not in target:
            res.add("pip", name, _AT_VERSION.match(target).group(1), raw)
        elif target[:1] in tuple("^~<>=!*0123456789") and "/" not in target:
            res.add("pip", name, None, raw, spec="@" + target[:79])      # a range
        else:
            res.ask("remote_url", raw)
        return
    if rest and rest[0] not in "=<>!~^":
        res.ask("unparsed", raw)
        return
    exact, spec = split_pip_version(rest)
    res.add("pip", name, exact, raw, spec=spec)


_STDIN_PATH = re.compile(r"^(-|/dev/stdin|/dev/fd/\d+|/proc/(self|\d+)/fd/\d+)$")


_REQFILE = []


def _reqfile_module():
    """reqfile.py, loaded only when a requirements file is read (bare-script safe)."""
    if not _REQFILE:
        try:
            from stillrunning import reqfile as module
        except ImportError:
            import importlib.util
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reqfile.py")
            spec = importlib.util.spec_from_file_location("stillrunning_reqfile", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        _REQFILE.append(module)
    return _REQFILE[0]


def is_default_index(url):
    """Exactly the public PyPI address, in any case: no custom index."""
    return url.strip().lower() in ("https://pypi.org/simple", "https://pypi.org/simple/")


def _ask_index(value, res, raw):
    if not is_default_index(value):
        res.ask("custom_index", raw)


def _read_requirements(path, cwd, res, depth, read_file, raw, constraint=False):
    """Read a requirements file (`-r`), or with `constraint` a constraints file
    (`-c`): its pins install nothing, a `-r` line in it does."""
    if _is_url(path):
        res.ask("requirements_unread", raw)     # a list on a web server
        return
    if depth > 3:
        res.ask("requirements_unread", raw)
        return
    if _STDIN_PATH.match(path):
        # The list comes in on standard input. It is only readable here when
        # the command text carries it (here-string, here-document, `< file`).
        text = res.stdin_text(read_file)
        if text is None:
            res.ask("requirements_unread", raw)
        else:
            _parse_requirements_text(text, cwd or ".", cwd, res, depth, read_file, raw, constraint)
        return
    if res.cwd_unknown and not os.path.isabs(os.path.expanduser(path)):
        res.ask("unknown_folder", raw)
        return
    full = path if os.path.isabs(path) else os.path.join(cwd or ".", path)
    full = os.path.expanduser(full)
    same = os.path.normcase(os.path.normpath(full))
    if same in res.open_files:
        res.ask("requirements_unread", raw)     # it includes itself: a loop
        return
    if res.changed_here(full):
        # Reading it now would judge the old contents, not what gets installed.
        res.ask("file_changed", raw)
    try:
        text = read_file(full)
    except (OSError, UnicodeDecodeError, ValueError):
        res.ask("requirements_unread", raw)
        return
    res.open_files.append(same)
    try:
        _parse_requirements_text(text, os.path.dirname(full), cwd, res, depth, read_file, raw, constraint)
    finally:
        res.open_files.pop()


# pip also accepts an option cut short, as long as no other one starts the same:
# the option, and the shortest form that some pip version takes for it.
_PIP_SHORT_FORMS = (("--requirement", "--requirem"), ("--constraint", "--cons"),
                    ("--index-url", "--in"), ("--extra-index-url", "--ext"),
                    ("--find-links", "--fi"), ("--pypi-url", "--pyp"), ("--editable", "--ed"))
_CONSTRAINT_FLAGS = {"-c", "--constraint", "--constraints", "--build-constraint"}


def full_pip_flag(flag):
    """`--requirem` → `--requirement`: a pip option cut short, written out.
    Any other flag comes back as it is. `--extra` stays: uv has an option of
    that name (see _parse_pip_args)."""
    if flag == "--index" or flag == "--extra":
        return flag
    for full, shortest in _PIP_SHORT_FORMS:
        if flag.startswith(shortest) and full.startswith(flag):
            return "--index-url" if full == "--pypi-url" else full
    return flag


def names_other_list(flag):
    """"group" for pip's `--group` (25.1), "script" for `--requirements-from-script`
    (26), each also cut short the way pip accepts it; else None. The exact word
    `--requirements` is uv's `-r` and, to pip 26, the second one: it is read as a
    file, and reqfile.py reports a script's own list in it (BUG-140)."""
    if len(flag) > 2 and "--group".startswith(flag):
        return "group"
    if flag.startswith("--requirements-") and "--requirements-from-script".startswith(flag):
        return "script"
    return None


def _parse_requirements_text(text, base, cwd, res, depth, read_file, raw, constraint=False):
    if len(text) >= MAX_READ_CHARS:
        res.ask("requirements_unread", raw)     # only its start was read
    try:
        reader = _reqfile_module()
    except (ImportError, OSError, SyntaxError):
        res.ask("requirements_unread", raw)
        return
    for item in reader.read(text):
        if len(res.packages) > MAX_REQ_FILE_PACKAGES:
            res.ask("requirements_large", raw)
            return
        kind, value = item.kind, item.value
        if kind == "problem":
            res.ask("unparsed", raw)
        elif kind == "shift":
            res.uncertain = res.shifted = True
        elif kind == "index":
            _ask_index(value, res, raw)
        elif kind == "trusted":
            res.ask("custom_index", raw)
        elif kind in ("file", "constraints"):
            if kind == "constraints":
                res.uncertain = res.shifted = True
            _read_requirements(value if _is_url(value) else os.path.join(base, value), cwd, res,
                               depth + 1, read_file, raw, constraint=kind == "constraints")
        elif kind == "editable":
            if _is_url(value):
                res.ask("remote_url", raw)
            else:
                res.note("local project install — not looked up")
        elif _is_url(value):
            res.ask("remote_url", raw)
        elif _is_local_path(value) or reader.is_path(value):
            res.note("local file install — not looked up")
        else:
            match = _PIP_REQ.match(value.split(";", 1)[0].strip())
            rest = match.group(3) if match else ""
            if match and not rest.startswith("@") and not _REQ_REST.match(rest):
                res.ask("unparsed", raw)        # more than a name and a version
            if constraint:
                # a pin says which version, not that it is installed
                if not match or rest.startswith("@"):
                    res.ask("remote_url" if match else "unparsed", raw)
                else:
                    res.pins.append((match.group(1), value[match.start(3):]))
                continue
            res.line_hashes = _requirement_hashes(item.text)
            try:
                _parse_pip_requirement(value, res, raw)
            finally:
                res.line_hashes = None


# what may follow a name (and its extras) in a requirement: nothing, or a version
_REQ_REST = re.compile(r"\(?\s*(?:$|[<>=!~])")


# Switches that turn installer hash checking off (uv). pip has none: once a
# requirement carries --hash, `pip install` requires and checks hashes.
_HASH_OFF_FLAGS = {"--no-verify-hashes", "--no-require-hashes"}
_HASH_OFF_ENV = ("UV_NO_VERIFY_HASHES",)
_REQ_HASH_OPTION = re.compile(r"(?:^|\s)--hash(?:=|\s+)(\S+)")
_REQ_HASH_VALUE = re.compile(r"^(sha256|sha384|sha512):([0-9A-Fa-f]+)$")
_REQ_HASH_LEN = {"sha256": 64, "sha384": 96, "sha512": 128}


def _requirement_hashes(line):
    """The `--hash=algo:hex` pins on one requirements line (which pip and uv
    enforce at install time) as one canonical string, or None when there are
    none or any is malformed. Used only as the verdict cache's artifact key."""
    values = _REQ_HASH_OPTION.findall(line)
    out = set()
    for value in values:
        match = _REQ_HASH_VALUE.match(value)
        if not match or len(match.group(2)) != _REQ_HASH_LEN[match.group(1)]:
            return None
        out.add(f"{match.group(1)}:{match.group(2).lower()}")
    return ",".join(sorted(out)) or None


_PIP_SWITCH_LETTERS = "UqvIhVy"
_PIP_VALUE_LETTERS = "rceiftdwCGp"
_REQ_FILE_NAME = re.compile(r"(?i)^[\w.-]*(requirements?|constraints?)[\w.-]*\.(txt|in|pip)$|^reqs?[\w.-]*\.txt$")


def _there(res, path):
    """Does this file or folder exist, seen from the folder the command runs in?"""
    if res.cwd_unknown and not os.path.isabs(os.path.expanduser(path)):
        return False
    try:
        return bool(res.exists(res.full(path)))
    except (OSError, ValueError):
        return False


def _parse_pip_args(args, res, cwd, read_file, raw, poetry=False, uv=False, pip=False):
    # uv and pipx take options pip does not (`--python-platform linux`,
    # `--package web`): read with pip's table alone, their values were looked
    # up as packages (review 6). A misread value still fails toward blocking:
    # the shadow pass looks every option value up on the blocklist.
    # (`uv pip install` reaches here through the pip branch too, so the union is
    # used for every caller; no uv value flag is a pip switch.)
    value_flags = _PIPLIKE_VALUE_FLAGS
    i, saw_target = 0, False
    while i < len(args):
        arg = args[i]
        i += 1
        if arg.startswith("-") and arg != "-":
            flag, _, inline = arg.partition("=")
            takes = None
            flag = full_pip_flag(flag)
            other_list = pip and names_other_list(flag)     # elsewhere: the group to add to
            if flag == "--extra":
                # uv: the name of an extra. pip: `--extra-index-url` cut short.
                value = inline or (args[i] if i < len(args) else "")
                if re.search(r"[/:.]", value):
                    flag = "--extra-index-url"
            if other_list:
                res.ask("list_unread", raw)
                takes = "skip"
            elif flag in _PIP_INDEX_FLAGS:
                takes = "index"
            elif flag in _CONSTRAINT_FLAGS:
                takes = "constraint"
            elif flag in ("-r", "--requirement", "--requirements", "--with-requirements"):
                takes = "req"
            elif flag in ("-e", "--editable", "--with-editable"):
                takes = "editable"
            elif flag in ("--with", "--from"):
                takes = "skip" if poetry else "pkg"     # poetry: a dependency group
            elif flag in ("--upgrade-package", "-P"):
                takes = "pkg"
            elif flag in value_flags:
                takes = "skip"
            elif len(arg) > 2 and not arg.startswith("--"):
                # Short flags written together: `-rfile`, `-Ur file`, `-qUr file`,
                # `-Urfile`, `-ihttps://…`. The switches come first; the first
                # letter that takes a value takes the rest of the word, or the
                # next word. (Reading only `-r…` let `-Ur file` through unread.)
                letters = arg[1:]
                at = next((k for k, ch in enumerate(letters) if ch not in _PIP_SWITCH_LETTERS), None)
                if at is not None and letters[at] in _PIP_VALUE_LETTERS:
                    flag, inline = "-" + letters[at], letters[at + 1:].lstrip("=")
                    takes = {"r": "req", "e": "editable", "i": "index", "f": "index",
                             "c": "constraint"}.get(letters[at], "skip")
            if takes is None:
                continue
            value = inline
            if not value:
                if i >= len(args):
                    res.ask("unparsed", raw)
                    return saw_target
                value = args[i]
                i += 1
            saw_target = True
            if takes == "req":
                _read_requirements(value, cwd, res, 0, read_file, raw)
            elif takes == "constraint":
                res.uncertain = res.shifted = True      # a constraints file decides the versions
                _read_requirements(value, cwd, res, 0, read_file, raw, constraint=True)
            elif takes == "index":
                _ask_index(value, res, raw)
            elif takes == "editable":
                if _is_url(value):
                    res.ask("remote_url", raw)
                else:
                    res.note("local project install — not looked up")
            elif takes == "pkg":
                for one in value.split(","):
                    if one.strip():
                        _parse_pip_requirement(one, res, raw)
            continue
        saw_target = True
        if _is_url(arg):
            res.ask("remote_url", raw)
        elif _REQ_FILE_NAME.search(os.path.basename(arg)) and _there(res, arg):
            # a requirements file named without `-r` (or after a flag that was
            # misread): its lines are what would be installed
            _read_requirements(arg, cwd, res, 0, read_file, raw)
        elif _is_local_path(arg) or (_has_sep(arg) and not arg.startswith("@")):
            res.local(arg, raw, "path")
        else:
            _parse_pip_requirement(arg, res, raw)
    return saw_target


_NPM_TAGS = {"latest", "next", "beta", "alpha", "canary", "rc", "stable", "nightly", "dev",
             "experimental", "lts"}


def _parse_npm_spec(arg, res, raw):
    low = arg.lower()
    if low.startswith("npm:"):
        arg, low = arg[4:], low[4:]
    elif "@npm:" in low:
        # yarn / npm aliases. `alias@npm:real@1.2.3` installs the package `real`;
        # `name@npm:1.2.3` (yarn) installs `name` at that version.
        cut = low.index("@npm:")
        left, right = arg[:cut], arg[cut + 5:]
        if right[:1].isdigit() or right[:1] in "^~<>=*" or right.lower() in _NPM_TAGS:
            arg = f"{left}@{right}"
        else:
            arg = right
        low = arg.lower()
    if _is_url(arg):
        res.ask("remote_url", raw)
        return
    if _is_local_path(arg) and not arg.startswith("@"):
        res.local(arg, raw, "npm")
        return
    match = _NPM_NAME.match(arg)
    if not match:
        res.ask("remote_url" if "/" in arg else "unparsed", raw)
        return
    name, version = match.group(1).lower(), match.group(2)
    if version is not None and _is_url(version):
        res.ask("remote_url", raw)
        return
    exact, spec = split_npm_version(version)
    res.add("npm", name, exact, raw, spec=spec)


def _npm_positionals(args, res, raw, prog="npm"):
    out, i, valued = [], 0, _npm_value_flags(prog)
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            out.extend(args[i:])            # everything after `--` is a package, not an option
            break
        if arg.startswith("-"):
            flag, _, inline = arg.partition("=")
            if flag in _NPM_INDEX_FLAGS:
                res.ask("custom_index", raw)
                i += 0 if inline else 1
            elif flag in valued and not inline:
                i += 1
            continue
        out.append(arg)
    return out


def _parse_exec(args, res, cwd, raw, exists, prog="npm", named=()):
    """npx / pnpm dlx / bunx / yarn dlx: `-p pkg` values, else the first word.
    `named` are packages given before the subcommand (`pnpm --package=x dlx cmd`)."""
    explicit, i, first, valued = list(named), 0, None, _npm_value_flags(prog)
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            first = first or (args[i] if i < len(args) else None)
            break
        if arg.startswith("-"):
            flag, _, inline = arg.partition("=")
            if flag in ("-p", "--package"):
                value = inline or (args[i] if i < len(args) else "")
                i += 0 if inline else 1
                explicit.append(value)
            elif flag in _NPM_INDEX_FLAGS:
                res.ask("custom_index", raw)
                i += 0 if inline else 1
            elif flag in ("-c", "--call"):
                i += 0 if inline else 1         # a command line, parsed by _parse_simple
                first = first or "-"
            elif flag in valued and not inline:
                i += 1
            continue
        first = arg
        break
    if explicit:
        for spec in explicit:
            _parse_npm_spec(spec, res, raw)
    elif first and first != "-":
        bare = first.split("@")[0] if not first.startswith("@") else first
        if "/" not in bare and exists(os.path.join(cwd or ".", "node_modules", ".bin", bare)):
            return
        _parse_npm_spec(first, res, raw)


def _create_package(name):
    """`npm create vite` runs the package `create-vite`."""
    if name.startswith("@"):
        scope, _, rest = name.partition("/")
        if not rest:
            return f"{scope}/create"
        base, at, ver = rest.partition("@")
        return f"{scope}/create-{base}{at}{ver}"
    base, at, ver = name.partition("@")
    return f"create-{base}{at}{ver}"


def _subcommand(args, words):
    """Index of the first subcommand word; flags, their values and words only
    known at run time (`$OPTS`) may precede it."""
    for i, arg in enumerate(args):
        if arg in words:
            return i
        if arg.startswith("-") or arg.startswith("$"):
            continue
        if i > 0 and args[i - 1].startswith("-") and "=" not in args[i - 1]:
            continue
        return None
    return None


_PY_FLAG_CLUSTER = "bBdEhiIOPqRsSuvx"
# Inline code (`python -c …`) that starts another program. Code that only
# mentions an install in a string it prints or writes is not an install.
_CODE_EXECS = re.compile(r"system|subprocess|popen|check_call|check_output|\brun\(|\bcall\("
                         r"|spawn|exec|pip\.main|pip\._internal|pipmain|runpy|__import__", re.I)
# Words that make each installer fetch packages. Used by the safety net below:
# an invocation with one of these that the parsers read nothing from is put to
# the user instead of passing in silence.
_FETCH_VERBS = {
    "pip": {"install", "download", "wheel"},
    "npm": (_NPM_INSTALL - _NPM_LINK) | {"create", "init"},
    "uv": {"add", "tool", "pip"},
    "pipx": {"install", "inject", "run"},
    "poetry": {"add"}, "pdm": {"add"},
    "pipenv": {"install", "update", "upgrade"},
}
_ALL_FETCH_VERBS = set().union(*_FETCH_VERBS.values())
_UNSUPPORTED = {"conda": {"install", "create", "update", "upgrade", "env"},
                "mamba": {"install", "create", "update", "upgrade", "env"},
                "micromamba": {"install", "create", "update", "upgrade", "env"},
                "pixi": {"add", "install", "update", "upgrade", "global"},
                "cargo": {"install", "binstall"}, "gem": {"install", "update"},
                "go": {"install", "get"}}
_REGISTRY_KEY = re.compile(r"regist|index|proxy|cafile|ca-file|strict-ssl|find-links|trusted-host"
                           r"|channel|repositor|pypi|\bpre\b|constraint|\btag\b|before", re.I)


def _family(prog):
    if _PIP.match(prog) or prog == "easy_install":
        return "pip"
    if prog in ("npm", "pnpm", "yarn", "bun"):
        return "npm"
    return prog if prog in _FETCH_VERBS else None


def _config_change(prog, args):
    """`pip config set …`, `npm config set registry …`, `poetry source add …`:
    commands that change where later installs download from."""
    plain = [a for a in args if not a.startswith("-")]
    if _PIP.match(prog):
        return plain[:1] == ["config"] and plain[1:2] and plain[1] in ("set", "unset", "edit")
    if prog in ("npm", "pnpm", "yarn", "bun"):
        if plain[:1] in (["config"], ["c"]) and plain[1:2] and plain[1] in (
                "set", "delete", "rm", "edit", "unset"):
            return plain[1] == "edit" or any(_REGISTRY_KEY.search(a) for a in args)
        return plain[:1] == ["set"] and any(_REGISTRY_KEY.search(a) for a in args)
    if prog == "poetry":
        return (plain[:1] == ["config"] and any(_REGISTRY_KEY.search(a) for a in plain[1:])) or \
            plain[:2] == ["source", "add"]
    if prog == "pdm":
        return plain[:1] == ["config"] and any(_REGISTRY_KEY.search(a) for a in plain[1:])
    if prog in _UNSUPPORTED:
        return plain[:1] == ["config"] and any(_REGISTRY_KEY.search(a) for a in args)
    return False


def _dispatch(prog, args, res, cwd, read_file, exists, raw):
    """Parse one installer invocation. While it runs, `res.uncertain` says
    whether a flag on this command changes which version a name resolves to."""
    before, size = res.uncertain, res.touched
    res.uncertain = before or any(a.split("=", 1)[0] in _VERSION_SHIFT_FLAGS for a in args)
    try:
        if _config_change(prog, args):
            res.ask("index_config", raw)
            return
        _dispatch_program(prog, args, res, cwd, read_file, exists, raw)
        if res.touched == size:
            _safety_net(prog, args, res, raw)
        _collect_shadow(prog, args, res, raw, res.touched > size)
    finally:
        res.uncertain = before


# ── a misread flag must fail toward blocking ─────────────────────────────────
# The parsers above decide, flag by flag, which words are packages. Every
# time a flag table was wrong (`pnpm add -w evil`: `-w` read as taking a
# value), the package after it was never looked up and the install passed in
# silence. So every OTHER word of an install command that could be a package
# name is kept here as a "shadow" candidate. decide() asks the blocklist about
# each one: a hit is a block like any other; anything else — not listed, not
# found, lookup failed — is nothing at all (no line, no question), which is
# what keeps this from raising false alarms. A shadow candidate never counts
# as "the package was checked".
_SHADOW_CAP = 12
_SHADOW_STOP = {"true", "false", "yes", "no", "on", "off", "null", "none", "all", "auto",
                "always", "never", "debug", "info", "warn", "error", "silent", "verbose",
                "notice", "silly", "http", "timing", "latest", "next", "dev", "test", "tests",
                "docs", "lint", "main", "prod", "production", "staging", "default", "stable",
                "beta", "alpha", "canary", "rc", "nightly", "eager", "user", "global", "json"}
_SHADOW_SUFFIXES = (".txt", ".in", ".json", ".toml", ".cfg", ".ini", ".py", ".js", ".ts",
                    ".mjs", ".cjs", ".lock", ".yml", ".yaml", ".whl", ".zip", ".gz", ".tgz",
                    ".md", ".log", ".sh", ".conf", ".pem", ".crt", ".key", ".html", ".xml",
                    ".csv", ".pip", ".tar", ".bz2", ".exe")
_SHADOW_PIP = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?)(?:\[[A-Za-z0-9._, -]*\])?"
                         r"(?:(?:===?|@)v?([A-Za-z0-9][A-Za-z0-9._+!-]{0,40}))?$")
_SHADOW_NPM = re.compile(r"^(@[a-z0-9~-][a-z0-9._~-]*/[a-z0-9~-][a-z0-9._~-]*|[a-z0-9~-][a-z0-9._~-]*)"
                         r"(?:@[=v]?(\d[\w.+-]{0,40}))?$", re.I)
_SHADOW_FETCH_VERBS = {"install", "i", "add", "download", "wheel", "update", "up", "upgrade",
                       "inject", "reinstall", "runpip", "self", "plugin", "tool", "pip", "sync",
                       "lock", "pack", "create", "init", "link", "ln", "it", "install-test",
                       "exec", "x", "dlx", "run", "global", "a", "in", "ins", "inst", "isntall"}
_SHADOW_RUN_VERBS = {"run", "exec", "x", "dlx"}
_SHADOW_WORDS = _SHADOW_FETCH_VERBS | _NPM_INSTALL | _NPM_MANIFEST | {
    "compile", "cache", "config", "workspace", "remove", "uninstall", "rm", "un", "show",
    "list", "ls", "freeze", "check", "outdated", "search", "view", "audit", "dedupe", "prune",
    "rebuild", "test", "start", "build", "publish", "version", "help", "env", "venv", "python",
    "export", "tree", "why", "info", "store", "import"}
_FLAG_SHAPE = re.compile(r"^--?[A-Za-z][A-Za-z0-9-]{0,30}$")
# What an option's value is NOT looked up for. The rule stays "a misread flag
# fails toward blocking": a value is dropped only when the word itself shows
# it is what the option expects — one of the option's own fixed words, an
# address, a Python version, a platform name. (`--fork-strategy
# requires-python` collided with a package name on the blocklist.) Any other
# word after an option is asked about by name.
_SHADOW_ENUM_VALUES = {
    "--fork-strategy": {"fewest", "requires-python"},
    "--resolution": {"highest", "lowest", "lowest-direct"},
    "--prerelease": {"disallow", "allow", "if-necessary", "explicit", "if-necessary-or-explicit"},
    "--index-strategy": {"first-index", "first-match", "unsafe-first-match", "unsafe-best-match",
                         "unsafe-any-match"},
    "--keyring-provider": {"disabled", "subprocess", "auto", "import"},
    "--link-mode": {"clone", "copy", "hardlink", "symlink"},
    "--color": {"auto", "always", "never"},
    "--python-preference": {"only-managed", "managed", "system", "only-system"},
    "--python-downloads": {"automatic", "manual", "never"},
    "--python-fetch": {"automatic", "manual", "never"},
    "--upgrade-strategy": {"eager", "only-if-needed", "to-satisfy-only"},
    "--progress-bar": {"on", "off", "raw"},
    "--exists-action": {"s", "i", "w", "b", "a", "switch", "ignore", "wipe", "backup", "abort"},
    "--root-user-action": {"warn", "ignore"},
    "--implementation": {"pp", "jy", "cp", "ip", "py"},
    "--loglevel": {"silent", "error", "warn", "notice", "http", "info", "verbose", "silly",
                   "timing", "debug"},
    "--reporter": {"default", "append-only", "ndjson", "silent"},
    "--omit": {"dev", "optional", "peer"},
    "--include": {"prod", "dev", "optional", "peer"},
    "--install-strategy": {"hoisted", "nested", "shallow", "linked"},
    "--node-linker": {"isolated", "hoisted", "pnp"},
    "--access": {"public", "restricted"},
    "--location": {"default", "user", "global", "project"},
    "--backend": {"clonefile", "hardlink", "symlink", "copyfile", "uv", "pip"},
    "--torch-backend": {"auto", "cpu"},
    "--mode": {"skip-build", "update-lockfile"},
    "--save-prefix": {"none"},
}
_SHADOW_HOST_FLAGS = {"--trusted-host", "--allow-insecure-host", "--proxy", "--https-proxy",
                      "--registry", "--noproxy"}
_SHADOW_PYTHON_FLAGS = {"--python", "-p", "--python-version"}
_SHADOW_PLATFORM_FLAGS = {"--platform", "--python-platform", "--os", "--cpu", "--libc", "--abi",
                          "--torch-backend"}
_PY_VALUE = re.compile(r"^(?:python|pypy|cpython|graalpy|cp|pp|py)?-?\d[\d.]*t?$")
_PLATFORM_VALUE = re.compile(r"linux|darwin|macos|windows|win32|win_|manylinux|musllinux|x86|x64"
                             r"|amd64|aarch64|arm64|armv|ia32|ppc64|s390x|riscv|glibc|musl|^cu\d+$"
                             r"|^cp\d+|^abi3$|^none$|^any$")
# Stricter choice, off by default: with this True the value of an option that
# names a path, file, folder, number or group (the tables below) is compared
# only with the blocklist that ships inside stillrunning and never sent to
# the server. It is off because it narrows the cover above: a blocklisted
# name standing where such a value goes (`pip install --target NAME`) would
# then be checked against the shipped list only.
SHADOW_VALUES_LOCAL_ONLY = False
_SHADOW_LOCAL_FLAGS = {
    "--target", "--prefix", "--root", "--src", "--cache-dir", "--cache", "--log", "--cert",
    "--client-cert", "--key", "--cafile", "--ca", "--retries", "--timeout", "--report", "--dest",
    "--wheel-dir", "--directory", "--project", "--script", "--config-file", "--env-file",
    "--cwd", "--dir", "--store-dir", "--virtual-store-dir", "--modules-dir", "--lockfile-dir",
    "--modules-folder", "--cache-folder", "--link-folder", "--global-folder",
    "--preferred-cache-folder", "--network-timeout", "--network-concurrency",
    "--child-concurrency", "--workspace-concurrency", "--fetch-retries", "--fetch-timeout",
    "--maxsockets", "--logs-dir", "--logs-max", "--depth", "--userconfig", "--globalconfig",
    "--lockfile", "--global-dir", "--global-bin-dir", "--tool-dir", "--tool-bin-dir",
    "--group", "--dev-group", "--only-group", "--no-group", "--extra", "--no-extra",
}
_SHADOW_LOCAL_SHORT_PIP = {"-t", "-d"}


def _shadow_kind(eco, flag, word):
    """How a word that follows `flag` is treated: "skip" (plainly the
    option's own kind of value), "local" (shipped blocklist only) or "full"."""
    if not flag:
        return "full"
    low = word.lower()
    if low in _SHADOW_ENUM_VALUES.get(flag, ()):
        return "skip"
    if flag in _SHADOW_HOST_FLAGS and ("." in word or ":" in word or low == "localhost"):
        return "skip"
    if flag in _SHADOW_PYTHON_FLAGS and (eco == "pip" or flag != "-p") and _PY_VALUE.match(low):
        return "skip"
    if flag in _SHADOW_PLATFORM_FLAGS and _PLATFORM_VALUE.search(low):
        return "skip"
    if SHADOW_VALUES_LOCAL_ONLY and (flag in _SHADOW_LOCAL_FLAGS
                                     or (eco == "pip" and flag in _SHADOW_LOCAL_SHORT_PIP)):
        return "local"
    return "full"


def _runner_tables(prog):
    """(options known to take no value, options known to take one) for the
    program a runner command starts with."""
    if prog in ("uv", "uvx", "pipx"):
        return _RUNNER_SWITCHES["uv"], (_PIPLIKE_VALUE_FLAGS | _PIP_INDEX_FLAGS | {
            "--with", "--from", "--spec", "-w", "--with-requirements", "--with-editable"})
    family = _NPM_TOOL.get(prog, prog)
    return _RUNNER_SWITCHES.get(family, _RUNNER_SWITCHES["npm"]), (
        _npm_value_flags(prog) | _NPM_INDEX_FLAGS | {"-p", "--package", "-c", "--call"})


def _known_names(res):
    """{(eco, normalized name)} of res.packages and res.shadow. Both lists only
    grow (append), so the set is brought up to date from where it was left
    instead of rebuilt for every simple command (that made `pip install a ;
    pip install b ; …` quadratic). A key added here by _collect_shadow is
    always appended to res.shadow right after, so the set never holds a name
    the lists do not."""
    done_packages, done_shadow, names = res.known_names
    for p in res.packages[done_packages:]:
        names.add((p["eco"], normalize(p["eco"], p["name"])))
    for s in res.shadow[done_shadow:]:
        names.add((s["eco"], normalize(s["eco"], s["name"])))
    res.known_names = (len(res.packages), len(res.shadow), names)
    return names


def _collect_shadow(prog, args, res, raw, touched):
    if _PIP.match(prog) or prog in ("easy_install", "uv", "uvx", "pipx", "poetry", "pdm", "pipenv"):
        eco, pattern = "pip", _SHADOW_PIP
    elif prog in ("npm", "pnpm", "yarn", "bun", "npx", "pnpx", "bunx"):
        eco, pattern = "npm", _SHADOW_NPM
    else:
        return
    plain = [a for a in args if not a.startswith(("-", "$"))]
    verb = plain[0] if plain else ""
    if not touched and verb not in _SHADOW_FETCH_VERBS \
            and not any(word in ("install", "add") for word in plain[1:3]):
        return                          # `npm run build`, `pip show x`: nothing is fetched
    # For a runner (`npx tool args`, `uv run cmd args`, `npm exec cmd`), the
    # words from the command on belong to that command, not to the installer.
    runner = prog in ("npx", "pnpx", "bunx", "uvx") or any(w in _SHADOW_RUN_VERBS for w in plain[:2])
    run_at = next((i for i, a in enumerate(args) if a in _SHADOW_RUN_VERBS), -1) if runner else None
    have = _known_names(res)
    switches, valued = _runner_tables(prog) if runner else (frozenset(), frozenset())
    after_flag, unsure, last = None, False, False
    for index, arg in enumerate(args):
        if last:
            break
        if arg == "--":
            after_flag = None
            continue
        word, where = arg, after_flag
        if arg.startswith("-"):
            flag, eq, value = arg.partition("=")
            if not (eq and value):
                after_flag = arg
                continue
            word, where = value, flag
        elif arg.startswith("$"):
            after_flag = None
            continue
        elif runner and index > run_at:
            if after_flag is None:
                # The first bare word. Normally it is the command being run and
                # the parser has looked it up. But if an option before it was
                # one this table does not know, the parser may have taken that
                # option's value for the command and this word is the real one:
                # look at it too, then stop — what follows belongs to it.
                if not unsure:
                    break
                last = True
            elif after_flag in switches:
                last = True             # a switch takes no value: this word IS the command
            elif after_flag not in valued:
                unsure = True           # value of an unknown option, or the command itself
        after_flag = None
        kind = _shadow_kind(eco, where if where and _FLAG_SHAPE.match(where) else None, word)
        if kind == "skip":
            continue
        low = word.lower()
        if len(word) < 2 or len(word) > 120 or low in _SHADOW_STOP or low in _SHADOW_WORDS:
            continue
        if _is_url(word) or word.startswith((".", "/", "~")) or low.endswith(_SHADOW_SUFFIXES):
            continue
        if "/" in word and not word.startswith("@"):
            continue
        if re.match(r"^v?\d[\d.]*[a-z]{0,2}\d*$", low):
            continue                    # a number or a version: `3.12`, `20`, `1.2.3rc1`
        match = pattern.match(word)
        if not match:
            continue
        name = match.group(1).lower() if eco == "npm" else match.group(1)
        key = (eco, normalize(eco, name))
        if key in have or _there(res, word):
            continue                    # already looked up, or a file / folder that is there
        have.add(key)
        res.shadow.append({
            "eco": eco, "name": name, "version": match.group(2), "raw": raw,
            "local_only": kind == "local",
            "where": (f"the value of `{where}`" if where and _FLAG_SHAPE.match(where)
                      else "a word in the install command")})


def _safety_net(prog, args, res, raw):
    """The parsers read nothing from this installer invocation. If it still
    plainly fetches packages, look up what can be read from it and put the
    rest to the user — it never passes in silence."""
    family = _family(prog)
    if family is None:
        return
    verbs = _FETCH_VERBS[family]
    if prog == "easy_install":
        return
    plain = [(i, a) for i, a in enumerate(args) if not a.startswith("-")]
    first = next(((i, a) for i, a in plain if not a.startswith("$")), None)
    hidden = bool(plain) and plain[0][1].startswith("$")
    if hidden:
        # `pip $(echo install) x`, `npm $CMD x`: the subcommand is decided at run time.
        res.ask("dynamic_command", raw)
        rest = [a for i, a in plain if not a.startswith("$")]
        if rest and rest[0] in _ALL_FETCH_VERBS:
            rest = rest[1:]
    elif first is not None and first[1] in verbs:
        rest = [a for i, a in plain if i > first[0] and not a.startswith("$")]
        if family == "uv" and first[1] in ("pip", "tool"):
            if not rest or rest[0] not in ("install", "run"):
                return
            rest = rest[1:]
        if not rest:
            return
        res.ask("unparsed", raw)
    else:
        return
    for word in rest[:20]:
        if _is_url(word) or _is_local_path(word) or _has_sep(word) and not word.startswith("@"):
            continue
        if family == "npm":
            if _NPM_NAME.match(word):
                _parse_npm_spec(word, res, raw)
        elif _PIP_REQ.match(word):
            _parse_pip_requirement(word, res, raw)


def _dispatch_program(prog, args, res, cwd, read_file, exists, raw):
    if _PYTHON.match(prog):
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in ("-W", "-X", "--check-hash-based-pycs"):     # these take a value
                i += 2
                continue
            cluster = (re.match(r"^-([A-Za-z]*?)([mc])(.*)$", arg)
                       if not arg.startswith("--") else None)
            if cluster and all(ch in _PY_FLAG_CLUSTER for ch in cluster.group(1)):
                kind, inline = cluster.group(2), cluster.group(3)
                if inline:
                    value, rest = inline, args[i + 1:]
                elif i + 1 < len(args):
                    value, rest = args[i + 1], args[i + 2:]
                else:
                    return
                if kind == "m":
                    module = value.lower()
                    if module.endswith(".__main__"):
                        module = module[:-9]
                    module = module.split(".", 1)[0] if module.startswith("pip.") else module
                    if _PIP.match(module) or module in _KNOWN_PROGRAMS:
                        _dispatch(module, rest, res, cwd, read_file, exists, raw)
                    elif module.startswith("$"):
                        if next((a for a in rest if not a.startswith("-")), "") in _INSTALL_VERBS:
                            res.ask("dynamic_command", raw)
                elif looks_like_install(value) and _CODE_EXECS.search(value):
                    res.ask("unparsed", raw)     # inline code that starts an installer
                elif _CODE_WRITES.search(value) and any(
                        os.path.basename(name) in INDEX_CONFIG_FILES
                        for name in re.findall(r"""['"]([^'"\n]{1,300})['"]""", value)):
                    res.ask("index_config", raw)    # inline code that rewrites .npmrc / pip.conf
                return
            if not arg.startswith("-"):
                return                                          # a script: not an install
            i += 1
        return
    if prog in _UNSUPPORTED:
        idx = _subcommand(args, _UNSUPPORTED[prog])
        if idx is not None:
            if args[idx] == "env" and not any(a in ("create", "update") for a in args[idx + 1:idx + 3]):
                return
            named = [a for a in args[idx + 1:] if not a.startswith("-")]
            if prog in ("cargo", "go") and ("--path" in args or (
                    named and all(a.startswith((".", "/")) for a in named)) or
                    (prog == "go" and not named)):
                return                          # builds the local project: nothing is fetched by name
            res.ask("unsupported_installer", raw)
        return
    if prog == "pipenv":
        idx = _subcommand(args, {"install", "update", "upgrade", "sync"})
        if idx is not None and args[idx] == "sync":
            res.note("installs everything in the lockfile — those packages were not looked up")
        elif idx is not None:
            if not _parse_pip_args(args[idx + 1:], res, cwd, read_file, raw):
                res.note("installs everything in the Pipfile — those packages were not "
                         "looked up")
        return
    if prog == "easy_install":
        _parse_pip_args(args, res, cwd, read_file, raw)
        return
    if _PIP.match(prog):
        idx = _subcommand(args, {"install", "download", "wheel"})
        if idx is not None:
            # pip install checks every file against the --hash pins once any
            # requirement has one (implied --require-hashes); pip has no switch
            # that turns that off. download / wheel do not install: not counted.
            res.hash_enforced = args[idx] == "install"
            try:
                _parse_pip_args(args[idx + 1:], res, cwd, read_file, raw, pip=True)
            finally:
                res.hash_enforced = False
        return
    if prog == "uv":
        idx = _subcommand(args, {"pip", "add", "tool", "run", "sync", "lock"})
        if idx is None:
            return
        sub, rest = args[idx], args[idx + 1:]
        if sub == "sync":
            res.note("installs everything in the lockfile — those packages were not looked up")
        if sub in ("sync", "lock"):
            # `uv sync --upgrade-package x`, `uv lock -P x`: x is fetched by name
            for at, arg in enumerate(rest):
                flag, eq, inline = arg.partition("=")
                if flag in ("--upgrade-package", "-P"):
                    value = inline if eq else (rest[at + 1] if at + 1 < len(rest) else "")
                    if value:
                        _parse_pip_requirement(value, res, raw)
        if sub == "pip":
            j = _subcommand(rest, {"install", "sync", "compile"})
            # review 2 (R1b): uv can switch hash checking off from a config file
            # (uv.toml / pyproject [tool.uv.pip] verify-hashes = false, user or
            # system level) that the hook does not see, so a uv hash never binds
            # the artifact for the cache. Only pip, which has no off switch, does.
            res.hash_enforced = False
            try:
                if j is not None and rest[j] == "install":
                    _parse_pip_args(rest[j + 1:], res, cwd, read_file, raw, uv=True)
                elif j is not None and rest[j] == "sync":
                    for value in [a for a in rest[j + 1:] if not a.startswith("-")]:
                        _read_requirements(value, cwd, res, 0, read_file, raw)
            finally:
                res.hash_enforced = False
        elif sub == "add":
            _parse_pip_args(rest, res, cwd, read_file, raw, uv=True)
        elif sub == "tool":
            j = _subcommand(rest, {"install", "run", "upgrade"})
            if j is not None and rest[j] == "upgrade":
                _parse_pip_args(rest[j + 1:], res, cwd, read_file, raw, uv=True)
            elif j is not None:
                _parse_uvx(rest[j + 1:], res, raw, run=rest[j] == "run", cwd=cwd,
                           read_file=read_file)
        elif sub == "run":
            _parse_uv_run(rest, res, cwd, read_file, raw)
        return
    if prog == "uvx":
        _parse_uvx(args, res, raw)
        return
    if prog == "pipx":
        idx = _subcommand(args, {"install", "run", "inject", "install-all", "runpip",
                                 "upgrade", "reinstall"})
        if idx is None:
            return
        rest = args[idx + 1:]
        if args[idx] == "inject":
            names = [a for a in rest if not a.startswith("-")]
            rest = names[1:]
        if args[idx] == "run":
            _parse_uvx(rest, res, raw)
        elif args[idx] == "runpip":
            # `pipx runpip <app> install x`: pip, run inside that app's environment
            app = next((k for k, a in enumerate(rest) if not a.startswith("-")), None)
            if app is not None:
                _dispatch_program("pip", rest[app + 1:], res, cwd, read_file, exists, raw)
        elif args[idx] in ("upgrade", "reinstall"):
            _parse_pip_args(rest, res, cwd, read_file, raw, uv=True)
        else:
            _parse_pip_args(rest, res, cwd, read_file, raw, uv=True)
        return
    if prog in ("poetry", "pdm"):
        idx = _subcommand(args, {"add", "install", "sync", "update", "self", "plugin"})
        if idx is None:
            return
        sub, rest = args[idx], args[idx + 1:]
        if sub in ("self", "plugin"):
            # `poetry self add x`, `pdm self add x`, `pdm plugin add x`: x is
            # installed into the tool's own environment
            j = _subcommand(rest, {"add"})
            if j is not None:
                _parse_pip_args(rest[j + 1:], res, cwd, read_file, raw, poetry=True)
        elif sub == "add":
            _parse_pip_args(rest, res, cwd, read_file, raw, poetry=True)
        elif sub == "update":
            seen = res.touched
            _parse_pip_args(rest, res, cwd, read_file, raw, poetry=True)
            if res.touched == seen:         # no package named: everything in the lockfile
                res.note("installs everything in the lockfile — those packages were not looked up")
        else:
            res.note("installs everything in the lockfile — those packages were not looked up")
        return
    if prog in ("npx", "bunx", "pnpx"):
        _parse_exec(args, res, cwd, raw, exists, prog)
        return
    if prog in ("npm", "pnpm", "yarn", "bun"):
        if prog == "bun" and args[:1] == ["a"]:
            args = ["add"] + list(args[1:])
        if prog == "yarn" and args[:1] == ["global"]:
            args = args[1:]
        if prog == "yarn" and args[:1] == ["workspace"] and len(args) > 2:
            args = args[2:]
        words = _NPM_INSTALL | _NPM_MANIFEST | {"exec", "x", "dlx", "create", "init"}
        if prog == "npm":
            words = words | {"pack", "cache"}
        idx = _subcommand(args, words)
        if idx is None:
            if prog == "yarn" and not [a for a in args if not a.startswith("-")]:
                res.note("installs everything in package.json — those packages were not looked up")
            return
        sub, rest = args[idx], args[idx + 1:]
        if any(a.split("=", 1)[0] in _NPM_INDEX_FLAGS for a in args[:idx]):
            res.ask("custom_index", raw)
        if sub in ("pack", "cache"):
            # `npm pack x`, `npm cache add x`: x is downloaded by name
            names = _npm_positionals(rest, res, raw, prog)
            if sub == "cache":
                names = names[1:] if names[:1] == ["add"] else []
            for spec in names:
                _parse_npm_spec(spec, res, raw)
        elif sub in ("exec", "x", "dlx"):
            # `pnpm --package=x dlx cmd`: the package is named before the subcommand
            named = []
            for at, arg in enumerate(args[:idx]):
                flag, eq, inline = arg.partition("=")
                if flag in ("-p", "--package"):
                    value = inline if eq else (args[at + 1] if at + 1 < idx else "")
                    if value:
                        named.append(value)
            _parse_exec(rest, res, cwd, raw, exists, prog, named)
        elif sub in ("create", "init"):
            names = _npm_positionals(rest, res, raw, prog)
            if names:
                _parse_npm_spec(_create_package(names[0]), res, raw)
        elif sub in _NPM_MANIFEST:
            res.note("installs everything in the lockfile — those packages were not looked up")
        else:
            names = _npm_positionals(rest, res, raw, prog)
            if not names and sub not in _NPM_LINK:
                res.note("installs everything in package.json — those packages were not looked up")
            for spec in names:
                _parse_npm_spec(spec, res, raw)


def _parse_uv_run(args, res, cwd, read_file, raw):
    """`uv run [--with pkg | -w pkg | --with-requirements file] command …`:
    the packages it adds for the run. The command itself is parsed separately."""
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if not arg.startswith("-"):
            return                      # the command to run starts here
        flag, _, inline = arg.partition("=")
        if len(arg) > 2 and arg.startswith("-w") and not arg.startswith("--"):
            flag, inline = "-w", arg[2:]
        if flag in ("--with", "-w", "--from", "--with-requirements", "--with-editable"):
            value = inline or (args[i] if i < len(args) else "")
            i += 0 if inline else 1
            if not value:
                res.ask("unparsed", raw)
            elif flag == "--with-requirements":
                _read_requirements(value, cwd, res, 0, read_file, raw)
            elif flag == "--with-editable":
                res.note("local project install — not looked up")
            else:
                for one in value.split(","):
                    if _is_url(one):
                        res.ask("remote_url", raw)
                    elif one.strip():
                        _parse_pip_requirement(one, res, raw)
        elif flag in _PIP_INDEX_FLAGS:
            _ask_index(inline or (args[i] if i < len(args) else ""), res, raw)
            i += 0 if inline else 1
        elif flag in _PIPLIKE_VALUE_FLAGS and not inline:
            i += 1


def _parse_uvx(args, res, raw, run=True, cwd=None, read_file=None):
    """`uvx tool …`, `uv tool run tool …` (run=True: the words after the tool
    are the tool's own) and `uv tool install tool --with extra` (run=False:
    every later `--with` is installed too)."""
    first, i = None, 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg.startswith("-"):
            flag, _, inline = arg.partition("=")
            if len(arg) > 2 and arg.startswith("-w") and not arg.startswith("--"):
                flag, inline = "-w", arg[2:]
            if flag in ("--with", "--from", "--spec", "-w"):
                value = inline or (args[i] if i < len(args) else "")
                i += 0 if inline else 1
                for one in value.split(","):
                    if _is_url(one):
                        res.ask("remote_url", raw)
                    elif one.strip():
                        _parse_pip_requirement(one, res, raw)
                if flag in ("--from", "--spec"):
                    first = first or "-"        # the package is named; the next word is its command
            elif flag == "--with-requirements":
                value = inline or (args[i] if i < len(args) else "")
                i += 0 if inline else 1
                if value and read_file is not None:
                    _read_requirements(value, cwd, res, 0, read_file, raw)
                else:
                    res.ask("requirements_unread", raw)
            elif flag == "--with-editable":
                i += 0 if inline else 1
                res.note("local project install — not looked up")
            elif flag in _UV_PACKAGE_FLAGS:
                # `--upgrade-package x`, `--reinstall-package x`: x is fetched by name
                value = inline or (args[i] if i < len(args) else "")
                i += 0 if inline else 1
                if value and not _is_url(value):
                    _parse_pip_requirement(value, res, raw)
            elif flag in _PIP_INDEX_FLAGS:
                _ask_index(inline or (args[i] if i < len(args) else ""), res, raw)
                i += 0 if inline else 1
            elif flag in _PIPLIKE_VALUE_FLAGS and not inline:
                i += 1
            continue
        if first is None or (not run and first != "-"):
            if _is_url(arg):
                res.ask("remote_url", raw)
            elif _is_local_path(arg):
                res.note("local path run — not looked up")
            else:
                _parse_pip_requirement(arg, res, raw)
        if run:
            break
        first = first or arg


# Commands whose arguments are text or other ecosystems' packages: an
# installer's name among them is not an install (`grep pip install README`,
# `apt install npm`, `git commit -m …`).
_DATA_COMMANDS = {
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "cat", "bat", "less", "more",
    "head", "tail", "man", "info", "which", "whereis", "whatis", "type", "hash", "alias", "git",
    "gh", "hub", "glab", "sed", "awk", "gawk", "cut", "tr", "sort", "uniq", "wc", "ls", "ll",
    "cd", "pushd", "popd", "mkdir", "touch", "rm", "rmdir", "cp", "mv", "ln", "diff", "cmp",
    "tee", "curl", "wget", "jq", "yq", "test", "[", "[[", "read", "basename", "dirname",
    "realpath", "readlink", "stat", "file", "du", "df", "chmod", "chown", "tar", "zip", "unzip",
    "gzip", "gunzip", "apt", "apt-get", "aptitude", "apt-cache", "dpkg", "brew", "dnf", "yum",
    "zypper", "pacman", "apk", "snap", "flatpak", "port", "nix", "nix-env",
    "bundle", "composer", "dotnet", "mvn", "gradle", "make", "gmake", "cmake", "ninja", "bazel",
    "code", "vim", "vi", "nvim", "nano", "emacs", "open", "xdg-open", "history", "unset", "true",
    "false", ":", "sleep", "date", "kill", "pkill", "ps", "pgrep", "tree", "fd", "wait", "exit",
    "return", "pytest", "tox", "ruff", "black", "mypy", "flake8", "pylint", "eslint", "tsc",
    "rustc", "gcc", "clang", "java", "javac", "claude", "systemctl", "journalctl", "service",
    "crontab", "ssh-keygen", "openssl", "md5sum", "sha256sum", "xxd", "column", "paste", "comm",
    "rev", "tac", "nl", "fold", "fmt", "pr", "seq", "yes", "printenv", "locate", "updatedb",
}
# Programs that run their command somewhere else (a container, another host):
# only quoted shell text handed to them is parsed, as before.
_REMOTE_RUNNERS = {"docker", "podman", "nerdctl", "kubectl", "ssh", "wsl", "lxc", "vagrant",
                   "docker-compose"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"}
# Programs that take a command as ONE quoted string and run it.
_STRING_RUNNERS = _SHELLS | {"eval", "su", "ssh", "watch", "parallel", "script", "flock", "tmux",
                             "runuser", "busybox", "trap", "nix-shell", "sg", "pkexec",
                             "screen", "nsenter", "unshare", "chroot", "setsid", "systemd-run"}
_EXPORTERS = {"export", "declare", "typeset", "readonly", "local", "setenv"}


def _is_shell_text(tokens):
    """Does this command hand a quoted string to something that runs it
    (`bash -c '…'`, `su -c '…'`, `ssh host '…'`, `eval '…'`)? Quoted text given
    to anything else is data: a commit message, a search pattern, a file's
    contents."""
    names = [_prog_name(t) for t in tokens if " " not in t and "\n" not in t]
    if any(name in _STRING_RUNNERS for name in names):
        return True
    # `env -S 'cmd args'` splits the string and runs it
    return "env" in names and any(t == "--split-string" or t.startswith("--split-string=")
                                  or re.match(r"^-[A-Za-z]*S", t) for t in tokens)


def _shell_operands(after):
    """A shell's own operands (the script file and its arguments), past its
    options. `-o NAME`, `+o NAME`, `-O NAME`, `--rcfile F`, `--init-file F` and
    clusters ending in `o` (`-euxo pipefail`) take the next word: counting
    that word as a script file hid `bash -euo pipefail <<EOF …`."""
    out, i = [], 0
    while i < len(after):
        arg = after[i]
        i += 1
        if arg == "--":
            out.extend(after[i:])
            break
        if arg in ("--rcfile", "--init-file"):
            i += 1
        elif arg.startswith("--"):
            continue
        elif arg[:1] in "-+" and len(arg) > 1:
            if arg[-1] in "oO":
                i += 1
        else:
            out.append(arg)
    return out


def _shell_arguments(tokens):
    """`bash -c 'script' A B` → [A, B]: $0, $1, … of the script. [] for anything else."""
    i = _program_index(tokens)
    if i >= len(tokens) or _prog_name(tokens[i]) not in _SHELLS:
        return []
    after = list(tokens[i + 1:])
    if not any(re.match(r"^-[A-Za-z]*c[A-Za-z]*$", word) for word in after):
        return []
    return _shell_operands(after)[1:]


def _reads_stdin_as_shell(tokens, there=None):
    """`… | sh`, `… | sudo bash -s`, `bash -euo pipefail <<EOF`: a shell with
    no script file runs its input. A named script that is not there (seen
    through `there`) does not count as one: the input is parsed anyway."""
    i = _program_index(tokens)
    if i >= len(tokens):
        return False
    name, after = _prog_name(tokens[i]), list(tokens[i + 1:])
    if name in ("at", "batch"):
        return True                                   # `at now <<< 'pip install x'`
    if name in (".", "source"):
        return bool(after) and bool(_STDIN_PATH.match(after[0]))     # `. /dev/stdin <<EOF`
    if name not in _SHELLS:
        return False
    if any(re.match(r"^-[A-Za-z]*c$", a) for a in after):
        return False
    if any(re.match(r"^-[A-Za-z]*s[A-Za-z]*$", a) for a in after):
        return True                                   # `bash -s -- arg`: still reads its input
    rest = _shell_operands(after)
    if not rest or _STDIN_PATH.match(rest[0]):                      # `sh /dev/stdin`
        return True
    try:
        return not (there or os.path.exists)(os.path.expanduser(rest[0]))
    except (OSError, ValueError):
        return True


def _runs_stdin_as_code(tokens):
    """`… | python3`, `… | python -`, `… | perl`: an interpreter with no script runs its input."""
    i = _program_index(tokens)
    if i >= len(tokens) or not (_PYTHON.match(_prog_name(tokens[i]))
                                or _prog_name(tokens[i]) in ("perl", "ruby", "node")):
        return False
    return not [a for a in tokens[i + 1:] if not a.startswith("-")]


def _track_env(token, env, into):
    key, value = token.split("=", 1)
    if key in _HASH_OFF_ENV or key in _OTHER_LIST_ENV:
        into[key] = value
        return False
    if _is_index_env(key) or key in _VERSION_SHIFT_ENV:
        into[key] = value
        return _is_index_env(key) and value != env.get("STILLRUNNING_TRUSTED_INDEX", "") \
            and not is_default_index(value)
    return False


_FOLDER_FLAGS = {"npm": {"--prefix", "-C", "--dir", "--cwd"},
                 "uv": {"--directory", "--project"},
                 "poetry": {"-C", "--directory", "-P", "--project"},
                 "pdm": {"-p", "--project"}}
_CODE_FLAGS = {"node": ("-e", "--eval", "-p", "--print", "-pe"), "nodejs": ("-e", "--eval", "-p", "--print"),
               "deno": ("eval",), "perl": ("-e", "-E"), "ruby": ("-e",), "php": ("-r",),
               "lua": ("-e",)}


def _installer_folder(prog, args, cwd):
    """The folder an installer is told to work in (`npm --prefix app`,
    `uv --directory app`), else the current one. → (folder, cannot_tell)."""
    family = "npm" if prog in ("npm", "pnpm", "yarn", "bun") else prog
    flags = _FOLDER_FLAGS.get(family)
    if not flags:
        return cwd, False
    for i, arg in enumerate(args):
        if arg == "--":
            break
        flag, eq, inline = arg.partition("=")
        if flag in flags:
            value = inline if eq else (args[i + 1] if i + 1 < len(args) else "")
            if not value or "$" in value or "`" in value:
                return cwd, True
            value = os.path.expanduser(value)
            return (value if os.path.isabs(value) else os.path.normpath(os.path.join(cwd or ".", value))), False
    return cwd, False


def _inline_code_installs(program, args, res, cwd, env, read_file, exists, depth, raw):
    """Code or commands handed to a program that is not a shell: `node -e`,
    `perl -e`, `awk 'system(…)'`, `vim -c '!…'`, `git -c alias.x='!…'`.
    → True when the command was dealt with here."""
    if program in _CODE_FLAGS:
        flags = _CODE_FLAGS[program]
        for i, arg in enumerate(args):
            if arg in flags and i + 1 < len(args):
                code = args[i + 1]
                if _CODE_EXECS.search(code) and _INSTALLER_HINT.search(code):
                    res.ask("unparsed", raw)        # inline code that starts an installer
                return program != "bun"
        return False
    if program in ("awk", "gawk", "mawk"):
        if any(("system(" in a or "| \"sh" in a or "|\"sh" in a or "getline" in a)
               and _INSTALLER_HINT.search(a) for a in args):
            res.ask("unparsed", raw)
        return False
    if program in ("vim", "vi", "nvim", "ex", "view", "gvim"):
        for i, arg in enumerate(args):
            text = None
            if arg in ("-c", "--cmd") and i + 1 < len(args):
                text = args[i + 1]
            elif arg.startswith("+"):
                text = arg[1:]
            if text and text.lstrip(": ").startswith("!") and depth < 3:
                _parse_into(text.lstrip(": ")[1:], res, cwd, env, read_file, exists, depth + 1)
        return False
    if program == "git":
        for arg in args:
            match = re.match(r"^alias\.[\w.-]+=!(.+)$", arg, re.S)
            if match and depth < 3:                 # `git -c alias.x='!cmd' x` runs cmd in a shell
                _parse_into(match.group(1), res, cwd, env, read_file, exists, depth + 1)
        return False
    return False


def _parse_simple(tokens, res, cwd, env, read_file, exists, depth, feeds_shell=False,
                  heredoc=None):
    raw = " ".join(tokens)[:200]
    if not tokens:
        return
    res.here, res.stdin_file = getattr(tokens, "here", None), getattr(tokens, "stdin_file", None)
    res.heredoc = heredoc
    res.piped = "|" in getattr(tokens, "op", "") and "||" not in getattr(tokens, "op", "")
    lead = 0
    while lead < len(tokens) and _ASSIGN.match(tokens[lead]):
        lead += 1
    if lead == len(tokens):
        # `PIP_INDEX_URL=… ; pip install x`: stays in force for the commands after it
        for token in tokens:
            _track_env(token, env, env)
        return
    if _prog_name(tokens[lead]) in _EXPORTERS:
        for token in tokens[lead + 1:]:
            if _ASSIGN.match(token) and _track_env(token, env, env):
                res.ask("custom_index", raw)
        return
    start = _program_index(tokens)
    program = _prog_name(tokens[start]) if start < len(tokens) else ""
    local_env = dict(env)
    via_stdin = any(_prog_name(t) in ("xargs", "parallel") for t in tokens[:6])

    if _inline_code_installs(program, list(tokens[start + 1:]), res, cwd, env, read_file, exists,
                             depth, raw):
        return
    if program in _DATA_COMMANDS:
        if feeds_shell and program in ("echo", "printf", "cat") and depth < 3:
            text = " ".join(tokens[start + 1:]).replace("\\n", "\n").replace("\\t", " ")
            if looks_like_install(text):
                _parse_into(text, res, cwd, env, read_file, exists, depth + 1)
        return

    if _reads_stdin_as_shell(tokens, lambda path: _there(res, path)) and res.here is not None \
            and depth < 3:
        if looks_like_install(res.here):                    # sh <<< 'pip install x'
            _parse_into(res.here, res, cwd, env, read_file, exists, depth + 1)
    if program in ("npx", "npm", "pnpm", "pnpx") and depth < 3:
        # `npx -c 'cmd …'`, `npm exec -c 'cmd …'`: the string is a command line
        words = list(tokens[start + 1:])
        for at, word in enumerate(words[:-1]):
            if word not in ("-c", "--call"):
                continue
            if looks_like_install(words[at + 1]):
                _parse_into(words[at + 1], res, cwd, env, read_file, exists, depth + 1)
            # the program that string runs may be a package's own command
            head = (words[at + 1].split() or [""])[0]
            match = _SHADOW_NPM.match(head)
            if match and len(head) > 1 and head.lower() not in _SHADOW_STOP | _SHADOW_WORDS:
                res.shadow.append({"eco": "npm", "name": match.group(1).lower(),
                                   "version": match.group(2), "raw": raw,
                                   "where": "the command given to `-c`"})
    python_like = bool(_PYTHON.match(program))
    if depth < 3 and not python_like and _is_shell_text(tokens[lead:]):
        for token in tokens[lead:]:
            if (" " in token or "\n" in token or "$(" in token) and looks_like_install(token):
                _parse_into(token.replace("$(", " ( "), res, cwd, local_env, read_file, exists,
                            depth + 1)
    if program in _REMOTE_RUNNERS:
        return

    # Every installer word in the command is tried, wherever it stands: after
    # `poetry run`, `uv run`, an unknown wrapper (`setsid`, `strace`, …), a
    # variable (`$SUDO pip …`), `find -exec`, or inside a function body.
    # The scan starts at the first word, not at the word the wrapper handling
    # settled on, so a wrapper flag read wrongly can never hide an installer.
    positions = []
    for index in range(lead, len(tokens)):
        token = tokens[index]
        if token.startswith("-") or " " in token or "\n" in token:
            continue
        name = _prog_name(token)
        if token.startswith("$") and not (_has_sep(token) and _is_installer(name)):
            if index == start:
                positions.append(index)
            continue
        if _is_installer(name) or name in _UNSUPPORTED:
            positions.append(index)
        if python_like and index > start:
            break       # `python script.py npm install`: words after a script are its own
    for index in positions:
        for token in tokens[:index]:
            if _ASSIGN.match(token):
                _track_env(token, env, local_env)
        token, rest = tokens[index], tokens[index + 1:]
        before = res.touched
        res.new_command()
        res.uncertain = bool(any(local_env.get(k) for k in _VERSION_SHIFT_ENV))
        # any value counts: a set-but-"false" switch is not worth the risk
        res.hash_off_env = any(k in local_env for k in _HASH_OFF_ENV)
        was_cwd, was_unknown = res.cwd, res.cwd_unknown
        cwd_here, unknown_here = _installer_folder(_prog_name(token), rest, cwd)
        if unknown_here:
            res.cwd_unknown = True
        res.cwd = cwd_here
        if local_env.get("PIP_REQUIREMENT") and (_PIP.match(_prog_name(token)) or "pip" in rest[:3]):
            res.ask("requirements_unread", raw)     # the list of packages is named by a variable
        if any(local_env.get(k) for k in _OTHER_LIST_ENV) and (_PIP.match(_prog_name(token)) or "pip" in rest[:3]):
            res.ask("list_unread", raw)
        try:
            if token.startswith("$") and not (_has_sep(token) and _is_installer(_prog_name(token))):
                # The program is only known at run time ($PIP, $(which pip), `…`).
                if any(re.match(r"^-[A-Za-z]*m$", a) for a in rest[:4]) and \
                        _INSTALLER_HINT.search(" ".join(rest[:6])):
                    _dispatch("python", rest, res, cwd, read_file, exists, raw)   # "$PYTHON" -m pip …
                else:
                    verb = next((a for a in rest if not a.startswith("-")), "")
                    if verb in _INSTALL_VERBS:
                        res.ask("dynamic_command", raw)
            else:
                _dispatch(_prog_name(token), rest, res, cwd_here, read_file, exists, raw)
            if res.touched > before and _prog_name(token) not in _NOT_PIP \
                    and _prog_name(token) not in _UNSUPPORTED:
                # `-c` by another door: pip reads these files too (BUG-121)
                for path in (local_env.get("PIP_CONSTRAINT") or "").split():
                    res.shifted = True
                    _read_requirements(path, cwd_here, res, 0, read_file, raw, constraint=True)
            res.apply_constraints(raw)
        finally:
            res.uncertain = False
            res.hash_off_env = False
            res.cwd, res.cwd_unknown = was_cwd, was_unknown
        name = _prog_name(token)
        if via_stdin and (_PIP.match(name) or name in _KNOWN_PROGRAMS):
            res.ask("unparsed", raw)        # the package names arrive on standard input
        if res.touched > before:
            trusted = local_env.get("STILLRUNNING_TRUSTED_INDEX", "")
            for key in list(local_env):
                if _is_index_env(key) and local_env.get(key) and local_env.get(key) != trusted \
                        and not is_default_index(local_env[key]):
                    res.ask("custom_index", raw)
                    break


_SUBSTITUTION = re.compile(r"\$\(([^()`]*)\)|`([^`]*)`")
_SUBST_MARK = "$__SUBST__"
_NEW_FOLDER = re.compile(r"\$\(\s*mktemp\b[^()`;|&<>\n]*\)|`\s*mktemp\b[^()`;|&<>\n]*`")      # never one of ours
_HEREDOC = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_]\w*)\1([^\n]*)\n(.*?)\n[ \t]*\2[ \t]*(?=\n|$)",
                      re.S)


_HEREDOC_WORD = re.compile(r"<<(-?)[ \t]*((?:\\.|'[^']*'|\"[^\"]*\"|[^\s;|&()<>'\"\\])+)")


def _drop_comments(text):
    """`text` without the comments bash skips (BUG-157): `#` at the start of a word, up
    to the end of the line, also when that line ends in a backslash. Not inside quotes,
    `${…}`, `((…))` or a here-document. Text that can't be followed to its end comes
    back as it was: nothing that may run is ever dropped."""
    if "#" not in text:
        return text
    out, i, end = [], 0, len(text)
    inside = []         # the open brackets and quotes: " ( $( ` ${ (( and case
    in_word, heredocs = False, []
    while i < end:
        ch = text[i]
        top = inside[-1] if inside else ""
        step = 1
        if ch == "\\":
            step = 2
            in_word = in_word if text[i + 1:i + 2] == "\n" else True
        elif top == '"' or top == "${":
            if ch == '"':
                if top == '"':
                    inside.pop()
                    in_word = True
                else:
                    inside.append('"')
            elif ch == "'" and top == "${":
                if '"' in inside:
                    return text                 # a quote there or a plain character: depends on the operator
                step = text.find("'", i + 1) + 1 - i
            elif ch == "}" and top == "${":
                inside.pop()
                in_word = True
            elif ch == "`":
                if "`" in inside:
                    return text
                inside.append("`")
                in_word = False
            elif text.startswith("${", i):
                inside.append("${")
                step = 2
            elif text.startswith("$((", i):
                inside += ["((", "(("]
                step = 3
            elif text.startswith("$(", i):
                inside.append("$(")
                in_word, step = False, 2
        elif ch == "'":
            if text[i - 1:i] == "$" and in_word:            # $'…' knows \'
                close = re.compile(r"'(?:[^'\\]|\\.)*'", re.S).match(text, i)
                step = close.end() - i if close else 0
            else:
                step = text.find("'", i + 1) + 1 - i
            in_word = True
        elif ch == '"':
            inside.append('"')
        elif top == "((":
            if ch == "(":
                inside.append("((")
            elif ch == ")":
                inside.pop()
                in_word = True
        elif ch == "#" and not in_word:
            stop = re.compile(r"[\n`]" if "`" in inside else r"\n").search(text, i)
            i = stop.start() if stop else end
            continue
        elif ch == "`":
            if "`" in inside:
                if top != "`":
                    return text
                inside.pop()
                in_word = True
            else:
                inside.append("`")
                in_word = False
        elif text.startswith("$((", i):
            inside += ["((", "(("]
            step = 3
        elif text.startswith("${", i):
            inside.append("${")
            step = 2
        elif text.startswith("$(", i) or (ch in "<>" and text[i + 1:i + 2] == "("):
            inside.append("$(")
            in_word, step = False, 2
        elif ch == "$":
            in_word = True
            step = 2 if text[i + 1:i + 2] in ("#", "$", "?", "!", "-", "@", "*") else 1
        elif ch == "(":
            if text.startswith("((", i) or (in_word and text[i - 1:i] in ("?", "*", "+", "@", "!")):
                inside.append("((")             # arithmetic, or a pattern such as @(a|b)
            else:
                inside.append("(")
            in_word = False
        elif ch == ")":
            if top in ("(", "$("):
                in_word = inside.pop() == "$("
            elif top == "case":
                in_word = False                 # behind a pattern
            else:
                return text
        elif ch == "<" and text.startswith("<<", i) and not text.startswith("<<<", i):
            named = _HEREDOC_WORD.match(text, i)
            if not named:
                return text
            heredocs.append((named.group(1), re.sub(r"\\(.)|['\"]", r"\1", named.group(2))))
            step = named.end() - i
            in_word = True
        elif ch == "<" and text.startswith("<<<", i):
            in_word, step = False, 3
        elif ch == "\n":
            in_word = False
            for tabs, word in heredocs:         # the lines of each here-document, as they are
                while True:
                    stop = text.find("\n", i + step)
                    line = text[i + step:stop if stop >= 0 else end]
                    if (line.lstrip("\t") if tabs else line) == word:
                        step += len(line)
                        break
                    if stop < 0:
                        return text
                    step += len(line) + 1
            heredocs = []
        elif ch in " \t;|&<>":
            in_word = False
        else:
            word = None if in_word else re.compile(r"(case|esac)(?=[\s;|&()]|$)").match(text, i)
            if word and word.group() == "esac" and top == "case":
                inside.pop()
            elif word and word.group() == "case" and re.search(
                    r"(?:^|[;|&(`\n]|\b(?:then|do|else|in)|!|\{)\s*$", text[max(0, i - 40):i]):
                inside.append("case")
            step = len(word.group()) if word else 1
            in_word = True
        if step < 1:
            return text                         # a quote that is never closed
        out.append(text[i:i + step])
        i += step
    return text if inside or heredocs else "".join(out)


def _as_bash_reads(command):
    """Comments gone, lines that end in a backslash joined, `$'…'` decoded. In that
    order: a comment ends with its line, whatever stands at the end of it."""
    return _decode_ansi_c(re.sub(r"\\\r?\n", "", _drop_comments(command)))


def _strip_heredocs(command):
    """The command with here-document bodies taken out, and the bodies in
    order. A body is what a program reads on its input — a script for
    `python3 -`, the contents for `cat > file` — so it is data. Only a shell
    that reads one (`bash <<EOF`, `cat <<EOF | sh`) runs it as commands."""
    bodies = []

    def cut(match):
        bodies.append(match.group(4))
        return "<<" + match.group(2) + match.group(3)

    return _HEREDOC.sub(cut, command), bodies


def _lift_substitutions(command):
    """`$(…)` and backtick spans → a placeholder that reads as "decided at run
    time", plus the commands found inside them (parsed on their own)."""
    inner = []

    def lift(match):
        inner.append(match.group(1) if match.group(1) is not None else match.group(2))
        return _SUBST_MARK

    for _ in range(4):                              # nested: innermost first
        command, count = _SUBSTITUTION.subn(lift, command)
        if not count:
            break
    return command, inner


_ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)
_ANSI_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "a": "\a",
                 "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v", "?": "?"}


def _decode_ansi_c(command):
    """`$'pip\x20install'` → `'pip install'`: bash decodes the escapes before
    it runs the string, so the text is read the way the shell will read it."""
    if "$'" not in (command or ""):
        return command

    def decode(match):
        body = match.group(1)

        def one(m):
            text = m.group(1)
            try:
                if text[0] in "xuU":
                    return chr(int(text[1:], 16))
                if text[0] in "01234567":
                    return chr(int(text, 8) & 0xFF)
            except (ValueError, OverflowError):
                return m.group(0)
            return _ANSI_ESCAPES.get(text, "\\" + text)

        body = re.sub(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|.)",
                      one, body, flags=re.S)
        return "'" + body.replace("'", "'\\''") + "'"

    return _ANSI_C.sub(decode, command)


def _is_pipe(op):
    return "|" in op and "||" not in op


def _stdin_consumer(commands, j, there=None, memo=None):
    """What the pipeline that starts by piping into command j ends up feeding:
    "shell" (the text is run as commands), "code" (an interpreter runs it) or
    None. Programs in between (`tee`, `cat`, `sed`) pass the text along.

    `memo` (a dict, one per pipeline list and folder state) remembers the
    answer for every command the walk passed: asking again for each command
    of an n-command pipeline was O(n^2) (2,000 pipes took 187 s, past the
    hook's 30 s timeout — fuzz finding R2). The answers are the same."""
    k, walked, result = j, [], None
    while k < len(commands):
        if memo is not None and k in memo:
            result = memo[k]
            break
        walked.append(k)
        if _reads_stdin_as_shell(commands[k], there):
            result = "shell"
            break
        if _runs_stdin_as_code(commands[k]):
            result = "code"
            break
        k += 1
        if k >= len(commands) or not _is_pipe(commands[k].op) or ")" in commands[k].op:
            break
    if memo is not None:
        for step in walked:
            memo[step] = result
    return result


def _shell_fed(commands, there=None):
    """For each simple command: is what it prints run by a shell? True for
    `cat <<EOF | tee x | sh`, `{ …; } | bash`, `( … ) | sh`, `bash <(…)`,
    `source <(…)`, `bash < <(…)`."""
    count = len(commands)
    fed = [False] * count
    stack = []
    memo = {}
    for i, cmd in enumerate(commands):
        op = cmd.op
        for pos, ch in enumerate(op):
            if ch == ")" and stack:
                kind, begin = stack.pop()
                piped_on = _is_pipe(op[pos + 1:])
                if kind == "psub" or (piped_on and _stdin_consumer(commands, i, there, memo) == "shell"):
                    for k in range(begin, i):
                        fed[k] = True
            elif ch == "(":
                reader = commands[i - 1] if i else None
                is_psub = pos > 0 and op[pos - 1] == "<"
                runs = False
                if is_psub and reader is not None:
                    at = _program_index(reader)
                    runs = at < len(reader) and (_prog_name(reader[at]) in _SHELLS
                                                 or _prog_name(reader[at]) in (".", "source"))
                stack.append(("psub" if runs else "sub", i))
        if cmd and cmd[0] == "{":
            stack.append(("brace", i))
        if cmd and cmd[0] == "}" and stack and stack[-1][0] == "brace":
            _, begin = stack.pop()
            if i + 1 < count and _is_pipe(commands[i + 1].op) and \
                    _stdin_consumer(commands, i + 1, there, memo) == "shell":
                for k in range(begin, i + 1):
                    fed[k] = True
        if i + 1 < count and _is_pipe(commands[i + 1].op) and ")" not in commands[i + 1].op \
                and _stdin_consumer(commands, i + 1, there, memo) == "shell":
            fed[i] = True
    for kind, begin in stack:                   # `bash <(echo …` with the bracket left open
        if kind == "psub":
            for k in range(begin, count):
                fed[k] = True
    return fed


def _is_decoder(program, args):
    if program not in _DECODERS:
        return False
    if program in ("base64", "base32"):
        return any(a in ("-d", "-D", "--decode") or re.match(r"^-[A-Za-z]*[dD]", a) for a in args)
    if program == "xxd":
        return any(re.match(r"^-[A-Za-z]*r", a) for a in args)
    if program == "openssl":
        return "-d" in args or "-D" in args
    return True                                 # zcat, gunzip, uudecode, rev: always transform


_VAR_WORD = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$")
_UNKNOWN_FOLDER = object()


def _cd_target(args, here, home):
    """Where `cd <args>` leaves the shell, or _UNKNOWN_FOLDER."""
    plain = [a for a in args if not a.startswith("-") or a == "-"]
    target = plain[0] if plain else home
    if target == "-" or "`" in target:
        return _UNKNOWN_FOLDER
    target = re.sub(r"^\$\{?HOME\}?(?=/|$)", lambda m: home, target)
    target = _win_spelling(target) or target        # Windows: cd /c/…, cd //localhost/c$/…
    if "$" in target:
        return _UNKNOWN_FOLDER
    target = os.path.expanduser(target)
    if os.path.isabs(target):
        return os.path.normpath(target)
    if here is _UNKNOWN_FOLDER:
        return _UNKNOWN_FOLDER
    return os.path.normpath(os.path.join(here or ".", target))


# `!pip install x`, `%pip install x`: how a notebook cell spells a shell command
_NOTEBOOK_PREFIX = re.compile(r"(?m)^([ \t]*)[!%]{1,2}[ \t]*(?=(?:pip|python|py|uv|uvx|npm|npx|pnpm|yarn|bun"
                              r"|conda|mamba|poetry|pdm|pipx|pipenv)[\d.]*(?:\s|$))")


def _parse_into(command, res, cwd, env, read_file, exists, depth, output_runs=False):
    command = _NOTEBOOK_PREFIX.sub(r"\1", _as_bash_reads(command))
    command, bodies = _strip_heredocs(command)
    command, inner = _lift_substitutions(command)
    try:
        commands = _simple_commands(_tokenize(command))
    except ValueError:
        commands = None
    # `bash -c "$(echo pip install x)"`, `eval $(printf …)`: the text a
    # substitution prints is run, so what it echoes is parsed as a command.
    runs_output = bool(commands) and any(
        any(_SUBST_MARK in t for t in cmd) and (_is_shell_text(cmd) or cmd[0].startswith(_SUBST_MARK))
        for cmd in commands if cmd)
    if depth < 3:
        for piece in inner:
            if runs_output and "<<" in piece.replace("<<<", "") and bodies:
                body = bodies.pop(0)                # bash -c "$(cat <<EOF … EOF)"
                if looks_like_install(body):
                    _parse_into(body, res, cwd, env, read_file, exists, depth + 1)
            if looks_like_install(piece) or (runs_output and re.match(r"\s*(curl|wget)\b", piece)):
                _parse_into(piece, res, cwd, env, read_file, exists, depth + 1, runs_output)
            if runs_output:
                words = piece.split()
                if words and _is_decoder(_prog_name(words[0]), words[1:]):
                    res.ask("hidden_script", piece.strip()[:200])
    if commands is None:
        if looks_like_install(command):
            res.ask("unparsed", command.strip()[:200])
        return
    there = lambda path: _there(res, path)      # noqa: E731 — seen from the tracked folder
    fed = _shell_fed(commands, there)
    home = os.path.realpath(_home())
    here = _UNKNOWN_FOLDER if res.cwd_unknown else cwd
    outer_cwd, outer_unknown = res.cwd, res.cwd_unknown
    scopes, pushed, variables = [], [], {}
    consumer_memo = {}      # per folder state: what `there` sees depends on it
    try:
        for index, simple in enumerate(commands):
            for ch in simple.op:                    # a subshell keeps its `cd` to itself
                if ch == "(":
                    scopes.append(here)
                elif ch == ")" and scopes:
                    here = scopes.pop()
            res.cwd_unknown = here is _UNKNOWN_FOLDER
            now = cwd if here is _UNKNOWN_FOLDER else here
            res.cwd = now
            feeds = output_runs or fed[index]
            body = bodies.pop(0) if simple.has_heredoc and bodies else None
            start = _program_index(simple)
            program = _prog_name(simple[start]) if start < len(simple) else ""
            args = list(simple[start + 1:])
            raw = " ".join(simple)[:200]
            lead = 0
            while lead < len(simple) and _ASSIGN.match(simple[lead]):
                lead += 1
            if simple and lead == len(simple):
                for token in simple:                # X='pip install evil'; $X
                    key, value = token.split("=", 1)
                    if "$" not in value and "`" not in value:
                        variables[key] = value
                    else:
                        variables.pop(key, None)
            if program in ("cd", "pushd"):
                res.cd_seen = True
                if program == "pushd":
                    pushed.append(here)
                here = _cd_target(args, here, home)
            elif program == "popd":
                here = pushed.pop() if pushed else _UNKNOWN_FOLDER
            consumer = None
            if index + 1 < len(commands) and _is_pipe(commands[index + 1].op):
                consumer = _stdin_consumer(commands, index + 1, there,
                                           consumer_memo.setdefault((res.cwd, res.cwd_unknown), {}))
            if program in ("curl", "wget") and (feeds or consumer in ("shell", "code")):
                res.ask("remote_script", raw)                       # curl … | sh
            if _is_decoder(program, args) and (feeds or consumer in ("shell", "code")):
                res.ask("hidden_script", raw)                       # … | base64 -d | sh
            if depth < 3 and variables:
                for at in range(lead, len(simple)):
                    match = _VAR_WORD.match(simple[at])
                    if not match or match.group(1) not in variables:
                        continue
                    value = variables[match.group(1)]
                    if at == start:                 # the variable IS the command
                        import shlex
                        tail = " ".join(shlex.quote(t) for t in simple[at + 1:])
                        _parse_into(value + " " + tail, res, now, env, read_file, exists, depth + 1)
                    elif _is_shell_text(simple[lead:]) and looks_like_install(value):
                        _parse_into(value, res, now, env, read_file, exists, depth + 1)
            if depth < 3:
                ran = None                          # a script this same command wrote, then runs
                if program in _SHELLS or program in (".", "source"):
                    if not any(re.match(r"^-[A-Za-z]*c$", a) for a in args):
                        ran = next((a for a in args if not a.startswith("-")), None)
                elif os.name == "nt" and program in _WIN_SHELLS:
                    # cmd //c x.bat, powershell -File x.ps1, pwsh ./x.ps1: a script this command wrote
                    pieces = [p for a in args for p in re.findall(r"[^\s'\"]+", a)]
                    ran = next((p for p in pieces if res.full(p) in res.written or (
                        res.cd_seen and os.path.basename(res.full(p)) in {os.path.basename(w) for w in res.written})),
                        None)
                elif start < len(simple) and _has_sep(simple[start]) and not simple[start].startswith("$"):
                    ran = simple[start]
                if ran and not _STDIN_PATH.match(ran):
                    full = res.full(ran)
                    known = full in res.written or (
                        res.cd_seen and os.path.basename(full) in {os.path.basename(w) for w in res.written})
                    if known:
                        text = res.script_text.get(full)
                        if text is None and res.cd_seen:
                            text = next((t for f, t in res.script_text.items()
                                         if os.path.basename(f) == os.path.basename(full)), None)
                        if text is not None:
                            if looks_like_install(text):
                                _parse_into(text, res, now, env, read_file, exists, depth + 1)
                        else:
                            res.ask("remote_script" if full in res.downloaded else "file_changed", raw)
            _parse_simple(simple, res, now, env, read_file, exists, depth, feeds, body)
            if body and depth < 3 and (feeds or _reads_stdin_as_shell(simple, there)) \
                    and looks_like_install(body):
                _parse_into(body, res, now, env, read_file, exists, depth + 1)
    finally:
        res.cwd, res.cwd_unknown = outer_cwd, outer_unknown


_GIT_REWRITES = {"pull", "checkout", "merge", "rebase", "reset", "stash", "restore", "clone",
                 "apply", "am", "cherry-pick", "revert", "switch", "submodule"}
INDEX_CONFIG_FILES = {".npmrc", "pip.conf", "pip.ini", ".pypirc", "uv.toml", ".yarnrc",
                      ".yarnrc.yml", "bunfig.toml", ".condarc", "poetry.toml", "pdm.toml"}


def _collect_writes(command, res, depth=0):
    """Which files does this command itself write (redirections, tee, curl -o,
    wget, cp, mv, sed -i, dd)? An install that reads one of them cannot be
    judged from what the file holds now."""
    command, _bodies = _strip_heredocs(_as_bash_reads(command))
    command, inner = _lift_substitutions(command)
    for piece in inner:
        if depth < 3:
            _collect_writes(piece, res, depth + 1)
    try:
        commands = _simple_commands(_tokenize(command))
    except ValueError:
        res.unknown_writes = True
        return
    for cmd in commands:
        targets = list(cmd.writes)
        start = _program_index(cmd)
        program = _prog_name(cmd[start]) if start < len(cmd) else ""
        args = cmd[start + 1:]
        plain = [a for a in args if not a.startswith("-")]
        body = _bodies.pop(0) if cmd.has_heredoc and _bodies else None
        literal = None                  # the exact text this command puts in its targets
        if program in ("echo", "printf") and cmd.writes:
            literal = " ".join(a for a in args if not (program == "echo" and re.match(r"^-[neE]+$", a)))
            literal = literal.replace("\\n", "\n").replace("\\t", "\t")
        elif program in ("cat", "tee") and body is not None:
            literal = body
        if literal is not None and ("$(" in literal or "`" in literal):
            literal = None
        if program in ("curl", "wget"):
            res.cd_seen = res.cd_seen                 # (downloads are recorded below)
        if program == "tee":
            targets += plain
        elif program == "curl":
            for i, arg in enumerate(args):
                if arg in ("--output", "--output-dir") or re.match(r"^-[A-Za-z]*o$", arg):
                    targets += args[i + 1:i + 2]
                elif arg.startswith("--output="):
                    targets.append(arg.split("=", 1)[1])
                elif arg == "--remote-name" or re.match(r"^-[A-Za-z]*O[A-Za-z]*$", arg):
                    targets += [a.rstrip("/").rsplit("/", 1)[-1].split("?", 1)[0]
                                for a in plain if "://" in a]
        elif program == "wget":
            named = False
            for i, arg in enumerate(args):
                if arg in ("-O", "--output-document") or re.match(r"^-[A-Za-z]*O$", arg):
                    targets += args[i + 1:i + 2]
                    named = True
                elif arg.startswith("--output-document="):
                    targets.append(arg.split("=", 1)[1])
                    named = True
            if not named:
                targets += [a.rstrip("/").rsplit("/", 1)[-1].split("?", 1)[0]
                            for a in plain if "://" in a]
        elif program in ("cp", "mv", "install", "rsync", "scp", "ln") and len(plain) >= 2:
            targets.append(plain[-1])
            targets += [os.path.join(plain[-1], os.path.basename(a.rstrip("/"))) for a in plain[:-1]]
        elif program in ("sed", "perl", "ruby") and any(
                re.match(r"^-[A-Za-z]*i|^--in-place", a) for a in args):
            targets += plain
        elif program == "dd":
            targets += [a[3:] for a in args if a.startswith("of=")]
        elif program in ("truncate", "touch", "patch"):
            targets += plain
        elif program == "git" and any(a in _GIT_REWRITES for a in plain[:2]):
            res.unknown_writes = True
        elif program in ("unzip", "gunzip", "7z", "bunzip2", "unxz") or (
                program == "tar" and any(re.fullmatch(r"-?[A-Za-z]*x[A-Za-z]*", a)
                                         or a in ("--extract", "--get") for a in args[:1])):
            res.unknown_writes = True
        for target in targets:
            if target and "\n" not in target:
                full = res.full(target)
                res.written.add(full)
                if literal is not None and full not in res.script_text:
                    res.script_text[full] = literal
                else:
                    res.script_text.pop(full, None) if literal is None else None
                if program in ("curl", "wget"):
                    res.downloaded.add(full)
        if depth < 3:
            for word in cmd:
                if " " in word or "\n" in word:
                    _collect_writes(word, res, depth + 1)


def _default_read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read(MAX_READ_CHARS)


# ─────────────────────── text that reaches a shell (BUG-166) ───────────────────────
# `… | sh`, `xargs sh -c`, `eval "$X"`, `bash <(…)`: what runs is text that another part of the
# command makes. _ShellReader reads the command the way bash does, _ShellText follows each text to
# the shell that runs it. What can be read is judged like a typed command; what can't, asks.
# This only adds to the other checks: nothing they find is taken back.

class _Unclear(Exception):
    """Not something bash would read, or nested too deeply to follow."""


class _Node:
    """kind: "list" (items: (node, separator before it)), "pipe" (items: nodes), "simple" (items: words),
    or a group: "(", "{", "if", "case", "for", "while", "function" (body: a list; items: words)."""

    def __init__(self, kind, items=None, body=None):
        self.kind, self.items, self.body = kind, [] if items is None else items, body
        self.name = ""          # the variable of a `for`
        self.redirs = []        # (operator, word)


_PLAIN_RUN = re.compile(r"[^\s;&|<>()\\'\"$`]+")
_QUOTED_RUN = re.compile(r"[^\\\"$`]+")
_BRACED_RUN = re.compile(r"[^\\'\"$`}]+")
_RESERVED = re.compile(r"(?:if|then|else|elif|fi|while|until|for|select|do|done|case|esac|function|time|coproc|[{}!]|\[\[)"
                       r"(?=[\s;&|<>()]|$)")
_REDIRECT = re.compile(r"(\d*|\{\w+\})(&>>|&>|<<<|<<-|<<|<>|<&|>&|>>|>\||<|>)")
_DEFINES = re.compile(r"[A-Za-z_]\w*(?:\[[^]\s]*\])?\+?=")
_PARAMETER = re.compile(r"(\w+|[@*#?$!-])(\[[@*]\])?")
_SEPARATORS = (";;&", ";;", ";&", "&&", "||", ";", "&", "\n")


class _ShellReader:
    """Commands, pipes, loops and words of a bash command. A word is a list of parts:
    ("lit", text, quoted), ("var", name, quoted, spelling, parts of a default or None),
    ("sub", node, quoted, spelling), ("in", node) and ("out", node) for `<(…)` and `>(…)`,
    ("odd", parts inside, quoted, spelling) for `${x/a/b}` and the like, ("scan", parts) for
    arithmetic, ("array", words)."""

    def __init__(self, text, depth=0):
        self.t, self.i, self.n, self.depth = text, 0, len(text), depth
        self.waiting = []           # here-documents whose text starts on the next line

    def parse(self):
        node = self.commands(())
        if self.i < self.n:
            raise _Unclear
        self.newline_bodies()
        return node

    def newline_bodies(self):
        """At the start of a line: the text of the here-documents opened on the line before."""
        waiting, self.waiting = self.waiting, []
        for entry, end, quoted, tabs in waiting:
            lines = []
            while self.i < self.n:
                stop = self.t.find("\n", self.i)
                stop = self.n if stop < 0 else stop
                line, self.i = self.t[self.i:stop], min(stop + 1, self.n)
                line = line.lstrip("\t") if tabs else line
                if line == end:
                    break
                lines.append(line + "\n")
            text = "".join(lines)
            entry[1] = [("lit", text, True)] if quoted else _ShellReader(text, self.depth + 1).quoted("")

    def blanks(self, lines=False):
        while self.i < self.n:
            ch = self.t[self.i]
            if ch in " \t\r":
                self.i += 1
            elif ch == "\\" and self.t[self.i + 1:self.i + 2] == "\n":
                self.i += 2
            elif ch == "#":
                stop = self.t.find("\n", self.i)
                self.i = self.n if stop < 0 else stop
            elif ch == "\n" and lines:
                self.i += 1
                self.newline_bodies()
            else:
                break

    def reserved(self):
        match = _RESERVED.match(self.t, self.i)
        return match.group() if match else None

    def expect(self, word):
        self.blanks(lines=True)
        if not self.t.startswith(word, self.i):
            raise _Unclear
        self.i += len(word)

    def commands(self, ends):
        self.depth += 1
        if self.depth > 60:
            raise _Unclear
        node, before = _Node("list"), ";"
        while True:
            self.blanks()
            if self.i >= self.n:
                break
            if self.t[self.i] == ")":
                if ")" in ends:
                    break
                raise _Unclear
            mark = next((s for s in _SEPARATORS if self.t.startswith(s, self.i)), None)
            if mark and not _REDIRECT.match(self.t, self.i):
                if mark in (";;", ";&", ";;&"):
                    if ";;" in ends:
                        break
                    raise _Unclear
                self.i += len(mark)
                if mark == "\n":
                    self.newline_bodies()
                if mark != "\n" or before not in ("&&", "||"):
                    before = mark
                continue
            word = self.reserved()
            if word in ends:
                break
            if word in ("then", "else", "elif", "fi", "do", "done", "esac", "}"):
                raise _Unclear
            node.items.append((self.pipeline(), before))
            before = ";"
        self.depth -= 1
        return node

    def pipeline(self):
        node = _Node("pipe")
        while True:
            self.blanks(lines=bool(node.items))
            node.items.append(self.element())
            self.blanks()
            if self.t.startswith("|", self.i) and not self.t.startswith("||", self.i):
                self.i += 2 if self.t.startswith("|&", self.i) else 1
                continue
            return node

    def element(self):
        word = self.reserved()
        while word in ("!", "time", "coproc"):
            self.i += len(word)
            self.blanks()
            if word == "time" and re.match(r"-p\s", self.t[self.i:self.i + 3]):
                self.i += 2
                self.blanks()
            word = self.reserved()
        if self.t.startswith("((", self.i):
            start = self.i
            parts = self.arithmetic()
            if parts is not None:
                node = _Node("simple", [[("lit", ":", False)], [("scan", parts)]])
                return self.redirects(node)
            self.i = start
        if self.t.startswith("(", self.i):
            self.i += 1
            node = _Node("(", body=self.commands((")",)))
            self.expect(")")
        elif word == "{":
            self.i += 1
            node = _Node("{", body=self.commands(("}",)))
            self.expect("}")
        elif word == "if":
            node = _Node("if", body=_Node("list"))
            while True:
                self.i += len(word)
                ends = {"if": ("then",), "elif": ("then",), "then": ("elif", "else", "fi"), "else": ("fi",)}[word]
                node.body.items += self.commands(ends).items
                word = self.reserved()
                if word is None:
                    raise _Unclear
                if word == "fi":
                    self.i += 2
                    break
        elif word in ("while", "until"):
            self.i += len(word)
            node = _Node("while", body=self.commands(("do",)))
            self.expect("do")
            node.body.items += self.commands(("done",)).items
            self.expect("done")
        elif word in ("for", "select"):
            node = self.for_loop(word)
        elif word == "case":
            node = self.case()
        elif word == "[[":
            node = self.condition()
        else:
            if word == "function":
                self.i += len(word)
                self.blanks()
            return self.simple(named=word == "function")
        return self.redirects(node)

    def for_loop(self, word):
        self.i += len(word)
        self.blanks()
        node = _Node("for")
        if self.t.startswith("((", self.i):
            parts = self.arithmetic()
            if parts is None:
                raise _Unclear
            node.items = [[("scan", parts)]]
        else:
            name = re.compile(r"[A-Za-z_]\w*").match(self.t, self.i)
            if not name:
                raise _Unclear
            node.name, self.i = name.group(), name.end()
            self.blanks(lines=True)
            if re.match(r"in(?=\s|;)", self.t[self.i:self.i + 3]):
                self.i += 2
                self.blanks()
                while self.i < self.n and self.t[self.i] not in ";\n":
                    node.items.append(self.word())
                    self.blanks()
            else:
                node.items = [[("var", "@", False, "$@", None)]]
        self.blanks(lines=True)
        if self.t.startswith(";", self.i):
            self.i += 1
        self.blanks(lines=True)
        opening = self.reserved()
        if opening not in ("do", "{"):
            raise _Unclear
        closing = "done" if opening == "do" else "}"
        self.i += len(opening)
        node.body = self.commands((closing,))
        self.expect(closing)
        return node

    def case(self):
        self.i += 4
        self.blanks()
        node = _Node("case", [self.word()], _Node("list"))
        self.expect("in")
        while True:
            self.blanks(lines=True)
            if self.reserved() == "esac":
                self.i += 4
                return node
            if self.t.startswith("(", self.i):
                self.i += 1
            while True:
                self.blanks()
                if self.i >= self.n or self.t[self.i] not in "|)":
                    node.items.append(self.word())
                    continue
                self.i += 1
                if self.t[self.i - 1] == ")":
                    break
            # one branch runs at most: nothing in it is sure to have happened
            node.body.items += [(item, "&&") for item, _ in self.commands((";;", "esac")).items]
            for mark in (";;&", ";;", ";&"):
                if self.t.startswith(mark, self.i):
                    self.i += len(mark)
                    break

    def condition(self):
        """`[[ … ]]`: `<`, `(`, `&&` and `|` are ordinary text in there."""
        self.i += 2
        words = [[("lit", "[[", False)]]
        while True:
            self.blanks(lines=True)
            if self.i >= self.n:
                raise _Unclear
            if re.match(r"\]\](?=[\s;&|<>()]|$)", self.t[self.i:self.i + 3]):
                self.i += 2
                return _Node("simple", words)
            if self.t[self.i] in "<>()&|;" and not re.match(r"[<>]\(", self.t[self.i:self.i + 2]):
                self.i += 1
                continue
            words.append(self.word())

    def redirects(self, node):
        while True:
            self.blanks()
            if not self.redirect(node):
                return node

    def redirect(self, node):
        if re.match(r"[<>]\(", self.t[self.i:self.i + 2]):
            return False
        match = _REDIRECT.match(self.t, self.i)
        if not match:
            return False
        op, self.i = match.group(2), match.end()
        self.blanks()
        if op in ("<<", "<<-"):
            start = self.i
            word = self.word()
            spelled = self.t[start:self.i]
            entry = ["<<<", []]
            self.waiting.append((entry, "".join(p[1] if p[0] == "lit" else p[3] for p in word if len(p) > 2),
                                 any(ch in spelled for ch in "'\"\\"), op == "<<-"))
            node.redirs.append(entry)
            return True
        word = self.word()
        if op == "<<<":
            word = word + [("lit", "\n", True)]
        if match.group(1) not in ("", "0", "1") and op not in ("<", "<<<"):
            op = "other"                # `2>err`, `2>&1`
        elif op in ("<&", "<>") or (op == "<" and match.group(1) not in ("", "0")):
            op = "<&" if match.group(1) in ("", "0") else "other"
        elif op != "<" and op != "<<<":
            op = ">"
        node.redirs.append([op, word])
        return True

    def simple(self, named=False):
        node = _Node("simple")
        while True:
            self.blanks()
            if self.i >= self.n or self.redirect(node):
                if self.i >= self.n:
                    break
                continue
            ch = self.t[self.i]
            if ch == "(" or (named and node.items):
                if len(node.items) != 1:
                    raise _Unclear
                if ch == "(":
                    self.i += 1
                    self.expect(")")
                self.blanks(lines=True)
                return _Node("function", body=_Node("list", [(self.element(), ";")]))
            if ch in ";&|)\n":
                break
            node.items.append(self.word())
        if not node.items and not node.redirs:
            raise _Unclear
        return node

    def word(self):
        parts, start = [], self.i
        while self.i < self.n:
            ch = self.t[self.i]
            if ch in "<>" and self.t[self.i + 1:self.i + 2] == "(" and not parts:
                self.i += 2
                parts.append(("in" if ch == "<" else "out", self.commands((")",))))
                self.expect(")")
            elif ch == "(" and parts and self.i > start and (
                    self.t[self.i - 1] in "?*+@!" or _DEFINES.fullmatch(self.t[start:self.i])):
                self.i += 1
                if self.t[self.i - 2] != "=":           # extglob: @(a|b)
                    depth, begin = 1, self.i - 1
                    while depth and self.i < self.n:
                        depth += {"(": 1, ")": -1}.get(self.t[self.i], 0)
                        self.i += 1
                    parts.append(("lit", self.t[begin:self.i], False))
                    continue
                words = []
                while True:
                    self.blanks(lines=True)
                    if self.i >= self.n:
                        raise _Unclear
                    if self.t[self.i] == ")":
                        self.i += 1
                        break
                    words.append(self.word())
                parts.append(("array", words))
            elif ch in " \t\r\n;&|<>()":
                break
            elif ch == "\\":
                if self.t[self.i + 1:self.i + 2] != "\n":
                    parts.append(("lit", self.t[self.i + 1:self.i + 2], True))
                self.i += 2
            elif ch == "'":
                stop = self.t.find("'", self.i + 1)
                if stop < 0:
                    raise _Unclear
                parts.append(("lit", self.t[self.i + 1:stop], True))
                self.i = stop + 1
            elif ch == '"':
                self.i += 1
                parts.append(("lit", "", True))
                parts += self.quoted('"')
            elif ch in "$`":
                parts += self.expansion(False)
            else:
                run = _PLAIN_RUN.match(self.t, self.i)
                parts.append(("lit", run.group(), False))
                self.i = run.end()
        if self.i == start:
            raise _Unclear
        return parts

    def quoted(self, end):
        """Up to the closing `"`, or the whole text (end == "") of a here-document."""
        parts = []
        while self.i < self.n:
            ch = self.t[self.i]
            if ch == '"':
                self.i += 1
                if end:
                    return parts
                parts.append(("lit", '"', True))
            elif ch == "\\":
                after = self.t[self.i + 1:self.i + 2]
                if after != "\n":
                    parts.append(("lit", after if after and after in '$`\\' + end else "\\" + after, True))
                self.i += 2
            elif ch in "$`":
                parts += self.expansion(True)
            else:
                run = _QUOTED_RUN.match(self.t, self.i)
                parts.append(("lit", run.group(), True))
                self.i = run.end()
        if end:
            raise _Unclear
        return parts

    def expansion(self, quoted):
        start = self.i
        if self.t[start] == "`":
            match = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S).match(self.t, start)
            if not match or self.depth > 50:
                raise _Unclear
            self.i = match.end()
            inner = re.sub(r"\\([`\\$\"])" if quoted else r"\\([`\\$])", r"\1", match.group(1))
            return [("sub", _ShellReader(inner, self.depth + 1).parse(), quoted, match.group())]
        after = self.t[start + 1:start + 2]
        if after == "'" and not quoted:
            match = _ANSI_C.match(self.t, start)
            if not match:
                raise _Unclear
            self.i = match.end()
            return [("lit", _decode_ansi_c(match.group())[1:-1].replace("'\\''", "'"), True)]
        if after == '"' and not quoted:
            self.i += 1
            return []
        if self.t.startswith("$((", start):
            self.i += 1
            parts = self.arithmetic()
            if parts is not None:
                return [("scan", parts), ("lit", "0", quoted)]
            self.i = start
        if after == "(":
            self.i += 2
            node = self.commands((")",))
            self.expect(")")
            return [("sub", node, quoted, self.t[start:self.i])]
        if after == "{":
            return self.braced(quoted)
        match = re.compile(r"[A-Za-z_]\w*|[0-9@*#?$!-]").match(self.t, start + 1)
        if not match:
            self.i += 1
            return [("lit", "$", quoted)]
        self.i = match.end()
        if match.group() in "#?$!":
            return [("lit", "0", quoted)]                   # a number
        return [("var", match.group(), quoted, self.t[start:self.i], None)]

    def arithmetic(self):
        """`((…))`, from the first bracket: the parts in it, or None when it is something else."""
        at, depth = self.i + 2, 2
        while at < self.n and depth:
            depth += {"(": 1, ")": -1}.get(self.t[at], 0)
            at += 1
            if depth == 1 and self.t[at:at + 1] != ")":
                return None                                 # `((a); (b))`, `$((a) | b)`
        if depth:
            return None
        inner = self.t[self.i + 2:at - 2]
        self.i = at
        return _ShellReader(inner, self.depth + 1).quoted("") if "$" in inner or "`" in inner else []

    def braced(self, quoted):
        """`${…}`"""
        start = self.i
        self.i += 2
        self.depth += 1
        if self.depth > 60:
            raise _Unclear
        lead = self.t[self.i:self.i + 1]
        if lead in ("#", "!") and self.t[self.i + 1:self.i + 2] != "}":
            self.i += 1
        else:
            lead = ""
        match = _PARAMETER.match(self.t, self.i)
        if not match:
            raise _Unclear
        self.i = match.end()
        use = self.t[self.i:self.i + 2] if self.t[self.i:self.i + 1] == ":" else self.t[self.i:self.i + 1]
        use = "" if use == "}" else use
        default = use in (":-", "-", ":=", "=")
        if default:
            self.i += len(use)
        parts = []
        while True:
            if self.i >= self.n:
                raise _Unclear
            ch = self.t[self.i]
            if ch == "}":
                self.i += 1
                break
            if ch == "\\":
                parts.append(("lit", self.t[self.i + 1:self.i + 2], True))
                self.i += 2
            elif ch == "'" and not quoted:
                stop = self.t.find("'", self.i + 1)
                if stop < 0:
                    raise _Unclear
                parts.append(("lit", self.t[self.i + 1:stop], True))
                self.i = stop + 1
            elif ch == '"':
                self.i += 1
                parts += self.quoted('"')
            elif ch in "$`":
                parts += self.expansion(quoted)
            elif ch == "'":
                parts.append(("lit", ch, True))
                self.i += 1
            else:
                run = _BRACED_RUN.match(self.t, self.i)
                parts.append(("lit", run.group(), quoted))
                self.i = run.end()
        self.depth -= 1
        spelled, name = self.t[start:self.i], match.group(1)
        if lead == "#" or (not lead and not parts and name in "#?$!"):
            return [("lit", "0", quoted)]
        if lead or (parts and not default) or (use and not default):
            return [("odd", parts, quoted, spelled)]
        return [("var", name, quoted and match.group(2) is None, spelled, parts if default else None)]


class _Value:
    """What a word, a variable or a program's output may be. `sure`: nothing but the options.
    `names`: file names from a program that lists files. `given`: read from text nobody knows."""
    __slots__ = ("options", "sure", "names", "given")

    def __init__(self, options=("",), sure=True, names=False, given=False):
        self.options, self.sure, self.names, self.given = tuple(options)[:8], sure, names, given
        if len(options) > 8:
            self.sure = False
        if any(len(o) > MAX_COMMAND_CHARS for o in self.options):       # too long to follow
            self.options, self.sure = ("",), False


class _Field(str):
    """One word as the program gets it. `plain`: written out in the command, no variable in it."""
    sure = plain = True
    names = given = False
    split = False               # an unknown value without quotes: may be several words
    source = None               # the output of its `<(…)`


class _Shell:
    """What a shell holds: its variables and its folder (None: not known)."""

    def __init__(self, cwd, held=None):
        self.cwd, self.held, self.loose = cwd, {} if held is None else held, 0

    def copy(self):
        new = _Shell(self.cwd, dict(self.held))
        new.loose = self.loose
        return new

    def put(self, name, value):
        old = self.held.get(name)
        if old is not None and self.loose:      # in a loop or behind `&&`: it may hold either
            options = old.options + tuple(o for o in value.options if o not in old.options)
            value = _Value(options, old.sure and value.sure, False, old.given or value.given)
        self.held[name] = value

    def get(self, name):
        if name in self.held:
            return self.held[name]
        if name == "HOME":
            return _Value((_home(),))
        if name == "PWD" and self.cwd:
            return _Value((self.cwd,))
        if name == "USER" and os.environ.get("USER"):
            return _Value((os.environ["USER"],))
        return None


_TEXT_HINT = re.compile(r"(?<![A-Za-z0-9_])(?:(?:ba|z|da|k|a|fi)?sh|eval|xargs|parallel|source|read|mapfile|readarray|env|at|batch"
                        r"|su|sudo|doas|runuser|script|flock|sg|watch|trap|SHELL)(?![A-Za-z0-9_])|(?:^|[;&|(\s])\.\s|[$`*?{]")
_SHELL_WORD = re.compile(r"(?<![\w.-])(?:(?:ba|z|da|k|a|fi)?sh|eval|xargs|parallel)(?![\w.-])")
_BEFORE_PROGRAM = {"sudo", "doas", "env", "command", "exec", "time", "nice", "nohup", "builtin", "timeout", "gtimeout",
                   "stdbuf", "ionice", "caffeinate", "unbuffer", "setsid", "busybox", "strace", "ltrace", "chrt", "unshare"}
_LISTS_FILES = {"ls", "find", "fd", "fdfind"}
_KEEPS_LINES = {"sort", "uniq", "head", "tail", "grep", "egrep", "fgrep", "rg", "tac"}
_SAYS_NOTHING = {"cd", "true", ":", "set", "shopt", "sleep", "mkdir", "rm", "cp", "mv", "touch", "chmod", "unset", "test", "[",
                 "[[", "exit", "return", "wait", "alias", "false", "break", "continue", "shift", "umask"}
_TAKES_SCRIPT = {"su", "runuser", "script", "flock", "sg"}          # `… -c 'text'`
_PARALLEL_VALUED = {"-j", "-P", "--jobs", "--max-procs", "-n", "-N", "-L", "-l", "-S", "--sshlogin", "-I", "-C", "--colsep", "-a",
                    "--arg-file", "--delay", "--retries", "--timeout", "--joblog", "--results", "--tmpdir", "--wd", "--workdir",
                    "--load", "--memfree", "--tagstring", "-d", "--delimiter", "--halt"}
# Shell setup lines a person runs with `eval "$(…)"`. Only exactly these.
_SETUP_LINES = {"ssh-agent", "ssh-agent -s", "conda shell.bash hook", "conda shell.zsh hook", "conda shell.posix hook", "pyenv init -",
                "pyenv init --path", "pyenv init - bash", "pyenv init - zsh", "pyenv virtualenv-init -", "direnv hook bash",
                "direnv hook zsh", "direnv export bash", "direnv export zsh", "brew shellenv", "/opt/homebrew/bin/brew shellenv",
                "/usr/local/bin/brew shellenv", "/home/linuxbrew/.linuxbrew/bin/brew shellenv"}
_REPLACED = re.compile(r"\b(?:ssh-agent|conda|pyenv|direnv|brew)\s*\(|\bfunction\b|\balias\b|\bPATH=|\bhash\b")
_SAFE_WORD = re.compile(r"[\w@%+=:,./*?\[\]{}~^-]+")
_TEXTS_KEPT, _TEXT_STEPS = 200, 20000


def _typed(fields):
    """The words as a person would type them."""
    import shlex
    return " ".join(str(f) if _SAFE_WORD.fullmatch(f) else shlex.quote(f) if f.sure else '"%s"' % f.replace('"', "")
                    for f in fields)


class _ShellText:
    """Runs a command in the mind only: which texts does a shell get to run? → texts, unread"""

    def __init__(self, command, cwd, read_file=None):
        self.whole, self.start = command, cwd
        self.read_file = read_file or _default_read
        self.texts, self.unread, self.steps, self.depth = [], False, 0, 0
        self.changed = False                            # an earlier command may have changed files
        self.replaced = bool(_REPLACED.search(_squash(command)))

    def find(self):
        if not _TEXT_HINT.search(_squash(self.whole)):
            return self
        try:
            self.commands(_ShellReader(self.whole).parse(), _Value(), _Shell(self.start))
        except (_Unclear, RecursionError):
            self.unclear(self.whole)
        except Exception as exc:        # a mistake in here must not undo what the other checks found
            _warn(f"could not follow the text handed to a shell ({type(exc).__name__}) — asking")
            self.unread = True
        return self

    def unclear(self, text):
        if _SHELL_WORD.search(_squash(text)):
            self.unread = True

    # ── running a text ──
    def keep(self, text, env):
        """Judge this text like a typed command, in the folder and with the variables it runs with."""
        if not text.strip():
            return
        lead = []
        for name in dict.fromkeys(re.findall(r"\$\{?([A-Za-z_]\w*)", text)):
            value = env.held.get(name)
            lead += [f"{name}={_typed([_Field(o)])}" for o in value.options if "$" not in o] if value else []
        if env.cwd != self.start:
            lead.append("cd " + (_typed([_Field(env.cwd)]) if env.cwd else '"$SOMEWHERE"'))
        text = "\n".join(lead + [text])
        if text in self.texts:
            return
        if len(self.texts) >= _TEXTS_KEPT or sum(map(len, self.texts)) + len(text) > 2 * MAX_COMMAND_CHARS:
            self.unread = True
            return
        self.texts.append(text)

    def run_text(self, value, env, given=None, same=False, seen=False):
        """A shell runs this text. `given`: $0, $1, …; `same`: in the shell that is running;
        `seen`: written out in the command, where the other checks judge it."""
        if not value.sure:
            self.unread = True
        for text in value.options:
            if not text.strip():
                continue
            if not seen:
                self.keep(text, env)
            if self.depth >= 6:
                self.unclear(text)
                continue
            inner = env if same else env.copy()
            if given is not None:
                self.hand_over(inner, given)
            self.depth += 1
            try:
                self.commands(_ShellReader(text, self.depth).parse(), _Value(), inner)
            except _Unclear:
                self.unclear(text)
            finally:
                self.depth -= 1

    def hand_over(self, env, given):
        """$0, $1, … and "$@" of a script."""
        for name in [n for n in env.held if n.isdigit() or n in "@*"]:
            del env.held[name]
        loose, env.loose = env.loose, 0
        for at, field in enumerate(given):
            env.put(str(at), _Value((str(field),), field.sure, field.names, field.given))
        if given and all(f.sure for f in given):
            for name in "@*":
                env.put(name, _Value((" ".join(given[1:]),)))
        env.loose = loose

    def file(self, path, env, stdin):
        """The text of a file that is there now and that nothing in this command may have changed."""
        if getattr(path, "source", None) is not None:
            return path.source
        if _STDIN_PATH.match(path):
            return stdin if path in ("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0") else _Value(("",), False)
        if path == "/dev/null":
            return _Value()
        full = os.path.expanduser(path)
        if not path.sure or self.changed or not (env.cwd or os.path.isabs(full)):
            return _Value(("",), False)
        full = os.path.join(env.cwd or ".", full)
        try:
            if os.path.isfile(full) and os.path.getsize(full) < MAX_READ_CHARS:
                return _Value((self.read_file(full),))
        except (OSError, ValueError):
            return _Value(("",), False)
        return _Value(("",), False)

    # ── lists, pipes, loops ──
    def commands(self, node, stdin, env):
        out, loose = [], env.loose
        for item, before in node.items:
            env.loose = loose + (before in ("&&", "||"))
            out.append(self.pipe(item, stdin, env) if item.kind == "pipe" else self.one(item, stdin, env))
        env.loose = loose
        return self.joined(out)

    def joined(self, values):
        values = [v for v in values if not v.sure or any(v.options)]
        if len(values) == 1:
            return values[0]
        if sum(len(v.options) > 1 for v in values) > 1:
            return _Value(("".join(v.options[0] for v in values),), False)
        turns = max([len(v.options) for v in values] or [1])
        return _Value(tuple("".join(v.options[min(t, len(v.options) - 1)] for v in values) for t in range(turns)),
                      all(v.sure for v in values), bool(values) and all(v.names for v in values))

    def pipe(self, node, stdin, env):
        last = len(node.items) - 1
        for at, item in enumerate(node.items):
            stdin = self.one(item, stdin, env if at == last else env.copy())
        return stdin

    def one(self, node, stdin, env):
        self.steps += 1
        if self.steps > _TEXT_STEPS:
            raise _Unclear
        if node.kind == "simple":
            return self.simple(node, stdin, env)
        if node.kind == "function":
            inner = env.copy()
            self.hand_over(inner, ())
            self.commands(node.body, _Value(("",), False), inner)
            return _Value()
        stdin = self.input(node, stdin, env)
        if node.kind == "(":
            return self.output(node, self.commands(node.body, stdin, env.copy()), env)
        if node.kind == "{":
            return self.output(node, self.commands(node.body, stdin, env), env)
        values = [self.word(word, env) for word in node.items]
        if node.kind == "for" and node.name:
            fields = [f for value in values for turn in value for f in turn]
            sure = all(f.sure for f in fields)
            given = any(not f.sure and f.given and not f.names for f in fields)
            options = [f"${node.name}" if f.given and not f.sure else str(f) for f in fields]
            loose, env.loose = env.loose, 0
            env.put(node.name, _Value(tuple(dict.fromkeys(options)) or ("",), sure, given=given))
            env.loose = loose
        env.loose += 1
        before = dict(env.held)
        out = self.commands(node.body, stdin, env)
        if node.kind in ("for", "while") and any(env.held[n] is not before.get(n) for n in env.held):
            self.commands(node.body, stdin, env)        # again, with what the first round has set
        env.loose -= 1
        if any(out.options) or not out.sure:            # which part is printed, and how often, is not known
            out = _Value(out.options, False, out.names)
        return self.output(node, out, env)

    def input(self, node, stdin, env):
        for op, word in node.redirs:
            if op == "<<<":
                value = self.text(word, env)
                stdin = value
            elif op == "<":
                fields = [turn[0] for turn in self.word(word, env) if turn]
                stdin = self.file(fields[0], env, stdin) if len(fields) == 1 else _Value(("",), False)
            elif op == "<&":
                stdin = _Value(("",), False)
        return stdin

    def output(self, node, out, env):
        for op, word in node.redirs:
            if op in (">", "other"):
                for part in word:
                    if part[0] == "out":
                        self.commands(part[1], out, env.copy())
                    else:
                        self.part(part, env)
        return out

    # ── words ──
    def part(self, part, env):
        """→ _Value of a variable or substitution"""
        kind = part[0]
        if kind == "var":
            value = env.get(part[1])
            default = self.text(part[4], env) if part[4] is not None else None
            if value is not None:
                if default is not None and "" in value.options:
                    return _Value(value.options + default.options, value.sure and default.sure)
                return value
            return _Value(default.options if default else (part[3],), False)
        if kind == "sub":
            line = self.only_line(part[1])
            if line is not None and re.fullmatch(r"mktemp(?: -[dqu]+| --directory)*", line):
                return _Value(("/tmp/.a-new-folder",))
            if line == "pwd" and env.cwd:
                return _Value((env.cwd,))
            out = self.commands(part[1], _Value(), env.copy())
            if not out.sure and not any(out.options):
                return _Value((part[3],), False, out.names, True)
            return _Value(tuple(o.rstrip("\n") for o in out.options), out.sure, out.names, not out.sure)
        if kind == "odd":
            self.text(part[1], env)
            return _Value((part[3],), False)
        if kind == "scan":
            self.text(part[1], env)
        elif kind == "array":
            fields = [f for word in part[1] for turn in self.word(word, env)[:1] for f in turn]
            return _Value((" ".join(fields),), all(f.sure for f in fields))
        return _Value()

    def text(self, parts, env):
        """The parts as one piece of text, never split into words."""
        return self.joined([_Value((p[1],)) if p[0] == "lit" else self.part(p, env) for p in parts])

    def word(self, parts, env):
        """→ for each value its variables may have, the words bash makes of it"""
        if all(p[0] == "lit" for p in parts) and not any("{" in p[1] or p[1][:1] == "~" for p in parts if not p[2]):
            return [[_Field("".join(p[1] for p in parts))]]
        if parts[0][0] in ("in", "out"):
            field = _Field("/dev/fd/63")
            if parts[0][0] == "in":
                field.source = self.commands(parts[0][1], _Value(), env.copy())
                if self.setup_line(parts[0][1]):
                    field.source = _Value()
            else:
                field.source = parts[0][1]
            return [[field]]
        values = [_Value((p[1],)) if p[0] == "lit" else self.part(p, env) for p in parts]
        clash = sum(len(v.options) > 1 for v in values) > 1
        made = []
        for turn in range(max(len(v.options) for v in values)):
            words, open_word = [], False            # words: [text, sure, plain, names, given]
            for part, value in zip(parts, values):
                text = value.options[min(turn, len(value.options) - 1)]
                literal = part[0] in ("lit", "scan")
                quoted = part[0] == "array" or (part[0] != "scan" and part[2])
                pieces = [text]
                if not literal and not quoted:
                    pieces = re.split(r"\s+", text) if value.sure else [text]
                if literal and not quoted and text[:1] == "~" and not open_word and re.match(r"~(/|$)", text):
                    pieces = [_home() + text[1:]]
                for at, piece in enumerate(pieces):
                    if at or not open_word:
                        if not piece and not literal and not quoted:
                            open_word = open_word and at == 0
                            continue
                        words.append(["", True, True, False, False, False])
                        open_word = True
                    last = words[-1]
                    last[0] += piece
                    last[1] = last[1] and value.sure and not clash
                    last[2] = last[2] and literal
                    last[3] = last[3] or value.names
                    last[4] = last[4] or value.given
                    last[5] = last[5] or not (value.sure or quoted)
            if any("{" in p[1] for p in parts if p[0] == "lit" and not p[2]):
                words = [[form, w[1] or "$" not in form, w[2] and form == w[0], *w[3:]] for w in words
                         for form in (w[0][1:-1].split(",") if re.fullmatch(r"\{[^{}]*,[^{}]*\}", w[0])
                                      else _brace_forms(w[0]))]
            fields = []
            for text, *about in words:
                field = _Field(text)
                field.sure, field.plain, field.names, field.given, field.split = about
                fields.append(field)
            made.append(fields)
        return made

    def only_line(self, node):
        """The words of a substitution that is one written-out command, else None."""
        if len(node.items) != 1 or node.items[0][0].kind != "pipe" or len(node.items[0][0].items) != 1:
            return None
        cmd = node.items[0][0].items[0]
        if cmd.kind != "simple" or any(p[0] != "lit" for w in cmd.items for p in w) or any(
                op != "other" or "".join(p[1] for p in w if p[0] == "lit") != "/dev/null" for op, w in cmd.redirs):
            return None
        words = ["".join(p[1] for p in w) for w in cmd.items]
        return None if any(" " in w for w in words) else " ".join(words)

    def setup_line(self, node):
        return not self.replaced and self.only_line(node) in _SETUP_LINES

    # ── one command ──
    def assign(self, word, env):
        """`X=…` → (name, value, adds to it)"""
        name = _DEFINES.match(word[0][1]).group()
        adds = name.endswith("+=")
        rest = [("lit", word[0][1][len(name):], False)] + list(word[1:])
        if rest[0][1][:1] == "~":
            rest[0] = ("lit", re.sub(r"^~(?=/|$)", lambda m: _home(), rest[0][1]), False)
        value = self.text(rest, env)
        bare = re.split(r"[\[+=]", name)[0]
        if "[" in name:
            value = _Value(value.options, False, given=value.given)
        if adds:
            old = env.get(bare) or _Value(("",), False)
            value = self.joined([old, value])
        return bare, value

    def simple(self, node, stdin, env):
        stdin = self.input(node, stdin, env)
        lead = 0
        inner = env
        while lead < len(node.items) and node.items[lead][0][0] == "lit" and not node.items[lead][0][2] \
                and _DEFINES.match(node.items[lead][0][1]):
            lead += 1
        if lead:
            inner = env if lead == len(node.items) else env.copy()
            for word in node.items[:lead]:
                name, value = self.assign(word, env)
                inner.put(name, value)
        writes = any(op == ">" and "".join(p[1] for p in w if p[0] == "lit") != "/dev/null" for op, w in node.redirs)
        if lead == len(node.items):
            self.changed = self.changed or writes
            return self.output(node, stdin if node.redirs and not lead else _Value(), env)
        made = [self.word(word, env) for word in node.items[lead:]]
        many = [len(turns) for turns in made if len(turns) > 1]
        out = []
        for turn in range(max(many or [1])):
            fields = [f for turns in made for f in turns[min(turn, len(turns) - 1)]]
            if len(many) > 1:
                for field in fields:
                    field.sure = field.sure and field.plain
            if fields:
                setup = len(node.items) - lead == 2 and [p for p in node.items[-1] if p[:3] != ("lit", "", True)]
                setup = bool(setup) and len(setup) == 1 and setup[0][0] == "sub" and self.setup_line(setup[0][1])
                out.append(self.command(fields, stdin, env, inner, setup))
                words = _Cmd()
                words.extend(fields)
                self.changed = self.changed or writes or _could_change_files(words)
        if len(out) == 1 or not out:
            return self.output(node, out[0] if out else _Value(), env)
        return self.output(node, _Value(tuple(o for v in out for o in v.options), all(v.sure for v in out)), env)

    def program(self, fields):
        """Past sudo, env, timeout and their options → where the program stands"""
        at = 0
        while at < len(fields):
            name = _prog_name(fields[at])
            if _ASSIGN.match(fields[at]) and at:
                at += 1
            elif name in _BEFORE_PROGRAM:
                valued = _WRAPPER_FLAGS.get(name, ())
                at += 1
                while at < len(fields) and (fields[at].startswith("-") or _ASSIGN.match(fields[at])
                                            or re.match(r"^\d+(\.\d+)?[smhd]?$", fields[at])):
                    if fields[at] == "--":
                        at += 1
                        break
                    if name == "env" and re.match(r"-[A-Za-z]*S|--split-string", fields[at]):
                        return at
                    at += 2 if fields[at] in valued else 1
            else:
                break
        return min(at, len(fields))

    def command(self, fields, stdin, env, inner, setup=False):
        at = self.program(fields)
        if at >= len(fields):
            if _prog_name(fields[0]) in ("sudo", "doas") and any(re.match(r"^-[A-Za-z]*[si]", f) for f in fields):
                self.run_text(stdin, inner)                 # `… | sudo -s`
            return _Value(("",), False)
        first, rest = fields[at], fields[at + 1:]
        name = _prog_name(first)
        if first in ("$SHELL", "${SHELL}"):
            name = "sh"
        elif not first.sure:
            output = "$(" in first or "`" in first          # a bare `$(…)`, not what `read` took in
            if at and _prog_name(fields[at - 1]) == "env" and rest and output:
                return self.command(rest, stdin, env, inner)        # `env $(cat app.conf) python3 app.py`
            if first.given and not first.names and not output:
                self.unread = True                          # `while read l; do $l; done`
            if not first.plain:
                self.keep(_typed(fields), inner)
            return _Value(("",), False)
        elif not first.plain:
            self.keep(_typed(fields), inner)                # `X='pip install y'; $X`
        if re.search(r"[*?\[]", name) and any(_glob_match(shell, name) for shell in _SHELLS):
            name = "sh"
        if _prog_name(fields[at - 1]) == "env" or re.match(r"-[A-Za-z]*S|--split-string", first):
            if re.match(r"-[A-Za-z]*S|--split-string", first):      # env -S 'text'
                head = re.sub(r"^(-[A-Za-z]*S|--split-string=?)", "", first)
                value = _Value((" ".join([head] + [str(f) for f in rest]),), first.sure and all(f.sure for f in rest))
                self.run_text(value, inner)
                return _Value(("",), False)
        if name == "eval":
            if not setup:
                value = _Value((" ".join(rest),), all(f.sure for f in rest))
                self.run_text(value, env, same=True, seen=all(f.plain for f in rest))
            return _Value(("",), not any(rest) or setup)
        if name in _SHELLS:
            self.shell(rest, stdin, inner)
            return _Value(("",), False)
        if name in (".", "source"):
            if rest and (rest[0].source is not None or _STDIN_PATH.match(rest[0])):
                self.run_text(self.file(rest[0], env, stdin), env, same=True)
            return _Value(("",), False)
        if name == "xargs":
            return self.xargs(rest, stdin, inner)
        if name == "parallel":
            return self.parallel(rest, stdin, inner)
        if name == "find":
            return self.find_exec(rest, inner)
        if name in ("at", "batch"):
            self.run_text(stdin, inner)
            return _Value(("",), False)
        if name in _TAKES_SCRIPT:
            self.takes_script(name, rest, stdin, inner)
            return _Value(("",), False)
        if name == "watch":
            words = self.past_options(rest, {"-n", "--interval"})
            self.run_text(_Value((" ".join(words),), all(f.sure for f in words)), inner, seen=all(f.plain for f in words))
            return _Value(("",), False)
        if name == "trap":
            words = self.past_options(rest, ())
            if len(words) > 1:
                self.run_text(_Value((str(words[0]),), words[0].sure), env, seen=words[0].plain)
            return _Value()
        if name in _ENV_WORDS:
            self.set_by(name, rest, env)
            return _Value()
        if name in ("read", "mapfile", "readarray"):
            self.read(name, rest, stdin, env)
            return _Value()
        if name in ("cd", "pushd", "popd"):
            self.move(name, rest, env)
            return _Value()
        if name not in _REMOTE_RUNNERS and name not in _DATA_COMMANDS and not _CODE_RUNNERS.match(name):
            for later in range(len(rest)):          # a wrapper not known here: `chroot /x sh -c "$X"`
                if _prog_name(rest[later]) in _SHELLS and any(re.match(r"^-[A-Za-z]*c$", f) for f in rest[later + 1:]):
                    self.shell(rest[later + 1:], stdin, inner)
                    break
        return self.says(name, rest, stdin, env)

    def past_options(self, fields, valued):
        at = 0
        while at < len(fields) and fields[at].startswith("-") and len(fields[at]) > 1:
            if fields[at] == "--":
                return fields[at + 1:]
            at += 2 if fields[at] in valued else 1
        return fields[at:]

    def shell(self, rest, stdin, env, more=None):
        """The words after `sh`. `more`: what xargs or find adds to them."""
        runs, at = False, 0
        while at < len(rest):
            word = rest[at]
            if word == "--":
                at += 1
                break
            if word in ("--rcfile", "--init-file"):
                at += 2
            elif word.startswith("--"):
                at += 1
            elif word[:1] in ("-", "+") and len(word) > 1:
                runs = runs or bool(re.match(r"^-[A-Za-z]*c", word))
                at += 2 if word[-1] in "oO" else 1
            else:
                break
        words = rest[at:]
        if runs:
            if words:
                given = list(words[1:])
                if more is not None:
                    extra = _Field("$1")
                    extra.sure, extra.names = False, more.names
                    given += [extra] * 9
                self.run_text(_Value((str(words[0]),), words[0].sure), env, given=given, seen=words[0].plain)
            elif more is not None:
                self.unread = True
            return
        if more is not None:
            # file names, or a script that is named, run as they do in `sh FILE`
            if not words and not more.names:
                self.unread = True
            return
        if any(re.match(r"^-[A-Za-z]*s[A-Za-z]*$", f) for f in rest[:at]) or not words:
            self.run_text(stdin, env)
        elif words[0].source is not None or _STDIN_PATH.match(words[0]):
            self.run_text(self.file(words[0], env, stdin), env, given=words)
        elif words[0].given and words[0].split and not words[0].names and "$(" not in words[0] and "`" not in words[0]:
            self.unread = True                  # `while read l; do sh $l`: may be `-c …`

    def takes_script(self, name, rest, stdin, env):
        for at, word in enumerate(rest):
            match = re.match(r"^(?:-[A-Za-z]*c|--command)(=?)(.*)$", word, re.S)
            if match:
                text, sure, plain = match.group(2), word.sure, word.plain
                if not text and at + 1 < len(rest):
                    text, sure, plain = str(rest[at + 1]), rest[at + 1].sure, rest[at + 1].plain
                self.run_text(_Value((text,), sure), env, seen=plain)
                return
        if name == "flock":
            words = self.past_options(rest, {"-w", "--timeout", "-E"})[1:]
            if words:
                self.command(words, stdin, env, env)
        elif name in ("su", "runuser", "script"):
            self.run_text(stdin, env)           # `… | su - user`

    def set_by(self, name, rest, env):
        """export, declare, local, set, unset"""
        for at, word in enumerate(rest):
            if name == "set":
                if word == "--" or not word.startswith(("-", "+")):
                    words = rest[at + (word == "--"):]
                    self.hand_over(env, [_Field("sh")] + list(words))
                    return
            elif name == "unset":
                env.held.pop(word, None)
            elif _ASSIGN.match(word):
                key, _, value = word.partition("=")
                env.put(key, _Value((value,), word.sure or "$" not in value and "`" not in value, given=word.given))

    def read(self, name, rest, stdin, env):
        names, at = [], 0
        while at < len(rest):
            word = rest[at]
            if word.startswith("-") and len(word) > 1:
                if word == "-a" or re.match(r"^-[a-z]*a$", word):
                    names.append(rest[at + 1] if at + 1 < len(rest) else "")
                at += 2 if re.match(r"^-[A-Za-z]*[adinNptuCcOs]$", word) and not re.match(r"^-[rest]*s$", word) \
                    and (name == "read" or word[-1] != "t") else 1
                continue
            names.append(word)
            at += 1
        lines = [line for text in stdin.options for line in text.split("\n") if line.strip()]
        known = stdin.sure and bool(lines)
        for at, key in enumerate(names or ["REPLY" if name == "read" else "MAPFILE"]):
            if not re.fullmatch(r"[A-Za-z_]\w*", key):
                continue
            if not lines:
                value = _Value((f"${key}",), False, stdin.names, True)
            elif name != "read":
                value = _Value((" ".join(lines),), known, stdin.names, not known)
            elif len(names) > 1:                # the line is split over several names
                value = _Value(tuple(dict.fromkeys(w for line in lines for w in
                                                   line.split()[at:at + 1] + [" ".join(line.split()[at:])])) or ("",),
                               False, stdin.names, True)
            else:
                value = _Value(tuple(dict.fromkeys(line.strip() for line in lines)) or ("",), known, stdin.names, not known)
            loose, env.loose = env.loose, 0
            env.put(key, value)
            env.loose = loose

    def move(self, name, rest, env):
        words = [f for f in rest if f == "-" or not f.startswith("-")]
        if name == "popd" or (words and (words[0] == "-" or not words[0].sure)):
            env.cwd = None
            return
        target = os.path.expanduser(words[0]) if words else _home()
        if os.path.isabs(target):
            env.cwd = os.path.normpath(target)
        elif env.cwd:
            env.cwd = os.path.normpath(os.path.join(env.cwd, target))

    # ── programs that hand words to a command ──
    def xargs(self, rest, stdin, env):
        at, mark, split, count = 0, None, None, 0
        while at < len(rest) and rest[at].startswith("-") and len(rest[at]) > 1:
            word, value = rest[at], None
            after = rest[at + 1] if at + 1 < len(rest) else _Field("")
            flag = word[:2] if not word.startswith("--") else word.split("=", 1)[0]
            if word == "--":
                at += 1
                break
            attached = word.split("=", 1)[1] if word.startswith("--") and "=" in word else \
                word[2:] if not word.startswith("--") else ""
            if flag == "-I":
                mark = attached or str(after)
            elif flag in ("-i", "--replace"):
                mark = attached or "{}"
            elif flag in ("-d", "--delimiter"):
                split = attached or str(after)
            elif flag in ("-n", "-L", "--max-args", "--max-lines"):
                value = attached or str(after)
                count = int(value) if value.isdigit() else 0
            elif flag in ("-a", "--arg-file"):
                name = after if not attached else _Field(attached)
                stdin = self.file(name, env, stdin)
            elif flag == "--null" or re.match(r"^-[rtpx]*0", word):
                split = "\0"
                value = re.search(r"0[rtpx]*([nIPL].*)?$", word)
                if value and value.group(1):            # `-0n1`, `-0I{}`
                    more = _Field("-" + value.group(1))
                    rest = rest[:at + 1] + [more] + rest[at + 1:]
            at += 2 if word in _WRAPPER_FLAGS["xargs"] and word not in ("--replace", "--eof", "--max-lines") else 1
        return self.handed(rest[at:], stdin, env, mark, split, count)

    def handed(self, words, stdin, env, mark, split, count):
        """xargs, parallel: this command, with what is read added to its words (or put at `mark`)."""
        if not words:
            return _Value(("",), False)                 # `xargs` alone is `echo`
        if stdin.sure:
            for line in self.command_lines(words, stdin, mark, split, count):
                self.keep(_typed(line), env)
                self.command(line, _Value(), env, env.copy())
            return _Value(("",), False)
        at = self.program(words)
        if at >= len(words) or (mark and mark in words[at]):
            if not stdin.names or at >= len(words):
                self.unread = True                      # `xargs env`, `xargs -I{} {}`
            return _Value(("",), False)
        name, rest = _prog_name(words[at]), words[at + 1:]
        if words[at] in ("$SHELL", "${SHELL}"):
            name = "sh"
        marked = []
        for word in rest:
            if mark and mark in word:
                new = _Field(word)
                new.sure, new.names = False, stdin.names
                word = new
            marked.append(word)
        if name in _SHELLS:
            self.shell(marked, _Value(), env, more=stdin)
        elif name == "eval" or name in _TAKES_SCRIPT:
            self.unread = True
        elif name == "xargs" or name == "parallel" or name == "find":
            self.command([words[at]] + marked, _Value(("",), False), env, env)
        return _Value(("",), False)

    def command_lines(self, words, stdin, mark, split, count):
        """The command lines xargs makes of text that is known."""
        import shlex
        lines = []
        for text in stdin.options:
            if split is not None:
                items = text.split(split.replace("\\n", "\n").replace("\\0", "\0").replace("\\t", "\t") or "\0")
                items = items[:-1] if items and not items[-1] else items
            elif mark:
                items = [line.strip() for line in text.split("\n") if line.strip()]
                items = [re.sub(r"\\(.)|['\"]", r"\1", item) for item in items]
            else:
                try:
                    items = shlex.split(text, posix=True)
                except ValueError:
                    items = text.split()
            if len(items) > 50:
                items, self.unread = items[:50], True
            if mark:
                groups = [[item] for item in items]
            else:
                step = count or len(items) or 1
                groups = [items[i:i + step] for i in range(0, len(items), step)]
            for group in groups:
                line = []
                for word in words:
                    new = _Field(word.replace(mark, group[0]) if mark else word)
                    new.sure, new.plain = word.sure, False
                    line.append(new)
                if not mark:
                    for item in group:
                        new = _Field(item)
                        new.plain = False
                        line.append(new)
                lines.append(line)
        return lines

    def parallel(self, rest, stdin, env):
        cut = next((i for i, f in enumerate(rest) if f in (":::", "::::", ":::+", "::::+")), len(rest))
        words = self.past_options(rest[:cut], _PARALLEL_VALUED)
        if cut < len(rest):
            values = [f for f in rest[cut + 1:] if not f.startswith(":::")]
            if rest[cut].startswith("::::"):
                stdin = self.file(values[0], env, stdin) if len(values) == 1 else _Value(("",), False)
            else:
                stdin = _Value(("\n".join(values),), all(f.sure for f in values))
        if not words:
            self.run_text(stdin, env)                   # each line is a command
            return _Value(("",), False)
        text = " ".join(words)
        if len(words) == 1 and " " in text:             # one text, run by a shell
            self.run_text(_Value((text,), words[0].sure), env, seen=words[0].plain)
            return _Value(("",), False)
        mark = "{}" if "{}" in text else None
        return self.handed(words, stdin, env, mark, "\n", 1)

    def find_exec(self, rest, env):
        names = _Value(("",), False, True)
        at = 0
        while at < len(rest):
            if rest[at] in ("-exec", "-execdir", "-ok", "-okdir"):
                stop = next((i for i in range(at + 1, len(rest)) if rest[i] == ";" or (rest[i] == "+" and rest[i - 1] == "{}")), len(rest))
                words = rest[at + 1:stop]
                if words:
                    shell = self.program(words)
                    if shell < len(words) and not any("{}" in w for w in words):
                        self.command(words, _Value(), env, env.copy())
                    else:
                        self.handed([w for w in words], names, env, "{}", None, 0)
                at = stop
            at += 1
        return names

    # ── programs whose output can be known ──
    def says(self, name, rest, stdin, env):
        if name == "echo":
            words = list(rest)
            flags = ""
            while words and re.fullmatch(r"-[neE]+", words[0]):
                flags += words.pop(0)[1:]
            text = " ".join(words)
            options = [text]
            if "\\" in text:                            # `sh`'s echo decodes them, bash's with -e
                options = [_escapes(text)] + ([text] if "e" not in flags else [])
            return _Value(tuple(o + ("" if "n" in flags else "\n") for o in options), all(f.sure for f in words))
        if name == "printf":
            return self.printf(rest, env)
        if name == "cat":
            files = [f for f in rest if not f.startswith("-") or f == "-"]
            return self.joined([self.file(f, env, stdin) for f in files]) if files else stdin
        if name == "tee":
            for word in rest:
                if isinstance(word.source, _Node):
                    self.commands(word.source, stdin, env.copy())
            return stdin
        if name in _SAYS_NOTHING:
            return _Value()
        words = [f for f in rest if not f.startswith("-")]
        listed = name in _LISTS_FILES or (name == "git" and (words[:1] == ["ls-files"] or (
            words[:1] == ["diff"] and "--name-only" in rest))) or (
            name in _KEEPS_LINES and (stdin.names or (name in ("grep", "egrep", "fgrep", "rg") and any(
                re.match(r"^(-[A-Za-z]*l[A-Za-z]*|--files.*)$", f) for f in rest))))
        return _Value(("",), False, listed)

    def printf(self, rest, env):
        words = list(rest)
        target = words[1] if words[:1] == ["-v"] and len(words) > 1 else None
        words = words[2:] if target else words
        words = words[1:] if words[:1] == ["--"] else words
        if not words:
            return _Value()
        form, values = _escapes(words[0]), words[1:]
        sure = all(f.sure for f in words)
        out = ""
        for _ in range(200):
            used = 0

            def fill(match):
                nonlocal used, sure
                if match.group() == "%%":
                    return "%"
                value = str(values[used]) if used < len(values) else ""
                used += 1
                if match.group(1) not in tuple("sbdiq") or len(match.group()) != 2:
                    sure = False
                return _escapes(value) if match.group(1) == "b" else value
            out += re.sub(r"%[-+ #0-9.*]*([A-Za-z%]|\([^)]*\)T)", fill, form)
            values = values[used:]
            if not used or not values:
                break
        else:
            sure = False
        if target:
            env.put(str(target), _Value((out,), sure))
            return _Value()
        return _Value((out,), sure)


def _escapes(text):
    """`\\n`, `\\x70`, `\\160`, `\\0160` the way printf and `echo -e` read them."""
    def one(match):
        body = match.group(1)
        if body[0] in "xuU" and len(body) > 1:
            return chr(min(int(body[1:], 16), 0x10FFFF))
        if body[0] in "01234567":
            return chr(int(body, 8) & 0xFF)
        return _ANSI_ESCAPES.get(body, "\\" + body)
    return re.sub(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|0[0-7]{1,3}|[0-7]{1,3}|.)", one, text, flags=re.S)


def _glob_match(name, pattern):
    import fnmatch
    return fnmatch.fnmatchcase(name, pattern)


def _shell_texts(command, cwd=None, read_file=None):
    """→ (the texts a shell would run, could one of them not be read?)"""
    found = _ShellText(command or "", cwd or os.getcwd(), read_file).find()
    return found.texts, found.unread


def parse_install_commands(command, cwd=None, env=None, read_file=None, exists=None):
    """Which packages would this shell command fetch?

    Returns {"packages": [{eco, name, version, raw}], "unverifiable": [{kind, raw}],
    "notes": [str]}. `unverifiable` means "this is an install we cannot look up"
    and must be put to the user; an empty result means "not an install".
    Deterministic: the only I/O is `read_file` (requirements files) and
    `exists` (node_modules/.bin), both injectable.
    """
    res = _Result()
    res.cwd, res.exists = cwd, exists or os.path.exists
    command = _decode_ansi_c(command or "")
    if command and looks_like_install(command):
        _collect_writes(command, res)
        if _PROCESS_SUBST_SCRIPT.search(_squash(command)):
            res.ask("remote_script", command.strip()[:200])       # bash <(curl …)
        for path in sorted(res.written):
            if (index_config_file(path) if os.name == "nt" else os.path.basename(path) in INDEX_CONFIG_FILES):
                res.ask("index_config", os.path.basename(path))
        _parse_into(command, res, cwd, dict(env or {}), read_file or _default_read,
                    exists or os.path.exists, 0)
    texts, unread = _shell_texts(command, cwd, read_file)
    for text in texts:                      # BUG-166: what a shell is handed, judged as if typed
        if looks_like_install(text):
            _collect_writes(text, res)
            _parse_into(text, res, cwd, dict(env or {}), read_file or _default_read, exists or os.path.exists, 0)
    if unread and not any(u["kind"] in ("remote_script", "hidden_script") for u in res.unverifiable):
        res.ask("unread_command", command.strip()[:200])
    return res.as_dict()


# ─────────────────────────────── lookups ───────────────────────────────
KNOWN_BAD = {"logutilkit", "apachelicense", "fluxhttp", "license-utils-kit", "logkitx",
             "pino-debugger", "dev-log-core", "logger-base", "axois", "plain-crypto-js",
             "termncolor", "colorinal"}


def _home():
    return os.path.expanduser("~")


def _state_dir():
    return os.path.join(_home(), ".stillrunning")


def _warn(message):
    sys.stderr.write(f"[stillrunning hook] WARNING: {message}\n")


_TOKEN_LINE = re.compile(
    r"""^\s*(?:STILLRUNNING_TOKEN|api_token|token)\s*[:=]\s*["']?([^"'\s#]+)""", re.M)


def _token_from_text_file(path):
    """`token:` / `api_token:` / `STILLRUNNING_TOKEN=` from a YAML or .env
    file, read as plain text (the hook runs without site-packages, so no YAML
    parser is available)."""
    try:
        with open(path, encoding="utf-8") as handle:
            match = _TOKEN_LINE.search(handle.read(200_000))
    except (OSError, UnicodeDecodeError):  # lint: allowed-silent(absent or unreadable source → next source)
        return None
    return match.group(1) if match else None


def resolve_token():
    """→ (token or None, where it came from). The ONE token precedence, used
    by every command, the import hook, the wrappers' `scan` and this hook:

      1. $STILLRUNNING_TOKEN
      2. ~/.stillrunning/config.json            {"token": "..."}   ← canonical
      3. ~/.stillrunning/stillrunning.yaml      token: ...         (legacy)
      4. ~/.stillrunning/.env                   STILLRUNNING_TOKEN=...  (legacy)
      5. stillrunning.yaml next to the package  api_token: ...     (legacy --setup)
    """
    if not _apibase.token_allowed():
        return None, ("no token sent (STILLRUNNING_API_BASE points at a test server; the "
                      "account token only goes to stillrunning.io)")
    value = os.environ.get("STILLRUNNING_TOKEN", "").strip()
    if value:
        return value, "the STILLRUNNING_TOKEN environment variable"
    path = os.path.join(_state_dir(), "config.json")
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict) and data.get("token"):
                return str(data["token"]).strip(), "~/.stillrunning/config.json"
        except (OSError, ValueError) as exc:
            _warn(f"config.json unreadable ({type(exc).__name__}) — trying the legacy token files")
    for path, label in (
            (os.path.join(_state_dir(), "stillrunning.yaml"), "~/.stillrunning/stillrunning.yaml"),
            (os.path.join(_state_dir(), ".env"), "~/.stillrunning/.env"),
            (os.path.join(os.path.dirname(os.path.abspath(__file__)), "stillrunning.yaml"),
             "the package's stillrunning.yaml")):
        value = _token_from_text_file(path)
        if value:
            return value, label
    return None, "no token (anonymous tier)"


def _token():
    return resolve_token()[0]


def consume_override(eco, name):
    """True when the user allowed this package themselves (allow list or a
    one-time override, which is used up here)."""
    path = os.path.join(_state_dir(), "overrides.json")
    if not os.path.exists(path):
        return False
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle) or {}
        want = normalize(eco, name)
        once = list(data.get("once", []))
        if any(normalize(eco, p) == want for p in once):
            data["once"] = [p for p in once if normalize(eco, p) != want]
            with own_write("overrides"):
                _atomic_write(path, json.dumps(data, indent=2))
            return True
        return any(normalize(eco, p) == want for p in data.get("allow", []))
    except (OSError, ValueError, AttributeError) as exc:
        _warn(f"overrides.json unreadable ({type(exc).__name__}) — no override applied")
        return False


def _has_override(eco, name):
    """Like consume_override, but read-only (a one-time override is not used up)."""
    path = os.path.join(_state_dir(), "overrides.json")
    if not os.path.exists(path):
        return False
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle) or {}
        want = normalize(eco, name)
        return any(normalize(eco, p) == want for p in list(data.get("once", [])) + list(data.get("allow", [])))
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        _warn(f"overrides.json unreadable ({type(exc).__name__}) — no override applied")
        return False


def _locally_blocked(eco, name):
    return normalize(eco, name) in _local_names(eco)


def locally_listed(pins):
    """Which of these exact pip pins, (name, version), are on this machine's own
    blocklists: no network, and no one-time override is used up. For packages a
    constraints file pins but nobody names; there can be thousands of them."""
    names, listed = _local_names("pip"), []
    for name, version in pins:
        found = {"status": "blocked"} if normalize("pip", name) in names else _offline_lookup("pip", name, version)
        if found and found["status"] == "blocked":
            listed.append((name, version))
            if found.get("why"):
                break               # the list itself is damaged: one block says it all
    return listed


def _local_names(eco):
    """The names on this machine's own list of whole packages."""
    names = {normalize(eco, k) for k in KNOWN_BAD}
    path = os.path.join(_state_dir(), "known_bad_packages.json")
    try:
        if os.path.exists(path) and os.path.getsize(path) < 20_000_000:
            with open(path, encoding="utf-8") as handle:
                names.update(normalize(eco, k) for k in (json.load(handle) or {}).get(eco, {}))
    except (OSError, ValueError, AttributeError) as exc:
        _warn(f"local blocklist unreadable ({type(exc).__name__}) — relying on the API")
    return names


# ── offline blocklist (built by `stillrunning blocklist --refresh`) ──
# One manifest is the only pointer: {"v", "db", "sha256", "size", "built", "counts", "mac"}.
# "mac" is HMAC-SHA256 over the rest with a per-machine key (blocklist.key, 0600):
# it catches corruption, half-written files and tampering by anything that
# cannot read the key; same-user code that can read the key could re-sign.
OFFLINE_MANIFEST = "blocklist.manifest.json"
OFFLINE_KEY = "blocklist.key"
_OFFLINE_DB_NAME = re.compile(r"^blocklist-[0-9a-f]{16}\.sqlite$")
_OFFLINE_STATE = {}
_OFFLINE_LOCK = threading.Lock()


def offline_manifest_mac(key, manifest):
    import hmac
    body = json.dumps({k: v for k, v in manifest.items() if k != "mac"}, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return hmac.new(key, body, "sha256").hexdigest()


OFFLINE_STALE_HOURS = 72          # refreshed daily: three missed refreshes in a row


def offline_age_hours(now=None):
    """Age of the verified offline list in hours (its MAC-covered build time),
    or None when there is no verified list. A build time in the future counts
    as stale too (a wrong clock, or a manifest from elsewhere), and so does a
    list with no build time at all (its age cannot be known)."""
    if _offline_db()[0] != "ok":
        return None
    if _OFFLINE_STATE.get("built") is None:
        return float("nan")
    age = ((time.time() if now is None else now) - _OFFLINE_STATE["built"]) / 3600.0
    return age if age >= -1 else float("inf")


def offline_stale_note(now=None):
    """The warning a stale list earns, or None."""
    age = offline_age_hours(now)
    if age is None or age <= OFFLINE_STALE_HOURS:
        return None
    if age != age:                       # NaN: no build time
        when = "has no build time, so its age is unknown"
    elif age == float("inf"):
        when = "has a build time in the future"
    else:
        when = "is %d days old" % int(age // 24)
    return ("the offline blocklist %s, so packages reported since then are not on it; "
            "refresh it: stillrunning blocklist --refresh" % when)


def _offline_db():
    """→ ("missing", None) | ("ok", db path) | ("tampered", reason). Verified once
    per process and state folder (a long-lived caller that changes HOME re-checks)."""
    folder = _state_dir()
    with _OFFLINE_LOCK:
        if _OFFLINE_STATE.get("folder") != folder:
            _OFFLINE_STATE.clear()
            _OFFLINE_STATE["folder"] = folder
            try:
                _OFFLINE_STATE["state"] = _verify_offline_db()
            except Exception as exc:     # anything malformed that slipped past the checks: never trusted
                _OFFLINE_STATE["state"] = ("tampered", f"its check failed ({type(exc).__name__})")
        return _OFFLINE_STATE["state"]


def _verify_offline_db():
    import hashlib
    import hmac
    folder = _state_dir()
    manifest_path = os.path.join(folder, OFFLINE_MANIFEST)
    if not os.path.lexists(manifest_path):
        try:
            leftovers = os.path.lexists(os.path.join(folder, OFFLINE_KEY)) or any(
                _OFFLINE_DB_NAME.match(f) for f in os.listdir(folder))
        except OSError:
            leftovers = False
        if leftovers:          # a list was installed here and its manifest is gone: not "no list"
            return "tampered", "the manifest is missing while the list's key or database is still there"
        return "missing", None
    try:
        if os.path.islink(manifest_path) or os.path.getsize(manifest_path) > 65536:
            return "tampered", "the manifest is a link or too large"
        with open(manifest_path, encoding="utf-8") as handle:
            manifest = json.load(handle)
        with open(os.path.join(folder, OFFLINE_KEY), "rb") as handle:
            key = handle.read(4096).strip()
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return "tampered", f"the manifest or its key could not be read ({type(exc).__name__})"
    if not isinstance(manifest, dict) or not key or not isinstance(manifest.get("mac"), str):
        return "tampered", "the manifest is malformed"
    if not hmac.compare_digest(manifest["mac"].encode("utf-8"), offline_manifest_mac(key, manifest).encode("ascii")):
        return "tampered", "the manifest's MAC does not match"
    built = manifest.get("built")
    _OFFLINE_STATE["built"] = built if isinstance(built, (int, float)) and not isinstance(built, bool) else None
    name = manifest.get("db")
    if not isinstance(name, str) or not _OFFLINE_DB_NAME.match(name):
        return "tampered", "the manifest names an unexpected file"
    db_path = os.path.join(folder, name)
    try:
        if os.path.islink(db_path) or os.path.getsize(db_path) != manifest.get("size"):
            return "tampered", "the database is a link or has the wrong size"
        seen = _offline_stat_mark(key, manifest, db_path)
        if seen is not None and _offline_seen_ok(folder, seen):
            return "ok", db_path        # the same file, unchanged since its full check
        digest = hashlib.sha256()
        with open(db_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError as exc:
        return "tampered", f"the database could not be read ({type(exc).__name__})"
    if not hmac.compare_digest(digest.hexdigest(), str(manifest.get("sha256"))):
        return "tampered", "the database does not match its manifest"
    if seen is not None:
        _offline_remember(folder, seen)
    return "ok", db_path


_OFFLINE_SEEN = "blocklist.verified"
# File times move in ticks (about 1 ms here, coarser elsewhere): two writes in
# one tick leave the same inode, size, mtime and ctime. A file is only
# remembered once its last change is this much older than the clock, so any
# later write lands in a newer tick (git's "racily clean" rule). A clock behind
# the file's times makes the age negative: no mark, the hash runs.
_OFFLINE_SETTLE_NS = 2 * 10 ** 9


def _offline_stat_mark(key, manifest, db_path):
    """A MAC over the manifest and the database file's identity (inode, size,
    mtime, ctime). Any write to the file changes its ctime, which an ordinary
    user cannot set back, so a match means: the file whose hash was checked."""
    import hmac
    try:
        st = os.stat(db_path)
    except OSError:
        return None
    if os.name == "nt" or not st.st_ino:
        return None                     # no stable inode/ctime there: hash every time
    if time.time_ns() - max(st.st_mtime_ns, st.st_ctime_ns) < _OFFLINE_SETTLE_NS:
        return None                     # changed just now: a write in the same timestamp tick
                                        # would keep this identity, so hash every time (BUILD-9)
    ident = "%s:%s:%d:%d:%d:%d" % (manifest.get("mac"), manifest.get("db"), st.st_ino, st.st_size,
                                   st.st_mtime_ns, st.st_ctime_ns)
    return hmac.new(key, ident.encode("utf-8"), "sha256").hexdigest()


def _offline_seen_ok(folder, mark):
    import hmac
    try:
        with open(os.path.join(folder, _OFFLINE_SEEN), "rb") as handle:
            return hmac.compare_digest(handle.read(200).strip(), mark.encode("ascii"))
    except Exception:  # lint: allowed-silent(no note, or a damaged one: the full hash check runs)
        return False


def _offline_remember(folder, mark):
    path = os.path.join(folder, _OFFLINE_SEEN)
    try:
        tmp = "%s.%d.tmp" % (path, os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(mark)
        os.replace(tmp, path)
    except OSError as exc:
        _warn(f"offline blocklist check not remembered ({type(exc).__name__}) — it is re-run each time")


def _offline_lookup(eco, name, version):
    """The offline blocklist's answer, before any network call:
    None (no list, or not on it) | {"status": "blocked", ...} |
    {"status": "listed_some", "affected": [...]} (some versions listed; the
    hosted lookup decides, and blocks if it cannot)."""
    state, detail = _offline_db()
    if state == "missing":
        return None
    if state == "tampered":
        return {"status": "blocked", "why": "offline_tampered", "detail": detail, "local": True}
    try:
        import pathlib
        import sqlite3
        uri = pathlib.Path(detail).as_uri() + "?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True)
        try:
            conn.execute("PRAGMA mmap_size=268435456")
            row = conn.execute("SELECT versions, advisory FROM entries WHERE eco = ? AND name = ?",
                               (eco, normalize(eco, name))).fetchone()
        finally:
            conn.close()
    except Exception as exc:       # a verified list that cannot be read (no sqlite3, a broken file): never "not listed"
        _warn(f"offline blocklist could not be read ({type(exc).__name__}) — blocking, not guessing")
        return {"status": "blocked", "why": "offline_error", "local": True}
    if row is None:
        return None
    versions, advisory = row
    advisory = advisory if isinstance(advisory, str) and _SAFE_ADVISORY.match(advisory) else None
    if versions == "*":
        return {"status": "blocked", "advisory": advisory, "local": True, "offline": True}
    specs = [v for v in str(versions).split("\n") if v]
    if version and _offline_version_listed(version, specs, eco):
        return {"status": "blocked", "advisory": advisory, "local": True, "offline": True}
    return {"status": "listed_some", "advisory": advisory, "affected": specs[:8], "specs": specs}


def _offline_after_hosted(eco, name, version, result, offline):
    """Some versions are on the offline list. Whatever the hosted lookup said,
    the version that would install is checked against it too (the hosted list
    can lag the offline one); if that version cannot be worked out, block."""
    target = version or result.get("resolved_version")
    if not target and result["status"] == "ok":
        target = _latest_version(eco, name, 6.0)
    blocked = {"status": "blocked", "advisory": result.get("advisory") or offline.get("advisory"),
               "affected": offline.get("affected") or result.get("affected") or [],
               "registry": result.get("registry")}
    if target:
        listed = _offline_version_listed(target, offline.get("specs") or [], eco)
        if listed:
            return dict(blocked, local=True, offline=True, resolved_version=target)
        if listed is False or result["status"] == "ok":
            return dict(result, resolved_version=result.get("resolved_version") or (target if not version else None))
        return result if version else dict(blocked, why="version_unresolved")
    if version:
        return result
    return dict(blocked, why="version_unresolved")     # unpinned and the version is unknown


_PEP440 = re.compile(
    r"^\s*v?(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)"
    r"(?P<pre>[-_.]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>[0-9]+)?)?"
    r"(?P<post>-(?P<post_n1>[0-9]+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?)?"
    r"(?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\s*$", re.I)
_PRE_NAMES = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}


def _pep440(version):
    """pip's standard (PEP 440) form of a version, or None if it is not one:
    `1.0.0-rc1`, `1.0.0.rc1`, `1.0c1` and `1.0.0rc1` all → `1rc1`; trailing
    `.0`s, a `v` prefix, a zero epoch and a `+local` part do not count."""
    if not isinstance(version, str) or not version.isascii() or len(version) > 256:
        return None
    match = _PEP440.match(version)
    if not match:
        return None
    release = [int(part) for part in match.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    out = ".".join(str(part) for part in release)
    if int(match.group("epoch") or 0):
        out = "%d!%s" % (int(match.group("epoch")), out)
    if match.group("pre_l"):
        label = match.group("pre_l").lower()
        out += "%s%d" % (_PRE_NAMES.get(label, label), int(match.group("pre_n") or 0))
    if match.group("post"):
        out += ".post%d" % int(match.group("post_n1") or match.group("post_n2") or 0)
    if match.group("dev"):
        out += ".dev%d" % int(match.group("dev_n") or 0)
    return out


def _same_version(eco, a, b):
    """Do two version strings name the same release? pip compares PEP 440
    forms; npm (and anything not PEP 440) the hook's plain canonical form."""
    a, b = str(a).strip().lstrip("="), str(b).strip().lstrip("=")      # `==1.0` as listed
    if eco == "pip":
        pa, pb = _pep440(a), _pep440(b)
        if pa is not None and pb is not None:
            return pa == pb
    return _canon_version(a) == _canon_version(b)


def _numeric_version(text):
    """`1.2.3` → (1, 2, 3); anything not purely numeric → None (not compared)."""
    canon = _canon_version(text)
    parts = canon.split(".")
    if canon and all(p.isascii() and p.isdigit() and len(p) <= 64 for p in parts):
        return tuple(int(p) for p in parts)
    return None


def _offline_version_listed(version, specs, eco="pip"):
    """True when `version` is on the offline list's specs (`==x`, `<x`,
    `>=x`, `>=x,<y`), False when it is not, None when a range could not be
    compared (a non-numeric version on either side)."""
    unknown = False
    want = _numeric_version(version)
    for spec in specs:
        if spec.startswith("=="):
            if _same_version(eco, spec[2:], version):
                return True
            continue
        bounds = [b.strip() for b in spec.split(",") if b.strip()]
        if want is None or not bounds:
            unknown = True
            continue
        inside = True
        for bound in bounds:
            op = next((o for o in ("<=", ">=", "<") if bound.startswith(o)), None)
            other = _numeric_version(bound[len(op):]) if op else None
            if other is None:
                inside = None
                break
            if (op == ">=" and want < other) or (op == "<" and not want < other) \
                    or (op == "<=" and want > other):
                inside = False
        if inside is None:
            unknown = True
        elif inside:
            return True
    return None if unknown else False


def _local_list_unreadable():
    """True when the shipped blocklist file is there but cannot be read
    (corrupt, too large, unreadable): `_locally_blocked` then answers False
    without knowing, and the verdict cache must not rely on that answer."""
    path = os.path.join(_state_dir(), "known_bad_packages.json")
    try:
        if not os.path.lexists(path):
            return False
        if os.path.getsize(path) >= 20_000_000:
            return True
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return not isinstance(data, dict) or not all(isinstance(v, (dict, list))
                                                     for v in data.values())
    except (OSError, ValueError, UnicodeDecodeError):
        return True


def _api_lookup(eco, name, version, token, timeout):
    import urllib.error
    import urllib.parse
    import urllib.request
    query = {"name": name, "ecosystem": eco}
    if version:
        query["version"] = version
    headers = {"User-Agent": USER_AGENT}
    if token and _apibase.token_allowed():
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(API_URL + "?" + urllib.parse.urlencode(query), headers=headers)
    http_ok = True
    try:
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = json.loads(response.read(200_000).decode())
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return {"status": "unverified", "why": "quota"}
            http_ok = False
            try:
                body = json.loads(exc.read(200_000).decode())
            except (ValueError, OSError):
                return {"status": "unverified", "why": "server"}
    except (urllib.error.URLError, OSError):
        return {"status": "unverified", "why": "offline"}
    except ValueError:
        return {"status": "unverified", "why": "server"}
    if not isinstance(body, dict):
        return {"status": "unverified", "why": "server"}
    verdict = str(body.get("verdict") or "").upper()
    ids = body.get("advisory_ids") or []
    advisory = next((str(a) for a in ids if _SAFE_ADVISORY.match(str(a))), None) \
        if isinstance(ids, list) else None
    age = body.get("threat_data_age_hours")
    age = float(age) if isinstance(age, (int, float)) and not isinstance(age, bool) else None
    size = body.get("threat_database_size")
    size = size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else None
    since = str(body.get("first_seen") or "")[:10]
    since = since if len(since) == 10 and since[:4].isdigit() and since[4] == "-" else None
    extra = {"feed_age_h": age, "feed_size": size}
    if verdict in ("BLOCKED", "DANGEROUS"):
        if body.get("version_specific") is True and not version:
            return dict(extra, status="version_needed", advisory=advisory,
                        listed_since=since, affected=_safe_specs(body.get("affected_versions")))
        return dict(extra, status="blocked", advisory=advisory, listed_since=since)
    if verdict == "SUSPICIOUS":
        return dict(extra, status="suspicious")
    state = body.get("status")
    # Every verdict maps explicitly. "No known threat" needs the one answer
      # that means a completed lookup with no match; any other UNKNOWN, an
      # unrecognised verdict string, or a non-200 answer is "not checked".
    if verdict == "UNKNOWN" and http_ok and state == "not_in_threat_database":
        return dict(extra, status="ok")
    why = {"stale_data": "stale", "unsupported_ecosystem": "ecosystem"}.get(state, "server")
    # `answered`: the server did reply (HTTP 200) with something not mapped
    # above — an answer not understood, which the verdict cache never covers.
    return dict(extra, status="unverified", why=why, answered=http_ok)


def _blocklist_only_lookup(eco, name, version, timeout, quiet=False):
    """When the metered lookup is out of quota, ask the unmetered blocklist
    route. A hit is always a block. A miss only counts as a completed lookup
    when the server says its list is fresh (`"fresh": true`) — today it does
    not report that, so a miss stays "not checked" and the user is asked."""
    import urllib.error
    import urllib.parse
    import urllib.request
    query = {"ecosystem": eco}
    if version:
        query["version"] = version
    url = (API_URL.rsplit("/", 1)[0] + "/blocklist/" + urllib.parse.quote(name, safe="")
           + "?" + urllib.parse.urlencode(query))
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=min(timeout, 6.0)) as response:
            body = json.loads(response.read(200_000).decode())
    except (urllib.error.URLError, OSError, ValueError) as exc:
        if not quiet:
            _warn(f"quota used up and the blocklist-only lookup failed ({type(exc).__name__})")
        return None
    if not isinstance(body, dict):
        return None
    if body.get("blocked") is True:
        ids = body.get("advisory_ids") if isinstance(body.get("advisory_ids"), list) else []
        advisory = next((str(a) for a in ids if _SAFE_ADVISORY.match(str(a))), None)
        if str(body.get("verdict") or "").upper() == "SUSPICIOUS":
            return {"status": "suspicious"}
        if body.get("version_specific") is True and not version:
            return {"status": "version_needed", "advisory": advisory,
                    "affected": _safe_specs(body.get("versions"))}
        return {"status": "blocked", "advisory": advisory}
    if body.get("blocked") is False and body.get("fresh") is True:
        age, size = body.get("threat_data_age_hours"), body.get("threat_database_size")
        return {"status": "ok",
                "feed_age_h": float(age) if isinstance(age, (int, float)) and not isinstance(age, bool) else None,
                "feed_size": size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else None}
    if body.get("blocked") is False:
        # The server answered "not listed" without saying its list is current.
        return {"status": "miss_unconfirmed"}
    return None


def _shadow_lookup(pkg, timeout=4.0):
    """Is a shadow candidate on the blocklist? Uses only the list that ships
    with stillrunning and the unmetered blocklist route — never the metered
    lookup, never the registry. Anything but a hit is "nothing"."""
    if _locally_blocked(pkg["eco"], pkg["name"]):
        return {"status": "blocked", "advisory": None, "local": True}
    return _blocklist_only_lookup(pkg["eco"], pkg["name"], pkg.get("version"), timeout,
                                  quiet=True) or {"status": "unverified", "why": "server"}


def _on_registry(eco, name, timeout):
    """False only on a definite 404; None when the probe itself failed."""
    import urllib.error
    import urllib.parse
    import urllib.request
    if eco == "pip":
        url = f"https://pypi.org/pypi/{urllib.parse.quote(name, safe='')}/json"
    else:
        url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="HEAD")
    try:
        with urllib.request.urlopen(request, timeout=timeout):
            return True
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        _warn(f"registry probe for {name} answered HTTP {exc.code} — existence not checked")
    except (urllib.error.URLError, OSError) as exc:
        _warn(f"registry probe for {name} failed ({type(exc).__name__}) — existence not checked")
    return None


_SAFE_SPEC = re.compile(r"^(?:[=<>!~]{1,3}\s*)?([A-Za-z0-9][A-Za-z0-9._+!*-]{0,63})$")
_SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]{0,63}$")


def _safe_specs(value, limit=200):
    """Version specifiers from a server answer, as plain version strings.
    Anything that is not a simple specifier is dropped (no outside prose)."""
    out = []
    for item in value if isinstance(value, list) else []:
        match = _SAFE_SPEC.match(item) if isinstance(item, str) else None
        if match and match.group(1) != "any":
            out.append(match.group(1))
    return out[:limit]


def _canon_version(version):
    """One spelling for versions that mean the same release: `v1.2.0`,
    `1.2`, `1.02.0` and `1.2.0+local` all name 1.2."""
    text = str(version or "").strip().lower().lstrip("=v").split("+", 1)[0]
    if "!" in text and text.split("!", 1)[0].strip("0") == "":
        text = text.split("!", 1)[1]                      # epoch 0 is the default
    parts = [str(int(p)) if p.isascii() and p.isdigit() and len(p) <= 64 else p for p in text.split(".")]
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    return ".".join(parts)


def _odd_pin(version, eco=None):
    """A pin that could be another spelling of a listed version."""
    if eco == "pip" and _pep440(str(version)) not in (None, str(version)):
        return True                     # `1.0.0-rc1`, `1.0.0.rc1`, `1.0c1` for a listed 1.0.0rc1
    return _canon_version(version) != str(version) or str(version).count(".") < 2


def _latest_version(eco, name, timeout):
    """The version an unpinned install would fetch from the public registry
    right now, or None when that cannot be established."""
    import urllib.error
    import urllib.parse
    import urllib.request
    if eco == "pip":
        url = f"https://pypi.org/pypi/{urllib.parse.quote(name, safe='')}/json"
    else:
        url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}/latest"
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                                       "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read(30_000_000).decode())
        version = (body.get("info") or {}).get("version") if eco == "pip" else body.get("version")
    except (urllib.error.URLError, OSError, ValueError, AttributeError) as exc:
        _warn(f"could not work out the latest version of {name} ({type(exc).__name__})")
        return None
    return version if isinstance(version, str) and _SAFE_VERSION.match(version) else None


def _query(eco, name, version, token, timeout):
    """Metered lookup, falling back to the unmetered blocklist route on quota."""
    result = _api_lookup(eco, name, version, token, timeout)
    if result["status"] == "unverified" and result.get("why") == "quota":
        fallback = _blocklist_only_lookup(eco, name, version, timeout)
        if fallback and fallback.get("status") != "miss_unconfirmed":
            result = fallback
    return result


def _resolve_version_needed(eco, name, first, token, timeout):
    """The list names specific bad versions and the command named none: find
    the version that would be installed and ask about exactly that one."""
    affected = first.get("affected") or []
    latest = _latest_version(eco, name, min(timeout, 6.0))
    if latest is None:
        # Listed for some versions, and the one that would install cannot be
        # worked out: assume the worst (the MCP server blocks here too).
        return {"status": "blocked", "why": "version_unresolved", "affected": affected,
                "advisory": first.get("advisory")}
    second = _query(eco, name, latest, token, timeout)
    if second["status"] == "version_needed":      # a server that ignored the version
        second = dict(second, status="blocked")
    return dict(second, resolved_version=latest, affected=affected)


def _override_outcome(eco, name, version, timeout):
    """The user allowed this package. That stands unless the package is on the
    blocklist: an override must never be a quiet way round a known threat, so
    that case is put to a person. Uses the unmetered route (no quota cost)."""
    if _locally_blocked(eco, name):
        return {"status": "override_blocked", "advisory": None, "local": True}
    offline = _offline_lookup(eco, name, version)
    if offline and offline.get("why") == "offline_tampered":
        return offline                    # a list that fails its check blocks every install, overrides too
    if offline and offline["status"] in ("blocked", "listed_some"):
        return {"status": "override_blocked", "advisory": offline.get("advisory"), "local": True,
                "affected": offline.get("affected") or []}
    probe = _blocklist_only_lookup(eco, name, version, timeout)
    if probe is None:
        # No answer at all (offline, rate-limited, garbage): the override cannot
        # be shown to be harmless, so a person decides.
        return {"status": "unverified", "why": "override_unchecked"}
    if probe.get("status") in ("blocked", "suspicious", "version_needed"):
        return {"status": "override_blocked", "advisory": probe.get("advisory"),
                "affected": probe.get("affected") or []}
    return {"status": "override"}


def lookup(pkg, token=None, timeout=8.0):
    """One package → {"status": ok|blocked|suspicious|unverified|not_found|override|
    override_blocked, ...}.

    `pkg["version"]` is an exact pin or None. `pkg["spec"]` (a range, tag or
    wildcard) or `pkg["uncertain"]` (a flag such as --pre or a constraints
    file is in force) mean the version that would be installed is NOT simply
    the latest one."""
    eco, name, version = pkg["eco"], pkg["name"], pkg.get("version")
    if consume_override(eco, name):
        return _override_outcome(eco, name, version, timeout)
    if _locally_blocked(eco, name):
        return {"status": "blocked", "advisory": None, "local": True}
    offline = _offline_lookup(eco, name, version)
    if offline and offline["status"] == "blocked":
        return dict(offline, registry=None)            # no network call at all
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as pool:
        api = pool.submit(_query, eco, name, version, token, timeout)
        registry = pool.submit(_on_registry, eco, name, min(timeout, 6.0))
        result, exists = api.result(), registry.result()
    if result["status"] == "version_needed":
        if pkg.get("spec") or pkg.get("uncertain"):
            # Some versions are listed and the command names a range, a tag or a
            # flag that changes what resolves: "latest" is not the answer.
            result = {"status": "unverified", "why": "version_range",
                      "affected": (result.get("affected") or [])[:8],
                      "advisory": result.get("advisory"),
                      "feed_age_h": result.get("feed_age_h"),
                      "feed_size": result.get("feed_size")}
        else:
            result = _resolve_version_needed(eco, name, result, token, timeout)
            result = dict(result, affected=(result.get("affected") or [])[:8])
    elif version and result["status"] == "ok" and _odd_pin(version, eco):
        # `==1.14.1.0`, `==1.14` or `v1.14.1` can be another spelling of a
        # listed version that a plain text match on the server would miss.
        probe = _blocklist_only_lookup(eco, name, None, timeout)
        if probe and probe.get("status") == "version_needed" and any(
                _same_version(eco, version, bad)
                for bad in probe.get("affected") or []):
            result = dict(result, status="blocked", advisory=probe.get("advisory"))
    result = dict(result, registry=exists)
    if offline and offline["status"] == "listed_some" and result["status"] in ("ok", "unverified"):
        if pkg.get("spec") or pkg.get("uncertain"):
            if not version:
                # A range, a wildcard, --pre or a constraints file: which version
                # resolves is not "latest", and some are listed offline. The hosted
                # list may lag, so its "ok" is not enough: a person decides.
                result = dict(result, status="unverified", why="version_range",
                              advisory=result.get("advisory") or offline.get("advisory"),
                              affected=offline.get("affected") or [])
        else:
            result = _offline_after_hosted(eco, name, version, result, offline)
    if result["status"] == "ok" and exists is False:
        result["status"] = "not_found"
    return result


# ─────────────────────── known vulnerabilities (OSV.dev) ───────────────────────
CVE_CHECK_ENV = "STILLRUNNING_CVE_CHECK"
CVE_TIMEOUT_S = 5.0
CVE_CACHE_FRESH_S = 24 * 3600
_OSV = []


def cve_check_enabled():
    """Default ON. STILLRUNNING_CVE_CHECK=0 switches the install-time check off."""
    return os.environ.get(CVE_CHECK_ENV, "1").strip().lower() not in ("0", "false", "no", "off")


def cve_answer(pkg):
    """cve_lookup(pkg), where a crash is "could not run", never a pass."""
    try:
        return cve_lookup(pkg)
    except Exception as exc:
        _warn(f"vulnerability check for {pkg.get('name')} crashed ({type(exc).__name__})")
        return {"status": "failed", "why": "error"}


def cve_finding(pkg, cve=None):
    """The vulnerability check for `stillrunning scan` and the pip wrapper
    (BUG-48), with the same rules as decide(). → None when nothing is to be said
    (nothing found, or the check is switched off), else (kind, text):
      "held"       — a critical (or unknown-severity) known vulnerability in
                     reach: a person decides; STILLRUNNING_ALLOW_UNVERIFIED does not apply
      "unverified" — the check could not run: approval needed, the opt-out applies
      "note"       — a non-critical known vulnerability: shown, not held.
    `cve`: an answer already fetched (cve_lookup's result), to judge instead
    of asking again — `scan-manifest` fetches its own, under one deadline."""
    if not cve_check_enabled():
        return None
    if cve is None:
        cve = cve_answer(pkg)
    cve = cve if isinstance(cve, dict) else {}
    name = pkg.get("name")
    vuln_pkg = dict(pkg, version=str(cve.get("resolved_version") or pkg.get("version") or "") or None)
    kind, evidence = _cve_report(cve, vuln_pkg)
    if kind in ("critical", "unknown_severity"):
        top = cve["top"]
        key = "cve_critical" if kind == "critical" else "cve_unknown"
        return "held", (explain(key + "_fixed", name=name, version=vuln_pkg["version"],
                                advisory=top["id"], fixed=top["fixed"]) if top.get("fixed") else
                        explain(key + "_nofix", name=name, version=vuln_pkg["version"],
                                advisory=top["id"]))
    if kind == "failed" and (cve.get("some") or {}).get("id"):
        some = cve["some"]
        return "held", explain("cve_some_critical" if some.get("severity") == "CRITICAL"
                               else "cve_some_unknown", name=name, cve_why=cve.get("why"),
                               advisory=some["id"])
    if kind == "failed":
        return "unverified", evidence["text"]
    if kind == "noncritical":
        return "note", evidence["text"]
    return None


def _osv_module():
    """osv.py, loaded only when an install is checked (bare-script safe)."""
    if not _OSV:
        try:
            from stillrunning import osv as module
        except ImportError:
            import importlib.util
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "osv.py")
            spec = importlib.util.spec_from_file_location("stillrunning_osv", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        _OSV.append(module)
    return _OSV[0]


def _cve_cached(eco, name, version, now=None):
    """Clusters saved by `stillrunning cve --refresh` for exactly this
    name+version, when that refresh is under 24 hours old; else None."""
    now = time.time() if now is None else now
    key = f"{eco}:{normalize(eco, name)}@{version}"
    try:
        with open(os.path.join(_state_dir(), "cve_state.json"), encoding="utf-8") as handle:
            doc = json.load(handle)
        projects = doc.get("projects") if doc.get("schema") == 2 else None
        for entry in (projects or {}).values():
            feed = entry.get("feed_updated_at") if isinstance(entry, dict) else None
            # a fact about a package version, whichever project's refresh found it;
            # only from a refresh under a day old and not dated in the future
            if (not isinstance(feed, (int, float)) or isinstance(feed, bool)
                    or not -120 <= now - feed <= CVE_CACHE_FRESH_S):
                continue
            found = (entry.get("results") or {}).get(key)
            if isinstance(found, list) and all(isinstance(c, dict) for c in found):
                return found
    except FileNotFoundError:
        return None
    except (OSError, ValueError, AttributeError) as exc:
        _warn(f"cve_state.json unreadable ({type(exc).__name__}) — asking OSV.dev directly")
        return None
    return None


def _cve_verdict(clusters, version, resolved=None):
    osv = _osv_module()
    clean = []
    for c in clusters:
        vid = str(c.get("id") or "")
        if not osv.SAFE_ID.match(vid):
            continue
        sev = c.get("severity") if c.get("severity") in osv.SEVERITIES else None
        fixed = c.get("fixed") if isinstance(c.get("fixed"), str) and \
            osv.SAFE_VERSION.match(c["fixed"]) else None
        clean.append({"id": vid, "severity": sev, "fixed": fixed})
    out = {"version": version, "vulns": clean}
    if resolved:
        out["resolved_version"] = resolved
    crit = [c for c in clean if c["severity"] == "CRITICAL"]
    if crit:
        return dict(out, status="critical", top=crit[0])
    unknown = [c for c in clean if c["severity"] is None]
    if unknown:                      # uncertainty holds: it could be critical
        return dict(out, status="unknown_severity", top=unknown[0])
    if clean:
        return dict(out, status="noncritical", top=clean[0])
    return dict(out, status="none")


def cve_lookup(pkg, timeout=CVE_TIMEOUT_S, now=None, latest_fn=None):
    """Known vulnerabilities for the version this install would fetch.
    → {"status": critical|noncritical|none|none_any|failed, ...}.

    An exact pin is checked as that version. An unpinned install is first
    asked about every version; only when some version has a CRITICAL
    vulnerability is the version that would be installed worked out (the
    same registry lookup the blocklist check uses) and checked. A range, a
    tag or a flag that changes what resolves cannot be worked out: if some
    version is critical, the check could not run for this one."""
    eco, version = pkg["eco"], pkg.get("version")
    name = normalize(eco, pkg["name"])
    osv = _osv_module()
    latest_fn = latest_fn or _latest_version

    def at(v):
        cached = _cve_cached(eco, name, v, now)
        if cached is not None:
            return cached, None
        records, why = osv.query_package(eco, name, v, timeout)
        if why:
            return None, why
        return osv.cluster([osv.summarize(r, eco, name, v) for r in records], v), None

    if version:
        clusters, why = at(version)
        if why:
            return {"status": "failed", "why": why, "version": version}
        return _cve_verdict(clusters, version)
    records, why = osv.query_package(eco, name, None, timeout)
    if why:
        return {"status": "failed", "why": why}
    worry = [c for c in osv.cluster([osv.summarize(r, eco, name, None) for r in records])
             if c["severity"] in ("CRITICAL", None)]
    if not worry:
        return {"status": "none_any"}
    worry.sort(key=lambda c: c["severity"] != "CRITICAL")
    some = {"id": worry[0]["id"], "severity": worry[0]["severity"]}
    if pkg.get("spec") or pkg.get("uncertain"):
        return {"status": "failed", "why": "range", "some": some}
    latest = latest_fn(eco, name, timeout)
    if latest is None:
        return {"status": "failed", "why": "version", "some": some}
    clusters, why = at(latest)
    if why:
        return {"status": "failed", "why": why, "version": latest}
    return _cve_verdict(clusters, latest, resolved=latest)


# ─────────────────────────────── rendering ───────────────────────────────
_COLORS = {"green": "\033[32m", "yellow": "\033[33m", "red": "\033[1;31m", "dim": "\033[2m"}


def _paint(text, color, enabled):
    return f"{_COLORS[color]}{text}\033[0m" if enabled else text


def _color_enabled():
    return (os.environ.get("STILLRUNNING_COLOR", "") in ("1", "true", "yes")
            and not os.environ.get("NO_COLOR"))


def _label(pkg):
    version = f" {pkg['version']}" if pkg.get("version") else ""
    return f"{pkg['name']}{version} ({pkg['eco']})"


def _held_line(lines, ok_at, ok_ms, ok_detail, subject, detail, color):
    """QA X2-4: one verdict per package. A package whose blocklist check
    passed (its ✓ line at lines[ok_at], saying ok_detail) and whose
    vulnerability check then needs a person gets ONE ⚠ line, with all the
    ✓ line said as a detail."""
    if ok_at is None:
        lines.append(status_line("unverified", subject, detail, None, color))
    else:
        lines[ok_at] = status_line("unverified", subject,
                                   f"{detail} · blocklist: {ok_detail}", ok_ms, color)


def status_line(kind, subject, detail, ms=None, color=False):
    """The compact one-liner. kind: ok | unverified | blocked | note."""
    mark, paint = {"ok": ("✓", "green"), "unverified": ("⚠", "yellow"),
                   "blocked": ("✗ BLOCKED", "red"), "note": ("·", "dim")}[kind]
    took = f" · {int(ms)} ms" if ms is not None else ""
    return f"{SHIELD} stillrunning {_paint(mark, paint, color)} {subject} — {detail}{took}"


_REMEMBERED = []


def _remembered_module():
    """The store of commands the user chose not to be asked about again
    (stillrunning/remembered.py), or None when it is not installed. The hook
    runs as a bare script, so the sibling file is loaded by path then."""
    if _REMEMBERED:
        return _REMEMBERED[0]
    module = None
    try:
        from stillrunning import remembered as module
    except ImportError:
        # Bare script (python -I -S): the package is not importable. remembered.py
        # imports this module relatively, so stand in for the package and hand
        # it the module that is already running.
        here = os.path.dirname(os.path.abspath(__file__))
        if os.path.exists(os.path.join(here, "remembered.py")):
            try:
                import importlib
                import types
                if "stillrunning" not in sys.modules:
                    package = types.ModuleType("stillrunning")
                    package.__path__ = [here]
                    sys.modules["stillrunning"] = package
                sys.modules.setdefault("stillrunning.claude_hook", sys.modules[__name__])
                module = importlib.import_module("stillrunning.remembered")
            except Exception as exc:
                _warn(f"remembered commands could not be loaded ({type(exc).__name__}: {exc}) — "
                      "you will be asked as usual")
                module = None
    _REMEMBERED.append(module)
    return module


def command_id(command, cwd):
    """Identity of one exact command in one folder (see remembered.command_id)."""
    try:
        module = _remembered_module()
        if module is not None:
            return module.command_id(command, cwd)
    except Exception as exc:
        _warn(f"remembered-commands module failed ({type(exc).__name__}: {exc}) — using the built-in id")
    import hashlib
    where = os.path.realpath(cwd) if cwd else ""
    return hashlib.sha256(((command or "").strip() + "\0" + where)
                          .encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _remembered_on(cmd_id):
    """None when this command is not remembered (or the store cannot be
    read); otherwise the day it was allowed, or "" when the store has no date."""
    try:
        module = _remembered_module()
        if module is None or not module.is_remembered(cmd_id):
            return None
        module.touch(cmd_id)
        return _remembered_day(module, cmd_id)
    except Exception as exc:    # any fault in the store → not remembered: the user is asked
        _warn(f"remembered-commands store failed ({type(exc).__name__}: {exc}) — asking as usual")
        return None


def _remembered_day(module, cmd_id):
    """The day the command was remembered, as YYYY-MM-DD, or "" when the
    store does not say. Display only."""
    try:
        if hasattr(module, "remembered_on"):
            when = module.remembered_on(cmd_id)
        else:
            added = (module._load().get(cmd_id) or {}).get("added_at")
            when = time.strftime("%Y-%m-%d", time.localtime(added)) if isinstance(
                added, (int, float)) and not isinstance(added, bool) else ""
    except Exception as exc:
        _warn(f"could not read when this command was remembered ({type(exc).__name__})")
        return ""
    return when if isinstance(when, str) and re.match(r"^\d{4}-\d{2}-\d{2}$", when) else ""


# Remembered commands are OFF. The 2026-11-15 review showed that an ask about
# something the hook could not read (a web script, a variable, a file the
# command rewrites) stayed allowed after its content changed, and that the
# record a "remember" relies on is written before anyone has approved. Until
# the feature is redesigned no decision is rememberable and the store is never
# consulted. Tests that exercise the old path set this True.
REMEMBER_ENABLED = False

# Lookup outcomes that are not "an identifiable package threat or an unknown":
# only with these may an ask be remembered for the exact command.
_REMEMBERABLE_STATUS = ("ok", "override", "not_found")


def _safe_adv(value):
    value = str(value or "")
    return value if _SAFE_ADVISORY.match(value) else "an advisory"


def _cve_report(cve, pkg):
    """→ (kind, one evidence item) for a vulnerability-check outcome."""
    status, version = cve.get("status"), pkg.get("version") or ""
    if status in ("critical", "noncritical", "unknown_severity"):
        top = cve.get("top") or {}
        fixed = top.get("fixed")
        fix = f"; {fixed} fixes it" if isinstance(fixed, str) and _SAFE_VERSION.match(fixed) else ""
        return status, _ev("vulnerability", "found", "cve_found", version=version,
                           advisory=str(top.get("id")), severity=top.get("severity"), fix=fix)
    if status == "none":
        return "none", _ev("vulnerability", "nothing_found", "cve_none", version=version)
    if status == "none_any":
        return "none", _ev("vulnerability", "nothing_found", "cve_none_any")
    return "failed", _ev("vulnerability", "not_checked", "cve_not_checked",
                         cve_why=cve.get("why") or "error")


# ─────────────────────────── local verdict cache ───────────────────────────
# stillrunning/verdict_cache.py. It may only answer for an exact, hash-pinned
# release that passed both checks on this machine before, and only when a
# live check could not complete now. No network; see that module.
_VCACHE = []


def _verdict_cache():
    """The verdict cache module, or None when switched off or not loadable."""
    try:
        if not _VCACHE:
            try:
                from stillrunning import verdict_cache as module
            except ImportError:
                import importlib.util
                path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verdict_cache.py")
                spec = importlib.util.spec_from_file_location("stillrunning_verdict_cache", path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
            _VCACHE.append(module)
        module = _VCACHE[0]
        return module if module.enabled() else None
    except Exception as exc:  # no cache is the normal behaviour: every package is checked
        _warn(f"verdict cache could not be loaded ({type(exc).__name__}) — not used")
        return None


def _local_cve_held(eco, name, version):
    """Does the saved CVE state (any refresh, any age) hold this exact
    version — a critical or unknown-severity vulnerability? Unreadable → True."""
    key = f"{eco}:{normalize(eco, name)}@{version}"
    try:
        with open(os.path.join(_state_dir(), "cve_state.json"), encoding="utf-8") as handle:
            doc = json.load(handle)
        for entry in ((doc.get("projects") or {}) if isinstance(doc, dict) else {}).values():
            found = (entry.get("results") or {}).get(key) if isinstance(entry, dict) else None
            if found is None:
                continue
            if not isinstance(found, list) or not all(isinstance(c, dict) for c in found):
                return True
            if _cve_verdict(found, version)["status"] in ("critical", "unknown_severity"):
                return True
        return False
    except FileNotFoundError:
        return False
    except Exception as exc:
        _warn(f"cve_state.json unreadable ({type(exc).__name__}) — verdict cache not used")
        return True


def _cache_serve(packages, results, cve_results, cve_ran, unverifiable, protect, blocked, now):
    """→ {package index: cached verdict} for the packages the local verdict
    cache answers: an exact hash-pinned release, verified here before and
    unexpired, whose live check could not complete now — and nothing else."""
    vc = _verdict_cache()
    if vc is None or protect or unverifiable:
        return {}
    if _local_list_unreadable():
        _warn("local blocklist unreadable — verdict cache not used")
        return {}
    if _offline_db()[0] == "tampered":
        return {}                       # nothing is answered from memory while the list fails its check
    served, ttl = {}, None
    for index, pkg in enumerate(packages):
        if not vc.cacheable(pkg):
            continue
        outcome, cve = results[index][0], cve_results.get(index)
        eco, name, version = pkg["eco"], normalize(pkg["eco"], pkg["name"]), pkg["version"]
        if cve_ran and (cve is None or vc.cve_held(cve)):
            continue
        cve_could = cve_ran and vc.cve_could_not(cve)
        cve_clear = (not cve_ran) or vc.cve_completed_clear(cve, version)
        if not ((vc.blocklist_could_not(outcome) and (cve_could or cve_clear))
                or (vc.blocklist_completed_clear(outcome) and cve_could)):
            continue
        if (eco, name) in blocked or _locally_blocked(eco, name) or _local_cve_held(eco, name, version):
            continue
        if _offline_lookup(eco, name, version):
            continue                    # on the offline list (any version): never served from memory
        ttl = vc.ttl_seconds(warn=_warn) if ttl is None else ttl
        entry = vc.find(_state_dir(), eco, name, version, pkg["hash"], now, ttl, _warn)
        if entry:
            served[index] = dict(entry, blocklist_live=outcome.get("status") == "ok")
    return served


def _cache_line(entry, now):
    vc = _verdict_cache() or _VCACHE[0]
    age = vc.age_text(now - entry["verified_at"])
    if entry.get("blocklist_live"):
        return f"no known threat (vulnerability check from this machine {age}; not re-run now)"
    return f"no known threat (verified on this machine {age}; not re-checked now)"


def _cache_evidence(entry, now):
    vc = _verdict_cache() or _VCACHE[0]
    algo, _, digest = str(entry.get("artifact") or "").partition(",")[0].partition(":")
    redo = ("the vulnerability check" if entry.get("blocklist_live") else "the checks")
    return {"check": "local_cache", "status": "info",
            "text": (f"Local verdict cache: this exact version and file hash ({algo}:{digest[:12]}…) "
                     f"had no blocklist match and no held vulnerability on this machine "
                     f"{vc.age_text(now - entry['verified_at'])}; {redo} could not run now and "
                     "were not repeated")}


def _cache_update(packages, results, cve_results, cve_ran, unverifiable, protect, blocked,
                  served, now, denied=False):
    """After a decision: drop verdicts that a live answer contradicts, and
    store new ones for exact hash-pinned releases that passed both checks."""
    vc = _verdict_cache()
    if vc is None:
        return
    state = _state_dir()
    for eco, name in blocked:
        vc.forget(state, eco, name, warn=_warn)
    version_tag = None
    for index, pkg in enumerate(packages):
        outcome, cve = results[index][0], cve_results.get(index)
        eco, name = pkg["eco"], normalize(pkg["eco"], pkg["name"])
        if (outcome.get("status") in ("blocked", "suspicious", "override_blocked", "not_found")
                or outcome.get("why") in NEEDS_PERSON_WHY or outcome.get("registry") is False
                or _locally_blocked(eco, name)):
            vc.forget(state, eco, name, warn=_warn)
            continue
        if vc.cve_held(cve):
            held = cve.get("resolved_version") or cve.get("version") or pkg.get("version")
            vc.forget(state, eco, name, held if held and not cve.get("some") else None, warn=_warn)
            continue
        if (index in served or protect or unverifiable or denied or not cve_ran
                or not vc.cacheable(pkg)
                or not vc.blocklist_completed_clear(outcome)
                or not vc.cve_completed_clear(cve, pkg["version"])):
            continue
        version_tag = version_tag or vc.client_version()
        age = outcome.get("feed_age_h")
        vc.store(state, {
            "eco": eco, "name": name, "version": str(pkg["version"]), "artifact": pkg["hash"],
            "verified_at": now, "blocklist_answer": "no match (completed lookup)",
            "blocklist_feed_age_h": float(age) if isinstance(age, (int, float))
            and not isinstance(age, bool) else None,
            "cve_status": cve["status"], "cve_checked_at": now, "client_version": version_tag},
            now, _warn, ensure_dir=_private_state_dir)


def cache_count(now=None):
    """Unexpired verdicts in the local cache (for `stillrunning shield`);
    None when the cache is off or unreadable."""
    vc = _verdict_cache()
    if vc is None:
        return None
    now = time.time() if now is None else now
    return vc.count(_state_dir(), now, vc.ttl_seconds(warn=_warn), warn=_warn)


def decide(command, cwd=None, env=None, lookup_fn=None, deadline=CHECK_DEADLINE_S, now=None,
           shadow_fn=None, cve_fn=None):
    """→ {"action": allow|ask|deny, "lines": [user-visible], "reason": str,
          "stats": {...}, "records": [one decision record per item]}

    Every package is also checked for known vulnerabilities (OSV.dev), in
    parallel with the blocklist and within the same deadline, unless
    STILLRUNNING_CVE_CHECK=0. With an injected `lookup_fn` (tests, the
    self-test) that check runs only when `cve_fn` is injected too."""
    color = _color_enabled()
    now = time.time() if now is None else now
    lines, details, records = [], [], []
    stats = {"checked": 0, "blocked": 0, "unverified": 0, "ok": 0}
    action = "allow"
    shown_command = show_command(command)

    def escalate(new):
        nonlocal action
        if new == "deny" or (new == "ask" and action == "allow"):
            action = new

    def record(verdict, subject, evidence, explanation=None, pkg=None, ms=None):
        records.append({
            "v": 1, "ts": now, "verdict": verdict, "subject": subject,
            "eco": pkg["eco"] if pkg else None, "name": pkg["name"] if pkg else None,
            "version": pkg.get("version") if pkg else None,
            "ms": int(ms) if ms is not None else None,
            "command": shown_command,
            "evidence": evidence, "explanation": explanation})
        if verdict in ("blocked", "needs_approval"):
            details.append((explanation, top_evidence(evidence)))

    def hold_again(first, text, evidence, pkg):
        """BUG-83/84/85: another reason to hold a package that already has its
        decision record (`first`): one package, one record, counted once, in its
        worst state. The question still gives every reason (details)."""
        if first["verdict"] != "needs_approval":
            if first["verdict"] == "no_known_threat":
                stats["ok"] -= 1
            stats["unverified"] += 1
            first.update(verdict="needs_approval", explanation=text)
        elif first["explanation"]:
            first["explanation"] += " " + text
        else:
            first["explanation"] = text
        first.update(subject=_label(pkg), version=pkg.get("version"))
        details.append((text, top_evidence(evidence)))

    no_name =[_ev("blocklist", "not_checked", "blocklist_not_checked", why="no_name")]
    protect = touches_protection(command or "", cwd)
    hold = protect          # True → the unverified opt-out must not wave this through
    held = 0                # how many of stats["unverified"] are held for a finding, not a failed check
    unchecked = False       # True → a check did not run (or had nothing it could look up)
    if protect:
        lines.append(status_line("unverified", "protection change",
                                 "approval needed", color=color))
        record("needs_approval", "change to stillrunning's own protection", no_name,
               explain("self_protect"))
        escalate("ask")
        stats["unverified"] += 1
        held += 1

    parsed = parse_install_commands(command, cwd=cwd, env=env if env is not None else os.environ)
    packages = parsed["packages"]
    shadow = parsed.get("shadow") or []
    if len(shadow) > _SHADOW_CAP:
        # more unread words than will be looked up: say so instead of dropping them
        parsed["unverifiable"].append({"kind": "unparsed", "raw": shadow[0]["raw"]})
        shadow = shadow[:_SHADOW_CAP]
    results, shadow_results, cve_results = {}, {}, {}
    run_cve = bool(packages) and cve_check_enabled() and (cve_fn is not None or lookup_fn is None)
    if packages or shadow:
        from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
        fn = lookup_fn or (lambda pkg: lookup(pkg, token=_token()))
        # Shadow candidates only ever ask "is this name on the blocklist". With
        # an injected lookup (tests, the self-test) that function is the server.
        asked = shadow_fn or lookup_fn or _shadow_lookup

        def shadow_fn(pkg):
            # the value of an option that names a path, file, number or group
            # never leaves the machine: the shipped blocklist only
            if pkg.get("local_only"):
                if _locally_blocked(pkg["eco"], pkg["name"]):
                    return {"status": "blocked", "advisory": None, "local": True}
                return {"status": "unverified", "why": "local_only"}
            return asked(pkg)

        started = time.monotonic()

        def timed(pkg, call=fn):
            begin = time.monotonic()
            try:
                outcome = call(pkg)
            except Exception as exc:  # any lookup crash is "not checked", never a pass
                _warn(f"lookup for {pkg['name']} crashed ({type(exc).__name__}: {exc})")
                outcome = {"status": "unverified", "why": "server"}
            return outcome, (time.monotonic() - begin) * 1000

        # The offline list is asked first, for every package and in this thread:
        # a listed package (or a list that fails its check) is decided here, so it
        # can never end up as a pool timeout that the verdict cache then answers.
        offline_first = {}
        if lookup_fn is None:
            for index, pkg in enumerate(packages):
                try:
                    off = _offline_lookup(pkg["eco"], pkg["name"], pkg.get("version"))
                except Exception as exc:    # never a crash of the whole decision: this package is blocked
                    _warn(f"offline blocklist check for {pkg['name']} failed ({type(exc).__name__}) — blocking it")
                    off = {"status": "blocked", "why": "offline_error", "local": True}
                if not off:
                    continue
                offline_first[index] = off
                if off.get("why") in ("offline_tampered", "offline_error") or (
                        off["status"] == "blocked" and not _has_override(pkg["eco"], pkg["name"])):
                    results[index] = (dict(off, registry=None), 0.0)
        pool = ThreadPoolExecutor(max_workers=min(8, len(packages) + len(shadow)))
        futures = [None if index in results else pool.submit(timed, pkg)
                   for index, pkg in enumerate(packages)]
        shadow_futures = [pool.submit(timed, pkg, shadow_fn) for pkg in shadow]
        cve_pool, cve_futures = None, []
        if run_cve:
            cve_call = cve_fn or cve_lookup

            def cve_timed(pkg):
                try:
                    return cve_call(pkg)
                except Exception as exc:  # a crash is "could not run", never a pass
                    _warn(f"vulnerability check for {pkg['name']} crashed ({type(exc).__name__})")
                    return {"status": "failed", "why": "error"}

            cve_pool = ThreadPoolExecutor(max_workers=min(8, len(packages)))
            cve_futures = [cve_pool.submit(cve_timed, pkg) for pkg in packages]
        for index, future in enumerate(futures):
            if future is None:
                continue                                  # decided by the offline list above
            left = max(0.05, deadline - (time.monotonic() - started))
            try:
                results[index] = future.result(timeout=left)
            except FutureTimeout:
                results[index] = ({"status": "unverified", "why": "timeout"}, deadline * 1000)
            off, pkg = offline_first.get(index), packages[index]
            if off and off["status"] == "listed_some" and results[index][0].get("status") == "unverified" \
                    and not pkg.get("version") and not pkg.get("spec") and not pkg.get("uncertain"):
                # some versions listed offline, and the lookup never said which one installs
                results[index] = ({"status": "blocked", "why": "version_unresolved",
                                   "advisory": off.get("advisory"), "affected": off.get("affected") or []},
                                  results[index][1])
        for index, future in enumerate(shadow_futures):
            left = max(0.05, deadline - (time.monotonic() - started))
            try:
                shadow_results[index] = future.result(timeout=left)
            except FutureTimeout:   # lint: allowed-silent(a shadow candidate is extra cover; no answer = nothing)
                continue
        for index, future in enumerate(cve_futures):
            left = max(0.05, deadline - (time.monotonic() - started))
            try:
                cve_results[index] = future.result(timeout=left)
            except FutureTimeout:
                _warn(f"vulnerability check for {packages[index]['name']} did not finish in time")
                cve_results[index] = {"status": "failed", "why": "budget"}
        pool.shutdown(wait=False)
        if cve_pool is not None:
            cve_pool.shutdown(wait=False)

    # names the live blocklist answered "listed" for, wherever they appeared
    blocked = {(p["eco"], normalize(p["eco"], p["name"])) for i, p in enumerate(shadow)
               if isinstance(shadow_results.get(i, ({},))[0], dict)
               and shadow_results[i][0].get("status") == "blocked"}
    try:
        served = _cache_serve(packages, results, cve_results, run_cve, parsed["unverifiable"],
                              protect, blocked, now) if packages else {}
    except Exception as exc:  # a cache fault is "no cached verdict", never a pass
        _warn(f"verdict cache not used ({type(exc).__name__})")
        served = {}

    for index, pkg in enumerate(packages):
        outcome, ms = results[index]
        if outcome.get("resolved_version") and not pkg.get("version"):
            # show (and record) the version that was actually looked up
            pkg = dict(pkg, version=str(outcome["resolved_version"]))
        status, name, eco = outcome["status"], pkg["name"], pkg["eco"]
        twin = lookalike_of(eco, name)
        # BUG-3: a look-alike needs a person whatever else the checks said —
        # unless it is blocked anyway, or the user's own override allows it
        held_twin = (held_lookalike(eco, name)
                     if status not in ("blocked", "suspicious", "override", "override_blocked")
                     else None)
        evidence = build_evidence(pkg, outcome)
        stats["checked"] += 1
        for key in ("feed_age_h", "feed_size"):
            if outcome.get(key) is not None:
                stats[key] = outcome[key]
        first_record = len(records)
        finding = bool(held_twin)          # held for something a check found
        ok_at = ok_ms = ok_detail = None   # this package's ✓ line, if it gets one (QA X2-4)
        if held_twin and (index in served or status == "ok"):
            lines.append(status_line("unverified", _label(pkg),
                                     f"one letter off the popular `{held_twin}` — approval needed",
                                     ms, color))
            record("needs_approval", _label(pkg), evidence,
                   explain("lookalike", name=name, lookalike=held_twin), pkg, ms)
            stats["unverified"] += 1
        elif index in served:
            # the live check could not complete; this exact release passed both
            # checks here before (local verdict cache) — counted as no known threat
            stats["ok"] += 1
            ok_at, ok_ms, ok_detail = len(lines), ms, _cache_line(served[index], now)
            lines.append(status_line("ok", _label(pkg), ok_detail, ms, color))
            record("no_known_threat", _label(pkg),
                   evidence + [_cache_evidence(served[index], now)], None, pkg, ms)
        elif status == "ok":
            stats["ok"] += 1
            detail = "no known threat"
            if outcome.get("registry") is None:
                detail += f" · existence on {REGISTRY_NAME[eco]} NOT verified"
            ok_at, ok_ms, ok_detail = len(lines), ms, detail
            lines.append(status_line("ok", _label(pkg), detail, ms, color))
            record("no_known_threat", _label(pkg), evidence, None, pkg, ms)
        elif status == "override":
            lines.append(status_line("note", _label(pkg),
                                     "allowed by your own override, not looked up", ms, color))
            record("override", _label(pkg), evidence, None, pkg, ms)
        elif status == "blocked" and outcome.get("why") in ("offline_tampered", "offline_error"):
            tampered = outcome.get("why") == "offline_tampered"
            lines.append(status_line("blocked", _label(pkg),
                                     "the offline blocklist failed its integrity check" if tampered
                                     else "the offline blocklist check failed on this package", ms, color))
            record("blocked", _label(pkg), evidence, explain(outcome["why"], name=name), pkg, ms)
            stats["blocked"] += 1
            escalate("deny")
        elif status == "blocked" and outcome.get("why") == "version_unresolved":
            bad = [a for a in outcome.get("affected") or [] if isinstance(a, str)]
            lines.append(status_line("blocked", _label(pkg),
                                     "some versions are reported as malicious and the version "
                                     "that would install could not be worked out", ms, color))
            record("blocked", _label(pkg), evidence,
                   explain("version_unresolved", name=name, affected=", ".join(bad)), pkg, ms)
            stats["blocked"] += 1
            escalate("deny")
        elif status == "blocked":
            advisory = outcome.get("advisory")
            detail = "known malicious package" + (f" · {advisory}" if advisory else "")
            if outcome.get("offline"):
                detail += " · offline list"
            lines.append(status_line("blocked", _label(pkg), detail, ms, color))
            if twin:
                text = explain("blocked_typosquat", name=name, lookalike=twin)
            elif advisory:
                text = explain("blocked_advisory", name=name, advisory=advisory)
            else:
                text = explain("blocked_listed", name=name)
            record("blocked", _label(pkg), evidence, text, pkg, ms)
            stats["blocked"] += 1
            escalate("deny")
        elif status == "suspicious":
            lines.append(status_line("blocked", _label(pkg), "on a watch list, unconfirmed",
                                     ms, color))
            record("blocked", _label(pkg), evidence, explain("suspicious", name=name), pkg, ms)
            stats["blocked"] += 1
            escalate("deny")
        elif status == "override_blocked":
            lines.append(status_line("unverified", _label(pkg),
                                     "on the blocklist, allowed by a local override — "
                                     "approval needed", ms, color))
            record("needs_approval", _label(pkg), evidence,
                   explain("override_blocked", name=name), pkg, ms)
            stats["unverified"] += 1
            hold = finding = True
            escalate("ask")
        elif status == "unverified" and outcome.get("why") in NEEDS_PERSON_WHY:
            lines.append(status_line("unverified", _label(pkg),
                                     "some versions are reported as malicious — "
                                     "approval needed", ms, color))
            bad = [a for a in outcome.get("affected") or [] if isinstance(a, str)]
            text = (explain("version_range", name=name, affected=", ".join(bad))
                    if outcome.get("why") == "version_range"
                    else explain("check_failed", name=name, why="version"))
            record("needs_approval", _label(pkg), evidence, text, pkg, ms)
            stats["unverified"] += 1
            hold = finding = True
            escalate("ask")
        elif status == "not_found":
            lines.append(status_line("unverified", _label(pkg),
                                     f"unverified: not on {REGISTRY_NAME[eco]} — approval needed",
                                     ms, color))
            text = (explain("not_found_lookalike", name=name, registry=eco, lookalike=twin)
                    if twin else explain("not_found", name=name, registry=eco))
            record("needs_approval", _label(pkg), evidence, text, pkg, ms)
            stats["unverified"] += 1
            hold = finding = True   # BUG-51: the registry answered "no such package" — a finding
            escalate("ask")
        else:
            lines.append(status_line("unverified", _label(pkg),
                                     "unverified: could not be looked up — approval needed",
                                     ms, color))
            record("needs_approval", _label(pkg), evidence,
                   explain("check_failed", name=name, why=outcome.get("why", "server")), pkg, ms)
            stats["unverified"] += 1
            unchecked = True
            if outcome.get("why") == "override_unchecked":
                hold = True         # an override is in play: the opt-out does not apply
            escalate("ask")
        if held_twin:
            if status not in ("ok", "not_found") and index not in served:
                lines.append(status_line("unverified", _label(pkg),
                                         f"one letter off the popular `{held_twin}` — approval needed",
                                         None, color))
                hold_again(records[first_record],
                           explain("lookalike", name=name, lookalike=held_twin), [], pkg)
            hold = True             # a look-alike: the unverified opt-out does not apply
            escalate("ask")
        cve = cve_results.get(index) if status not in ("blocked", "suspicious") else None
        if isinstance(cve, dict):
            vuln_pkg = dict(pkg, version=str(cve.get("resolved_version") or pkg.get("version") or "")
                            or None)
            label = _label(vuln_pkg)
            kind, cve_ev = _cve_report(cve, vuln_pkg)
            records[first_record]["evidence"].append(cve_ev)
            if kind == "critical":
                top = cve["top"]
                text = (explain("cve_critical_fixed", name=name, version=vuln_pkg["version"],
                                advisory=top["id"], fixed=top["fixed"]) if top.get("fixed") else
                        explain("cve_critical_nofix", name=name, version=vuln_pkg["version"],
                                advisory=top["id"]))
                _held_line(lines, ok_at, ok_ms, ok_detail, label, "critical known vulnerability · "
                           + _safe_adv(top["id"]) + " — approval needed", color)
                hold_again(records[first_record], text, [cve_ev], vuln_pkg)
                hold = finding = True   # checked and found: the unverified opt-out does not apply
                escalate("ask")
            elif kind == "unknown_severity":
                top = cve["top"]
                text = (explain("cve_unknown_fixed", name=name, version=vuln_pkg["version"],
                                advisory=top["id"], fixed=top["fixed"]) if top.get("fixed") else
                        explain("cve_unknown_nofix", name=name, version=vuln_pkg["version"],
                                advisory=top["id"]))
                _held_line(lines, ok_at, ok_ms, ok_detail, label, "known vulnerability of unknown "
                           "severity · " + _safe_adv(top["id"]) + " — approval needed", color)
                hold_again(records[first_record], text, [cve_ev], vuln_pkg)
                hold = finding = True   # checked and found: the unverified opt-out does not apply
                escalate("ask")
            elif kind == "failed" and (cve.get("some") or {}).get("id"):
                some = cve["some"]
                text = explain("cve_some_critical" if some.get("severity") == "CRITICAL"
                               else "cve_some_unknown", name=name, cve_why=cve.get("why"),
                               advisory=some["id"])
                _held_line(lines, ok_at, ok_ms, ok_detail, label, (
                    "critical known vulnerability in versions it could install"
                    if some.get("severity") == "CRITICAL" else
                    "known vulnerability in versions it could install") + " · "
                    + _safe_adv(some["id"]) + " — approval needed", color)
                hold_again(records[first_record], text, [cve_ev], vuln_pkg)
                hold = finding = True   # a known vulnerability is in reach: no opt-out
                escalate("ask")
            elif kind == "failed" and index not in served:
                text = explain("cve_unchecked", name=name, cve_why=cve.get("why"))
                _held_line(lines, ok_at, ok_ms, ok_detail, label,
                           "vulnerability check could not run — approval needed", color)
                hold_again(records[first_record], text, [cve_ev], vuln_pkg)
                unchecked = True
                escalate("ask")
            elif kind == "noncritical":
                top = cve["top"]
                fix = f" · {top['fixed']} fixes it" if top.get("fixed") and \
                    _SAFE_VERSION.match(top["fixed"]) else ""
                sev = (top.get("severity") or "unknown severity").lower()
                lines.append(status_line("note", label, f"known vulnerability · "
                                         f"{_safe_adv(top['id'])} ({sev}){fix} — not held",
                                         None, color))
        held += finding

    # A word the parser did not read as a package, but that IS on the blocklist:
    # blocked like any other. Every other answer for such a word is dropped.
    for index, pkg in enumerate(shadow):
        outcome, ms = shadow_results.get(index, ({}, None))
        if not isinstance(outcome, dict) or outcome.get("status") != "blocked":
            continue
        name, eco = pkg["name"], pkg["eco"]
        twin, advisory = lookalike_of(eco, name), outcome.get("advisory")
        evidence = build_evidence(pkg, outcome) + [{
            "check": "position", "status": "info",
            "text": "Named in the command as " + pkg["where"]}]
        detail = "known malicious package" + (f" · {advisory}" if advisory and
                                              _SAFE_ADVISORY.match(str(advisory)) else "")
        lines.append(status_line("blocked", _label(pkg), detail, ms, color))
        if twin:
            text = explain("blocked_typosquat", name=name, lookalike=twin)
        elif advisory and _SAFE_ADVISORY.match(str(advisory)):
            text = explain("blocked_advisory", name=name, advisory=advisory)
        else:
            text = explain("blocked_listed", name=name)
        record("blocked", _label(pkg), evidence, text, pkg, ms)
        stats["checked"] += 1
        stats["blocked"] += 1
        escalate("deny")

    seen_kinds = set()
    for item in parsed["unverifiable"]:
        if item["kind"] in seen_kinds:
            continue
        seen_kinds.add(item["kind"])
        subject = {"remote_url": "install from a web address", "custom_index": "custom package index",
                   "requirements_unread": "requirements file", "requirements_large": "requirements file",
                   "list_unread": "dependency group or script",
                   "unparsed": "install command", "dynamic_command": "install command",
                   "local_missing": "local file install",
                   "file_changed": "file changed by this command",
                   "index_config": "package source change",
                   "unsupported_installer": "install command",
                   "remote_script": "script from a web address",
                   "unknown_folder": "install from an unknown folder",
                   "hidden_script": "commands hidden until run",
                   "unread_command": "text handed to a shell"}[item["kind"]]
        lines.append(status_line("unverified", subject, "unverified — approval needed",
                                 color=color))
        record("needs_approval", subject, no_name, explain(item["kind"]))
        stats["unverified"] += 1
        unchecked = True
        escalate("ask")
    for note in parsed["notes"]:
        lines.append(status_line("note", "note", note, color=color))
        record("note", note, no_name)
    if packages:
        stale = offline_stale_note()
        if stale:
            lines.append(status_line("note", "note", stale, color=color))
            record("note", stale, no_name)

    if packages or shadow:
        try:
            _cache_update(packages, [results[i] for i in range(len(packages))], cve_results,
                          run_cve, parsed["unverifiable"], protect, blocked, served, now,
                          denied=action == "deny")
        except Exception as exc:  # the cache never changes a decision already made
            _warn(f"verdict cache not updated ({type(exc).__name__})")

    cmd_id = command_id(command or "", cwd)
    can_remember = bool(REMEMBER_ENABLED and action == "ask" and not protect and not hold and all(
        results[index][0].get("status") in _REMEMBERABLE_STATUS for index in range(len(packages))))
    if can_remember:
        when = _remembered_on(cmd_id)
        if when is not None:
            action, can_remember = "allow", False
            lines.append(f"{SHIELD} stillrunning • remembered: you allowed this exact command"
                         + (f" on {when}" if when else " before"))
            for item in records:
                if item["verdict"] == "needs_approval":
                    item["verdict"] = "override"
                    item["evidence"] = list(item["evidence"]) + [{
                        "check": "remembered", "status": "info",
                        "text": "You chose not to be asked again for this exact command"}]
            stats["unverified"] = held = 0
    if held:
        stats["held"] = held
    for item in records:
        item["cmd_id"], item["can_remember"] = cmd_id, can_remember
    user_lines = list(lines)
    explanations = [text for text, _ in details if text]
    if action != "allow":
        for text, evidence_lines in details:
            if text:
                user_lines.append("   " + text)
            user_lines += ["     • " + line for line in evidence_lines]
    reason = ""
    if action == "deny":
        reason = ("stillrunning blocked this install. " + " ".join(explanations) +
                  " Do not retry with another installer, flag or spelling; tell the user what "
                  "was blocked and why.")
    elif action == "ask":
        # BUG-55: "could not verify" only when a check did not run; otherwise it is a finding
        lead = ("stillrunning could not verify this command. " if unchecked else
                "stillrunning is holding this " + ("install" if packages else "command")
                + " for your approval. ")
        reason = lead + " ".join(explanations)
    return {"action": action, "lines": user_lines, "reason": reason, "stats": stats,
            "records": records, "protect": bool(hold), "cmd_id": cmd_id,
            "can_remember": can_remember}


# ─────────────────────────────── counters ───────────────────────────────
_TIGHTENED = []


def _private_state_dir():
    """The state directory holds the account token, the decision log and the
    overrides: it is created for its owner only, and one left open to other
    accounts by an older version is closed."""
    directory = _state_dir()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    if os.name == "nt":
        # Windows reports every folder as 0o777 and chmod cannot change that:
        # checking the bits warned "readable by other accounts" on every hook
        # call. Access there is by ACL; the user profile is private by default.
        return
    try:
        mode = os.stat(directory).st_mode & 0o777
        if mode & 0o077:
            os.chmod(directory, 0o700)
            if not _TIGHTENED:
                _TIGHTENED.append(True)
                _warn(f"{directory} was readable by other accounts (mode {oct(mode)[2:]}); "
                      "it is now owner-only")
    except OSError as exc:
        _warn(f"could not make {directory} owner-only ({type(exc).__name__})")


def _atomic_write(path, text, errors="strict"):
    directory = os.path.dirname(path)
    if os.path.realpath(directory) == os.path.realpath(_state_dir()):
        _private_state_dir()
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    mode = None
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:  # lint: allowed-silent(new file → default mode below)
        mode = None
    with open(tmp, "w", encoding="utf-8", errors=errors) as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, mode if mode is not None else 0o600)
    os.replace(tmp, path)


def stats_path():
    return os.path.join(_state_dir(), "hook_stats.json")


def decisions_path():
    return os.path.join(_state_dir(), "hook_decisions.jsonl")


MAX_DECISIONS = 500
KEEP_DAYS = 14


def record_stats(stats, now=None):
    """Today's counters (plus 14 days of history) for the status line and
    `stillrunning shield`. Never affects the decision."""
    now = time.time() if now is None else now
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    path = stats_path()
    data = {}
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            if not isinstance(data, dict):
                data = {}
    except (OSError, ValueError) as exc:
        _warn(f"hook_stats.json unreadable ({type(exc).__name__}) — counters restarted")
        data = {}
    if data.get("date") != today:
        data.update({"date": today, "checked": 0, "blocked": 0, "unverified": 0, "ok": 0, "held": 0})
    days = data.get("days") if isinstance(data.get("days"), dict) else {}
    day = days.get(today) if isinstance(days.get(today), dict) else {}
    # today's part of "unverified" that was held for a finding, not because a check failed
    data["held"] = int(data.get("held", 0)) + int(stats.get("held", 0))
    for key in ("checked", "blocked", "unverified", "ok"):
        add = int(stats.get(key, 0))
        data[key] = int(data.get(key, 0)) + add
        data["total_" + key] = int(data.get("total_" + key, 0)) + add
        day[key] = int(day.get(key, 0)) + add
    days[today] = day
    data["days"] = {k: days[k] for k in sorted(days)[-KEEP_DAYS:]}
    data["last_ts"] = now
    if stats.get("feed_age_h") is not None:
        data["feed_age_h"], data["feed_seen_ts"] = stats["feed_age_h"], now
    if stats.get("feed_size") is not None:
        data["feed_size"] = stats["feed_size"]
    try:
        _atomic_write(path, json.dumps(data))
    except OSError as exc:
        _warn(f"could not write hook_stats.json ({exc}) — status line counters are behind")


def log_decisions(records):
    """Append to the local decisions log (JSONL, newest last, last 500, mode
    600). Rewritten atomically so a reader never sees a half-written line."""
    if not records:
        return
    path = decisions_path()
    kept = []
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                kept = [line for line in handle.read().splitlines() if line.strip()]
    except OSError as exc:
        _warn(f"hook_decisions.jsonl unreadable ({type(exc).__name__}) — log restarted")
    kept += [json.dumps(dict({"cmd_id": None, "can_remember": False}, **record),
                        ensure_ascii=False) for record in records]
    try:
        # backslashreplace: a lone surrogate (a command with invalid UTF-8)
        # is written as a \udcff escape, which inside a JSON string reads
        # back as the same text, instead of crashing the hook
        _atomic_write(path, chr(10).join(kept[-MAX_DECISIONS:]) + chr(10), errors="backslashreplace")
        os.chmod(path, 0o600)
    except OSError as exc:
        _warn(f"could not write hook_decisions.jsonl ({exc}) — `stillrunning shield` is behind")


# ── BUG-129, the backstop: did one of our own files change without us? ──
# Hashes only, never contents. It is no lock: a program that can write these files
# can write the hashes too, and a hook that is switched off cannot look (`status`
# and the terminal wrappers do).
OWN_LABELS = {
    "hook_entry": "the stillrunning hook entry in ~/.claude/settings.json",
    "hooks_off": "`disableAllHooks` in ~/.claude/settings.json",
    "hook_file": "the hook file ~/.claude/hooks/" + LAUNCHER_NAME,
    "config": "~/.stillrunning/config.json",
    "overrides": "~/.stillrunning/overrides.json (your allow list)",
    "fingerprints": "~/.stillrunning/fingerprints.json (stillrunning's record of these files)",
}
_FINGERPRINTS = "fingerprints.json"
_FINGERPRINTS_KEPT = "fingerprints_kept"        # stays when the record goes: it was there


def _digest(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _file_digest(path):
    """→ hash, None when there is no file, "unreadable"."""
    try:
        with open(path, "rb") as handle:
            return _digest(handle.read())
    except FileNotFoundError:
        return None
    except OSError:  # lint: allowed-silent(counts as a state of its own: a change)
        return "unreadable"


def _own_state():
    """→ {key of OWN_LABELS: hash or None} of the files as they are now. Of
    settings.json only our own entry and `disableAllHooks` count."""
    state = {"hook_file": _file_digest(launcher_path()),
             "config": _file_digest(os.path.join(_state_dir(), "config.json")),
             "overrides": _file_digest(os.path.join(_state_dir(), "overrides.json"))}
    try:
        data, _ = _load_settings(_settings_path())
        entries = [[group.get("matcher"), entry] for group in data.get("hooks", {}).get("PreToolUse", [])
                   if isinstance(group, dict) and isinstance(group.get("hooks"), list)
                   for entry in group["hooks"]
                   if isinstance(entry, dict) and _is_ours(entry.get("command", ""))]
        state["hook_entry"] = _digest(json.dumps(entries, sort_keys=True).encode()) if entries else None
        state["hooks_off"] = "on" if data.get("disableAllHooks") else None
    except (InstallError, OSError, ValueError, AttributeError, TypeError):
        state["hook_entry"], state["hooks_off"] = "unreadable", None
    return state


def _load_fingerprints():
    """→ (record or None, whether there should be a good one and there is not)."""
    path = os.path.join(_state_dir(), _FINGERPRINTS)
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and isinstance(data.get("files"), dict):
            return data, False
        return None, True
    except FileNotFoundError:
        return None, os.path.exists(os.path.join(_state_dir(), _FINGERPRINTS_KEPT))
    except (OSError, ValueError):  # lint: allowed-silent(counts as a change: the person is asked)
        return None, True


def _save_fingerprints(files, warned=()):
    _atomic_write(os.path.join(_state_dir(), _FINGERPRINTS),
                  json.dumps({"v": 1, "files": files, "warned": sorted(warned)}))
    kept = os.path.join(_state_dir(), _FINGERPRINTS_KEPT)
    if not os.path.exists(kept):
        _atomic_write(kept, "")


def approve_own_files():
    """The person says the files are right as they are now."""
    _save_fingerprints(_own_state())
    _atomic_write(os.path.join(_state_dir(), _FINGERPRINTS_KEPT), "")


def own_changes():
    """→ the keys of OWN_LABELS that changed and not by stillrunning. Read-only;
    [] when there is no record yet."""
    record, broken = _load_fingerprints()
    if broken:
        return ["fingerprints"]
    if record is None:
        return []
    state = _own_state()
    return sorted(key for key in state if state[key] != record["files"].get(key)
                  and not (key == "hooks_off" and state[key] is None))      # switched on again: good


HOOKS_OFF = "`disableAllHooks` is set in ~/.claude/settings.json, so Claude Code runs no hooks at all"
HOOKS_OFF_FIX = "take `disableAllHooks` out of ~/.claude/settings.json (`stillrunning setup` does not change it)"


def hooks_switched_off():
    """Is `disableAllHooks` set in ~/.claude/settings.json? Then our entry may be there
    and still never run (BUG-147). Read-only."""
    return _own_state()["hooks_off"] == "on"


def own_changes_fix(changed):
    """What to do when the person did not make these changes."""
    fixes = [HOOKS_OFF_FIX] if "hooks_off" in changed else []
    if set(changed) - {"hooks_off"}:
        fixes.append("`stillrunning setup` there puts the hook back; look at the other files yourself")
    return "; ".join(fixes) + "."


def own_changes_text(changed):
    return ("Changed, and not by stillrunning: " + "; ".join(OWN_LABELS[key] for key in changed)
            + ". If that was you, run `stillrunning approve-changes` in your own terminal. If not, "
            + own_changes_fix(changed))


@contextlib.contextmanager
def _record_lock():
    """Claude Code runs hooks side by side: one at a time writes a file and its
    record. Never waits longer than 2 seconds, and goes on without the lock then."""
    handle = None
    try:
        handle = open(os.path.join(_state_dir(), "fingerprints.lock"), "a+b")
        for _ in range(40):
            try:
                if os.name == "nt":
                    import msvcrt
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:  # lint: allowed-silent(another one has it: wait)
                time.sleep(0.05)
    except OSError:  # lint: allowed-silent(no state folder, or read-only: nothing to lock)
        pass
    try:
        yield
    finally:
        if handle:
            handle.close()          # gives the lock back


@contextlib.contextmanager
def own_write(*keys, **options):
    """Around stillrunning's own write of these files: the record follows. A file
    that had already been changed by something else stays reported, except with
    known=True (we write the whole of it and know what it must hold)."""
    with _record_lock(), _recorded(keys, options.get("known", False)):
        yield


@contextlib.contextmanager
def _recorded(keys, whole):
    known = False
    before = _own_state()
    try:
        yield
        known = whole           # not when the write failed half-way
    finally:
        try:
            record, broken = _load_fingerprints()
            if record is not None:
                files, now = dict(record["files"]), _own_state()
                for key in keys:
                    if known or before[key] == files.get(key):
                        files[key] = now[key]
                if files != record["files"]:
                    _save_fingerprints(files, record.get("warned") or ())
        except (OSError, TypeError) as exc:
            _warn(f"could not update {_FINGERPRINTS} ({type(exc).__name__}); the next check may ask "
                  "about a change stillrunning made itself")


def _own_changes_now():
    """For the hook: → (changed keys, whether to show the warning). The first run
    keeps the state as it is. Another stillrunning command may be between its
    write and the record, so a new change is looked at again before it counts."""
    try:
        record, broken = _load_fingerprints()
        if record is None and not broken:
            if _own_state()["hook_entry"]:          # not registered here: nothing to keep
                _note_quietly(approve_own_files)
            return [], False
        if record and record["files"].get("hooks_off") and not hooks_switched_off():
            with _record_lock():        # approved while it was set: the next time counts again
                newest = _load_fingerprints()[0] or record
                _note_quietly(lambda: _save_fingerprints(
                    dict(newest["files"], hooks_off=None),
                    [mark for mark in newest.get("warned") or () if not str(mark).startswith("hooks_off:")]))
        changed = own_changes()
        if not changed:
            return [], False
        state = _own_state()
        marks = ["%s:%s" % (key, state.get(key)) for key in changed]
        warned = (record or {}).get("warned") or []
        if not set(marks) <= set(warned):
            for _ in range(3):
                time.sleep(0.1)
                changed = own_changes()
                if not changed:
                    return [], False
        stamp = os.path.join(_state_dir(), _FINGERPRINTS_KEPT)
        if broken:                      # nowhere to note it but the stamp
            try:
                with open(stamp, encoding="utf-8") as handle:
                    first = handle.read() != "warned"
            except OSError:  # lint: allowed-silent(no stamp: not said yet)
                first = True
            if first:
                _note_quietly(lambda: _atomic_write(stamp, "warned"))
            return changed, first
        state = _own_state()
        marks = ["%s:%s" % (key, state.get(key)) for key in changed]
        first = not set(marks) <= set(warned)
        if first:
            with _record_lock():        # another hook may have written the record since
                newest = _load_fingerprints()[0] or record
                _note_quietly(lambda: _save_fingerprints(newest["files"], set(warned) | set(marks)))
        return changed, first
    except Exception as exc:    # a second line of defence: it must not lock the person out
        _warn(f"could not compare stillrunning's own files ({type(exc).__name__})")
        return [], False


def _note_quietly(write):
    try:
        write()
    except OSError:  # lint: allowed-silent(read-only home: tried, or shown, again next time)
        pass


def _with_own_changes(decision, changed, first):
    """The answer to this call, once one of our files changed: at least "ask"."""
    if not changed:
        return decision
    text = own_changes_text(changed)
    if decision is None:
        decision = _unread_decision("self_protect_file", "stillrunning's own files")
        decision["reason"], decision["lines"] = "", []
        for record in decision["records"]:
            record["explanation"] = text
    if decision["action"] != "deny":
        both = decision["reason"] if decision["action"] == "ask" else ""
        decision["reason"] = "stillrunning: " + text + (" Also: " + both if both else "")
        decision["action"] = "ask"
    decision["protect"] = True          # STILLRUNNING_ALLOW_UNVERIFIED is not about this
    if first:
        decision["lines"] = [status_line("unverified", "stillrunning's own files", "approval needed",
                                         color=_color_enabled()), "   " + text] + list(decision["lines"])
    return decision


# ─────────────────────────────── hook entry ───────────────────────────────
def _emit(decision):
    out = {}
    lines = _NOTICE + list(decision["lines"])        # text only: never changes the decision
    if lines:
        out["systemMessage"] = "\n".join(lines)
    if decision["action"] in ("ask", "deny"):
        out["hookSpecificOutput"] = {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision["action"],
            "permissionDecisionReason": decision["reason"],
        }
    try:
        text = json.dumps(out)
    except (TypeError, ValueError):
        if decision["action"] == "allow":
            return 0
        sys.stderr.write(decision["reason"] + "\n")
        return 2
    if out:
        try:
            sys.stdout.write(text + "\n")
            sys.stdout.flush()
        except OSError as exc:
            _warn(f"could not hand the decision to Claude Code ({type(exc).__name__})")
            if decision["action"] != "allow":
                sys.stderr.write(decision["reason"] + "\n")
                _ANSWERED.append(2)
                return 2
    _ANSWERED.append(0)
    if _NOTICE and out:
        registration = any(OLD_REGISTRATION_ADVICE in notice for notice in _NOTICE)
        del _NOTICE[:]
        if registration:            # BUG-90: another notice says nothing about this one
            _old_registration_notice_shown()
    return 0


# BUG-36: a hook registered by 2.14.3 or older runs this file directly, not
# through the launcher, so `pip uninstall` would still block Claude Code. The
# hook never rewrites settings.json; it tells the user, at most once a day.
_NOTICE = []
_NOTICE_STAMP = "old_registration_notice"


def _old_registration_notice_due():
    """Fills _NOTICE when it is due. Never raises: a notice must not stop a check."""
    try:
        stamp = os.path.join(_state_dir(), _NOTICE_STAMP)
        try:
            if time.time() - os.stat(stamp).st_mtime < 24 * 3600:
                return
        except OSError:  # lint: allowed-silent(no stamp yet: due)
            pass
        if registered_old_format():
            _NOTICE.append(f"{SHIELD} stillrunning: this hook is {OLD_REGISTRATION_ADVICE}: "
                           f"stillrunning --hook-claude-code (Shown once a day.)")
    except Exception:  # lint: allowed-silent(notice only; the check goes on)
        del _NOTICE[:]


_OLD_CONFIG_STAMP = "old_config_notice"


def _old_config_notice_due():
    """QA X3-1a/b: 2.16 could keep a stillrunning.yaml with secrets (bot token,
    api_token, Anthropic key, e-mail) in the package folder, readable by every
    user. A person who only uses Claude Code after the upgrade never runs the
    command that migrates it, so the hook makes it private (0600) and says so
    once. With STILLRUNNING_NO_AUTO_SETUP set nothing on disk changes: the
    hook names the file, once a day. Never raises; one stat when there is no file."""
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stillrunning.yaml")
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            return
        no_auto = os.environ.get("STILLRUNNING_NO_AUTO_SETUP", "").strip().lower() in (
            "1", "true", "yes")
        open_to_others = os.name != "nt" and bool(mode & 0o077)
        why, what = "", "delete it"
        if os.path.islink(path):
            # BUG-104: the user's own file: its mode is theirs, and 0444 means hands off
            if not open_to_others and not no_auto:
                return
            why = f" It is a link to {os.path.realpath(path)}, so its mode was not changed."
            what = "delete the link"
        elif open_to_others and not no_auto:
            try:
                os.chmod(path, 0o600)
                _NOTICE.append(
                    f"{SHIELD} stillrunning: made {path} private (it was {mode:04o}): it holds "
                    "secrets stillrunning 2.16 kept there. Run any stillrunning command to move "
                    "them out and delete it.")
                return
            except OSError as exc:
                why = f" It could not be made private ({exc.strerror or exc})."
        elif not no_auto:
            return              # already private: `stillrunning status` names it
        stamp = os.path.join(_state_dir(), _OLD_CONFIG_STAMP)
        try:
            if time.time() - os.stat(stamp).st_mtime < 24 * 3600:
                return
        except OSError:  # lint: allowed-silent(no stamp yet: due)
            pass
        changed = " Nothing was changed: STILLRUNNING_NO_AUTO_SETUP is set." if no_auto else ""
        _NOTICE.append(
            f"{SHIELD} stillrunning: {path} (mode {mode:04o}) still holds secrets stillrunning "
            f"2.16 kept there.{why}{changed} Run `stillrunning setup` to move them out and "
            f"{what}. (Shown once a day.)")
        try:
            _atomic_write(stamp, time.strftime("%Y-%m-%dT%H:%M:%S") + "\n")
        except Exception:  # lint: allowed-silent(shown again on the next call)
            pass
    except Exception:  # lint: allowed-silent(notice only; the check goes on)
        pass


def _old_registration_notice_shown():
    try:
        _atomic_write(os.path.join(_state_dir(), _NOTICE_STAMP), time.strftime("%Y-%m-%dT%H:%M:%S") + "\n")
    except Exception:  # lint: allowed-silent(shown again tomorrow at the latest, or next call)
        pass


def _run_file_tool(tool_input, cwd):
    """Write / Edit / MultiEdit / NotebookEdit: a file tool aimed at
    stillrunning's own protection files is put to the user. No network."""
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    kind = "self_protect_file"
    try:
        written = " ".join(str(tool_input.get(key) or "") for key in
                           ("content", "new_string", "new_source"))
        written += " ".join(str(edit.get("new_string") or "") for edit in
                            (tool_input.get("edits") or []) if isinstance(edit, dict))
        if not protected_path(path, cwd) and not rc_switch_write(path, written, cwd):
            if not index_config_file(path):
                return 0
            kind = "index_config"
    except Exception as exc:    # cannot tell which file → ask, never a silent pass
        _warn(f"hook path check error ({type(exc).__name__}: {exc})")
    text = explain(kind)
    action = ("deny" if os.environ.get("STILLRUNNING_HOOK_STRICT", "") in ("1", "true", "yes")
              else "ask")
    decision = {
        "action": action, "reason": "stillrunning: " + text,
        "stats": {"unverified": 1, "held": int(kind == "self_protect_file")},
        "lines": [status_line("unverified", "protection change" if kind == "self_protect_file"
                              else "package source change", "approval needed",
                              color=_color_enabled()), "   " + text],
        "records": [{"v": 1, "ts": time.time(), "verdict": "needs_approval",
                     "subject": ("change to stillrunning's own protection"
                                 if kind == "self_protect_file" else "package source change"),
                     "eco": None,
                     "name": None, "version": None, "ms": None, "explanation": text,
                     "evidence": [_ev("blocklist", "not_checked", "blocklist_not_checked",
                                      why="no_name")]}]}
    record_stats(decision["stats"])
    log_decisions(decision["records"])
    return _emit(decision)


MAX_COMMAND_CHARS = 128 * 1024    # longer: asked without being read (see run_hook)


def _unread_decision(kind, subject):
    text = explain(kind)
    return {"action": "ask", "reason": "stillrunning: " + text, "stats": {"unverified": 1}, "protect": True,
            "lines": [status_line("unverified", subject, "approval needed", color=_color_enabled()),
                      "   " + text],
            "records": [{"v": 1, "ts": time.time(), "verdict": "needs_approval", "subject": subject,
                         "eco": None, "name": None, "version": None, "ms": None, "explanation": text,
                         "evidence": [_ev("blocklist", "not_checked", "blocklist_not_checked",
                                          why="server")]}]}


def run_hook(stdin_text):
    """Exit code for one PreToolUse event. Prints the decision JSON."""
    try:
        event = json.loads(stdin_text) if stdin_text.strip() else {}
    except RecursionError:      # nested too deeply to read: block, never crash (fuzz R1)
        sys.stderr.write("stillrunning: hook input nested too deeply to read — stopped. "
                         + explain("hook_error") + "\n")
        return 2
    except ValueError:
        if looks_like_install(stdin_text):
            sys.stderr.write("stillrunning: unreadable hook input for what looks like an "
                             "install — stopped. " + explain("hook_error") + "\n")
            return 2
        _warn("unreadable hook input (not an install) — not checked")
        return 0
    if not isinstance(event, dict):
        return 0
    tool_input = event.get("tool_input")
    tool_input = tool_input if isinstance(tool_input, dict) else {}
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) and event.get("cwd") else None
    if event.get("tool_name") not in _FILE_TOOLS | {"Bash"}:
        return 0
    changed, first = _own_changes_now()         # BUG-129: then every call asks
    if event.get("tool_name") in _FILE_TOOLS:
        if changed:
            return _finish(_with_own_changes(None, changed, first))
        return _run_file_tool(tool_input, cwd)
    command = tool_input.get("command") or ""
    if not isinstance(command, str):
        return _finish(_with_own_changes(None, changed, first)) if changed else 0
    if len(command) > MAX_COMMAND_CHARS:
        # Too long to read before Claude Code gives up on the hook (whose
        # timeout would let it through): put it to the user, unread. `protect`
        # keeps STILLRUNNING_ALLOW_UNVERIFIED from waving it through.
        decision = _unread_decision("too_large", "command too long to check")
        return _finish(_with_own_changes(decision, changed, first))
    try:
        relevant = looks_like_install(command) or touches_protection(command, cwd)
        if not relevant:
            texts, relevant = _shell_texts(command, cwd)
            relevant = relevant or any(looks_like_install(text) for text in texts)
    except Exception as exc:    # cannot tell → evaluate it rather than wave it through
        _warn(f"hook gate error ({type(exc).__name__}: {exc})")
        relevant = True
    if not relevant:
        return _finish(_with_own_changes(None, changed, first)) if changed else 0
    try:
        decision = decide(command, cwd=cwd or os.getcwd())
    except Exception as exc:  # fail closed: an install we could not evaluate is put to the user
        _warn(f"hook error ({type(exc).__name__}: {exc})")
        decision = {"action": "ask", "reason": explain("hook_error"), "stats": {"unverified": 1},
                    "lines": [status_line("unverified", "install command",
                                          "unverified — approval needed"),
                              "   " + explain("hook_error")],
                    "records": [{"v": 1, "ts": time.time(), "verdict": "needs_approval",
                                 "subject": "install command", "eco": None, "name": None,
                                 "version": None, "ms": None,
                                 "explanation": explain("hook_error"),
                                 "evidence": [_ev("blocklist", "not_checked",
                                                  "blocklist_not_checked", why="server")]}]}
    return _finish(_with_own_changes(decision, changed, first))


def _finish(decision):
    """The opt-in switches, the stats and the log, then the answer to Claude Code."""
    if decision["action"] == "ask":
        if os.environ.get("STILLRUNNING_HOOK_STRICT", "") in ("1", "true", "yes"):
            decision["action"] = "deny"
        elif (os.environ.get("STILLRUNNING_ALLOW_UNVERIFIED", "") == "1"
              and not decision.get("protect")):
            # The documented opt-out: warn every time, then proceed.
            decision["action"] = "allow"
            decision["lines"].append(
                "   WARNING: STILLRUNNING_ALLOW_UNVERIFIED=1 is set, so this unverified "
                "install proceeds without asking you. It was NOT checked.")
    if decision["lines"]:
        record_stats(decision["stats"])
        log_decisions(decision.get("records", []))
    return _emit(decision)


# ─────────────────────────── settings.json installer ───────────────────────────
class InstallError(Exception):
    pass


def _settings_path():
    return os.path.join(_home(), ".claude", "settings.json")


# BUG-2: settings.json does not name this file directly. `pip uninstall` removes
# it, and `python -I -S <missing file>` exits 2, which BLOCKS every tool call in
# Claude Code. install() writes this launcher outside site-packages and registers
# `python -I -S <launcher> <this file>`. While this file exists, the launcher runs
# it unchanged (a crash or timeout still blocks: onFailure). When it is gone, the
# launcher lets the call through and says, on every call, that protection is off.
# A hook that hands control back without ending the process gave no answer: blocked.
LAUNCHER_SOURCE = '''\
"""stillrunning: Claude Code hook launcher, written by `stillrunning --hook-claude-code`.
Runs the installed stillrunning hook. If the stillrunning package has been removed,
the tool call goes ahead with a notice on every call, instead of blocking Claude Code."""
import json
import os
import runpy
import sys



def block(reason):
    # Exit 2 blocks the tool call, whatever "onFailure" says.
    sys.stderr.write("stillrunning: " + reason + " - blocked\\n")
    sys.exit(2)


hook = sys.argv[1] if len(sys.argv) > 1 else ""
if not hook:
    block("the hook launcher was run without the hook's path")
try:
    os.stat(hook)
    gone = False
except (FileNotFoundError, NotADirectoryError):
    gone = True          # the package was removed: the ONLY case that lets calls through
except OSError as exc:
    block("the hook (" + hook + ") could not be read (" + type(exc).__name__ + ")")
if gone:
    sys.stdout.write(json.dumps({"systemMessage": (
        "\\U0001F6E1 stillrunning: protection is off. The hook is still registered, but the "
        "stillrunning package it runs is gone (" + (hook or "no path") + "), so nothing is "
        "checked. To remove the hook: pip install stillrunning, then run "
        "stillrunning --uninstall-hook-claude-code (or delete the stillrunning entry under "
        "hooks > PreToolUse in ~/.claude/settings.json). To protect again: pip install "
        "stillrunning, then stillrunning --hook-claude-code.")}) + "\\n")
    sys.exit(0)
if not os.path.isfile(hook):
    block("the hook (" + hook + ") is not a file")
sys.argv = [hook, "--via-launcher"]
try:
    runpy.run_path(hook, run_name="__main__")
except SystemExit as exc:
    if exc.code not in (None, 0):
        raise
except BaseException as exc:     # the hook failed to load: never let the call through
    block("the hook failed to start (" + type(exc).__name__ + ")")
# Every stillrunning hook ends the process itself once it has answered. Getting
# here means it gave no answer (an emptied or replaced file): never allow (BUG-58).
block("the hook (" + hook + ") gave no answer; it may have been changed. Repair it in a "
      "terminal: pip install --force-reinstall stillrunning")
'''


# FROZEN (BUG-41): users keep the launcher an older version wrote until they run a
# stillrunning command (refresh_launcher), and status checks it by hash. Change LAUNCHER_SOURCE
# only if you must: then add its sha256 here as "current", relabel the old one,
# and NEVER drop an entry (tests/test_bug2_round3.py pins this).
KNOWN_LAUNCHERS = {
    "cb5a619b8123c08ea74d9f3c84fa2368e9c806ff6bb3020268e418c55b5bbaae": "current",
    "d439d845f77e2cbb48f1218168ea9f610b8ea482727a2c6be851b436d0549642": "2.15.0-2.16.0",
    "377c54d3f4ca066082b56b4f3b49d28898099996a2269d61c35a1173b11126a0": "fix-BUG-2 r1 test build",
}
# The advice texts and reasons below describe the problem only: status shows the
# command on its "next step" line, the panel after "Fix:" (BUG-42).
OUTDATED_LAUNCHER_ADVICE = ("using a launcher written by an older version of stillrunning (it still "
                            "works); refresh it")


def _launcher_kind(text):
    """"current", "older" (a launcher stillrunning once wrote), or None (anything else)."""
    import hashlib
    label = KNOWN_LAUNCHERS.get(hashlib.sha256(text.encode("utf-8")).hexdigest())
    return None if label is None else ("current" if label == "current" else "older")


def _launcher_outdated():
    try:
        with open(launcher_path(), encoding="utf-8") as handle:
            return _launcher_kind(handle.read()) == "older"
    except (OSError, UnicodeDecodeError):  # lint: allowed-silent(verify_install reports an unreadable launcher)
        return False


def refresh_launcher():
    """Put this version's launcher over one an older version wrote, when the
    registered hook runs through it (BUG-58, D1a). → True when it was replaced;
    raises OSError. Never touches settings.json, nor a launcher that was changed."""
    if not _launcher_outdated() or registered_old_format() or verify_install()[0] != "on":
        return False
    with own_write("hook_file", known=True):
        _atomic_write(launcher_path(), LAUNCHER_SOURCE)
        os.chmod(launcher_path(), 0o600)
    return True


def launcher_path():
    # Beside settings.json, not in ~/.stillrunning: deleting stillrunning's data
    # folder must not leave Claude Code with a registered hook that cannot start.
    return os.path.join(_home(), ".claude", "hooks", LAUNCHER_NAME)


def hook_command():
    import shlex
    return (f"{shlex.quote(sys.executable)} -I -S {shlex.quote(launcher_path())} "
            f"{shlex.quote(os.path.abspath(__file__))}")


def statusline_command():
    import shlex
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "statusline.py")
    return f"{shlex.quote(sys.executable)} -I -S {shlex.quote(script)}"


# The Claude Code side panel shipped inside this package (stillrunning/claude_plugin).
# install() registers it in settings.json as a local-folder marketplace, so a
# pip install plus --hook-claude-code is all it takes; Claude Code loads it at
# its next start.
PANEL_MARKETPLACE = "stillrunning-shield"
PANEL_PLUGIN_ID = "stillrunning-shield@stillrunning-shield"
PANEL_REPO = "johhnyg/stillrunning-shield"


def panel_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "claude_plugin")


def _is_our_panel_source(entry):
    source = entry.get("source") if isinstance(entry, dict) else None
    if not isinstance(source, dict):
        return False
    if source.get("source") == "directory":
        path = str(source.get("path", ""))
        return "stillrunning" in path and path.rstrip("/\\").endswith("claude_plugin")
    return source.get("source") == "github" and source.get("repo") == PANEL_REPO


def _add_panel(data, messages):
    """Register the bundled side panel. Never overrides the person's own
    choice: a panel they switched off stays off, and a marketplace of the
    same name that is not ours is left alone."""
    folder = panel_dir()
    if not os.path.isfile(os.path.join(folder, ".claude-plugin", "marketplace.json")):
        messages.append("Side panel NOT added: its files are missing from this stillrunning "
                        "install (reinstall stillrunning).")
        return
    enabled = data.get("enabledPlugins", {})
    markets = data.get("extraKnownMarketplaces", {})
    if not isinstance(enabled, dict) or not isinstance(markets, dict):
        messages.append("Side panel NOT added: settings.json has enabledPlugins or "
                        "extraKnownMarketplaces in a form stillrunning does not edit.")
        return
    if enabled.get(PANEL_PLUGIN_ID) is False:
        messages.append("Side panel left off (it is switched off in settings.json).")
        return
    current = markets.get(PANEL_MARKETPLACE)
    if current is not None and not _is_our_panel_source(current):
        messages.append(f"Side panel NOT added: a marketplace named {PANEL_MARKETPLACE} that "
                        "stillrunning did not add is already in settings.json.")
        return
    markets[PANEL_MARKETPLACE] = {"source": {"source": "directory", "path": folder}}
    enabled[PANEL_PLUGIN_ID] = True
    data["extraKnownMarketplaces"] = markets
    data["enabledPlugins"] = enabled
    messages.append("Side panel added (stillrunning-shield): restart Claude Code, then type "
                    "/shield to open it.")


def _remove_panel(data):
    """→ True when our panel registration was removed."""
    changed = False
    markets = data.get("extraKnownMarketplaces")
    if isinstance(markets, dict) and _is_our_panel_source(markets.get(PANEL_MARKETPLACE)):
        markets.pop(PANEL_MARKETPLACE)
        changed = True
        if not markets:
            data.pop("extraKnownMarketplaces")
    enabled = data.get("enabledPlugins")
    if changed and isinstance(enabled, dict) and PANEL_PLUGIN_ID in enabled:
        enabled.pop(PANEL_PLUGIN_ID)
        if not enabled:
            data.pop("enabledPlugins")
    return changed


def _is_ours(command):
    command = str(command)
    return (command.strip() == "stillrunning hook"
            or ("stillrunning" in command and "claude_hook.py" in command))


def _is_our_statusline(value):
    command = str((value or {}).get("command", "")) if isinstance(value, dict) else ""
    return "stillrunning" in command and "statusline" in command


def _load_settings(path):
    if not os.path.exists(path):
        return {}, False
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    if not text.strip():
        return {}, True
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise InstallError(
            f"{path} is not valid JSON ({exc}). stillrunning did not touch it — fix the file "
            f"(Claude Code ignores a broken settings file too) and run this again.")
    if not isinstance(data, dict):
        raise InstallError(f"{path} does not contain a JSON object — not touched.")
    hooks = data.get("hooks", {})
    if not isinstance(hooks, dict) or not isinstance(hooks.get("PreToolUse", []), list):
        raise InstallError(f"{path} has a `hooks` section in a shape stillrunning does not "
                           f"recognise — not touched.")
    return data, True


def _backup(path):
    import shutil
    stem = f"{path}.stillrunning-bak-{time.strftime('%Y%m%dT%H%M%S')}"
    backup, n = stem, 1
    while os.path.exists(backup):          # never overwrite an earlier backup
        n += 1
        backup = f"{stem}-{n}"
    shutil.copy2(path, backup)
    return backup


def _strip_ours(groups):
    kept = []
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
            kept.append(group)
            continue
        remaining = [h for h in group["hooks"]
                     if not (isinstance(h, dict) and _is_ours(h.get("command", "")))]
        if remaining:
            kept.append(dict(group, hooks=remaining))
        elif len(remaining) == len(group["hooks"]):
            kept.append(group)
    return kept


def _clean_legacy_hooks_json(messages):
    """Earlier versions wrote ~/.claude/hooks.json, which Claude Code never read."""
    path = os.path.join(_home(), ".claude", "hooks.json")
    if not os.path.exists(path):
        return
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        messages.append(f"Left {path} alone (unreadable). Claude Code does not use that file.")
        return
    entries = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return
    kept = [e for e in entries
            if not (isinstance(e, dict) and "stillrunning" in str(e.get("hooks", [])))]
    if len(kept) == len(entries):
        return
    if not kept and set(data) == {"hooks"}:
        os.remove(path)
        messages.append(f"Removed the old {path} (Claude Code never read it).")
    else:
        _atomic_write(path, json.dumps(dict(data, hooks=kept), indent=2) + "\n")
        messages.append(f"Removed the old stillrunning entry from {path}.")


def _receipt_path():
    return os.path.join(_state_dir(), "claude_settings_receipt.json")


def _sha256_file(path):
    import hashlib
    try:
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:  # lint: allowed-silent(absent file has no hash; callers compare against None)
        return None


def _load_receipt(path):
    """The record of what settings.json held before stillrunning's install,
    or None. Used to put the file back byte for byte on uninstall."""
    try:
        with open(_receipt_path(), encoding="utf-8") as handle:
            receipt = json.load(handle)
    except (OSError, ValueError):  # lint: allowed-silent(no receipt → uninstall edits the JSON instead)
        return None
    if not isinstance(receipt, dict) or receipt.get("path") != path:
        return None
    return receipt


def _write_receipt(path, original, installed_sha, edited=False):
    """`edited`: `original` holds changes made after the first registration."""
    import base64
    receipt = {"v": 1, "path": path, "existed": original is not None, "edited": edited,
               "original_b64": base64.b64encode(original or b"").decode(),
               "installed_sha256": installed_sha}
    try:
        _atomic_write(_receipt_path(), json.dumps(receipt) + "\n")
    except OSError as exc:
        _warn(f"could not record the original settings.json ({type(exc).__name__}) — "
              "uninstall will edit the file instead of restoring it exactly")


def _restore_exact(path, receipt):
    """True when settings.json is exactly what install wrote and has been put
    back exactly as it was before (or removed, if it did not exist)."""
    import base64
    if not receipt or _sha256_file(path) != receipt.get("installed_sha256"):
        return False
    try:
        if receipt.get("existed"):
            original = base64.b64decode(receipt.get("original_b64", ""))
            mode = os.stat(path).st_mode & 0o777
            tmp = f"{path}.{os.getpid()}.tmp"
            with open(tmp, "wb") as handle:
                handle.write(original)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        else:
            os.remove(path)
    except (OSError, ValueError) as exc:
        _warn(f"exact restore of settings.json failed ({type(exc).__name__}: {exc}) — editing it instead")
        return False
    return True


def _forget_receipt():
    try:
        os.remove(_receipt_path())
    except OSError:  # lint: allowed-silent(no receipt to remove)
        pass


def install(statusline=False, panel=True):
    """Register the PreToolUse hook in ~/.claude/settings.json. Returns messages."""
    with own_write("hook_entry", "hook_file", known=True):
        messages = _install(statusline, panel)
    record, broken = _load_fingerprints()
    if record is None and not broken:
        _note_quietly(approve_own_files)        # from here on (BUG-129)
    return messages


def _install(statusline, panel):
    path = _settings_path()
    data, existed = _load_settings(path)
    messages = []
    # What the file held before our FIRST install: a re-install on top of our
    # own unmodified install keeps the earlier original.
    receipt, edited = _load_receipt(path), False
    if receipt and _sha256_file(path) == receipt.get("installed_sha256"):
        import base64
        edited = bool(receipt.get("edited"))
        original = base64.b64decode(receipt.get("original_b64", "")) if receipt.get("existed") else None
    elif existed:
        with open(path, "rb") as handle:
            original = handle.read()
        before = json.loads(json.dumps(data))
        if _take_out_ours(before):          # never keep our own entry as "the original" (BUG-162)
            edited = True
            original = (json.dumps(before, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    else:
        original = None
    if existed:
        messages.append(f"Backup: {_backup(path)}")
    _atomic_write(launcher_path(), LAUNCHER_SOURCE)     # before settings.json names it
    os.chmod(launcher_path(), 0o600)    # _atomic_write keeps an old mode, even 000 (BUG-39)
    hooks = data.setdefault("hooks", {})
    groups = _strip_ours(hooks.get("PreToolUse", []))
    groups.append({"matcher": HOOK_MATCHER, "hooks": [
        {"type": "command", "command": hook_command(), "timeout": HOOK_TIMEOUT_S,
         "onFailure": HOOK_ON_FAILURE}]})
    hooks["PreToolUse"] = groups
    if statusline:
        if "statusLine" in data and not _is_our_statusline(data["statusLine"]):
            messages.append("You already have a status line — left untouched. To add the shield "
                            "to it, call this from your own script: " + statusline_command())
        else:
            data["statusLine"] = {"type": "command", "command": statusline_command()}
            messages.append("Status line installed (shield + today's checked/blocked counts).")
    if panel:
        _add_panel(data, messages)
    _atomic_write(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    _write_receipt(path, original, _sha256_file(path), edited)
    _clean_legacy_hooks_json(messages)
    messages.insert(0, f"Claude Code hook installed in {path}")
    return messages


def uninstall():
    with own_write("hook_entry", "hook_file", known=True):
        return _uninstall()


def _uninstall():
    path = _settings_path()
    data, existed = _load_settings(path)
    messages = []
    changed = False
    # Nothing else changed the file since install → put it back byte for byte.
    receipt = _load_receipt(path)
    if existed and not _holds_our_entry(receipt) and _restore_exact(path, receipt):
        _forget_receipt()
        _remove_launcher()
        _clean_legacy_hooks_json(messages)
        messages.insert(0, "Claude Code hook removed." if receipt.get("edited") else
                        "Claude Code hook removed. settings.json is exactly as it was "
                        "before stillrunning was installed.")
        return messages
    _forget_receipt()
    if existed:
        changed = _take_out_ours(data)
        if changed:
            messages.append(f"Backup: {_backup(path)}")
            _atomic_write(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    if existed and os.path.basename(launcher_path()) in json.dumps(data):
        # without the file, Claude Code would block every command
        messages.append(f"{path} still names {launcher_path()} in a place stillrunning did not put it, "
                        "so that file stays. Take the entry out yourself, then run this again.")
    else:
        _remove_launcher()
    _clean_legacy_hooks_json(messages)
    messages.insert(0, "Claude Code hook removed." if changed
                    else "No stillrunning hook found in settings.json.")
    return messages


def _take_out_ours(data):
    """Removes our hook entry, status line and panel from the settings. → was there any?"""
    hooks = data.get("hooks", {})
    changed = False
    for event in [e for e in hooks if isinstance(hooks[e], list)]:
        after = _strip_ours(hooks[event])
        if after != hooks[event]:
            changed = True
            hooks[event] = after
            if not after:
                hooks.pop(event)
    if changed and not hooks:
        data.pop("hooks", None)
    if _is_our_statusline(data.get("statusLine")):
        data.pop("statusLine")
        changed = True
    return bool(_remove_panel(data)) or changed


def _holds_our_entry(receipt):
    """Is the file to put back one with our own entry in it, or not readable? Versions
    up to 2.16.0 kept such a file when the hook was registered twice (BUG-162)."""
    import base64
    if not receipt or not receipt.get("existed"):
        return False
    try:
        original = base64.b64decode(receipt.get("original_b64", "")).decode("utf-8-sig")
        return bool(original.strip()) and (_take_out_ours(json.loads(original))
                                           or os.path.basename(launcher_path()) in original)
    except (ValueError, AttributeError, TypeError):    # lint: allowed-silent(the caller edits the file instead)
        return True


def _remove_launcher():
    """Only after settings.json no longer names it: a registered launcher that
    is missing would block every tool call again (BUG-2)."""
    try:
        os.remove(launcher_path())
    except FileNotFoundError:  # lint: allowed-silent(never installed, or already removed)
        pass
    try:
        os.rmdir(os.path.dirname(launcher_path()))     # only succeeds when it is empty
    except OSError:  # lint: allowed-silent(absent, or holds the user's own hooks: kept)
        pass


def verify_install():
    """→ (state, reason). state is "on" ONLY when our entry is present in
    ~/.claude/settings.json AND the interpreter and hook script it names
    exist and can be run; "off" when it is absent (or only the dead
    hooks.json exists); "not_verified" when we cannot tell."""
    import shlex
    try:
        data, _ = _load_settings(_settings_path())
    except InstallError:
        return "not_verified", "~/.claude/settings.json could not be parsed"
    except OSError as exc:
        return "not_verified", f"~/.claude/settings.json could not be read ({type(exc).__name__})"
    commands = [h.get("command", "") for group in data.get("hooks", {}).get("PreToolUse", [])
                if isinstance(group, dict) and isinstance(group.get("hooks"), list)
                for h in group["hooks"] if isinstance(h, dict) and _is_ours(h.get("command", ""))]
    if not commands:
        legacy = os.path.join(_home(), ".claude", "hooks.json")
        try:
            if os.path.exists(legacy):
                with open(legacy, encoding="utf-8") as handle:
                    if "stillrunning" in handle.read():
                        return "off", ("an older version wrote ~/.claude/hooks.json, a file "
                                       "Claude Code does not read")
        except OSError:  # lint: allowed-silent(legacy file unreadable → reported as not installed)
            return "off", "not installed"
        return "off", "not installed"
    command = commands[0]
    if command.strip() == "stillrunning hook":
        import shutil
        if shutil.which("stillrunning"):
            return "on", "registered in ~/.claude/settings.json"
        return "not_verified", "registered, but `stillrunning` is not on PATH for this shell"
    try:
        parts = shlex.split(command)
    except ValueError:
        return "not_verified", "registered, but the hook command could not be parsed"
    interpreter = parts[0] if parts else ""
    # Since BUG-2 the command is `python -I -S <launcher> <real hook>`: both must exist.
    scripts = [p for p in parts if p.endswith(("claude_hook.py", LAUNCHER_NAME))] or [""]
    if not (os.path.isfile(interpreter) and os.access(interpreter, os.X_OK)):
        return "off", f"registered, but its Python ({interpreter}) no longer exists"
    for script in scripts:
        problem = _script_problem(script)
        if problem:
            return "off", f"registered, but the hook script ({script}) {problem}"
    return "on", "registered in ~/.claude/settings.json; hook script found"


def hook_files_gone():
    """True when settings.json still runs our hook, but the Python or a script it
    names no longer exists (its virtualenv was deleted, BUG-92). A file that is
    there and unreadable or changed is not "gone": the person decides. Read-only."""
    import shlex
    try:
        data, _ = _load_settings(_settings_path())
        ours = [h.get("command", "") for group in data.get("hooks", {}).get("PreToolUse", [])
                if isinstance(group, dict) and isinstance(group.get("hooks"), list)
                for h in group["hooks"] if isinstance(h, dict) and _is_ours(h.get("command", ""))]
        if not ours or ours[0].strip() == "stillrunning hook":
            return False
        parts = shlex.split(ours[0])
    except (InstallError, OSError, ValueError):  # lint: allowed-silent(verify_install reports these)
        return False
    names = parts[:1] + [p for p in parts if p.endswith(("claude_hook.py", LAUNCHER_NAME))]
    return not all(os.path.exists(name) for name in names)


def _script_problem(script):
    """Why a script the hook command runs cannot do its job, or None (BUG-39/40):
    missing, unreadable, or (the launcher) not the exact file install() wrote."""
    if not os.path.isfile(script):
        return "no longer exists"
    try:
        with open(script, encoding="utf-8") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        return f"cannot be read ({type(exc).__name__}, check its permissions)"
    if script.endswith(LAUNCHER_NAME) and _launcher_kind(text) is None:
        return ("was modified (it is not a launcher any stillrunning version wrote), so it may "
                "check nothing")
    return None


REREGISTER_ADVICE = ("registered without \"onFailure\": \"block\", so a crash or timeout of the "
                     "hook lets the command through; re-register it")


def registered_fail_open():
    """True when one of our entries in ~/.claude/settings.json lacks
    "onFailure": "block" (registered by a version before it was added): the
    hook still decides, but Claude Code runs the command when the hook
    itself fails or times out. False when there is no entry or the file
    cannot be read (verify_install reports those)."""
    try:
        data, _ = _load_settings(_settings_path())
    except (InstallError, OSError):  # lint: allowed-silent(unreadable settings are reported by verify_install)
        return False
    return any(h.get("onFailure") != HOOK_ON_FAILURE
               for group in data.get("hooks", {}).get("PreToolUse", [])
               if isinstance(group, dict) and isinstance(group.get("hooks"), list)
               for h in group["hooks"] if isinstance(h, dict) and _is_ours(h.get("command", "")))


OLD_REGISTRATION_ADVICE = ("registered by an older version of stillrunning: uninstalling stillrunning "
                           "now would block every Claude Code tool call; re-register it first")


def registered_old_format():
    """True when one of our entries runs claude_hook.py directly, without the
    launcher (2.14.3 and older, BUG-36): `pip uninstall` would then make it
    exit 2 and block Claude Code. Read-only; only --hook-claude-code rewrites it."""
    try:
        data, _ = _load_settings(_settings_path())
    except (InstallError, OSError):  # lint: allowed-silent(unreadable settings are reported by verify_install)
        return False
    return any(LAUNCHER_NAME not in str(h.get("command", ""))
               for group in data.get("hooks", {}).get("PreToolUse", [])
               if isinstance(group, dict) and isinstance(group.get("hooks"), list)
               for h in group["hooks"] if isinstance(h, dict) and _is_ours(h.get("command", "")))


def reregister_advice():
    """The re-register advice status, --doctor and the panel show, or None."""
    if registered_old_format():
        return OLD_REGISTRATION_ADVICE
    if _launcher_outdated():
        return OUTDATED_LAUNCHER_ADVICE
    if registered_fail_open():
        return REREGISTER_ADVICE
    return None


def installed_state():
    """'active' | 'switched_off' (disableAllHooks) | 'legacy' (only the dead hooks.json)
    | 'absent' | 'unreadable'."""
    state, reason = verify_install()
    if state == "on":
        return "switched_off" if hooks_switched_off() else "active"
    if state == "not_verified":
        return "unreadable"
    return "legacy" if "hooks.json" in reason else "absent"


# ── fail closed on the hook's own failure (fuzz findings F3, F4, R1, R2) ──
# A hook that crashes, exits with anything but 0 or 2, or runs past Claude
# Code's timeout lets the tool call through (hooks reference). So: any
# unhandled exception, and running past HOOK_DEADLINE_S, exit 2 — the code
# that blocks a PreToolUse call — with the reason on stderr.
_ANSWERED = []      # the exit code, once the decision has been handed to Claude Code


def _safe_script_streams():
    """The bare-script path (`python -I -S <this file>`, how Claude Code runs it)
    cannot import the package, so the entry points' make_output_safe() never ran
    here: on a Windows code page a non-ASCII warning (→, —) raised
    UnicodeEncodeError and crashed the process (found on a real windows-latest
    runner 2026-11-21). What reads these streams is Claude Code, which decodes
    them as UTF-8 — so a stream that is not UTF-8 is switched to UTF-8 (the
    status line's 🛡 arrives as 🛡, not as an ASCII tag). Windows only: on
    Linux and macOS nothing here runs, in any locale, so their output is
    exactly what it was."""
    if os.name != "nt":
        return
    for stream in (sys.stdout, sys.stderr):
        name = (getattr(stream, "encoding", "") or "").lower().replace("-", "").replace("_", "")
        if name in ("utf8", "utf8sig"):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            try:
                stream.reconfigure(errors="backslashreplace")
            except (AttributeError, ValueError, OSError):
                continue


def _block_now(why, kind="hook_error"):
    try:
        sys.stderr.write(f"stillrunning: {why} — the command was stopped. {explain(kind)}\n")
        sys.stderr.flush()
    except Exception:  # lint: allowed-silent(stderr gone: exit 2 still blocks)
        pass
    os._exit(2)


def _on_deadline(signum, frame):
    if _ANSWERED:
        os._exit(_ANSWERED[-1])          # the answer is out: end with it
    _block_now(f"the check did not finish within {HOOK_DEADLINE_S} s", "hook_deadline")


def _arm_deadline():
    """POSIX: a SIGALRM that interrupts even a long regex. Windows has no
    SIGALRM; there the registration's onFailure covers a timeout."""
    try:
        import signal
        import threading
        if hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGALRM, _on_deadline)
            signal.setitimer(signal.ITIMER_REAL, HOOK_DEADLINE_S)
            return True
    except (ImportError, ValueError, OSError, AttributeError):  # lint: allowed-silent(no deadline; onFailure covers it)
        pass
    return False


def _disarm_deadline():
    try:
        import signal
        if hasattr(signal, "setitimer"):
            signal.setitimer(signal.ITIMER_REAL, 0)
    except (ImportError, ValueError, OSError, AttributeError):  # lint: allowed-silent(nothing armed)
        pass


def _guarded_run():
    """run_hook on stdin; any failure of the hook itself blocks (exit 2)."""
    _arm_deadline()
    try:
        if "--via-launcher" not in sys.argv[1:]:
            _old_registration_notice_due()
        _old_config_notice_due()
        code = run_hook(sys.stdin.read())
        if code == 0 and _NOTICE and not _ANSWERED:     # allowed with nothing said yet
            code = _emit({"action": "allow", "lines": [], "reason": ""})
        return code
    except SystemExit:
        raise
    except BaseException as exc:      # RecursionError, MemoryError, KeyboardInterrupt, …
        try:
            _warn(f"hook failed ({type(exc).__name__}) — blocking")
        except Exception:  # lint: allowed-silent(stderr gone: exit 2 still blocks)
            pass
        _block_now(f"the hook failed ({type(exc).__name__})")
    finally:
        _disarm_deadline()


def _end_with(code):
    """End the hook process with `code` at once, after flushing: a lookup
    thread still waiting on the network can never hold the hook past its
    deadline (the decision was already printed and flushed by run_hook)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):  # lint: allowed-silent(stream already closed; the decision was flushed in _emit)
            continue
    os._exit(code)


def main():
    """`stillrunning hook`. Exits normally (SystemExit) unless a lookup thread
    is still running after the answer: then a normal exit would wait for it
    past Claude Code's timeout (the deadline is disarmed by then), so it ends
    at once like _script_main. No usage ping is sent on this path, so nothing
    at exit is skipped."""
    from ._stdio import make_output_safe
    make_output_safe()   # never crash on a non-UTF-8 console (Windows code pages)
    import threading
    before = set(threading.enumerate())
    code = _guarded_run()
    stop = time.monotonic() + 0.5          # idle pool workers end within milliseconds
    for thread in set(threading.enumerate()) - before:
        if not thread.daemon:
            thread.join(max(0.0, stop - time.monotonic()))
    if any(t.is_alive() and not t.daemon for t in set(threading.enumerate()) - before):
        _end_with(code)
    sys.exit(code)


def _script_main():
    """Run as the hook process (`python -I -S <this file>`)."""
    try:
        _safe_script_streams()
    except BaseException as exc:      # never let the output fix itself fail open
        _block_now(f"the hook failed ({type(exc).__name__})")
    _end_with(_guarded_run())


if __name__ == "__main__":
    _script_main()
