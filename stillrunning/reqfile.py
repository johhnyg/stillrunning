"""The one reader of requirements files: the Claude Code hook, `scan-manifest` and
`stillrunning-intercept` all use it (BUG-121 to BUG-127, security).

It takes pip's steps in pip's order (pip/_internal/req/req_file.py): join lines
that end in a backslash, drop comments, then split a line into a requirement and
options. The options are a list of known ones. Everything else is a "problem",
so a caller asks or says "Couldn't check": it is never skipped without a word.

Stdlib only, no package-relative imports and Python 3.8: the hook loads this
file by path when it runs as a bare script.
"""
import os
import re
import shlex
from collections import namedtuple

# line: number of the (first) line. text: the whole joined line. kind and value:
#   require      a requirement, without its options
#   editable     the target of -e
#   file         a requirements file to read (-r)
#   constraints  a constraints file to read (-c)
#   index        the address of another package server (-i, --extra-index-url, -f)
#   trusted      a host trusted without a certificate
#   shift        an option that changes which version a name resolves to
#   problem      why (part of) the line could not be read
Item = namedtuple("Item", "line kind value text")

# What pip 23 to 26 accept in a requirements file. None: an option that names no
# package and no server.
_WITH_VALUE = {
    "--requirement": "file", "-r": "file", "--constraint": "constraints", "-c": "constraints",
    "--editable": "editable", "-e": "editable",
    "--index-url": "index", "-i": "index", "--pypi-url": "index", "--extra-index-url": "index",
    "--find-links": "index", "-f": "index", "--trusted-host": "trusted",
    "--no-binary": None, "--only-binary": None, "--use-feature": None, "--hash": None,
    "--global-option": None, "--install-option": None, "--config-settings": None,
    "--config-setting": None, "-C": None, "--all-releases": "shift", "--only-final": "shift",
}
_SWITCHES = {"--pre": "shift", "--prefer-binary": None, "--require-hashes": None,
             "--no-require-hashes": None, "--no-index": None}
_LONG = [name for name in list(_WITH_VALUE) + list(_SWITCHES) if name.startswith("--")]

# Where a comment starts: a "#" at the start or after whitespace. (pip's own
# pattern, `(^|\s+)#.*$`, takes minutes on a line of very many spaces.)
_COMMENT = re.compile(r"(?:^|(?<=\s))#")
_VARIABLE = re.compile(r"\$\{[A-Z0-9_]+\}")
_CODING = re.compile(r"coding[:=]\s*([-\w.]+)")
# where a script's own package list starts (PEP 723). It stands in comments, and
# pip 26 reads it for `--requirements FILE`, which used to be `-r` (BUG-140).
_SCRIPT = re.compile(r"^# /// script\s*$", re.M)
_UTF8 = {"utf-8", "utf8", "ascii", "us-ascii"}


def _other_encoding(text):
    """pip decodes the file as a `# coding: x` line says. It looks in the first
    two lines, but counts only "\\n" as the end of one; so every comment counts."""
    for line in text.splitlines():
        start = line.find("#") if "coding" in line else -1
        if start >= 0 and any(name.lower().replace("_", "-") not in _UTF8
                              for name in _CODING.findall(line, start)):
            return True
    return False


def _without_comment(line):
    found = _COMMENT.search(line)
    return (line[:found.start()] if found else line).strip()


def joined_lines(text):
    """→ (number, line) without comments and empty lines, continued lines joined."""
    first, parts = 0, []
    for number, line in enumerate(text.splitlines(), 1):
        comment = line.lstrip().startswith("#")
        if line.endswith("\\") and not comment:
            first = first if parts else number
            parts.append(line.strip("\\"))
            continue
        whole = "".join(parts) + (" " + line if comment else line)
        number, parts = (first if parts else number), []
        whole = _without_comment(whole)
        if whole:
            yield number, whole
    whole = _without_comment("".join(parts))
    if whole:
        yield first, whole


def _option_kind(name):
    """The full name of an option, also from a short form pip accepts
    (`--requirem`); None when it is unknown or could mean more than one."""
    if name in _WITH_VALUE or name in _SWITCHES:
        return name
    meant = [full for full in _LONG if full.startswith(name)] if len(name) > 2 else []
    return meant[0] if len(meant) == 1 or meant == ["--config-settings", "--config-setting"] else None


def _options(words):
    """→ (kind, value) for each option among `words`."""
    at = 0
    while at < len(words):
        word = words[at]
        at += 1
        if not word.startswith("-") or word in ("-", "--"):
            yield "problem", "has a word where an option should be"
            continue
        if word.startswith("--"):
            name, attached, value = word.partition("=")
        else:
            name, value = word[:2], word[2:]
            attached = bool(value)
        name = _option_kind(name)
        if name is None:
            yield "problem", "has an option stillrunning does not know"
        elif name in _SWITCHES:
            yield ("problem", "has a value after an option that takes none") if attached else (_SWITCHES[name], "")
        else:
            if not attached:
                value = words[at] if at < len(words) else ""
                at += 1
            if value:
                yield _WITH_VALUE[name], value
            else:
                yield "problem", "has an option without its value"


# a name (and its extras) followed by a version: pip before 24.1 installs `x>=1/`
_NAMED = re.compile(r"[\w.-]+(?:\[[^\]]*\])?\(?(?:[=~!]=|[<>])")


def is_path(requirement):
    """`vendor/x-1.0.whl`: a path without a "./" in front, not a name."""
    return ("/" in requirement or (os.name == "nt" and "\\" in requirement)) \
        and not re.search(r"[\s;@]|\\$", requirement) and not _NAMED.match(requirement)


def read(text):
    """The items in a requirements file, in order. A "problem" does not stop the
    reading: what comes after it is still found."""
    if text.startswith("\ufeff"):
        text = text[1:]                     # a byte order mark: pip skips one
    if _other_encoding(text):
        yield Item(1, "problem", "says it is written in another encoding than UTF-8", "")
    if _SCRIPT.search(text):
        yield Item(1, "problem", "is a script that names its own packages", "")
    for number, line in joined_lines(text):
        if _VARIABLE.search(line):
            yield Item(number, "problem", "uses an environment variable", line)
        # as pip: options start at the first word, split at spaces only, with a "-"
        words = line.split(" ")
        start = next((at for at, word in enumerate(words) if word.startswith("-")), len(words))
        requirement = " ".join(words[:start]).strip()
        if requirement:
            yield Item(number, "require", requirement, line)
        try:
            options = shlex.split(" ".join(words[start:]))
        except ValueError:
            yield Item(number, "problem", "has a quote that is not closed", line)
            continue
        for kind, value in _options(options):
            if kind is not None:
                yield Item(number, kind, value, line)
