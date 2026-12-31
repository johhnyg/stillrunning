"""Random spellings of requirements files, with pip's own reader as the judge.

Checked one way only: whatever pip would install, or whichever server it would
use, the hook and `scan-manifest` must have found or said they could not check.
The seed is fixed. Also runs without pytest, to try another pip version:
`python tests/test_requirements_fuzz.py`.
"""
import logging
import os
import random
import re
import socket
import sys
import tempfile
import types
from pathlib import Path

try:
    import pytest
except ImportError:         # run by hand on a Python without pytest
    pytest = None

if __name__ == "__main__":
    sys.path.insert(0, os.getcwd())
    logging.disable(logging.CRITICAL)
    sys.modules.setdefault("yaml", type(sys)("yaml"))       # not needed here

from stillrunning import claude_hook as ch, reqfile
from stillrunning.manifest import read_manifest

BAD, EVIL = "axois", "https://evil.example/simple"
OPTIONS = ["--requirement", "--constraint", "--index-url", "--extra-index-url", "--pypi-url", "--find-links",
           "--editable", "--pre", "--prefer-binary", "--require-hashes", "--no-index", "--no-binary",
           "--only-binary", "--trusted-host", "--use-feature", "--global-option", "--hash", "--config-settings",
           "--no-require-hashes", "--all-releases", "--only-final", "--install-option"]
SHORT = ["-r", "-c", "-i", "-f", "-e", "-C"]
VALUES = ["bad.txt", "./bad.txt", '"bad.txt"', "'bad.txt'", "ba\\d.txt", "c.txt", "pins.txt", "deep.txt", "missing.txt",
          "utf7.txt", EVIL, "https://pypi.org/simple", ":all:", "fast-deps", BAD, "x=y", "-r", "--pre", "${BAD}", ""]
ENDS = ["\n"] * 12 + ["\r\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]
SPACES = [" "] * 8 + ["  ", "\t", "\xa0", "\x0b", "\\ "]
ROUNDS = 4000       # in every run; the full runs are marked slow: python -m pytest -m slow


def _option(rnd):
    if rnd.random() < 0.35:
        return rnd.choice(SHORT) + rnd.choice([" ", "", "=", "  "]) + rnd.choice(VALUES)
    name = rnd.choice(OPTIONS[:6] if rnd.random() < 0.6 else OPTIONS)
    if rnd.random() < 0.5:
        name = name[:rnd.randint(3, len(name))]
    if rnd.random() < 0.2:
        return name
    return name + rnd.choice([" ", "=", "\t", "  "]) + rnd.choice(VALUES)


def _line(rnd):
    parts = [_option(rnd) for _ in range(rnd.choice([1, 1, 1, 2, 3]))]
    if rnd.random() < 0.3:
        parts = [rnd.choice([BAD, "six", BAD + "==1.0", BAD + ">=1/", BAD + "!=3\\x", BAD + "[x]", "six @ " + EVIL, BAD + ";python_version>'3'"])] + (
            parts if rnd.random() < 0.3 else [])
    line = rnd.choice(SPACES).join(parts)
    if rnd.random() < 0.15:
        line = rnd.choice([" ", "\t"]) + line
    if rnd.random() < 0.15:
        line += rnd.choice([" # why", "#x", "\t#", " \\", "\\ "])
    if rnd.random() < 0.05:
        line = "#" + line
    for _ in range(rnd.choice([0, 0, 1, 2])):
        at = rnd.randint(0, len(line))
        line = line[:at] + rnd.choice(["\\", "\\", "\\\\"]) + rnd.choice(["\n", "\n", "\r\n", "\r"]) + line[at:]
    return line


def _body(rnd):
    text = "".join(_line(rnd) + rnd.choice(ENDS) for _ in range(rnd.choice([1, 1, 2, 3])))
    if rnd.random() < 0.06:
        text = rnd.choice(["# coding: utf-8\n", "# coding: latin-1\n", "# a\r# b\r# coding: utf-7\n"]) + text
    raw = text.encode("utf-8")
    return (b"\xef\xbb\xbf" if rnd.random() < 0.1 else b"") + raw


def _refuse(*args, **kwargs):
    raise OSError("no network in tests")


def _pip_reads(path):
    """→ (does pip install BAD, does it use another server), or None when it refuses the file."""
    from pip._internal.network.session import PipSession
    from pip._internal.req import req_file
    session = PipSession()
    session.request = _refuse           # `-r https://…`: pip would download it
    parser = req_file.RequirementsFileParser(session, req_file.get_line_parser(None))
    bad = other = False
    try:
        for line in parser.parse(path, False):
            spec = getattr(line, "requirement", None)
            if spec:
                # `-e axois` is the local folder of that name, not the package
                bad = bad or (not line.constraint and re.match(r"[\w.-]*", spec).group(0) == BAD
                              and bool(getattr(line, "args", "") or not line.is_editable))
                continue
            opts = line.opts
            links = [opts.index_url] + (opts.extra_index_urls or []) + (opts.find_links or [])
            other = other or any("evil.example" in (link or "") for link in links)
    except Exception:
        return None
    return bad, other


def _misses(rounds, seed=20261231):
    logging.disable(logging.CRITICAL)
    rnd, found, judged = random.Random(seed), [], [0, 0]
    was = os.getcwd()
    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        try:
            for name, text in (("bad.txt", BAD + "\n"), ("c.txt", "-r bad.txt\n"), ("pins.txt", BAD + "==1.0\n"),
                               ("deep.txt", "--pre -c c.txt\n"),
                               ("utf7.txt", "# coding: utf-7\n+AGEAeABvAGkAcw-\n")):
                Path(name).write_text(text, encoding="utf-8")
            path = os.path.join(folder, "outer.txt")
            for _ in range(rounds):
                raw = _body(rnd)
                Path(path).write_bytes(raw)
                judge = _pip_reads(path)
                if not judge or not any(judge):
                    continue
                judged[0] += judge[0]
                judged[1] += judge[1]
                hook = ch.parse_install_commands("pip install -r outer.txt", cwd=folder)
                names, asks = [p["name"] for p in hook["packages"]], hook["unverifiable"]
                specs, problems = read_manifest(Path(path))
                if not asks and (judge[1] or BAD not in names):
                    found.append(("hook", raw))
                if not problems and (judge[1] or BAD not in [s.name for s in specs]):
                    found.append(("scan-manifest", raw))
        finally:
            os.chdir(was)
            logging.disable(logging.NOTSET)
    return found, judged


SYSTEMS = ["posix", "nt"]       # a "\\" separates folders on Windows only: both, on every system


def _check(system, monkeypatch, rounds, seed=20261231):
    monkeypatch.setattr(reqfile, "os", types.SimpleNamespace(name=system))
    found, judged = _misses(rounds, seed)
    assert min(judged) > 20, judged           # the judge saw enough of both kinds
    lines = "\n".join(map(repr, found[:60]))
    assert not found, f"{len(found)} missed:\n{lines}"


def test_the_judge_stays_off_the_network(monkeypatch):
    """`-r https://pypi.org/simple` made pip download PyPI's whole index, 55 times
    in one run: the "built wheel" job was stopped after 15 minutes."""
    asked = []

    def lookup(host, *args, **kwargs):
        asked.append(host)
        raise OSError("no network in tests")
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    _misses(500)
    assert not asked, asked[:5]


if pytest:
    @pytest.mark.parametrize("system", SYSTEMS)
    def test_nothing_pip_reads_is_missed(system, monkeypatch):
        _check(system, monkeypatch, ROUNDS)

    @pytest.mark.slow
    @pytest.mark.parametrize("system", SYSTEMS)
    @pytest.mark.parametrize("seed", range(1, 7))
    def test_nothing_pip_reads_is_missed_full_run(system, seed, monkeypatch):
        _check(system, monkeypatch, 20000, seed)


if __name__ == "__main__":
    import pip
    missed, seen = _misses(20000, seed=int(sys.argv[1]) if len(sys.argv) > 1 else 1)
    print("pip", pip.__version__, "| files that install the package / use another server:", seen, "| missed:", len(missed))
    for one in missed[:8]:
        print(" ", one)
    sys.exit(bool(missed))
