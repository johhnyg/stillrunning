"""The hook on very long commands (QA: `rm` with 2,000 names took 252 ms per event,
135 ms before BUG-58). Counted as work done per name, not as time: a clock would
fail on a busy machine.
"""
import os
import sys

import pytest

from stillrunning import claude_hook as ch
from test_bug58_round3 import linked  # noqa: F401  (fixture)
from test_bug58_silent_off import venv  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="counts POSIX path calls")

COUNT = 400
NAMES = " ".join("f%d" % i for i in range(COUNT))
COMMANDS = {
    "rm": "rm " + NAMES,
    "tar into the interpreter's folder": "tar -xf x.tar -C {S} " + NAMES,
    "tar elsewhere": "tar -xf x.tar -C out " + NAMES,
    "cp": "; ".join("cp a%d b%d" % (i, i) for i in range(COUNT // 2)),
}


def _file_calls(monkeypatch, run):
    calls = []
    for name in ("lstat", "stat", "readlink", "listdir"):
        def counted(*args, _real=getattr(os, name), **kwargs):
            calls.append(args[0])
            return _real(*args, **kwargs)
        monkeypatch.setattr(os, name, counted)
    run()
    return len(calls)


@pytest.mark.parametrize("name", COMMANDS)
def test_one_file_lookup_per_name(linked, monkeypatch, name):  # noqa: F811
    """The folder is the same for every name: look it up once."""
    names, project = linked
    line = COMMANDS[name].format(**names)
    calls = _file_calls(monkeypatch, lambda: ch.touches_protection(line, project))
    assert calls <= 2 * COUNT + 200, f"{calls / COUNT:.1f} file lookups per name"


@pytest.mark.parametrize("name", COMMANDS)
def test_little_work_per_name(linked, name):  # noqa: F811
    names, project = linked
    line = COMMANDS[name].format(**names)
    calls = [0]

    def count(frame, event, arg):
        if event in ("call", "c_call"):
            calls[0] += 1
    old = sys.getprofile()
    sys.setprofile(count)
    try:
        ch.touches_protection(line, project)
    finally:
        sys.setprofile(old)
    # 2,400 to 3,300 before the fix, 570 to 680 after it (Python 3.12)
    assert calls[0] <= 900 * COUNT,f"{calls[0] / COUNT:.0f} function calls per name"


# ── the short cuts give the same answer as the plain way ──

def _plain_relation(pattern, target):
    if "**" in pattern:
        cut = pattern.index("**")
        return "equal" if _plain_relation(pattern[:cut], target[:cut]) else None
    shared = min(len(pattern), len(target))
    if not all(ch._comp_match(pattern[i], target[i]) for i in range(shared)):
        return None
    if len(pattern) == len(target):
        return "equal"
    return "ancestor" if len(pattern) < len(target) else "inside"


def test_relation_is_unchanged():
    parts = ["a", "b", "*", "**", "a*", "[ab]", "{a,b}", "?", ".a", "a[b]"]
    paths = [[]] + [[x] for x in parts] + [[x, y] for x in parts for y in parts] + \
        [[x, y, "a"] for x in parts for y in parts]
    for pattern in paths:
        for target in paths:
            assert ch._relation(pattern, target) == _plain_relation(pattern, target), (pattern, target)


def test_resolving_a_path_is_unchanged(tmp_path, monkeypatch):
    (tmp_path / "real" / "sub").mkdir(parents=True)
    (tmp_path / "real" / "file").write_text("x")
    for link, to in (("dir", "real"), ("leaf", "real/file"), ("chain", "leaf"), ("loop", "loop"),
                     ("gone", "nowhere"), ("abs", str(tmp_path / "real")), ("up", "real/sub/..")):
        os.symlink(to, str(tmp_path / link))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ch, "_REALPATHS", {})
    tails = ["", "/", "/file", "/sub", "/sub/", "/sub/..", "/sub/../file", "/none", "/none/x", "/.", "/..", "//file"]
    names = ["real", "dir", "leaf", "chain", "loop", "gone", "abs", "up", "none", ".", ".."]
    for name in names:
        for tail in tails:
            for path in (name + tail, str(tmp_path) + "/" + name + tail):
                assert ch._realpath(path) == os.path.realpath(path), path
    for path in ("/", "//", "", "/..", "/x", "~", "a\0b"):
        try:
            want = os.path.realpath(path)
        except ValueError:
            with pytest.raises(ValueError):
                ch._realpath(path)
        else:
            assert ch._realpath(path) == want, path


def test_interpreter_kinds_are_unchanged(linked, monkeypatch):  # noqa: F811
    """Looked up in a table for plain paths: as the comparison with each file says."""
    names, project = linked
    files, _ = ch._interpreter_spots()
    folder = str(names["V"])
    paths = ["/", folder, folder + "/bin", folder + "/bin/python3", folder + "/bin/pyth*", folder + "/*/python3",
             folder + "/bin/python3/x", folder + "/bin/tool", folder + "/pyvenv.cfg", str(names["S"]),
             str(names["S"]) + "/python3.12", str(names["S"]) + "/python3", str(names["O"]) + "/bin/python3",
             "/**", project, "/nowhere/x"]
    for cached in (None, {}):
        monkeypatch.setattr(ch, "_REALPATHS", cached)
        for path in paths:
            want = set()
            for spelled in (path, ch._entry(path)):
                want |= {_plain_relation(ch._path_comps(spelled), f) for f in files}
            want = {"interp"} if "equal" in want else {"ancestor"} & want
            for _twice in range(2):
                assert set(ch._interpreter_kinds(path)) == want, path
