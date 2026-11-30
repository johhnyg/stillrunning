"""PR #9 review 5 (round 6, the last): find's search folders, with main as the floor.
1a: a brace list holding a quoted or escaped brace (`{~,'{'}`: the tokenizer drops the quoting, bash
    expands it to ~ and {) is not a literal folder.
1b: a literal folder below the current one that holds a project's .claude/settings.json (`find -P proj`
    from ~), or is that .claude folder.
Floor: with a start option (-H -L -P -O<n> -D opts --) the current folder is judged too, as main did,
so everything main asked about still asks.
Spellings are review 5's (/root/research/reviews/pr9-round5-run/REPORT.md). Cwds: H = ~, N = ~/work,
P = ~/proj (holds .claude/settings.json), W = a folder outside ~. Each WRITES entry deletes or rewrites a
protected file with real GNU find and must ask; each READS entry (review 5 section 5's no-false-ask list)
must not ask from any of the four folders."""
import re

import pytest

from stillrunning import claude_hook as ch


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    for name in ("settings.json", "settings.local.json"):
        (home / ".claude" / name).write_text("{}")
    (home / "proj" / ".claude").mkdir(parents=True)
    (home / "proj" / ".claude" / "settings.json").write_text("{}")
    (home / "proj2" / ".claude").mkdir(parents=True)     # a project whose .claude is empty
    for sub in ("src", "tests", "node_modules", "build"):
        (home / "proj" / sub).mkdir()
    (home / "work").mkdir()
    (tmp_path / "w").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("STILLRUNNING_CVE_CHECK", "0")
    return home


NM = "-name settings.json -delete"
WRITES = [
    # 1a: a brace list with a quoted or escaped brace inside (start option, then the same without)
    ("find -P {~,'{'} " + NM, "H"), ("find -P {~,\\{} " + NM, "H"), ("find -P {~,\"{\"} " + NM, "H"),
    ("find -P {.,'{'} " + NM, "H"), ("find -P {,'{'}. " + NM, "H"),
    ("find -P {~,'{'} -name settings.json -exec rm {} \\;", "H"),
    ("find -P {~,'{'} -name settings.json | xargs rm", "H"),
    ("find {~,'{'} " + NM, "H"), ("find {~,'{'} " + NM, "N"), ("find -P ~{,'{'} " + NM, "H"),
    ("find -P {..,'{'} " + NM, "N"), ("find {~,'{x'} " + NM, "H"),
    # 1b: a literal folder holding a project's .claude/settings.json, or that .claude folder
    ("find -P proj " + NM, "H"), ("find -- proj " + NM, "H"), ("find -D stat proj " + NM, "H"),
    ("find -O3 ./proj " + NM, "H"), ("find -H proj " + NM, "H"), ("find -P ./proj " + NM, "H"),
    ("find -P proj/.claude " + NM, "H"), ("find -P proj work " + NM, "H"),
    ("find -P proj -name settings.json -exec rm {} \\;", "H"),
    ("find -P proj -name settings.json | xargs rm", "H"),
    ("find proj " + NM, "H"), ("find proj/.claude " + NM, "H"), ("find ~/proj " + NM, "W"),
    ("find ~/proj " + NM, "N"), ("find -P ../proj " + NM, "N"),
    # floor: main judged the current folder whenever a start option came first
    ("find -P proj2 " + NM, "H"), ("find -P work " + NM, "H"), ("find -H W " + NM, "H"),
]
READS = [
    "find . -name '*.pyc' -delete", "find . -name .DS_Store -delete",
    "find . -name .pytest_cache -prune -exec rm -rf {} +", "find . -name .mypy_cache -prune -exec rm -rf {} +",
    "find . -name '*.egg-info' -prune -exec rm -rf {} +",
    "find $PWD/build -name '*.o' -delete", "find \"$PWD\" -name '*.pyc' -delete",
    "find $(pwd) -name '*.pyc' -delete", "find {src,tests} -name '*.pyc' -delete",
    "find src/{a,b} -name '*.pyc' -delete", "find -L node_modules -name package.json",
    "find -L . -name '*.tmp' -delete", "find -H . -name '*.pyc' -delete", "find -P . -name '*.pyc' -delete",
    "find -O3 . -name '*.pyc' -delete", "find . -name '*.pyc' | xargs rm", "find . -name '*.txt' | xargs grep x",
    "find . -name '*.md' | xargs sed -i s/a/b/", "find . -name '*.pyc' -prune -o -print",
]
CWDS = {"H": "home", "N": "home/work", "P": "home/proj", "W": "w"}


def _fill(command, home):
    return re.sub(r"(?<![\w$/-])W(?=\s|$)", str(home.parent / "w"), command)


@pytest.mark.parametrize("command,where", WRITES)
def test_pr9_r6_find_writes_ask(home, command, where):
    command = _fill(command, home)
    assert ch.touches_protection(command, cwd=str(home.parent / CWDS[where])), (command, where)


@pytest.mark.parametrize("where", sorted(CWDS))
@pytest.mark.parametrize("command", READS)
def test_pr9_r6_find_reads_do_not_ask(home, command, where):
    command = _fill(command, home)
    assert not ch.touches_protection(command, cwd=str(home.parent / CWDS[where])), (command, where)
