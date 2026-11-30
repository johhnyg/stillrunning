"""PR #9 review 4 (round 5): find's search folders. A folder that is not a literal path ($PWD,
$(pwd), ~+, an unset variable, a glob such as */, braces) may be a folder above ~/.claude, and with
-L / -follow a symlink can lead into it: when what find removes or hands on could be a settings
file, these ask. Spellings are the reviewer's. Each runs from a folder that is NOT the home folder
(the round-4 tests ran from HOME, where the old fall-back to `.` asked by accident).
Each WRITES entry deletes or rewrites a protected file with real GNU find and must ask; each READS
entry must not."""
import os
import re

import pytest

from stillrunning import claude_hook as ch


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    for name in ("settings.json", "settings.local.json"):
        (home / ".claude" / name).write_text("{}")
    (home / "work" / ".claude").mkdir(parents=True)
    (home / "work" / ".claude" / "settings.json").write_text("{}")
    (home / "work" / "notes.md").write_text("x")
    # a folder outside HOME holding a symlink into ~/.claude (find -L / -follow walks through it)
    (tmp_path / "v" / "l").mkdir(parents=True)
    os.symlink(str(home / ".claude"), str(tmp_path / "v" / "l" / "lnk"))
    (tmp_path / "else").mkdir()
    (tmp_path / "d").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("STILLRUNNING_CVE_CHECK", "0")
    return home


WRITES = [
    # start options, then a folder that is not a literal path
    "cd ~ && find -P $PWD -name settings.json -delete",
    "find -- $PWD -name settings.json -delete",
    "find -P $UNSET -name settings.json -delete",
    "find -H $PWD -name settings.json -delete", "find -O3 $PWD -name settings.json -delete",
    "find -D stat $PWD -name settings.json -delete", "find -P \"$PWD\" -name settings.json -delete",
    "find -L $PWD/ -name settings.json -delete",
    "find -L $(pwd) -name settings.json -delete", "find -L \"$(pwd)\" -name settings.json -delete",
    "find -L ~+ -name settings.json -delete", "find -L $D -name settings.json -delete",
    "find -L */ -name settings.json -delete",
    # -L / -follow through a symlink into ~/.claude
    "find -L SYM -name settings.json -delete", "find -L -- SYM -name settings.json -delete",
    "find -P SYM -follow -name settings.json -delete", "find -L SYM HOME/work -name settings.json -delete",
    "find -L SYM SYM -name settings.json -delete",
    # the same, writing through -exec or down a pipe
    "find -P */ -name settings.json -exec sort -o {} /tmp/a \\;",
    "find -P $(pwd) -name settings.json | xargs rm",
    "find -L SYM -name settings.json -exec sort -o {} /tmp/a \\;",
    "find -L SYM -name settings.json | xargs rm",
    # no start option: the same non-literal folders (allowed on main too; same rule)
    "find $PWD -name settings.json -delete", "find ~+ -name settings.json -delete",
    "find {~,/tmp} -name settings.json -delete", "find SYM -follow -name settings.json -delete",
]
READS = [
    # literal folders that are not above ~/.claude, names that cannot be a settings file, and finds
    # that change nothing
    "find -L D -name '*.md' -delete", "find -L HOME/work -name '*.md'",
    "find $PWD -name x -print", "find -L $PWD -name '*.md' -print",
    "find D -name settings.json -delete", "find . -name '*.log' -delete",
    "find $PWD -name '*.log' -delete", "find -L D -name '*.log' -exec rm {} \\;",
]
CWDS = ["work", "else"]


def _fill(command, home):
    command = command.replace("SYM", str(home.parent / "v" / "l"))
    command = re.sub(r"(?<![\w$-])D(?=\s|$)", str(home.parent / "d"), command)   # not find's -D
    return re.sub(r"(?<![\w$])HOME(?=/|\s|$)", lambda m: str(home), command)


def _cwd(home, where):
    return str(home / "work") if where == "work" else str(home.parent / "else")


@pytest.mark.parametrize("where", CWDS)
@pytest.mark.parametrize("command", WRITES)
def test_pr9_r5_find_writes_ask(home, command, where):
    command = _fill(command, home)
    assert ch.touches_protection(command, cwd=_cwd(home, where)), (command, where)


@pytest.mark.parametrize("where", CWDS)
@pytest.mark.parametrize("command", READS)
def test_pr9_r5_find_reads_do_not_ask(home, command, where):
    command = _fill(command, home)
    assert not ch.touches_protection(command, cwd=_cwd(home, where)), (command, where)
