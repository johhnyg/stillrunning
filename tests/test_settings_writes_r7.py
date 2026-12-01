"""PR #9 review 6 (round 7): two regressions against main, both from _rejoin_find (round 3).
1A: a name test after the -exec `;` hid the action. The glued tail's `-name nothing` made _find_could_hit
    say no, though find runs the action first (`find ~ -type f -exec rm {} \\; -name nothing` deletes
    the settings). Fix: judge the command glued AND as main did (unglued pieces); either asking wins.
1B: a heredoc on the glued piece misaligned the later heredoc bodies, so the payload of
    `find … \\; -print <<'A' … bash <<'B' rm … B` was never judged. Fix: the glue carries a heredoc
    count, `here` and `stdin_file`.
Spellings are review 6's (/root/research/reviews/pr9-round6-run/probe/g7.py, g3.py). Cwds: H = ~,
N = ~/work, P = ~/proj (holds .claude/settings.json), W = a folder outside ~."""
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
    (home / "work").mkdir()
    (tmp_path / "w").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("STILLRUNNING_CVE_CHECK", "0")
    return home


S = "~/.claude/settings.json"
BS = "\\;"
NL = "\n"
B = "bash <<'B'" + NL + "rm -f " + S + NL + "B" + NL
SAFE = "bash <<'B'" + NL + "echo hi" + NL + "B" + NL


def first(tail):
    return "find /tmp/x -exec true {} " + BS + " " + tail + " <<'A'" + NL + "x" + NL + "A" + NL


ALL = ("W", "H", "N", "P")
WRITES = [
    # 1A (g7): a name test after the action, from every folder for the main spelling
    *[("find ~ -type f -exec rm {} " + BS + " -name nothing", w) for w in ALL],
    ("find ~ -delete -exec true {} " + BS + " -name nothing", "W"),
    ("find -P /tmp/v/w -type f -exec rm {} " + BS + " -name nothing", "H"),
    ("find . -type f -exec rm {} " + BS + " -name nothing", "H"),
    ("find ~ -type f -execdir rm {} " + BS + " -name nothing", "W"),
    ("find ~ -type f -exec rm {} ';' -name nothing", "W"),
    ("find ~/.claude -exec rm {} " + BS + " -name nothing", "W"),
    ("find ~ -exec rm -rf {} " + BS + " -name x", "W"),
    ("find ~ -type f -exec shred -u {} " + BS + " -name nothing", "W"),
    ("find ~ -type f -exec mv {} /tmp " + BS + " -name nothing", "W"),
    ("find ~ -type f -exec rm {} " + BS + " -iname nothing", "W"),
    ("find ~ -type f -exec rm {} " + BS + " -name x -print", "W"),
    # g7 control (asked before too): no name test glued
    ("find ~ -type f -exec rm {} " + BS + " -print", "W"),
    # 1B (g3 / g2 h4): the shell heredoc after a glued piece with a heredoc, from every folder
    *[(first("-print") + B, w) for w in ALL],
    (first("-ls") + B, "W"), (first("-true") + B, "W"), (first("-name x") + B, "W"), (first("-quit") + B, "W"),
    (first("-print") + "sh <<'B'" + NL + "cp /tmp/evil " + S + NL + "B" + NL, "W"),
    (first("-print") + "python3 - <<'B'" + NL + "import os; os.remove('" + S + "')" + NL + "B" + NL, "W"),
    (first("-print") + "bash -s <<'B'" + NL + "rm -rf ~/.stillrunning" + NL + "B" + NL, "W"),
    (first("-print") + "cat <<'B' | sh" + NL + "rm -f " + S + NL + "B" + NL, "W"),
    ("find /tmp/x -exec true {} ';' -print <<'A'" + NL + "x" + NL + "A" + NL + B, "W"),
    (first("-print") + "bash <<'C'" + NL + "echo hi" + NL + "C" + NL + B, "W"),
    (first("-print") + "bash <<'B'" + NL + "echo '{\"hooks\":{}}' > " + S + NL + "B" + NL, "W"),
    # g3 controls that asked before too: no glue; no find
    ("find /tmp/x -print <<'A'" + NL + "x" + NL + "A" + NL + B, "W"),
    ("true <<'A'" + NL + "x" + NL + "A" + NL + B, "W"),
    ("find /tmp/x -exec true {} + -print <<'A'" + NL + "x" + NL + "A" + NL + B, "W"),
]
READS = [
    # g3 controls: no second heredoc, or a harmless one
    first("-print"), first("-print") + SAFE,
    # g7 control: the name test comes BEFORE the action, so only files named `nothing` are removed
    "find ~ -name nothing -exec rm {} " + BS,
    # finds that change nothing protected, glued or not
    "find . -name '*.pyc' -exec rm {} " + BS + " -print",
    "find . -type f -exec grep -l x {} " + BS + " -name '*.py'",
    "find /tmp/x -type f -exec rm {} " + BS + " -name nothing",
    "find . -name '*.log' -exec cat {} " + BS + " -exec wc -l {} " + BS,
]
CWDS = {"H": "home", "N": "home/work", "P": "home/proj", "W": "w"}


@pytest.mark.parametrize("command,where", WRITES)
def test_pr9_r7_writes_ask(home, command, where):
    assert ch.touches_protection(command, cwd=str(home.parent / CWDS[where])), (command, where)


@pytest.mark.parametrize("where", sorted(CWDS))
@pytest.mark.parametrize("command", READS)
def test_pr9_r7_reads_do_not_ask(home, command, where):
    assert not ch.touches_protection(command, cwd=str(home.parent / CWDS[where])), (command, where)
