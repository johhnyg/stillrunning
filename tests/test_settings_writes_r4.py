"""PR #9 review 3 (round 4): the four regressions against round 2 (sed -i SUFFIX, xargs option
clusters, git -o of other subcommands, git --attr-source) and the small spellings the CHANGELOG
claimed but the hook still allowed (find start options, `|&`, a project's .claude copied INTO a
folder, cp long options with a value after the operands). Spellings are the reviewer's.
Each WRITES entry writes Claude Code's settings (or the hook's own config) and must ask; each
READS entry only reads them and must not."""
import re

import pytest

from stillrunning import claude_hook as ch


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    for name in ("settings.json", "settings.local.json"):
        (home / ".claude" / name).write_text("{}")
    (home / ".stillrunning").mkdir()
    (home / ".stillrunning" / "config.json").write_text("{}")
    project = home / "work"
    (project / ".claude").mkdir(parents=True)
    (project / ".claude" / "settings.json").write_text("{}")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("STILLRUNNING_CVE_CHECK", "0")
    return home


S = "~/.claude/settings.json"
WRITES = [
    # 1. sed -i takes an optional attached SUFFIX: its letters are not options (-i.before is not -e)
    "sed -i.before 'w " + S + "' /tmp/x", "sed -ni.e1 'w " + S + "' /tmp/x",
    "sed -Ei.before 'w " + S + "' /tmp/x", "sed -i.bak.f 'w ~/.stillrunning/config.json' /tmp/x",
    "sed -i.l5 'w " + S + "' /tmp/x", "sed -si.e 'w " + S + "' /tmp/x",
    # 2. xargs: the replace string inside a cluster, or attached to -i
    "echo " + S + " | xargs -iX sort -o X /tmp/a", "echo " + S + " | xargs -0I{} sort -o {} /tmp/a",
    "echo " + S + " | xargs -rI{} uniq /tmp/a {}", "echo " + S + " | xargs -0i sort -o {} /tmp/a",
    "echo " + S + " | xargs -tiZ sort -o Z /tmp/a", "echo " + S + " | xargs --replace=Q sort -o Q /tmp/a",
    # 3. git -o is an output path outside the few subcommands where it is something else
    "git index-pack -o " + S + " /tmp/x.pack", "git index-pack -oHOME/.claude/settings.json /tmp/x.pack",
    # 4. git's global options that take the next word as their value
    "git --attr-source HEAD config -f " + S + " a.b c",
    "git --attr-source HEAD -C ~/.claude config -f settings.json a.b c",
    # 5. find's start options (-H -L -P -O<n> -D <opts>) stand before the folder it searches
    "find -L ~ -name settings.json -exec yq -i .a=1 {} \\;", "find -H ~ -name settings.json -delete",
    "find -O3 ~ -name settings.json -delete", "find -P -L ~ -name settings.json -exec yq -i . {} +",
    "find -D stat ~ -name settings.json -delete",
    # 6. `|&` pipes as well as `|`
    "find ~ -name settings.json |& xargs yq -i .a=1",
    # 7. a folder copied INTO a project, where it becomes the project's .claude
    "cd HOME/work && cp -r /tmp/d/.claude .", "cd HOME/work && rsync -a /tmp/d/.claude ./",
    # 8. cp long options with a value, after the operands
    "cp /tmp/evil " + S + " --sparse always", "cp /tmp/evil " + S + " --no-preserve mode",
    "cp /tmp/evil " + S + " --sp always", "cp /tmp/evil " + S + " --no-p mode",
]
READS = [
    # sed -i with a suffix, on other files
    "sed -i.bak 's/a/b/' /tmp/x", "sed -ni.e1 p /tmp/x",
    # xargs read-only uses with a replace string
    "echo " + S + " | xargs -0I{} cat {}", "echo " + S + " | xargs -iX cat X",
    "echo " + S + " | xargs -i cat {}", "echo " + S + " | xargs -rI{} grep a {}",
    # the word xargs as an operand, not the program (no crash, a plain read)
    "cat xargs " + S, "sort xargs -o /tmp/q",
    # git -o that is not an output path
    "git commit -o .claude/settings.json -m x", "git grep -o pattern " + S, "git ls-files -o",
    "git push -o ci.skip origin main", "git clone -o upstream /tmp/repo /tmp/copy",
    "git --attr-source HEAD diff " + S, "git index-pack -o /tmp/x.idx /tmp/x.pack",
    # find start options that only read
    "find -L ~ -name settings.json -exec cat {} \\;", "find -L ~/.claude -name '*.json'",
    "find -H ~/.claude -name settings.json -print",
    # copies that do not land on a protected path
    "cp " + S + " /tmp/b --sparse always", "cp /tmp/a /tmp/b --no-preserve mode",
    "cd HOME/work && cp -r /tmp/d/notes .",
]


def _fill(command, home):
    # the placeholder HOME as a word or a path start; `$HOME` stays the shell's own
    return re.sub(r"(?<![\w$])HOME(?=/|\s|$)", lambda m: str(home), command)


@pytest.mark.parametrize("command", WRITES)
def test_pr9_r4_writes_ask(home, command):
    command = _fill(command, home)
    assert ch.touches_protection(command, cwd=str(home)), command
    assert ch.decide(command, env={})["action"] == "ask", command


@pytest.mark.parametrize("command", READS)
def test_pr9_r4_reads_do_not_ask(home, command):
    command = _fill(command, home)
    assert not ch.touches_protection(command, cwd=str(home)), command
