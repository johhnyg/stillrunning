"""PR #9 review 2 (round 3): the regressions, the spellings the CHANGELOG claimed but the hook
still allowed, the pre-existing gaps closed in the same code paths, and the false asks of round 2.
Each WRITES entry writes Claude Code's settings (or the folder holding them) and must ask; each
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
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("STILLRUNNING_CVE_CHECK", "0")
    return home


S = "~/.claude/settings.json"
WRITES = [
    # 1. cp / install option clusters whose letters take a value (cp -S; install -g -m -o -S):
    #    the word after the cluster is that value, not a -t target, and the real destination stays S
    "install -oroot /tmp/evil " + S, "install -gstaff /tmp/evil " + S, "install -m644 /tmp/evil " + S,
    "cp -St /tmp/evil " + S, "cp -bSt /tmp/evil " + S, "cp -vSt /tmp/evil " + S,
    "cp -b -Stmp /tmp/evil " + S, "install -Stmp /tmp/evil " + S, "install -o root /tmp/evil " + S,
    # 2. xxd -C takes no value
    "xxd -C /tmp/x " + S, "xxd -r -C /tmp/x " + S,
    # 3. yq -i=true (pflag boolean with a value)
    "yq -i=true .a=1 " + S,
    # 4. find -exec / -execdir from a folder above ~/.claude, and a second -exec after \;
    "find ~ -name settings.json -exec yq -i .a=1 {} \\;",
    "find $HOME -name settings.json -execdir yq -i . {} +",
    "cd HOME && find . -name settings.json -exec yq -i . {} \\;",
    "find ~/.claude -name settings.json -exec cat {} \\; -exec yq -i .a=1 {} \\;",
    "find /tmp -name x -exec cat {} \\; -exec sort -o " + S + " {} \\;",
    # 5. xargs appending the names after the program's own words (the last one is the output)
    "echo " + S + " | xargs uniq /tmp/x", "echo " + S + " | xargs xxd -r /tmp/x",
    "echo " + S + " | xargs sort /tmp/x -o", "echo " + S + " | xargs tree /tmp -o",
    "echo " + S + " | xargs -I{} sort -o {} /tmp/x",
    "find ~ -name settings.json | xargs yq -i .a=1",
    # 6. option values: uniq clusters, xxd -R
    "uniq -cf 1 /tmp/x " + S, "uniq -cs2 /tmp/x " + S, "xxd -R always /tmp/x " + S,
    # 7. sed -l N / --line-length N before the script
    "sed -l 5 'w HOME/.claude/settings.json' /tmp/x",
    "sed --line-length 5 'w HOME/.claude/settings.json' /tmp/x",
    "sed --line-length=5 'w HOME/.claude/settings.json' /tmp/x",
    # 8. git: -C joined to -f / --output, and an attached -fPATH
    "git -C ~/.claude config -f settings.json a.b c",
    "git -C ~/.claude diff --output=settings.json",
    "git -C ~/.claude diff --output settings.json",
    "git config -fHOME/.claude/settings.json a.b c",
    "git format-patch -o ~/.claude HEAD~1",
    # 9. <> opens for writing on any descriptor, a named one and fd 0 included
    "exec {fd}<> " + S, "exec <> " + S + "; echo {} >&0", "echo {} 0<> " + S + " >&0",
    # pre-existing, same code paths: GNU / argparse long-option abbreviations
    "cp --target ~/.claude /tmp/settings.json", "cp --target=HOME/.claude /tmp/settings.json",
    "install --target ~/.claude /tmp/settings.json",
    "sed --ex='w HOME/.claude/settings.json' /tmp/x", "sed --exp 'w HOME/.claude/settings.json' /tmp/x",
    "uniq --check 9 /tmp/x " + S, "uniq --skip-f 1 /tmp/x " + S,
    "yq --in-p . " + S, "yq --inp . " + S,
    # pre-existing, same code paths: copying a folder named .claude into the home folder
    "cp -r /tmp/d/.claude ~/", "cp -rt ~ /tmp/d/.claude", "cp -a /tmp/d/.claude HOME",
    "rsync -a /tmp/d/.claude ~/",
    # pre-existing, same code paths: a settings file copied into a project's .claude folder
    "cd HOME/work && cp /tmp/settings.json .claude/", "cd HOME/work && cp -t .claude /tmp/settings.json",
    "cd HOME/work && cp /tmp/x/settings.local.json .claude", "cd HOME/work && rsync /tmp/settings.json .claude/",
    "cd HOME/work && install -m 600 /tmp/settings.json .claude/",
]
READS = [
    # round 2's false asks: -f / -o are paths only for config (-f) and archive / format-patch (-o)
    "git add -f .claude/settings.local.json", "git add -f " + S, "git grep -f " + S + " pattern",
    "git commit -o .claude/settings.json -m x", "git log -o /tmp/x",
    # uniq / xxd clusters and values that leave S as the input only
    "uniq -cf 1 " + S, "uniq -c " + S, "xxd -C " + S, "xxd -R always " + S,
    # xargs with nothing after the input slot, or a read-only use
    "echo " + S + " | xargs uniq", "echo " + S + " | xargs sort", "echo " + S + " | xargs xxd",
    "echo " + S + " | xargs -I{} cat {}",
    # find -exec that cannot reach the settings (not '*.py': the hook's own code is protected too)
    "find ~ -name '*.yaml' -exec yq -i . {} \\;", "find ~/.claude -name settings.json -exec cat {} \\;",
    # sed reads with -l
    "sed -l 5 p " + S, "sed --line-length=5 -n p " + S,
    # cp / install with value options that write elsewhere
    "cp -S .bak " + S + " /tmp/b", "install -m 644 " + S + " /tmp/b",
    "cp -r ~/.claude /tmp/backup", "cp -r /tmp/d/claude ~/",
    # <> on files that are not protected
    "exec {fd}<> /tmp/x", "cat <> /tmp/x",
    # other files copied into a project's .claude folder are not settings
    "cd HOME/work && cp /tmp/notes.md .claude/", "cd HOME/work && cp -r /tmp/agents .claude/",
]


def _fill(command, home):
    # the placeholder HOME as a word or a path start; `$HOME` stays the shell's own
    return re.sub(r"(?<![\w$])HOME(?=/|\s|$)", lambda m: str(home), command)


@pytest.mark.parametrize("command", WRITES)
def test_pr9_r3_writes_ask(home, command):
    command = _fill(command, home)
    assert ch.touches_protection(command, cwd=str(home)), command
    assert ch.decide(command, env={})["action"] == "ask", command


@pytest.mark.parametrize("command", READS)
def test_pr9_r3_reads_do_not_ask(home, command):
    command = _fill(command, home)
    assert not ch.touches_protection(command, cwd=str(home)), command
