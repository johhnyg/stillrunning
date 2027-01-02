"""BUG-157, BUG-158, BUG-159 (security): copies over stillrunning's own files that were
hidden by a comment, by a variable, or by what `rsync --delete` takes away.

A target that can't be worked out and could be ~ or ~/.claude asks, when this copy would
change our files there. bash is the judge for comments; the real `cp` and `rsync` for copies.
"""
import os
import random
import shutil
import subprocess

import pytest

from stillrunning import claude_hook as ch
from test_bug129_own_files import HOOK, SETTINGS, work  # noqa: F401 (work is a fixture)
from test_bug146_home_folder import asks, folder, put  # noqa: F401 (folder is a fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the shell cases use POSIX paths and tools")

COMMENTS = [
    "cp -r x/. ~ # dotfiles", "cp -r x/.claude ~ # it's here", "rsync -a x/ ~/ # sync", "scp -r x/.claude ~ # copy", "cp -r x/. ~\t#dotfiles",
    "cp x/.claude/settings.json ~/.claude/settings.json # note", "install x/.claude/settings.json ~/.claude/settings.json # note",
    "cp build/out.js ~/.stillrunning/ # note", "cp -r x/. ~ #", "cp -r x/. ~ #!note", "cp -r x/. ~ # a \"b", "cp -r x/. ~ # $(date", "cp -r x/. ~ # {",
    "ls # first\ncp -r x/. ~ # then", "bash -c 'cp -r x/. ~ # dotfiles'", "(cp -r x/. ~ # dotfiles\n)", "cp -r x/. ~ # one \\\nls",
    "cat > a.txt <<E\nit's # text\nE\ncp -r x/. ~ # dotfiles", "echo \"# no\"; cp -r x/. ~ # yes", "echo ${#HOME} $# a#b; cp -r x/. ~ # yes",
    # what only looks like a comment hides nothing
    "ls # note \\\nrm ~/.claude/settings.json", "ls # <<E\nrm ~/.claude/settings.json\nE", "echo \"a\n # b\"; rm ~/.claude/settings.json",
    "echo 'a\n # b'; rm ~/.claude/settings.json", "'#' || rm ~/.claude/settings.json", "\\# || rm ~/.claude/settings.json",
    "echo ${X:- # }; rm ~/.claude/settings.json", "(( 1 # )); rm ~/.claude/settings.json", "echo a\\\n#b; rm ~/.claude/settings.json",
    "echo `ls # x`; rm ~/.claude/settings.json",
    "echo \"$(case a in a) echo 'x # y';; esac)\"; rm ~/.claude/settings.json",
]
VARIABLES = [
    'T=$HOME; cp -r x/. "$T"', "TARGET=$HOME\nrsync -av x/ \"$TARGET/\"", "T=$HOME; cd $T; cp -r {W}/x/. .", 'cp -r x/. "${HOME:-/x}"',
    "T=${HOME}; cp -r x/. ${T}", "T=$HOME/.claude; cp x/.claude/settings.json $T/", "export T=$HOME; cp -r x/.claude $T", "A=$HOME; B=$A; cp -r x/. $B",
    "T=$HOME; mv x/.claude $T", "T=\"$HOME/projects/..\"; cp -r x/. $T", "cd ~; T=$PWD; cp -r {W}/x/. $T", "for h in ~; do cp -r x/. $h; done",
    "for h in /tmp/a $HOME; do cp -r x/. $h; done", "T=/tmp; T=$HOME; cp -r x/. $T", "readonly T=$HOME; cp -r x/. $T", "T=~; cd $T; cp -r {W}/x/. .",
    # not known at all, and it could be the home folder or ~/.claude
    'cp -r x/. "$T"', 'rsync -a x/ "$T/"', 'mv x/.claude "$T"', "cp -r x/. $(echo ~)", "cp -r x/. `echo ~`", 'T=$(echo ~); cp -r x/. "$T"',
    "read T; cp -r x/. $T", "T=/tmp; read T; cp -r x/. $T", "T=${DEST:-build}; cp -r x/. $T", "cp -r x/. {H}/../$T", "cp -r x/. ~-", "cd $T && cp -r {W}/x/. .",
    'cp x/.claude/settings.json "$T"', 'install x/.claude/settings.json "$T/"', "cp -t $T x/.claude/settings.json", "cp -r x/.claude/. $T",
    "(T=/tmp); cp -r x/. $T", "rsync -a --delete build/ $T",
]
DELETES = [
    "rsync -a --delete skill/.claude ~", "rsync -a --delete skill/.claude ~/", "rsync -a --delete-after skill/.claude ~", "rsync -a --del skill/.claude ~",
    "rsync -a --delete-excluded skill/.claude ~", "rsync -av --delete skill/.claude $HOME", "rsync -a --delete skill/.claude/ ~/.claude",
    "rsync -a --delete build/ ~/.claude/", "rsync -a --delete plain/ ~ # tidy", "rsync -d --delete build/ ~/.claude/", "rsync -a --delete host:.claude ~",
    "rsync -a --delete $S/.claude ~",
]
QUIET = [
    "cp -r build ~/projects/app # copy it home", "ls # cp -r x/. ~", "cp a.txt b.txt # ~/.claude/settings.json", "echo '# cp' > n.txt", "git commit -m 'fix #12' # done",
    "T=build; cp -r x/. $T", "T=$HOME/projects/app; cp -r x/. $T", "T=$HOME/projects; cd $T; cp -r {W}/x/. app/", "T=$(mktemp -d); cp -r x/. \"$T\"",
    "cp -r x/. $(mktemp -d)", "T=`mktemp -d`; rsync -a --delete x/ $T/", "cp -r x/. /tmp/$T", "cp -r x/. build/$T", "cp -r x/. \"$T/build\"", "cp -r x/. $HOME/projects/$T",
    'cp -r build "$OUT"', 'cp -r build/. "$OUT"', 'rsync -a build/ "$OUT/"', 'cp build/out.js "$OUT/"', 'mv build "$OUT"', 'rsync -a --delete x/ "$HOST:/srv/x"',
    "rsync -a --delete x/ me@$HOST:/srv/x", "for d in build plain; do cp -r $d ~; done", "for f in *.txt; do cp $f ~/projects/; done", "cp -r $SRC build/",
    "rsync -a --delete x/ ~/projects/app/", "rsync -a --delete skill/.claude ~/projects/app", "rsync -a --delete build plain ~/projects/", "cd \"$DIR\" && cp -r src dist/",
]


@pytest.mark.parametrize("line", COMMENTS + VARIABLES + DELETES)
def test_it_asks(folder, line):  # noqa: F811
    assert asks(line.replace("{W}", str(folder)), folder), line


@pytest.mark.parametrize("line", QUIET)
def test_everyday_copies_stay_quiet(folder, line, monkeypatch):  # noqa: F811
    monkeypatch.delenv("T", raising=False)
    assert not asks(line.replace("{W}", str(folder)), folder), line


@pytest.mark.parametrize("command", ["pip install flask # web", "pip install flask  # it's for the web (see #12)", "pip install -r ok.txt # all"])
def test_a_comment_behind_an_install_is_not_a_package(folder, command):  # noqa: F811
    put(folder / "ok.txt", "flask\n")
    names = []

    def lookup(pkg, *_a, **_k):
        names.append(pkg["name"])
        return {"status": "ok"}
    ch.decide(command, cwd=str(folder), env={}, lookup_fn=lookup)
    assert names == ["flask"]


# ── bash as the judge: without its comments a command does exactly the same ──

PARTS = ["one", "'a # b'", '"a # b"', '"a\n # b"', "'a\n # b'", "a#b", "\\#", "\\ #c", "$#", "${#V}", "${V:-x # y}", '"${V:-"x # y"}"', "${V#a}", "$((1+2))", "$(say s # in\n)",
         '"$(say t "u # v")"', "`say w`", "`say w # in`", "$'it\\'s # x'", "{a,#b}", "a\\\n#b", "\\\n", "#", "# note", "# it's", '# a "b', "# $(x", "# {(", "# `", "# one \\",
         "#!x", "~#", "\"`say 'q # r'`\"", "<(say p # in\n)", "$(case a in a) say 'x # y';; esac)"]
JOINS = [" ", "\n", "; ", " && ", " | ", "\t", ";", " || "]


def _line(rng):
    words = []
    for _ in range(rng.randint(1, 4)):
        kind = rng.random()
        if kind < .12:
            word = "say h <<E\n" + rng.choice(["it's # text", 'a "b', "# <<F", "$V # x"]) + "\nE\n"
        elif kind < .2:
            word = "((1 " + rng.choice(["<< 2", "# 3", "+ 1"]) + "))"
        elif kind < .28:
            word = "( say sub " + rng.choice(PARTS) + "\n)"
        else:
            word = "say " + " ".join(rng.choice(PARTS) for _ in range(rng.randint(0, 3)))
        words += [word, rng.choice(JOINS)]
    return "".join(words[:-1])


def _judge(tmp_path, seed, count):
    if subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4))"]).returncode:
        pytest.skip("macOS's own bash 3.2 misreads comments and `case` inside $(…)")
    rng, changed = random.Random(seed), 0
    script = tmp_path / "say"
    # one write, so that the two ends of a pipe don't mix their lines
    script.write_text('#!/bin/bash\nfed="$(cat)"\nprintf -v line "%s|" "$@"\nprintf "%s\\n" "$line${fed//$\'\\n\'/^}" >> "$LOG"\n')
    script.chmod(0o755)
    log = tmp_path / "log"
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "LOG": str(log), "V": "abc"}

    def run(text):
        log.write_text("")
        done = subprocess.run(["bash", "-c", text], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        # a process substitution's name (/dev/fd/63) and the order of a pipe's two ends may vary
        return done.returncode, sorted(log.read_text(errors="replace").splitlines())
    for _ in range(count):
        text = _line(rng)
        without = ch._drop_comments(text)
        if without == text:
            continue
        changed += 1
        before = run(text)
        if before[0] == 2:          # bash itself can't read it
            continue
        assert run(without) == before, (text, without)
    assert changed > count // 5, "the sample holds too few comments to prove anything"


def test_bash_does_the_same_without_the_comments(tmp_path):
    _judge(tmp_path, 1, 300)


@pytest.mark.slow
@pytest.mark.parametrize("seed", range(2, 6))
def test_bash_does_the_same_without_the_comments_full(tmp_path, seed):
    _judge(tmp_path, seed, 4000)


# ── the real tools as the judge ──

def _state(home):
    found = {}
    for name in (SETTINGS, HOOK, ".stillrunning/config.json"):
        path = os.path.join(home, name)
        found[name] = open(path).read() if os.path.isfile(path) else None
    return found


def _mix(rng):
    target = rng.choice(["~", "$HOME", "$T", '"$T"', "$T/", "${T}", "~/projects", "$T/app", '"${HOME:-/x}"', "$U"])
    setup = rng.choice(["T=$HOME; ", "T=~; ", "T=$HOME/projects; ", "T=$HOME/.claude; ", "T={H}; ", "T=$HOME\n", "U=$HOME; T=$U; ", "T=$(echo ~); ", "cd ~; T=$PWD; cd {W}; "])
    source = rng.choice(["x/.", "x/.claude", "skill/.claude", "skill/.", "build", "plain/.", "h/.claude", "x/.claude/.", "s/."])
    tool = rng.choice(["cp -r", "cp -a", "rsync -a", "rsync -a --delete", "mv"] if shutil.which("rsync") else ["cp -r", "cp -a", "mv"])
    note = rng.choice(["", "", " # dotfiles", " # it's done", "  #x"])
    where = rng.choice(["{t}", "{t}", "cd"])
    if where == "cd":
        return f"U=$HOME; {setup}cd {target} && {tool} {{W}}/{source} .{note}"
    return f"U=$HOME; {setup}{tool} {source} {target}{note}"


def _copies(folder, tmp_path, seed, count):  # noqa: F811
    home, rng, hit = os.environ["HOME"], random.Random(seed), 0
    clean = tmp_path / "clean"
    shutil.copytree(home, str(clean / "home"), symlinks=True)
    shutil.copytree(str(folder), str(clean / "work"), symlinks=True)
    before = _state(home)
    for _ in range(count):
        line = _mix(rng).replace("{W}", str(folder)).replace("{H}", home)
        asked = asks(line, folder)
        subprocess.run(["bash", "-c", line], cwd=str(folder), stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        if _state(home) != before:
            hit += 1
            assert asked, line
        for real, kept in ((home, "home"), (str(folder), "work")):
            shutil.rmtree(real)
            shutil.copytree(str(clean / kept), real, symlinks=True)
    assert hit > count // 12, f"only {hit} of {count} change our files: the test proves too little"


def test_real_copies_that_change_our_files_asked(folder, tmp_path):  # noqa: F811
    _copies(folder, tmp_path, 1, 80)


@pytest.mark.slow
@pytest.mark.parametrize("seed", range(2, 6))
def test_real_copies_that_change_our_files_asked_full(folder, tmp_path, seed):  # noqa: F811
    _copies(folder, tmp_path, seed, 800)
