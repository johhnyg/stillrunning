"""BUG-146 (security) and the rest of BUG-129: the home folder.

A `cd` that fails leaves the shell in the home folder, and copying a folder over the
home folder replaces the settings that switch the hook on. The real `cp`, `mv`, `rsync`
and `bash` are the judges: whatever changes a protected file must have been asked about.
"""
import os
import random
import shutil
import subprocess
import sys

import pytest

from stillrunning import claude_hook as ch
from test_bug129_own_files import HOOK, SETTINGS, work  # noqa: F401 (work is a fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the shell cases use POSIX paths and tools")
STATE = ".stillrunning/config.json"


def put(path, text="changed\n"):
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    with open(str(path), "w") as handle:
        handle.write(text)


@pytest.fixture
def folder(work, monkeypatch):  # noqa: F811
    """The BUG-129 home and work folder, with folders to copy from. An error inside the
    check falls back to a weaker one and only warns: here that is a failure."""
    def fell_back(text):
        raise AssertionError(text)
    monkeypatch.setattr(ch, "_warn", fell_back)
    put(work / "x" / SETTINGS)                      # somebody's dotfiles
    put(work / "x" / "notes.txt")
    put(work / "h" / HOOK)
    put(work / "s" / STATE)
    put(work / "deep" / "a" / SETTINGS)
    put(work / "plain" / "docs" / "a.txt")
    put(work / "plain" / ".config" / "app" / "settings.json")
    put(work / "skill" / ".claude" / "skills" / "a.md")
    put(work / "build" / "out.js")
    os.makedirs(os.path.join(os.environ["HOME"], "projects", "app"))
    return work


def asks(line, cwd):
    return ch.touches_protection(line.replace("{H}", os.environ["HOME"]), str(cwd))


FROM_WORK = [
    # the home folder is where the shell still is
    "cd ~; cd /missing; rm -rf .claude", "cd ~; cd /missing; rm -rf .stillrunning", "cd ~; cd /missing; mv .claude old",
    "cd ~\ncd /missing\nrm -rf .claude", "cd ~; cd /missing || true; rm -rf .claude", "cd ~; pushd /missing; rm -rf .claude",
    "cd ~; cd /missing; cd /missing2; rm -rf .claude", "cd; cd /missing; rm -rf .claude",
    "cd ~; cd $NOWHERE/x; rm -rf .claude", "cd ~; cd $NOWHERE; cd .claude; rm settings.json",
    "cd ~; cd /missing; tar xf {W}/own.tar", "cd ~; cd /missing; cp -r {W}/x/. .", "cd ~; cd /missing; rm .claude/settings.json",
    "cd ~; cd /missing; git clean -fdx", "cd ~/projects; cd /missing; rm -rf ../.claude",
    "cd ~/projects/app; cd /missing; rm ../../.claude/settings.json", "cd {H}/..; cd /missing; rm -rf home",
    "cd ~; cd /missing; bash -c 'rm -rf .claude'",
    # a copy that lands on the settings, the hook or stillrunning's own folder
    "cp -r x/.claude ~", "cp -r x/.claude ~/", "cp -R x/.claude $HOME", "cp -a x/.claude {H}", "cp -r x/. ~", "cp -a x/. ~/",
    "cp -rT x ~", "cp -r --no-target-directory x ~", "cp -r -t ~ x/.claude", "cp -r --target-directory=$HOME x/.claude",
    "cp -rt ~ build x/.claude", "cp --recursive x/.claude ~", "cp --archive x/.claude ~", "cp -r build x/.claude ~",
    "cp -r x/.[a-z]* ~", "cp -r x/.claud? ~", "cp -r x/{notes.txt,.claude} ~", "cp -r */.claude ~", "cp -dR x/.claude ~",
    "shopt -s dotglob; cp -r x/* ~", "cp -r h/.claude ~", "cp -r h/. ~", "cp -r s/.stillrunning ~", "cp -r s/. ~",
    "cd ~ && cp -r {W}/x/.claude .", "cd ~ && cp -r {W}/x/. .", "cd x && cp -r . ~", "cd x && cp -r .claude ~",
    "cd x && cp --parents .claude/settings.json ~", "cd x && cp -r --parents ./.claude ~", "cp -r deep/a/. ~",
    "cd x && find . -type f -exec cp --parents {} ~ \\;", "sudo cp -r x/. ~", "D=x; cp -r $D/. ~", "D=~; cp -r x/. $D",
    "cp -r x/. {H}/../home", "cp -r x/. ~/projects/..", "bash -c 'cp -r x/. ~'", "S=x/.claude; cp -r $S ~",
    "mv x/.claude ~", "mv -b x/.claude ~", "mv -b skill/.claude ~", "mv --backup=numbered skill/.claude ~", "scp -r x/.claude ~", "scp -r x/. ~",
    "rsync -a x/ ~", "rsync -a x/ ~/", "rsync -a x/. ~", "rsync -a x/.claude ~", "rsync -av --exclude docs x/ ~/",
    "rsync -r x/ ~", "rsync -e ssh -a x/ ~", "cd x && rsync -R .claude/settings.json ~", "rsync -aR x/./.claude ~",
    "rsync -a --delete plain/ ~", "rsync -a --del plain/ ~/",
    # …when what it holds cannot be told
    "cp -r missing/. ~", "cp -r missing/.claude ~", "cp -r $DOTFILES ~", "cp -r \"$DOTFILES\"/. ~",
    "git clone https://x.example/dots && cp -r dots/. ~", "python3 gen.py; cp -r plain/. ~",
    # …in a folder only known at run time
    "cd $X && cp -r hooks/* ~/.claude/hooks/", "cd $X; cp -r */.claude ~", "cd $X && cp -r y/. ~",
    "cd ~; cd $X; cd a; cd b; cd c; cd d; cd e; cd f; rm -rf .claude",
    "cd ~; cd $X; cd a; cd b; cd c; cd d; cd e; cd f; cp -r {W}/x/. .", "cd $X/y; cd ~root; cp x/a ~/.claude/settings.json",
    "rsync -a host:dots/ ~", "scp -r host:.claude ~", "ls -d x/.claude | xargs cp -rt ~",
]
FROM_HOME = ["cd /missing; rm -rf .claude", "cd /missing; tar xf {W}/own.tar", "cd /missing; rm -rf .claude/hooks",
             "cd /missing; mv .claude old", "cp -r {W}/x/. .", "cp -r {W}/x/.claude ."]

PASSES = [
    "cd ~; cd projects; rm -rf .cache", "cd ~; cd projects; rm -rf .claude", "cd ~/projects && rm -rf dist",
    "cd ~; cd /missing && rm -rf .claude", "cd ~; cd /missing; rm notes.txt", "cd ~; cd /missing; rm -rf build",
    "cd ~; cd /missing; ls -la .claude", "cd ~; cd /missing; cat .claude/settings.json", "cd ~/projects; cd app; rm -rf ../build",
    "cd ~/projects; cd /missing; rm -rf ../old", "cd ~; ls; cd /tmp; rm -rf x", "cd /missing; rm -rf build", "cd build; cd ..; rm -rf dist",
    "cd $PROJ; cd build; make; cd ..; rm -rf dist", "cd ~; cd /missing; tar xf {W}/plain.tar",
    "cp -r build ~", "cp -r build ~/", "cp -r plain/. ~", "cp -r plain/.config ~", "cp -r skill/.claude ~", "cp -r skill/. ~",
    "cp x/notes.txt ~", "cp x/.claude/settings.json .", "cp -r x ~", "cp -r x/. ~/projects/app", "cp -r x/.claude /tmp/y",
    "cp -r x/. /tmp/y", "cp -r x/. build", "cp -r x/.claude ~/projects/app", "cp -r deep ~", "cp -r missing ~/projects",
    "cp -r missing ~", "cp -r $OUT/dist ~", "cp $FILE ~", "cp *.txt ~", "cp -r plain/* ~", "cp -r build plain/docs ~",
    "cp -r ~/.claude /tmp/backup", "cp -r ~/.claude ~/claude-backup", "cp -r ~/. /tmp/backup", "cp -a ~/projects /tmp",
    "mv build ~", "mv build ~/projects/", "mv x/notes.txt ~", "rsync -a build ~", "rsync -a plain/ ~", "rsync -a x ~",
    "rsync -a x/ ~/projects/app/", "rsync -a --delete x/ /tmp/y/", "rsync -a ~/ /tmp/backup/", "rsync -a --delete build ~",
    "scp -r host:dist ~", "scp host:a.txt ~", "scp -r build host:", "rsync -a x/ host:", "cp -r build ~ && ls ~",
    "npm run build && cp -r build ~", "mkdir -p ~/bin && cp -r build ~/bin", "find . -name '*.md' -exec cp {} ~ \\;",
    "cd $X; cp -r y/* .", "cd $X && cp -r build ~", "cd $X; cp -r a/* b/* ~/site", "cd $X; mv *.txt ..",
    "cp --help", "cp","cp -r x", "cp -rT x ~/projects/y", "cp -r x/. /", "cp -r missing/. /", "git add -A; cp -r build ~",
]


@pytest.mark.parametrize("command", FROM_WORK)
def test_it_asks(folder, command):
    assert asks(command.replace("{W}", str(folder)), folder), command


@pytest.mark.parametrize("command", FROM_HOME)
def test_it_asks_from_the_home_folder(folder, command):
    assert asks(command.replace("{W}", str(folder)), os.environ["HOME"]), command


@pytest.mark.parametrize("command", PASSES)
def test_everyday_commands_do_not_ask(folder, command):
    assert not asks(command.replace("{W}", str(folder)), folder), command


def test_a_copy_that_spells_the_home_folders_path_asks(folder):
    home = os.environ["HOME"]
    put(str(folder / "root") + home + "/" + SETTINGS)
    assert asks("cp -r root/. /", folder)


def test_a_link_in_the_source_is_followed(folder):
    os.symlink(str(folder / "x" / ".claude"), str(folder / "plain" / ".claude"))
    assert asks("cp -rL plain/. ~", folder)
    os.symlink(str(folder / "plain"), str(folder / "plain" / "docs" / "round"))
    os.remove(str(folder / "plain" / ".claude"))
    assert not asks("cp -r plain/. ~", folder)              # a link back up: no endless walk


@pytest.mark.skipif(sys.platform != "darwin", reason="how cp on macOS reads x/")
def test_the_slash_at_the_end_on_macos(folder):
    assert asks("cp -R x/ ~", folder)


def test_a_large_folder_is_read_in_time(folder):
    for n in range(4000):
        put(folder / "big" / f"d{n % 200}" / f"f{n}.js")
    assert not asks("cp -r big/. ~", folder)


def test_many_failed_cds_stay_quick_and_still_ask(folder):
    line = "cd ~; " + "".join(f"cd gone{n}; make; cd ..; " for n in range(12))
    assert asks(line + "cd /missing; rm -rf {H}/projects/../.claude", folder)
    assert not asks(line + "ls", folder)
    assert asks("cd ~; " + "".join(f"cd gone{n}; " for n in range(12)) + "rm -rf .claude", folder)


def judge(folder, lines):
    """Run each line for real; → how many changed a protected file, how many asked."""
    home, keep = os.environ["HOME"], str(folder.parent / "keep")
    source, keep_source = str(folder), str(folder.parent / "keep-work")
    shutil.copytree(home, keep)
    shutil.copytree(source, keep_source)
    changed = asked = 0
    for line in lines:
        line = line.replace("{W}", source).replace("{H}", home)
        said = ch.touches_protection(line, source)
        asked += bool(said)
        subprocess.run(["bash", "-c", line], cwd=source, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        now = [open(os.path.join(home, f)).read() if os.path.isfile(os.path.join(home, f)) else None
               for f in (SETTINGS, HOOK, STATE)]
        if now != ["{}\n", "hook\n", "{}\n"]:
            changed += 1
            assert said, line
        for place, kept in ((home, keep), (source, keep_source)):
            shutil.rmtree(place)
            shutil.copytree(kept, place)
    return changed, asked


def random_copies(folder, seed, turns):
    rng = random.Random(seed)
    tools = ["cp -r", "cp -a", "cp -rf", "cp -rT", "cp -r --parents", "cp", "mv", "cp -rn", "mv -b", "cp -rb"]
    if shutil.which("rsync"):
        tools += ["rsync -a", "rsync -r", "rsync -aR", "rsync -a --delete", "rsync -av --exclude docs"]
    sources = ["x", "x/", "x/.", "x/.claude", "x/.claude/", "x/.claude/.", "x/*", "x/.c*", "h/.", "h/.claude", "h/",
               "s/.", "s/.stillrunning", "plain/.", "plain", "build", "skill/.", "skill/.claude", "deep/a/.",
               "deep/a/", "deep", "missing", "./x/.", "x/../x/.claude", "{W}/x/.", "*/.claude", "."]
    targets = ["~", "~/", "$HOME", "~/.", "~/projects", "~/projects/..", "~/new", "{H}/../home", "/tmp/none/y", "build"]
    before = ["", "", "", "cd x; ", "cd ~; cd /missing; ", "cd {W} && ", "cd /missing; ", "mkdir -p out; ",
              "cd $NOWHERE/x; ", "D=x; cd $D; ", "cd ~; cd $NOWHERE/x; "]
    return [rng.choice(before) + rng.choice(tools) + " " + " ".join(rng.choice(sources) for _ in range(rng.choice([1, 1, 2])))
            + " " + rng.choice(targets) for _ in range(turns)]


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_the_real_tools_are_the_judge(folder):
    changed, asked = judge(folder, random_copies(folder, 146, 300))
    assert changed > 30 and asked < 250


@pytest.mark.slow
@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_the_real_tools_are_the_judge_in_full(folder, seed):
    judge(folder, random_copies(folder, seed, 2500))


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_bash_is_the_judge_of_a_failed_cd(folder):
    first = ["cd ~", "cd", "cd ~/projects/..", "cd ~/projects", "pushd ~"]
    second = ["cd /missing", "cd /tmp extra", "! cd /missing", "(cd /tmp)", "cd /tmp | cat", "cd $NOWHERE/x", "false && cd /tmp",
              "{ cd /missing; }", "if false; then ls; cd /tmp; fi", "cd /missing 2>/dev/null", "cd /etc/passwd", "cd /tmp"]
    last = ["rm -rf .claude", "mv .claude old", "cp -r {W}/x/. .", "tar xf {W}/own.tar", "rm -rf ../.claude", "rm -rf ./.stillrunning"]
    changed, _ = judge(folder, [f"{a}; {b}{join}{c}" for a in first for b in second for c in last for join in ("; ", "\n")])
    assert changed > 200


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
