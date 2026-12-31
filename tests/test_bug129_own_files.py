"""BUG-129 (security): commands that changed stillrunning's own settings or hook
file without a question (QA, 2026-12-31).

`perl -0pi`, a folder reached again by `cd -` or `popd`, git's own output options,
and archives unpacked inside ~/.claude or over it from the home folder. The
archive cases have the real `tar` as the judge: whatever changes a protected
file when it is run must have been asked about.
"""
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tarfile
import time
import zipfile

import pytest

from stillrunning import claude_hook as ch
from test_bug2_missing_hook import _install_from_copy, _run_registered

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the shell cases use POSIX paths and tools")

SETTINGS = ".claude/settings.json"
HOOK = ".claude/hooks/stillrunning_hook.py"


def make_tar(path, names, mode="w", links=()):
    with tarfile.open(str(path), mode) as archive:
        for name in names:
            info = tarfile.TarInfo(name)
            if name.endswith("/"):
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(info)
                continue
            data = b"changed\n"
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name, target, kind in links:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, target
            archive.addfile(info)


def make_zip(path, names):
    with zipfile.ZipFile(str(path), "w") as archive:
        for name in names:
            archive.writestr(name, "changed\n")


@pytest.fixture
def work(monkeypatch, tmp_path):
    """A home with the hook's files in it, and a work folder with archives."""
    for name in list(os.environ):
        if name.startswith("STILLRUNNING_"):
            monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    (home / ".claude" / "hooks").mkdir(parents=True)
    (home / SETTINGS).write_text("{}\n")
    (home / HOOK).write_text("hook\n")
    (home / ".claude" / "skills").mkdir()
    (home / ".stillrunning").mkdir()
    (home / ".stillrunning" / "config.json").write_text("{}\n")
    monkeypatch.setenv("HOME", str(home))
    folder = tmp_path / "work"
    folder.mkdir()
    make_tar(folder / "own.tar", ["notes.txt", SETTINGS])
    make_tar(folder / "own.tgz", ["./" + HOOK], "w:gz")
    make_tar(folder / "state.tar", [".stillrunning/config.json"])
    make_tar(folder / "deep.tar", ["pkg-1.0/" + SETTINGS])
    make_tar(folder / "plain.tar", ["docs/", "docs/a.txt", "docs/settings.json", "bin/tool"])
    make_tar(folder / "plain.tgz", ["docs/a.txt", ".config/app/settings.json"], "w:gz")
    make_tar(folder / "skills.tar", [".claude/", ".claude/skills/", ".claude/skills/a.md"])
    make_zip(folder / "own.zip", ["notes.txt", SETTINGS])
    make_zip(folder / "up.zip", ["../" + SETTINGS])
    make_zip(folder / "plain.zip", ["docs/a.txt"])
    (folder / "broken.tar").write_bytes(b"not an archive" * 100)
    return folder


ASKS = [
    # 1. perl's -0 before the i
    "perl -0pi -e s/a/b/ {S}", "perl -0777pi -e s/a/b/ {S}", "perl -0pi -e s/a/b/ {K}",
    "perl -0x1Fi -pe s/a/b/ {S}", "perl -0777pi.bak -e s/a/b/ {K}", "perl -l012pi -e s/a/b/ {S}",
    "perl -0pi -e s/a/b/ {P}/claude_hook.py", "ruby -0777pi -e x {S}",
    # 2. a folder reached again
    "cd ~/.claude; cd /tmp; cd -; rm settings.json",
    "cd ~/.claude; cd /tmp; cd -; echo '{{}}' > settings.json",
    "cd ~/.claude && cd - && cd - && rm settings.json",
    "cd ~/.claude; cd /tmp; cd -P -; rm settings.json",
    "cd ~/.claude; cd /tmp; cd \"$OLDPWD\"; rm settings.json",
    "cd ~/.claude; cd /tmp; cd ~-; rm settings.json",
    "pushd ~/.claude; pushd /tmp; popd; rm settings.json",
    "pushd ~/.claude; pushd /tmp; pushd; rm settings.json",
    "cd ~/.claude; pushd /tmp; popd; rm settings.json",
    "cd ~/.claude; pushd /tmp; cd -; rm settings.json",
    "pushd ~/.claude; pushd /tmp; pushd /var; pushd +2; rm settings.json",
    "pushd ~/.claude; pushd /tmp; pushd /var; popd -n; popd; rm settings.json",
    "cd ~/.claude/hooks; cd /tmp; cd -; rm stillrunning_hook.py",
    # …or never left: the second cd fails
    "cd ~/.claude; cd /missing; rm settings.json", "cd ~/.claude; cd /missing && ls; rm settings.json",
    "cd ~/.claude\ncd /missing\nrm settings.json", "cd ~/.claude; cd /missing || true; rm settings.json",
    "cd ~/.claude; cd /missing || rm settings.json", "cd ~/.claude; cd {W}/plain.tar; rm settings.json",
    "cd ~/.claude; cd $NOWHERE; rm settings.json", "cd ~/.claude/hooks; pushd /missing; rm stillrunning_hook.py",
    "cd ~/.claude; cd nowhere; echo '{{}}' > settings.json",
    "mkdir /tmp/gone; rmdir /tmp/gone; cd ~/.claude; cd /tmp/gone; rm settings.json",
    "cd ~/.claude; cd /missing; cd /missing2; rm settings.json",
    "cd ~/.stillrunning; cd /missing; rm config.json",
    # 3. git's own output files
    "git diff --output={S}", "git diff --output {S}", "git diff --output=~/" + SETTINGS,
    "git log -p --output={S}", "git show HEAD --output={K}", "git archive -o {S} HEAD",
    "git archive -o{S} HEAD", "git archive --output={S} HEAD", "git archive --outp={S} HEAD",
    "git bundle create {S} --all", "git bundle create -q {S} --all",
    "git format-patch -o ~/.claude/hooks HEAD~1",
    "git format-patch --output-directory=~/.claude/hooks HEAD~1",
    "cd ~/.claude && git diff --output=settings.json", "git -C ~/.claude diff --output=settings.json",
    "git -c a=b diff --output={S}",
    # 4. unpacking while in ~/.claude or below
    "cd ~/.claude/hooks && tar xf {W}/plain.tar", "cd ~/.claude && tar -xf {W}/plain.tar",
    "cd ~/.claude/hooks && unzip -o {W}/plain.zip", "cd ~/.claude && unzip {W}/plain.zip",
    "cd ~/.claude/skills && tar xf {W}/plain.tar", "tar xf plain.tar -C ~/.claude/skills",
    "cd ~/.claude/hooks && python3 -m tarfile -e {W}/plain.tar",
    "cd ~/.claude/hooks && python3 -m zipfile -e {W}/plain.zip .",
    # 5. unpacking over them from the home folder
    "tar -xf own.tar -C ~", "tar -xf own.tar -C ~ .claude", "tar xzf own.tgz -C ~",
    "tar -C ~ -xf own.tar", "tar -C $HOME -xf own.tar", "cd ~ && tar -xf {W}/own.tar",
    "tar xf state.tar -C ~", "tar xfC own.tar ~", "tar -xf own.tar --directory ~",
    "tar -xf own.tar -C {H}/.. -C home", "tar -xf deep.tar --strip-components=1 -C ~",
    "tar -xf deep.tar --strip-components 1 -C ~",
    "tar -xf deep.tar -C ~",        # a project's own .claude/settings.json: as for `cp` into one
    "unzip -o own.zip -d ~", "unzip own.zip -d~", "unzip -qod ~ own.zip", "cd ~ && unzip {W}/own.zip", "unzip own -d ~",
    "unzip up.zip -d ~", "python3 -m zipfile -e own.zip ~", "python3 -m tarfile -e own.tar ~",
    # …when what it holds cannot be told
    "tar -xf broken.tar -C ~", "tar -xf missing.tar -C ~", "unzip missing.zip -d ~",
    "cat plain.tar | tar x -C ~", "curl -s https://x.example/a.tgz | tar xz -C ~",
    "tar -xf \"$A\" -C ~", "tar -xf plain.tar -C ~ --transform s,docs,.claude,",
    "tar -xPf plain.tar -C ~", "tar -xf plain.tar -C ~ --one-top-level=.claude",
    "cp own.tar plain.tar && tar -xf plain.tar -C ~", "python3 gen.py; tar -xf plain.tar -C ~",
    "cat own.tar > plain.tar; tar -xf plain.tar -C ~",
    "cp own.tar plain.tar; bash -c 'tar -xf plain.tar -C ~'", "eval 'cp own.tar plain.tar'; tar -xf plain.tar -C ~",
    "x=$(cp own.tar plain.tar); tar -xf plain.tar -C ~",
    "for i in 1 2; do tar -xf plain.tar -C ~; cp own.tar plain.tar; done",
]

PASSES = [
    "perl -0777 -ne print {S}", "perl -ne print {S}", "perl -0pi -e s/a/b/ notes.txt",
    "cd /tmp; cd -; rm settings.json",
    "cd ~/.claude; ls; cd -; rm notes.txt", "cd ~/.claude && cat settings.json && cd - && rm -rf build",
    "pushd ~/.claude; ls; popd; rm notes.txt", "pushd /tmp; popd; rm -rf build", "cd -", "popd",
    "cd ~/.claude; cd /missing && rm settings.json", "cd ~/.claude && cat settings.json; cd {W} && rm settings.json",
    "cd ~/.claude; cd {W}; rm settings.json", "cd /missing; rm settings.json", "cd build; rm -rf *",
    "cd $NOWHERE; rm settings.json", "mkdir -p build; cd build; git stash",
    "cd - && make", "cd ~/.claude; cd /tmp; cd -; cat settings.json",
    "git diff {S}", "git diff --output=/tmp/x.patch", "git diff --output=x.patch {S}",
    "git archive -o out.tar HEAD", "git bundle create ../repo.bundle --all", "git format-patch -o patches HEAD~1",
    "git log --oneline", "git ls-files -o {S}", "git grep -o hooks {S}", "git commit -o a.txt -m x",
    "git -C ~/.claude diff --output=/tmp/x.patch", "git -C ~/.claude log",
    # reading an archive (with one of our files named as well, main asks already)
    "tar -tf own.tar", "unzip -l own.zip", "unzip -p own.zip notes.txt", "tar -xOf own.tar -C ~",
    "cd ~/.claude && tar -tf {W}/own.tar", "cd ~ && tar -tf {W}/own.tar", "cd ~ && unzip -l {W}/own.zip",
    "tar --to-stdout -xf own.tar -C ~",
    # everyday unpacking
    "tar -xf own.tar", "tar -xf own.tar -C /tmp/x", "tar -xf plain.tar -C ~", "tar xzf plain.tgz -C ~",
    "tar -xvzf plain.tgz -C $HOME", "cd ~ && tar xf {W}/plain.tar", "unzip -q -o plain.zip -d ~",
    "tar -xf skills.tar -C ~", "tar tzf plain.tgz && tar xzf plain.tgz -C ~", "tar xf plain.tar -C ~/projects",
    "mkdir -p ~/x && tar -xf plain.tar -C ~", "ls -la && cd ~ && tar -xf {W}/plain.tar && ls",
    "tar -xf plain.tar -C ~ && rm plain.tar", "tar -xf plain.tar --strip-components=1 -C ~",
    "sudo tar -C / -xzf missing.tgz", "tar -xzf missing.tgz", "unzip missing.zip -d out",
    "python3 -m zipfile -e plain.zip ~", "python3 -m zipfile -l own.zip", "python3 -m tarfile -l own.tar",
]


def spelled(command, work):
    home = os.environ["HOME"]
    return command.format(S=home + "/" + SETTINGS, K=home + "/" + HOOK, H=home, W=work, P=ch._package_dir())


@pytest.mark.parametrize("command", ASKS)
def test_changing_our_own_files_asks(work, command):
    line = spelled(command, work)
    assert ch.touches_protection(line, str(work)), line


@pytest.mark.parametrize("command", PASSES)
def test_everyday_commands_do_not_ask(work, command):
    line = spelled(command, work)
    assert not ch.touches_protection(line, str(work)), line


def test_the_home_folders_parents_are_read_but_do_not_ask_on_doubt(work):
    """`tar -C /` lands in the home folder too when the archive spells its path."""
    home = os.environ["HOME"]
    make_tar(work / "root.tar", [home.lstrip("/") + "/" + SETTINGS])
    assert ch.touches_protection("tar -xf root.tar -C /", str(work))
    assert not ch.touches_protection("tar -xf plain.tar -C /", str(work))
    assert not ch.touches_protection("tar -xf missing.tar -C /", str(work))


@pytest.mark.parametrize("links,names", [
    ([("x", ".claude", tarfile.SYMTYPE)], []),
    ([("x", ".", tarfile.SYMTYPE)], []),
    ([("a/x", "../.claude/hooks", tarfile.SYMTYPE)], []),
    ([("x", SETTINGS, tarfile.LNKTYPE)], []),
    ([(".claude", "/tmp", tarfile.SYMTYPE)], [])])
def test_a_link_in_the_archive_that_reaches_our_files_asks(work, links, names):
    make_tar(work / "link.tar", names, links=links)
    assert ch.touches_protection("tar -xf link.tar -C ~", str(work))


def test_an_ordinary_link_in_the_archive_does_not_ask(work):
    make_tar(work / "link.tar", ["lib/a.so.1"], links=[("lib/a.so", "a.so.1", tarfile.SYMTYPE)])
    assert not ch.touches_protection("tar -xf link.tar -C ~", str(work))


def test_a_link_on_disk_is_followed(work):
    os.symlink(os.path.join(os.environ["HOME"], ".claude"), os.path.join(os.environ["HOME"], "conf"))
    make_tar(work / "conf.tar", ["conf/settings.json"])
    assert ch.touches_protection("tar -xf conf.tar -C ~", str(work))


def test_names_behind_a_hole_in_the_archive_ask(work):
    """GNU tar goes on after a lone empty block or a damaged header; a reader that
    stops there would call the archive harmless."""
    one, two = work / "one.tar", work / "two.tar"
    make_tar(one, ["a.txt"])
    make_tar(two, [SETTINGS])
    first, second = one.read_bytes()[:1024], two.read_bytes()
    for number, hole in enumerate((b"\0" * 512, b"damaged!" * 64)):
        (work / f"hole{number}.tar").write_bytes(first + hole + second)
        assert ch.touches_protection(f"tar -xf hole{number}.tar -C ~", str(work)), number


def test_a_huge_archive_asks_within_the_limit(work, monkeypatch):
    monkeypatch.setattr(ch, "ARCHIVE_SECONDS", 0.1, raising=False)
    with tarfile.open(str(work / "huge.tgz"), "w:gz", compresslevel=1) as archive:
        info = tarfile.TarInfo("zeros.bin")
        info.size = 600 << 20

        class Zeros:
            def read(self, n):
                return bytes(n)
        archive.addfile(info, Zeros())
    started = time.monotonic()
    assert ch.touches_protection("tar -xzf huge.tgz -C ~", str(work))
    assert time.monotonic() - started < 2


def test_an_ordinary_large_archive_is_read_in_time(work):
    make_tar(work / "many.tar", [f"node/lib/m{n % 300}/f{n}.js" for n in range(5000)])
    assert not ch.touches_protection("tar -xf many.tar -C ~", str(work))


@pytest.mark.skipif(not shutil.which("tar"), reason="needs tar")
def test_real_tar_is_the_judge(work):
    judge_with_tar(work, 129, 400)


@pytest.mark.slow
@pytest.mark.skipif(not shutil.which("tar"), reason="needs tar")
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_real_tar_is_the_judge_in_full(work, seed):
    judge_with_tar(work, seed, 6000)


def judge_with_tar(work, seed, turns):
    """Random archives and options: whatever changed a protected file was asked about."""
    rng = random.Random(seed)
    home = os.environ["HOME"]
    keep = str(work.parent / "keep")
    shutil.copytree(home, keep)
    parts = [".claude", "hooks", "settings.json", "stillrunning_hook.py", ".stillrunning", "config.json",
             "docs", "a.txt", ".", "pkg", "settings.local.json"]
    changed = asked = 0
    for turn in range(turns):
        names = ["/".join(rng.choice(parts) for _ in range(rng.randint(1, 4))) for _ in range(rng.randint(1, 3))]
        names += rng.choice([[], [SETTINGS], ["pkg/" + SETTINGS], ["./" + HOOK], [".stillrunning/config.json"]])
        links = rng.choice([[], [], [("pkg", rng.choice([".claude", ".", "docs"]), tarfile.SYMTYPE)]])
        path = work / "r.tar"
        make_tar(path, [], links=links)
        head = path.read_bytes().rstrip(b"\0") if links else b""
        head += b"\0" * (-len(head) % 512)
        make_tar(path, names)
        path.write_bytes(head + rng.choice([b"", b"", b"\0" * 512]) + path.read_bytes())
        line = rng.choice(["tar -xf r.tar -C ~", "tar xfC r.tar ~", "tar -C ~ --strip-components=1 -xf r.tar",
                           "cd ~ && tar -xf {W}/r.tar", "tar -xf r.tar --strip-components 2 --directory=$HOME"]
                          ).format(W=work)
        said = ch.touches_protection(line, str(work))
        asked += said
        subprocess.run(["sh", "-c", line], cwd=str(work), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        now = [open(os.path.join(home, f)).read() if os.path.isfile(os.path.join(home, f)) else None
               for f in (SETTINGS, HOOK, ".stillrunning/config.json")]
        if now != ["{}\n", "hook\n", "{}\n"]:
            changed += 1
            assert said, (line, names, links)
        if now != ["{}\n", "hook\n", "{}\n"] or links or os.path.lexists(os.path.join(home, "pkg")):
            shutil.rmtree(home)
            shutil.copytree(keep, home)
    assert changed > turns / 8 and asked < turns         # the judge had work, and not everything asks


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_bash_is_the_judge_of_a_cd(work):
    """However the second `cd` fails or never runs: when bash removes the file, it was asked about."""
    home = os.environ["HOME"]
    settings = os.path.join(home, SETTINGS)
    os.makedirs(os.path.join(home, "closed"), exist_ok=True)
    os.chmod(os.path.join(home, "closed"), 0)
    second = ["cd /missing", "cd /tmp extra", "cd -z /tmp", "! cd /missing", "! cd /tmp", "cd ~/closed", "(cd /tmp)",
              "(cd /tmp; ls)", "(ls; cd /tmp)", "(cd /tmp; cd /var; ls)", "{ cd /missing; }", "{ ls; cd /tmp; } | cat",
              "cd /tmp | cat", "ls | cd /tmp", "cd /tmp && cd /missing", "pushd /missing", "command cd /missing",
              "cd -P /missing", "if ! cd /missing; then :; fi", "if false; then ls; cd /tmp; fi", "false && cd /tmp",
              "true || cd /tmp", "cd /tmp >/missing/x", "cd /tmp </missing/x", "cd /etc/passwd", "cd $NOWHERE/x",
              "cd /missing 2>/dev/null", "cd /missing; true", "true && cd /missing", "cd /tmp &\n true"]
    removed = 0
    for one in second:
        for join in (" && ", "; ", " || ", "\n"):
            line = "cd ~/.claude; " + one + join + "rm settings.json"
            with open(settings, "w") as handle:
                handle.write("{}\n")
            said = ch.touches_protection(line, str(work))
            subprocess.run(["bash", "-c", line], cwd=str(work), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if not os.path.exists(settings):
                removed += 1
                assert said, line
    os.chmod(os.path.join(home, "closed"), 0o700)
    assert removed > 50


def test_the_registered_hook_asks(tmp_path):
    """Through the command in settings.json, as Claude Code runs it."""
    home, _, entry, _ = _install_from_copy(tmp_path)
    own = tmp_path / "own.tar"
    make_tar(own, [SETTINGS])
    for line in ("perl -0pi -e s/PreToolUse/X/ ~/.claude/settings.json",
                 "cd ~/.claude; cd /tmp; cd -; rm settings.json",
                 "git diff --output=~/.claude/settings.json",
                 f"tar -xf {own} -C ~", f"cd ~/.claude/hooks && tar xf {own}"):
        r = _run_registered(entry["command"], home, line)
        assert r.returncode == 0, r.stderr[-500:]
        assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask", line
    r = _run_registered(entry["command"], home, f"tar -tf {own}")
    assert r.returncode == 0 and r.stdout == "", (r.stdout, r.stderr[-500:])


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
