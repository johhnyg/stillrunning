"""BUG-104, QA round 2: cleaning the user's own file changes nothing else in it.

P1: every comment was dropped, unsaid, a commented-out token with it. Now only
the entries that hold secrets leave, and the whole file as it was is saved first.
P2: the file kept neither its mode nor its owner.
P3: a read-only file is left alone.
"""
import os
import stat
import time

import pytest
import yaml

from stillrunning import autosetup, claude_hook
from test_bug91_cleanup_per_file import machine  # noqa: F401  (fixture)
from test_bug104_linked_package_config import (  # noqa: F401  (linked: fixture)
    KEPT, REAL, _not_finished, linked, load, refuse, saved)
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="symlinks and POSIX modes")

COMMENTED = b"""\
# Bot settings, shared with deploy.sh. Restart the bot after a change.
app_name: x   # shown in the panel

# old bot, still in use on server 2:
# telegram_bot_token: "1:zzq-commented"
telegram_bot_token: "2:zzq-live"   # server 1
port: 8080      # 8443 on server 2
"""


def originals(machine):  # noqa: F811
    return sorted((machine.home / ".stillrunning").glob("original-config-*"))


def clean(linked, monkeypatch, capsys, data, command="status"):  # noqa: F811
    """The real file holds `data`; clean it. → (its bytes afterwards, what was said)."""
    linked[0].write_bytes(data)
    code, out, err = run(monkeypatch, capsys, command)
    assert "zzq-" not in out + err
    return linked[0].read_bytes(), out + err


# ── P1 ──

@pytest.mark.parametrize("end", [b"\n", b"\r\n"])
def test_only_the_secret_line_leaves(machine, linked, monkeypatch, capsys, end):  # noqa: F811
    before = COMMENTED.replace(b"\n", end)
    after, said = clean(linked, monkeypatch, capsys, before)
    assert after == b"".join(line for line in before.splitlines(True)
                             if not line.startswith(b"telegram_bot_token"))
    [copy] = originals(machine)
    assert copy.read_bytes() == before and stat.S_IMODE(copy.stat().st_mode) == 0o600
    assert str(copy) in said and str(saved(machine)[0]) in said
    assert "check its comments" in said and "rewritten" not in said


@pytest.mark.parametrize("before, after", [
    # a section, its neighbours and the comments around it
    ("a: 1\n# db\ndb:\n  # pw\n  password: zzq-1  # x\n  # host\n  host: h\n\n# end\nz: 2\n",
     "a: 1\n# db\ndb:\n  # pw\n  # host\n  host: h\n\n# end\nz: 2\n"),
    # a section that holds nothing else goes whole
    ("a: 1\ndb:\n  password: zzq-1\n# end\nz: 2\n", "a: 1\n# end\nz: 2\n"),
    # a value of several lines, with something in it that only looks like a comment
    ("a: 1\nprivate_key: |\n  zzq-1\n  # zzq-2\n\n  zzq-3\n\n# end\nz: 2\n", "a: 1\n\n# end\nz: 2\n"),
    ("a: 1\npassword: \"zzq-1\n  zzq-2\"\nz: 2\n", "a: 1\nz: 2\n"),
    ("a: 1\nsecret: {b: zzq-1,\n  c: zzq-2}\nz: 2\n", "a: 1\nz: 2\n"),
    # one item of a list
    ("hooks:\n- plain # p\n- https://h.example.invalid/?token=zzq-1\n# last\n- two\n",
     "hooks:\n- plain # p\n# last\n- two\n"),
    # both values of a repeated key
    ("password: zzq-first\nname: x # n\npassword: zzq-second\n", "name: x # n\n"),
    # no newline at the end; a name that is not ASCII
    ("name: zoë # é\npassword: zzq-1", "name: zoë # é\n"),
    ("# only this\npassword: zzq-1\n", "# only this\n"),
])
def test_everything_else_stays_byte_for_byte(machine, linked, monkeypatch, capsys, before, after):  # noqa: F811
    now, said = clean(linked, monkeypatch, capsys, before.encode("utf-8"))
    assert now.decode("utf-8") == after
    assert originals(machine)[0].read_bytes() == before.encode("utf-8")
    assert not os.path.lexists(str(linked[1]))


# ── QA round 3, N1: the comments inside a block that goes whole ──

ONLY_COPY = "Comments inside a removed block are only in that copy"


@pytest.mark.parametrize("before, after", [
    ("a: 1\ndb:\n  # ask Bob\n  password: zzq-1\n  # and Ann\n  token: zzq-2  # x\nz: 2\n",
     "a: 1\n  # ask Bob\n  # and Ann\nz: 2\n"),
    # nested, and nothing else in the file
    ("db:\n  # one\n  in:\n    # two\n    password: zzq-1\n", "  # one\n    # two\n"),
    # a list, and a value over several lines
    ("a: 1\nsecret:\n# one\n- zzq-1\n  # two\n- zzq-2\nz: 2\n", "a: 1\n# one\n  # two\nz: 2\n"),
    ("a: 1\nsecret: {b: zzq-1,\n  # one\n  c: zzq-2}\nz: 2\n", "a: 1\n  # one\nz: 2\n"),
    # what only looks like a comment is part of the secret
    ("a: 1\ndb:\n  # one\n  private_key: |\n    # zzq-1\n    zzq-2\n  # two\n  password: \"zzq-3\n    # zzq-4\"\nz: 2\n",
     "a: 1\n  # one\n  # two\nz: 2\n"),
    ("a: 1\ndb:\n  private_key: >-\n    zzq-1\n\n    # zzq-2\n\n\n  # two\n  token: zzq-3\nz: 2\n", "a: 1\n  # two\nz: 2\n"),
])
@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_comments_inside_a_removed_block_stay(machine, linked, monkeypatch, capsys, before, after, end):  # noqa: F811
    now, said = clean(linked, monkeypatch, capsys, before.replace("\n", end).encode())
    assert now.decode() == after.replace("\n", end)
    assert "check its comments" in said and ONLY_COPY not in said and "rewritten" not in said
    assert "A comment on the same line as a removed setting is only in that copy" in said


def test_comments_that_cannot_stay_are_said(machine, linked, monkeypatch, capsys):  # noqa: F811
    """Left in place, the comment would become a line of the text above it."""
    before = "# top\ntext: |\n  hello\ndb:\n  # ask Bob\n  password: zzq-1\n# end\nz: 2\n"
    now, said = clean(linked, monkeypatch, capsys, before.encode())
    assert now.decode() == "# top\ntext: |\n  hello\n# end\nz: 2\n"
    assert ONLY_COPY in said and "rewritten" not in said and "o other line" not in said
    assert originals(machine)[0].read_bytes() == before.encode()


# ── QA round 3, N2: copies an interrupted run never named ──

def test_copies_from_an_interrupted_run_are_named_when_the_link_goes(machine, linked, monkeypatch, capsys):  # noqa: F811
    real, link = linked
    swap = os.replace

    def interrupted(src, dst):
        swap(src, dst)
        if dst == str(real):
            raise KeyboardInterrupt
    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", interrupted)
        with pytest.raises(KeyboardInterrupt):
            autosetup._clean_linked_file(str(link), None, autosetup._Cleaned())
    [store], [copy] = saved(machine), originals(machine)
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and not os.path.lexists(str(link))
    assert str(store) in out and str(copy) in out and "zzq-" not in out + err
    code, out, err = run(monkeypatch, capsys, "setup")
    assert str(store) not in out


def test_a_normal_run_names_each_copy_once(machine, linked, monkeypatch, capsys):  # noqa: F811
    now, said = clean(linked, monkeypatch, capsys, COMMENTED)
    assert said.count(str(saved(machine)[0])) == said.count(str(originals(machine)[0])) == 1
    assert "saved earlier" not in said


def test_no_copies_no_word_about_them(machine, linked, monkeypatch, capsys):  # noqa: F811
    folder = machine.home / ".stillrunning"
    folder.mkdir(exist_ok=True)
    (folder / "original-config-2026-01-01.yaml").symlink_to(machine.home / "elsewhere")    # not ours
    now, said = clean(linked, monkeypatch, capsys, b"name: x\n")
    assert not os.path.lexists(str(linked[1])) and "saved earlier" not in said


@pytest.mark.parametrize("before, kept", [
    ("# note\ndb: {password: zzq-1, host: h}\n", {"db": {"host": "h"}}),
    ("# note\nbots:\n- token: zzq-1\n  name: n\n", {"bots": [{"name": "n"}]}),
    ("# note\npassword: &p zzq-1\nname: *p\nport: 1\n", None),
    ("# note\nbase: &b {password: zzq-1, host: h}\ndb:\n  <<: *b\n  port: 1\n",
     {"base": {"host": "h"}, "db": {"host": "h", "port": 1}}),
])
def test_what_cannot_be_cut_by_line_is_rewritten_and_said(machine, linked, monkeypatch, capsys,  # noqa: F811
                                                          before, kept):
    now, said = clean(linked, monkeypatch, capsys, before.encode())
    if kept is not None:
        assert yaml.safe_load(now) == kept and b"zzq-" not in now
    else:       # the same value under a name that says nothing: kept, as before
        assert yaml.safe_load(now) == {"name": "zzq-1", "port": 1}
    [copy] = originals(machine)
    assert copy.read_bytes() == before.encode()
    assert "rewritten" in said and "comments are only in that copy" in said
    assert "check its comments" not in said


def test_an_original_is_never_overwritten(machine, linked, monkeypatch, capsys):  # noqa: F811
    folder = machine.home / ".stillrunning"
    folder.mkdir(exist_ok=True)
    name = time.strftime("original-config-%Y-%m-%d")
    (folder / (name + ".yaml")).write_text("mine\n")
    (folder / (name + "-2.yaml")).symlink_to(machine.home / "elsewhere")
    clean(linked, monkeypatch, capsys, COMMENTED)
    assert (folder / (name + ".yaml")).read_text() == "mine\n"
    assert not (machine.home / "elsewhere").exists()
    assert (folder / (name + "-3.yaml")).read_bytes() == COMMENTED


def test_nothing_is_cleaned_when_the_original_cannot_be_saved(machine, linked, monkeypatch, capsys):  # noqa: F811
    repair = refuse(monkeypatch, "open", lambda path: "original-config-" in path)
    _not_finished(machine, linked, monkeypatch, capsys)
    assert saved(machine) == [] and [p.name for p in linked[0].parent.iterdir()] == ["sr.yaml"]
    repair()
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and load(linked[0]) == KEPT and len(originals(machine)) == 1


@pytest.mark.parametrize("replaced", [False, True])
def test_ctrl_c_around_the_swap_loses_nothing(machine, linked, monkeypatch, replaced):  # noqa: F811
    """The copies go only while the real file still has everything."""
    real, link = linked
    before, swap = real.read_bytes(), os.replace

    def interrupted(src, dst):
        if dst != str(real):
            return swap(src, dst)
        if replaced:
            swap(src, dst)
        raise KeyboardInterrupt
    monkeypatch.setattr(os, "replace", interrupted)
    with pytest.raises(KeyboardInterrupt):
        autosetup._clean_linked_file(str(link), None, autosetup._Cleaned())
    assert [p.name for p in real.parent.iterdir()] == ["sr.yaml"]
    if replaced:
        assert load(real) == KEPT and [p.read_bytes() for p in originals(machine)] == [before]
        assert len(saved(machine)) == 1
    else:
        assert real.read_bytes() == before and saved(machine) == originals(machine) == []


# ── P2 ──

@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644, 0o664])
def test_the_mode_stays(machine, linked, monkeypatch, capsys, mode):  # noqa: F811
    linked[0].chmod(mode)
    clean(linked, monkeypatch, capsys, COMMENTED)
    assert stat.S_IMODE(linked[0].stat().st_mode) == mode


def test_the_owner_is_put_back(machine, linked, monkeypatch, capsys):  # noqa: F811
    """Simulated: the sandbox cannot give a file to someone else."""
    given, was = [], linked[0].stat()
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: given.append((os.path.dirname(path), uid, gid)))
    clean(linked, monkeypatch, capsys, COMMENTED)
    assert (str(linked[0].parent), was.st_uid, was.st_gid) in given


@pytest.mark.parametrize("name", ["chown", "chmod"])
def test_an_owner_or_mode_that_cannot_be_kept_leaves_the_file(machine, linked, monkeypatch, capsys, name):  # noqa: F811
    folder = str(linked[0].parent)
    repair = refuse(monkeypatch, name, lambda path: os.path.dirname(path) == folder)
    _not_finished(machine, linked, monkeypatch, capsys)
    assert saved(machine) == originals(machine) == []
    assert [p.name for p in linked[0].parent.iterdir()] == ["sr.yaml"]
    repair()
    assert run(monkeypatch, capsys, "setup")[0] == 0
    assert load(linked[0]) == KEPT


# ── P3 ──

@pytest.mark.parametrize("may_write", [False, True])        # True: what sudo is told
def test_a_read_only_file_is_left_alone(machine, linked, monkeypatch, capsys, may_write):  # noqa: F811
    real, link = linked
    real.chmod(0o444)
    if may_write:
        monkeypatch.setattr(os, "access", lambda *a, **k: True)
    _not_finished(machine, linked, monkeypatch, capsys)
    assert stat.S_IMODE(real.stat().st_mode) == 0o444
    assert saved(machine) == originals(machine) == []
    real.chmod(0o644)
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and load(real) == KEPT and not os.path.lexists(str(link))


def test_a_read_only_file_is_named_as_the_reason(machine, linked, monkeypatch, capsys):  # noqa: F811
    linked[0].chmod(0o444)
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 1 and "read-only" in out and "Nothing was taken out" in out


# ── the hook, when it runs before any command ──

@pytest.fixture
def hook_notice(monkeypatch):
    def notice(package_file):
        monkeypatch.setattr(claude_hook, "__file__", str(package_file.parent / "claude_hook.py"))
        monkeypatch.setattr(claude_hook, "_NOTICE", [])
        claude_hook._old_config_notice_due()
        return "".join(claude_hook._NOTICE)
    return notice


@pytest.mark.parametrize("mode", [0o444, 0o640, 0o644])
def test_the_hook_leaves_the_file_behind_a_link_as_it_is(machine, linked, hook_notice, mode):  # noqa: F811
    real, link = linked
    real.chmod(mode)
    said = hook_notice(link)
    assert stat.S_IMODE(real.stat().st_mode) == mode
    assert str(link) in said and str(real) in said and "stillrunning setup" in said
    assert "zzq-" not in said and "made" not in said
    assert hook_notice(link) == ""         # once a day


def test_the_hook_still_makes_a_plain_config_private(machine, hook_notice):  # noqa: F811
    path = machine("venv1", yaml.safe_dump(REAL))
    path.chmod(0o644)
    assert "private" in hook_notice(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
