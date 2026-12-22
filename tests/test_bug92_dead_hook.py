"""BUG-92, BUG-93, BUG-94: found by QA on main 1926560 (upgrade, reinstall, 3.8/3.9).

BUG-92  Set up in one virtualenv, delete it, install in a new one: the hook in
        settings.json still ran the deleted Python, so Claude Code's tool calls
        failed, and automatic setup did not look because setup.json said
        "protected". The next stillrunning command now repairs exactly that.
BUG-93  On Python 3.8 and 3.9 nearly every command printed "import-time checks
        are OFF": standard-library modules were treated as packages to check.
BUG-94  A ~/.stillrunning/stillrunning.yaml that is a symlink was replaced by a
        clean file, the notice said the secrets were deleted, and the real file
        kept them.
"""
import json
import os
import sys

import pytest
import yaml

from stillrunning import autosetup, claude_hook, cli, hook
from test_auto_setup import _claude_here, _marker, _our_hooks, _Terminal
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

POSIX = os.name != "nt"
posix_only = pytest.mark.skipif(not POSIX, reason="symlinks and POSIX paths")


# ── BUG-92 ──

def _settings(home):
    return home / ".claude" / "settings.json"


def _command(home):
    data = json.loads(_settings(home).read_text(encoding="utf-8"))
    return data["hooks"]["PreToolUse"][-1]["hooks"][0]["command"]


def _replace(home, old, new):
    text = _settings(home).read_text(encoding="utf-8")
    assert json.dumps(old)[1:-1] in text
    _settings(home).write_text(text.replace(json.dumps(old)[1:-1], json.dumps(new)[1:-1]),
                               encoding="utf-8")


def _gone_python(home):
    _replace(home, sys.executable, str(home / "old-venv" / "bin" / "python3"))


def _gone_script(home):
    _replace(home, os.path.abspath(claude_hook.__file__),
             str(home / "old-venv" / "lib" / "stillrunning" / "claude_hook.py"))


def _gone_launcher(home):
    os.remove(claude_hook.launcher_path())


GONE = pytest.mark.parametrize("gone", [_gone_python, _gone_script, _gone_launcher],
                               ids=["python", "script", "launcher"])


@pytest.fixture
def protected(home, monkeypatch, capsys):
    _claude_here(home)
    _settings(home).write_text('{"model": "opus"}', encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert claude_hook.verify_install()[0] == "on"
    return home


@GONE
def test_the_next_command_repairs_a_dead_hook(protected, monkeypatch, capsys, gone):
    good = _command(protected)
    gone(protected)
    assert claude_hook.verify_install()[0] == "off"
    code, out, err = run(monkeypatch, capsys, "status")
    assert code == 0 and claude_hook.verify_install()[0] == "on"
    assert _our_hooks(protected) == 1 and _command(protected) == good
    assert json.loads(_settings(protected).read_text(encoding="utf-8"))["model"] == "opus"
    lines = [line for line in err.splitlines() if line.startswith("stillrunning:")]
    assert len(lines) == 1 and "repaired" in lines[0] and "Undo: stillrunning uninstall" in lines[0]
    assert "repaired" not in out
    code, out, err = run(monkeypatch, capsys, "status")
    assert err == ""                                    # once


@GONE
def test_a_dead_hook_is_left_alone_with_no_auto_setup(protected, monkeypatch, capsys, gone):
    gone(protected)
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    before = _settings(protected).read_bytes()
    run(monkeypatch, capsys, "status")
    assert _settings(protected).read_bytes() == before


def test_a_hook_the_user_removed_is_not_repaired(protected, monkeypatch, capsys):
    _gone_python(protected)
    autosetup.note_removed("claude_hook")
    marker = json.loads(_marker(protected).read_text())
    _marker(protected).write_text(json.dumps(dict(marker, outcome="protected")))
    before = _settings(protected).read_bytes()
    run(monkeypatch, capsys, "status")
    assert _settings(protected).read_bytes() == before


def test_an_entry_the_user_deleted_from_settings_is_not_put_back(protected, monkeypatch, capsys):
    _settings(protected).write_text('{"model": "opus"}', encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    assert _our_hooks(protected) == 0 and err == ""


def test_a_changed_launcher_is_not_repaired_by_itself(protected, monkeypatch, capsys):
    """Changed is not gone: status says so and the person decides."""
    with open(claude_hook.launcher_path(), "w", encoding="utf-8") as handle:
        handle.write("print('mine')\n")
    code, out, err = run(monkeypatch, capsys, "status")
    assert "was modified" in out and err == ""


@posix_only
def test_a_repair_adds_nothing_else(protected, monkeypatch, capsys):
    """The wrappers were not set up (no terminal then); a repair in a terminal
    is not the moment to edit the shell's files."""
    (protected / ".bashrc").write_text("# mine\n")
    (protected / ".cursor").mkdir()
    _gone_python(protected)
    monkeypatch.setattr(sys, "stdin", _Terminal(""))
    code, out, err = run(monkeypatch, capsys, "status")
    assert claude_hook.verify_install()[0] == "on"
    assert (protected / ".bashrc").read_text() == "# mine\n"
    assert len(err.splitlines()) == 1, err


def test_a_repair_that_fails_says_so(protected, monkeypatch, capsys):
    _gone_python(protected)

    def refuse(*a, **k):
        raise claude_hook.InstallError("settings.json is locked")
    monkeypatch.setattr(claude_hook, "install", refuse)
    code, out, err = run(monkeypatch, capsys, "status")
    assert "NOT protected" in err and "settings.json is locked" in err
    assert "repaired" not in err


# ── BUG-93 ──

@pytest.fixture
def scanned(monkeypatch):
    """The names the import hook would check, on a Python without
    sys.stdlib_module_names (3.8, 3.9)."""
    monkeypatch.delattr(sys, "stdlib_module_names", raising=False)
    names = []
    monkeypatch.setattr(hook, "_background_scan", names.append)
    monkeypatch.setattr(hook, "_lookup_package", lambda name: None)
    monkeypatch.setattr(hook, "_check_flagged", lambda name: None)
    monkeypatch.setattr(hook, "_scanned_this_session", set())
    for name in STDLIB + ["some_package", "tomllib"]:
        monkeypatch.delitem(sys.modules, name, raising=False)
    return names


STDLIB = ["colorsys", "sndhdr", "_strptime", "wave", "sqlite3", "asyncio", "distutils", "msvcrt"]


def test_standard_library_modules_are_not_checked_on_3_8_and_3_9(scanned):
    finder = hook.StillRunningFinder()
    for name in STDLIB:
        assert finder.find_spec(name, None) is None
    assert scanned == []


def test_other_modules_are_still_checked_on_3_8_and_3_9(scanned):
    finder = hook.StillRunningFinder()
    # tomllib: not in 3.8/3.9's standard library, so whatever has that name is a package there
    for name in ("some_package", "tomllib"):
        finder.find_spec(name, None)
    assert scanned == ["some_package", "tomllib"]


@pytest.mark.skipif(sys.version_info[:2] != (3, 12), reason="compares with 3.12's own list")
def test_the_list_holds_only_standard_library_modules():
    """Whatever is in the list is never checked: every name must be one that 3.12
    calls standard library, or one that was dropped between 3.8 and 3.12."""
    dropped = {"_bootlocale", "_bootsubprocess", "_dummy_thread", "_peg_parser", "_sha256", "_sha512",
               "asynchat", "asyncore", "binhex", "distutils", "dummy_threading", "formatter", "imp",
               "parser", "smtpd", "symbol"}
    for version in ((3, 8), (3, 9)):
        assert hook._stdlib_before_3_10(version) - set(sys.stdlib_module_names) <= dropped
    # PyPI has backports of these two for 3.8: a package there, standard library in 3.9
    assert not {"graphlib", "zoneinfo"} & hook._stdlib_before_3_10((3, 8))
    assert {"graphlib", "zoneinfo"} <= hook._stdlib_before_3_10((3, 9))


# ── BUG-94 ──

SECRETS = ("api_token: zzq-apitok\nanthropic_api_key: zzq-anth\ntelegram_bot_token: '1:zzq-bot'\n"
           "keep: me\n")


@pytest.fixture
def linked(home):
    """~/.stillrunning/stillrunning.yaml is a link into a dotfiles folder."""
    real = home / "dotfiles" / "stillrunning.yaml"
    real.parent.mkdir()
    real.write_text(SECRETS, encoding="utf-8")
    (home / ".stillrunning").mkdir()
    link = home / ".stillrunning" / "stillrunning.yaml"
    link.symlink_to(real)
    return real, link


@posix_only
@pytest.mark.parametrize("command", ["status", "setup"])
def test_the_real_file_behind_a_link_is_cleaned(home, linked, monkeypatch, capsys, command):
    real, link = linked
    _claude_here(home)
    code, out, err = run(monkeypatch, capsys, command)
    assert code == 0
    assert link.is_symlink() and link.resolve() == real.resolve()
    assert yaml.safe_load(real.read_text(encoding="utf-8")) == {"keep": "me"}
    assert str(real) in out + err                       # the person learns which file changed
    assert "zzq-" not in out + err


@posix_only
def test_a_real_file_that_cannot_be_written_is_named(home, linked, monkeypatch, capsys):
    real, link = linked
    _claude_here(home)
    os.chmod(real.parent, 0o500)
    try:
        if os.access(real.parent, os.W_OK):
            pytest.skip("this user can write to a read-only folder")
        code, out, err = run(monkeypatch, capsys, "setup")
        assert code == 1
        assert link.is_symlink() and "zzq-anth" in real.read_text(encoding="utf-8")
        assert "Could not clean" in out and str(real) in out
        assert "were deleted from" not in out and "stillrunning: protected" not in out
        code, out, err = run(monkeypatch, capsys, "status")
        assert str(link) in out
    finally:
        os.chmod(real.parent, 0o700)


@posix_only
def test_a_dangling_link_is_harmless(home, monkeypatch, capsys):
    _claude_here(home)
    (home / ".stillrunning").mkdir()
    link = home / ".stillrunning" / "stillrunning.yaml"
    link.symlink_to(home / "nowhere" / "stillrunning.yaml")
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and link.is_symlink()
