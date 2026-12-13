"""BUG-44: with no layer checking installs, `status` named each remedy twice (the
layer's "next step" line, then the footer "Fix it with one command: …") and
`--doctor` three times (plus the problem line "… (fix: …)"). Each command is now
named once per output; the footer names a command only when no layer shows it.

BUILD-2: with -t DIR, every other word of cp / install is a source, which is only
read: `cp -t /tmp/out ~/.claude/settings.json` is allowed, like `cp
~/.claude/settings.json /tmp/out`. A protected -t folder is still asked about
(BUG-43), and mv (which removes its source) and ln (which links through it) are
unchanged.
"""
import os

import pytest

from stillrunning import claude_hook as ch, cli, layers

HOOK_FIX = "stillrunning --hook-claude-code"
SHELL_FIX = "stillrunning shell-install"


@pytest.fixture
def home(monkeypatch, tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.delenv("STILLRUNNING_SHELL_ACTIVE", raising=False)
    return folder


def _unreadable_launcher():
    ch.install(statusline=False, panel=False)
    os.chmod(ch.launcher_path(), 0)
    try:
        with open(ch.launcher_path(), "rb"):
            pass
    except PermissionError:
        return
    os.chmod(ch.launcher_path(), 0o600)
    pytest.skip("this process can read a mode-000 file")


def _nothing_installed():
    pass


@pytest.mark.parametrize("make", [_nothing_installed, _unreadable_launcher],
                         ids=["nothing-installed", "unreadable-launcher"])
def test_status_names_each_remedy_once(home, make):
    make()
    try:
        found = layers.protection_layers()
        assert not layers.install_time_protection(found)
        text = layers.render(found)
        assert "NOT PROTECTED YET" in text
        assert text.count(HOOK_FIX) == 1, text
        assert text.count(SHELL_FIX) == 1, text
    finally:
        if os.path.exists(ch.launcher_path()):
            os.chmod(ch.launcher_path(), 0o600)


def test_doctor_names_each_remedy_once(home, capsys):
    cli.run_doctor()
    out = capsys.readouterr().out
    assert "No layer that checks installs is ON" in out
    assert out.count(HOOK_FIX) == 1, out
    assert out.count(SHELL_FIX) == 1, out


def test_footer_still_names_a_command_no_layer_shows():
    # A layer that is OFF without a next step: the footer is then the only place
    # that says what to run, so it names both commands.
    found = [{"key": "claude_code_hook", "name": "Claude Code hook", "state": layers.OFF,
              "reason": "x", "next": None, "install_time": True}]
    text = layers.render(found)
    assert text.count(HOOK_FIX) == 1 and text.count(SHELL_FIX) == 1, text


# ---------------------------------------------------------------- BUILD-2

@pytest.mark.parametrize("command", [
    "cp -t /tmp/out ~/.claude/settings.json",
    "cp -t /tmp/out ~/.claude/settings.json ~/.claude/hooks/stillrunning_hook.py",
    "cp --target-directory=/tmp/out ~/.claude/settings.json",
    "cp -t/tmp/out ~/.claude/settings.json",
    "cp -vt /tmp/out ~/.stillrunning/config.json",
    "install -m 600 -t /tmp/out ~/.claude/settings.json",
])
def test_copying_out_of_a_protected_place_is_a_read(home, command):
    assert not ch.touches_protection(command, cwd=str(home))


@pytest.mark.parametrize("command", [
    "cp -t ~/.claude x",
    "cp -t ~/.claude/hooks x",
    "cp -ft ~/.claude/hooks evil/stillrunning_hook.py",
    "cp -t ~/.stillrunning x",
    "install -t ~/.claude/hooks x",
    "mv -t /tmp/out ~/.claude/settings.json",       # mv removes its source
    "ln -t /tmp/out ~/.claude/settings.json",       # ln links through it
    "cp -t ~/.claude ~/.claude/settings.json",      # into a protected folder
])
def test_still_asked_about(home, command):
    assert ch.touches_protection(command, cwd=str(home))
