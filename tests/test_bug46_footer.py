"""BUG-46: after BUG-44 the footer read "Fix it with one command:  the Claude Code
hook's next step above", a promise of a command followed by a pointer. It now
says what to do in words, and names a command only when no layer shows it.

--setup (same kind as BUG-44): ending unprotected, it printed the layers (each
fix command as a "next step"), the footer, and then "To get protected, run one
of:" with both commands again. Each command is now named once.
"""
import pytest

from stillrunning import cli, layers

HOOK_FIX = "stillrunning --hook-claude-code"
SHELL_FIX = "stillrunning shell-install"
POINTER = 'To fix it, run the "next step" shown above for the Claude Code hook (or for the terminal wrappers).'


@pytest.fixture
def home(monkeypatch, tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.delenv("STILLRUNNING_SHELL_ACTIVE", raising=False)
    monkeypatch.delenv("STILLRUNNING_TOKEN", raising=False)
    return folder


def _layer(key, next_step):
    return {"key": key, "name": key, "state": layers.OFF, "reason": "x", "next": next_step,
            "install_time": True}


def _assert_once_each(text):
    assert text.count(HOOK_FIX) == 1, text
    assert text.count(SHELL_FIX) == 1, text
    assert "one command" not in text, text


def test_footer_points_at_the_next_steps_in_words(home):
    found = layers.protection_layers()
    assert not layers.install_time_protection(found)
    text = layers.render(found)
    assert POINTER in text, text
    _assert_once_each(text)


def test_footer_names_both_commands_when_no_layer_shows_them():
    text = layers.render([_layer("claude_hook", None), _layer("shell_wrappers", None)])
    assert "To fix it, run one of:" in text, text
    _assert_once_each(text)


def test_footer_names_only_the_command_no_layer_shows():
    text = layers.render([_layer("claude_hook", HOOK_FIX), _layer("shell_wrappers", None)])
    assert 'the "next step" shown above for the Claude Code hook' in text, text
    _assert_once_each(text)


def test_setup_ending_unprotected_names_each_command_once(home, capsys):
    assert cli._finish_setup(interactive=False) is False
    out = capsys.readouterr().out
    assert "YOU ARE NOT PROTECTED" in out
    _assert_once_each(out)
