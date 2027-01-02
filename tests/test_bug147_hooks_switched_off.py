"""BUG-147: with `disableAllHooks` in ~/.claude/settings.json Claude Code runs no hook at
all. The warning must name the change that helps, and nothing may say the hook is on."""
import os

import pytest

from stillrunning import autosetup, claude_hook as ch, cli, layers, panel, shield
from test_bug129_backstop import approve, config, edit_settings, home, hook  # noqa: F401 (home is a fixture)


def switch_off(home, value=True):  # noqa: F811
    edit_settings(home, lambda d: d.update(disableAllHooks=value))


def hook_layer():
    return next(layer for layer in layers.protection_layers() if layer["key"] == "claude_hook")


def test_the_warning_names_the_change_that_helps(home, capsys):  # noqa: F811
    hook(capsys)
    switch_off(home)
    said, shown, reason = hook(capsys)
    assert said == "ask"
    for text in (shown, reason):
        assert "take `disableAllHooks` out of ~/.claude/settings.json" in text, text
        assert "approve-changes" in text and "puts the hook back" not in text, text


def test_with_another_change_both_are_named(home, capsys):  # noqa: F811
    hook(capsys)
    switch_off(home)
    config(home)
    reason = hook(capsys)[2]
    assert "take `disableAllHooks` out" in reason and "config.json" in reason and "look at the other files" in reason


def test_the_other_changes_keep_their_advice(home, capsys):  # noqa: F811
    hook(capsys)
    config(home)
    reason = hook(capsys)[2]
    assert "`stillrunning setup` there puts the hook back" in reason and "out of ~/.claude/settings.json" not in reason


@pytest.mark.parametrize("approved", [False, True])
def test_status_does_not_say_on(home, capsys, monkeypatch, approved):  # noqa: F811
    hook(capsys)
    cli._status()
    assert "[ON] Claude Code hook" in capsys.readouterr().out
    switch_off(home)
    if approved:
        assert approve(monkeypatch, capsys, "y\n")[0] == 0
    cli._status()
    said = capsys.readouterr().out
    assert "[ON] Claude Code hook" not in said and "[OFF] Claude Code hook" in said
    assert "disableAllHooks" in said and "stillrunning --hook-claude-code" not in said, said


def test_the_panel_and_the_report_card_say_so_too(home, capsys):  # noqa: F811
    switch_off(home)
    prot = panel.protection()
    assert prot["state"] == "off" and "disableAllHooks" in " ".join(prot["problems"])
    assert "--hook-claude-code" not in " ".join(prot["problems"])
    assert ch.installed_state() == "switched_off"
    said = shield.render(shield.collect())
    assert "disableAllHooks" in said and "Claude Code hook: on" not in said


def test_setup_does_not_say_protected_and_leaves_the_setting(home):  # noqa: F811
    switch_off(home)
    code, lines = autosetup.run(explicit=True)
    said = "\n".join(lines)
    assert code != 0 and "protected Claude Code" not in said and "disableAllHooks" in said, said
    assert ch._load_settings(ch._settings_path())[0]["disableAllHooks"] is True


def test_registering_the_hook_does_not_promise_checks(home, capsys):  # noqa: F811
    switch_off(home)
    with pytest.raises(SystemExit) as stopped:
        cli._install_claude_code_hook()
    said = capsys.readouterr().out
    assert stopped.value.code == 1 and "NOT protected yet" in said and "is now looked up first" not in said


def test_approve_changes_says_what_that_means(home, capsys, monkeypatch):  # noqa: F811
    hook(capsys)
    switch_off(home)
    code, said = approve(monkeypatch, capsys, "n\n")
    assert code == 1 and "take `disableAllHooks` out" in said and "puts the hook back" not in said
    code, said = approve(monkeypatch, capsys, "y\n")
    assert code == 0 and "Claude Code runs no hooks" in said


def test_taking_the_setting_out_again_is_no_change(home, capsys, monkeypatch):  # noqa: F811
    """Also after it was approved: following the advice must not raise the next alarm."""
    hook(capsys)
    switch_off(home)
    approve(monkeypatch, capsys, "y\n")
    edit_settings(home, lambda d: d.pop("disableAllHooks"))
    assert hook(capsys)[0] is None and "[ON]" in "[" + hook_layer()["state"] + "]"
    switch_off(home)
    assert hook(capsys)[0] == "ask"             # switched off once more: said once more


@pytest.mark.parametrize("value", [False, None, 0])
def test_a_setting_that_is_off_changes_nothing(home, capsys, value):  # noqa: F811
    hook(capsys)
    switch_off(home, value)
    assert hook(capsys)[0] is None and hook_layer()["state"] == layers.ON


def test_uninstall_still_removes_the_hook(home, capsys):  # noqa: F811
    switch_off(home)
    cli._uninstall_everything()
    assert "stillrunning_hook" not in open(os.path.join(str(home), ".claude", "settings.json")).read()
