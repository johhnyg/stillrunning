"""BUG-42: status / --doctor and the panel gave the same remedy twice: the
reason text ended with "…: stillrunning --hook-claude-code" and the "next
step" line (status) or "Fix:" (panel) repeated it. Each surface now names the
command exactly once. The hook's once-a-day notice in Claude Code, which has
no next-step line, keeps it.
"""
import json
import os
import shlex
import sys

import pytest

from stillrunning import claude_hook as ch, layers, panel

FIX = "stillrunning --hook-claude-code"


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    ch.install(statusline=False, panel=False)
    return folder


def _settings_entry(edit):
    path = ch._settings_path()
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    edit(data["hooks"]["PreToolUse"][0]["hooks"][0])
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)


def _old_registration():
    def edit(entry):
        entry["command"] = f"{shlex.quote(sys.executable)} -I -S {shlex.quote(ch.__file__)}"
    _settings_entry(edit)


def _older_launcher():
    from test_bug2_round3 import _r1_launcher       # the exact text, pinned by its hash
    with open(ch.launcher_path(), "w", encoding="utf-8") as handle:
        handle.write(_r1_launcher(ch))


def _without_on_failure():
    _settings_entry(lambda entry: entry.pop("onFailure"))


def _unreadable_launcher():
    os.chmod(ch.launcher_path(), 0)
    try:
        with open(ch.launcher_path(), "rb"):
            pass
    except PermissionError:
        return
    os.chmod(ch.launcher_path(), 0o600)
    pytest.skip("this process can read a mode-000 file")


def _modified_launcher():
    with open(ch.launcher_path(), "w", encoding="utf-8") as handle:
        handle.write("")


@pytest.mark.parametrize("make, state", [
    (_old_registration, "ON"),
    (_older_launcher, "ON"),
    (_without_on_failure, "ON"),
    (_unreadable_launcher, "OFF"),
    (_modified_launcher, "OFF"),
], ids=["old-registration", "older-launcher", "no-onFailure", "unreadable-launcher", "modified-launcher"])
def test_each_surface_names_the_remedy_once(make, state):
    make()
    try:
        layer = layers.protection_layers()[0]
        assert layer["state"] == getattr(layers, state)
        assert layer["next"] == FIX
        assert (layer["reason"] + "\n" + layer["next"]).count(FIX) == 1, layer["reason"]
        problems = "\n".join(panel.protection()["problems"])
        assert problems.count(FIX) == 1, problems
    finally:
        os.chmod(ch.launcher_path(), 0o600)


def test_healthy_hook_names_no_remedy():
    layer = layers.protection_layers()[0]
    assert layer["next"] is None and FIX not in layer["reason"]
    assert not panel.protection()["problems"]


def test_hook_notice_in_claude_code_still_names_the_command(home):
    _old_registration()
    del ch._NOTICE[:]
    ch._old_registration_notice_due()
    try:
        assert len(ch._NOTICE) == 1 and ch._NOTICE[0].count(FIX) == 1, ch._NOTICE
    finally:
        del ch._NOTICE[:]
