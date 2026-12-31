"""BUG-2 round 2 (QA BUG-36, BUG-39, BUG-40, and the empty ~/.claude/hooks left behind).

- BUG-36: a hook registered by 2.14.3 or older runs claude_hook.py directly, so
  `pip uninstall` still blocks Claude Code. status, --doctor and the panel say so
  and name the fix, and the hook itself says it in Claude Code once a day.
  Nothing writes settings.json except --hook-claude-code.
- BUG-39/40: status checks that the launcher is readable and is exactly the file
  stillrunning wrote; --hook-claude-code repairs content and permissions.
- Uninstall removes ~/.claude/hooks when it is left empty.
"""
import json
import os
import shlex
import stat
import sys

import pytest

from test_bug2_missing_hook import _as_home, _install_from_copy, _run_registered

OLD_WORDS = "uninstalling stillrunning"


def _write_old_registration(home, hook_file, on_failure=True):
    """The settings.json entry that 2.14.3 (no onFailure) or main before
    BUG-2 (onFailure) wrote: the package's claude_hook.py run directly."""
    entry = {"type": "command", "timeout": 30,
             "command": f"{shlex.quote(sys.executable)} -I -S {shlex.quote(str(hook_file))}"}
    if on_failure:
        entry["onFailure"] = "block"
    path = home / ".claude" / "settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit", "hooks": [entry]}]}}), encoding="utf-8")
    for name in ("fingerprints.json", "fingerprints_kept"):     # those versions kept no record (BUG-129)
        (home / ".stillrunning" / name).unlink(missing_ok=True)
    return entry["command"]


def _unreadable_is_enforced(path):
    """chmod 000 means nothing to a process that can override file permissions."""
    try:
        with open(path, "rb"):
            return False
    except PermissionError:
        return True


# ── BUG-36 A: status, --doctor and the panel name the uninstall risk ──
@pytest.mark.parametrize("on_failure", [False, True], ids=["2.14.3-shape", "pre-launcher-main-shape"])
def test_status_warns_that_uninstalling_would_block_an_old_registration(home_dir, on_failure):
    from stillrunning import claude_hook as ch, layers, panel
    _write_old_registration(home_dir, ch.__file__, on_failure)
    layer = layers.protection_layers()[0]
    assert layer["key"] == "claude_hook"
    assert OLD_WORDS in layer["reason"] and layer["next"] == "stillrunning --hook-claude-code"
    assert any(OLD_WORDS in p for p in panel.protection()["problems"])


def test_status_has_no_warning_for_a_current_registration(home_dir):
    from stillrunning import claude_hook as ch, layers, panel
    ch.install(statusline=False, panel=False)
    layer = layers.protection_layers()[0]
    assert layer["state"] == layers.ON and layer["next"] is None and OLD_WORDS not in layer["reason"]
    assert not panel.protection()["problems"]


# ── BUG-36 B: the hook says it in Claude Code, once a day, verdicts unchanged ──
def test_hook_under_an_old_registration_says_so_once_a_day(tmp_path):
    home, copy, _, _ = _install_from_copy(tmp_path)
    command = _write_old_registration(home, copy / "claude_hook.py")
    r = _run_registered(command, home, "ls -la")
    assert r.returncode == 0, r.stderr[-500:]
    out = json.loads(r.stdout)
    assert OLD_WORDS in out["systemMessage"] and "--hook-claude-code" in out["systemMessage"]
    assert "hookSpecificOutput" not in out
    r = _run_registered(command, home, "ls -la")                 # same day: quiet again
    assert r.returncode == 0 and r.stdout == "", (r.stdout, r.stderr[-500:])


def test_old_registration_notice_never_changes_a_verdict(tmp_path):
    home, copy, _, _ = _install_from_copy(tmp_path)
    command = _write_old_registration(home, copy / "claude_hook.py")
    r = _run_registered(command, home, "npm i axois")             # notice due AND a deny
    out = json.loads(r.stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert OLD_WORDS in out["systemMessage"]


def test_no_old_registration_notice_through_the_launcher(tmp_path):
    home, copy, entry, _ = _install_from_copy(tmp_path)
    r = _run_registered(entry["command"], home, "ls -la")
    assert r.returncode == 0 and r.stdout == "", (r.stdout, r.stderr[-500:])


# ── BUG-39: unreadable launcher is reported as such and repaired ──
def test_unreadable_launcher_is_reported_and_repaired(tmp_path):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    with _as_home(home):
        launcher = hook.launcher_path()
        os.chmod(launcher, 0)
        if not _unreadable_is_enforced(launcher):
            os.chmod(launcher, 0o600)
            pytest.skip("this process can read a mode-000 file")
        state, reason = hook.verify_install()
        assert state == "off" and "cannot be read" in reason, reason
        hook.install(statusline=False, panel=False)
        assert stat.S_IMODE(os.stat(launcher).st_mode) == 0o600
        assert hook.verify_install()[0] == "on"
    r = _run_registered(entry["command"], home, "ls -la")
    assert r.returncode == 0 and r.stdout == "", (r.returncode, r.stderr[-500:])


def test_unreadable_hook_file_is_not_called_missing(tmp_path):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    os.chmod(copy / "claude_hook.py", 0)
    try:
        if not _unreadable_is_enforced(copy / "claude_hook.py"):
            pytest.skip("this process can read a mode-000 file")
        with _as_home(home):
            state, reason = hook.verify_install()
        assert state == "off" and "cannot be read" in reason, reason
    finally:
        os.chmod(copy / "claude_hook.py", 0o644)


# ── BUG-40: an emptied, broken or replaced launcher is never reported ON ──
@pytest.mark.parametrize("content", [
    "",
    "def broken(:\n",
    "import sys\nsys.exit(0)\n",
], ids=["emptied", "syntax-error", "always-allow"])
def test_modified_launcher_is_off_and_repaired(tmp_path, content):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    with _as_home(home):
        launcher = hook.launcher_path()
        with open(launcher, "w", encoding="utf-8") as handle:
            handle.write(content)
        state, reason = hook.verify_install()
        assert state == "off" and "modified" in reason, reason
        hook.install(statusline=False, panel=False)
        assert hook.verify_install()[0] == "on"
    r = _run_registered(entry["command"], home, "npm i axois")
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


# ── uninstall leaves no empty ~/.claude/hooks ──
def test_uninstall_removes_an_empty_hooks_folder(tmp_path):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    with _as_home(home):
        hook.uninstall()
    assert not (home / ".claude" / "hooks").exists()


def test_uninstall_keeps_a_hooks_folder_with_the_users_files(tmp_path):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    mine = home / ".claude" / "hooks" / "my_own_hook.py"
    mine.write_text("print('mine')\n", encoding="utf-8")
    with _as_home(home):
        hook.uninstall()
    assert mine.read_text(encoding="utf-8") == "print('mine')\n"
    assert not (home / ".claude" / "hooks" / "stillrunning_hook.py").exists()


@pytest.fixture
def home_dir(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home
