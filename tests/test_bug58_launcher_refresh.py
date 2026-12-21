"""BUG-58, D1(a): the launcher an older version wrote is refreshed by itself.

BUG-58 changed ~/.claude/hooks/stillrunning_hook.py: it blocks a hook that gives
no answer. After an upgrade the old launcher stayed until the person ran
`stillrunning --hook-claude-code`, which only `status` told them to. The first
stillrunning command after the upgrade now replaces it.

Only the launcher file is written, and only over a launcher stillrunning itself
once wrote: settings.json, its backups and the receipt that lets uninstall
restore it byte for byte stay as they are. A changed launcher is never replaced.
"""
import json
import os

import pytest

from stillrunning import claude_hook
from test_auto_setup import _claude_here, _marker, home, run  # noqa: F401
from test_bug2_round3 import _r1_launcher, _r2_launcher

ORIGINAL = '{"model":   "opus"}\n'          # odd spacing: only a byte-exact restore gives it back
OLDER = pytest.mark.parametrize("older", [_r1_launcher, _r2_launcher], ids=["r1", "2.15.0-2.16.0"])


def _launcher(home):
    return home / ".claude" / "hooks" / "stillrunning_hook.py"


def _current(home):
    return _launcher(home).read_text(encoding="utf-8") == claude_hook.LAUNCHER_SOURCE


def _upgraded(home, text, marker=None):
    """An older version registered the hook and wrote `text` as its launcher."""
    _claude_here(home)
    (home / ".claude" / "settings.json").write_text(ORIGINAL, encoding="utf-8")
    claude_hook.install(statusline=False, panel=False)
    _launcher(home).write_text(text, encoding="utf-8")
    if marker is not None:
        _marker(home).write_text(json.dumps(marker), encoding="utf-8")


def _set_up():
    return {"version": 1, "outcome": "protected", "removed": [], "migrated": "2.17.0"}


def _untouched(home):
    """What the refresh must leave alone, as bytes."""
    claude, state = home / ".claude", home / ".stillrunning"
    files = [claude / "settings.json", state / "claude_settings_receipt.json"]
    files += sorted(claude.glob("settings.json.stillrunning-bak-*"))
    return {str(path): path.read_bytes() for path in files}


@OLDER
def test_the_first_command_after_an_upgrade_refreshes_the_launcher(home, monkeypatch, capsys, older):
    _upgraded(home, older(claude_hook))         # no setup.json: 2.16 wrote none
    code, out, err = run(monkeypatch, capsys, "status")
    assert _current(home)
    assert "launcher" in err and "settings.json was not changed" in err
    assert "older version" not in out           # status no longer asks for it
    if os.name != "nt":
        assert _launcher(home).stat().st_mode & 0o777 == 0o600


@OLDER
def test_it_is_refreshed_when_setup_already_ran(home, monkeypatch, capsys, older):
    _upgraded(home, older(claude_hook), _set_up())
    code, out, err = run(monkeypatch, capsys, "status")
    assert _current(home)
    assert len([line for line in err.splitlines() if "launcher" in line]) == 1, err
    code, out, err = run(monkeypatch, capsys, "status")
    assert err == ""                            # said once


def test_setup_refreshes_it_too_even_with_the_automatic_run_off(home, monkeypatch, capsys):
    _upgraded(home, _r2_launcher(claude_hook), _set_up())
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    run(monkeypatch, capsys, "setup")
    assert _current(home)


def test_only_the_launcher_is_written_and_uninstall_is_still_exact(home, monkeypatch, capsys):
    _upgraded(home, _r2_launcher(claude_hook), _set_up())
    before = _untouched(home)
    run(monkeypatch, capsys, "status")
    assert _current(home)
    assert _untouched(home) == before
    run(monkeypatch, capsys, "--uninstall-hook-claude-code")
    assert (home / ".claude" / "settings.json").read_text(encoding="utf-8") == ORIGINAL
    assert not _launcher(home).exists()


def test_the_command_keeps_its_own_output_and_exit_code(home, monkeypatch, capsys):
    _upgraded(home, claude_hook.LAUNCHER_SOURCE, _set_up())

    def cve():
        code, out, err = run(monkeypatch, capsys, "cve", "--json")
        return code, dict(json.loads(out), generated_at=None)       # stdout is JSON and nothing else
    plain = cve()
    _launcher(home).write_text(_r2_launcher(claude_hook), encoding="utf-8")
    assert cve() == plain
    assert _current(home)


# ── when it must not be written ──

def test_no_auto_setup_leaves_it_and_status_says_how(home, monkeypatch, capsys):
    text = _r2_launcher(claude_hook)
    _upgraded(home, text, _set_up())
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    code, out, err = run(monkeypatch, capsys, "status")
    assert _launcher(home).read_text(encoding="utf-8") == text
    assert "older version" in out and "stillrunning --hook-claude-code" in out


@pytest.mark.parametrize("change", ["# mine\n", "import sys\nsys.exit(0)\n"], ids=["edited", "always-allow"])
def test_a_launcher_stillrunning_never_wrote_is_not_silently_replaced(home, monkeypatch, capsys, change):
    text = _r2_launcher(claude_hook) + change if change.startswith("#") else change
    _upgraded(home, text, _set_up())
    code, out, err = run(monkeypatch, capsys, "status")
    assert _launcher(home).read_text(encoding="utf-8") == text
    assert "modified" in out


def test_a_leftover_launcher_with_no_hook_registered_is_left_alone(home, monkeypatch, capsys):
    text = _r2_launcher(claude_hook)
    _upgraded(home, text, dict(_set_up(), removed=["claude_hook"]))
    (home / ".claude" / "settings.json").write_text(ORIGINAL, encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert _launcher(home).read_text(encoding="utf-8") == text


def test_a_failed_refresh_never_stops_the_command(home, monkeypatch, capsys):
    text = _r2_launcher(claude_hook)
    _upgraded(home, text, _set_up())
    write = claude_hook._atomic_write

    def refuse(path, *args, **kwargs):
        if path == claude_hook.launcher_path():
            raise PermissionError(13, "Permission denied", path)
        return write(path, *args, **kwargs)
    monkeypatch.setattr(claude_hook, "_atomic_write", refuse)
    code, out, err = run(monkeypatch, capsys, "status")
    assert "[ON] Claude Code hook" in out and "older version" in out    # it still works, and status says so
    assert "automatic setup failed" not in err
    code, out, err = run(monkeypatch, capsys, "setup")
    assert "could not refresh" in out + err
