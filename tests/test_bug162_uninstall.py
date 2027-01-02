"""BUG-162: an uninstall never leaves an entry in settings.json that names a hook file
which is gone. Claude Code would then block every command."""
import base64
import json
import os

import pytest

from stillrunning import claude_hook as ch


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_text('{\n  "model": "opus"\n}\n', encoding="utf-8")
    return path


def _edit(path, **more):
    data = json.loads(path.read_text(encoding="utf-8"))
    data.update(more)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _dangling(path):
    return os.path.basename(ch.launcher_path()) in path.read_text(encoding="utf-8") and not os.path.exists(ch.launcher_path())


def test_registered_twice_with_an_edit_in_between(settings):
    ch.install()
    _edit(settings, permissions={"allow": ["Bash(ls:*)"]})
    ch.install()
    messages = " ".join(ch.uninstall())
    assert json.loads(settings.read_text(encoding="utf-8")) == {"model": "opus", "permissions": {"allow": ["Bash(ls:*)"]}}
    assert not os.path.exists(ch.launcher_path())
    assert "hook removed" in messages and "exactly as it was" not in messages     # it has the later edit in it


def test_a_receipt_an_older_version_wrote(settings):
    """2.16.0 kept the file with our own entry in it as "the original"."""
    ch.install()
    ours = settings.read_bytes()
    _edit(settings, permissions={})
    ch._write_receipt(ch._settings_path(), ours, ch._sha256_file(ch._settings_path()))
    messages = " ".join(ch.uninstall())
    assert not ch._is_ours(settings.read_text(encoding="utf-8")) and not os.path.exists(ch.launcher_path())
    assert "exactly as it was" not in messages


@pytest.mark.parametrize("original", ["not base64!", base64.b64encode(b"{broken").decode()])
def test_a_damaged_receipt(settings, original):
    ch.install()
    receipt = ch._load_receipt(ch._settings_path())
    with open(ch._receipt_path(), "w", encoding="utf-8") as handle:
        json.dump(dict(receipt, original_b64=original), handle)
    ch.uninstall()
    assert json.loads(settings.read_text(encoding="utf-8")) == {"model": "opus"}


def test_an_entry_that_is_not_recognised_keeps_the_hook_file(settings):
    """Moved under another event by hand: it still names the file, so the file stays."""
    ch.install()
    data = json.loads(settings.read_text(encoding="utf-8"))
    data["hooks"]["PostToolUse"] = data["hooks"].pop("PreToolUse")
    settings.write_text(json.dumps(data), encoding="utf-8")
    messages = " ".join(ch.uninstall())
    assert not _dangling(settings)
    assert ("PostToolUse" not in settings.read_text(encoding="utf-8")) or "settings.json" in messages


def test_an_unreadable_settings_file_keeps_the_hook_file(settings):
    ch.install()
    settings.write_text("{broken", encoding="utf-8")
    with pytest.raises(ch.InstallError):
        ch.uninstall()
    assert os.path.exists(ch.launcher_path())


def test_untouched_settings_still_come_back_byte_for_byte(settings):
    before = b'{"model":   "opus"}\r\n'
    settings.write_bytes(before)
    ch.install()
    ch.install()
    assert "exactly as it was" in " ".join(ch.uninstall())
    assert settings.read_bytes() == before
