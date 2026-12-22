"""The polish round after BUG-14 and BUG-58, part 2: setup, upgrade notice, README.

BUG-87  `status` gave Claude Code advice to people without Claude Code.
BUG-88  The "partly protected" headline was one line of about 430 characters.
BUG-89  The upgrade notice said the token move twice, listed telegram_chat_id
        under "rotate", and kept sections the clean-up had emptied.
BUG-81  `alert_channel: telegram` stayed in the backup and the kept settings.
BUG-69  Upgraders kept the old "Added by stillrunning v2.5.0" sitecustomize block.
BUG-67  README: a secret inside a URL path is not recognised by the clean-up.
"""
import json
import os
import re
import sys

import pytest
import yaml

from stillrunning import autosetup, cli
from test_auto_setup import _claude_here, _Terminal
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSIX = os.name != "nt"
posix_only = pytest.mark.skipif(not POSIX, reason="the pip/npm wrappers are POSIX shell scripts")


# ── BUG-87 ──

@posix_only
@pytest.mark.parametrize("claude", [False, True], ids=["without Claude Code", "with Claude Code"])
def test_the_claude_code_advice_shows_only_with_claude_code(home, monkeypatch, capsys, claude):
    (home / ".bashrc").write_text("# mine\n")
    monkeypatch.setattr(sys, "stdin", _Terminal(""))
    run(monkeypatch, capsys, "status")                  # installs the wrappers only
    if claude:
        _claude_here(home)
        autosetup.note_removed("claude_hook")
    code, out, err = run(monkeypatch, capsys, "status")
    assert "Not protected in THIS terminal yet" in out
    assert ("For Claude Code:" in out) is claude


# ── BUG-88 ──

@posix_only
def test_the_partial_headline_is_short_lines_with_one_next_step(home, monkeypatch, capsys):
    _claude_here(home)
    (home / ".claude" / "settings.json").write_text('{"model": "opus", "hooks": {', encoding="utf-8")
    (home / ".bashrc").write_text("# mine\n")
    monkeypatch.setattr(sys, "stdin", _Terminal(""))
    code, out, err = run(monkeypatch, capsys, "status")
    lines = err.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("stillrunning: partly protected"))
    head = lines[at:at + 3]
    # the paths depend on the machine; without them every line stays short
    assert all(len(line.replace(str(home), "~")) <= 200 for line in head), head
    assert "NOT protected" not in head[0]
    assert head[1].startswith("  NOT protected: Claude Code") and "settings.json" in head[1]
    assert head[2].startswith("  Fix that, then run any stillrunning command")
    assert "Undo: stillrunning uninstall" in head[2]
    assert "run this again" not in err                  # one next step, not two
    assert err.count("NOT protected") == 1


# ── BUG-89, BUG-81 ──

OLD = ("api_token: zzq-apitok\nanthropic_api_key: zzq-anth\ntelegram_bot_token: '1:zzq-bot'\n"
       "telegram_chat_id: '42'\nemail: qa@example.invalid\nalert_channel: telegram\n"
       "alerts: {webhook: 'https://api.telegram.org/botzzq-TGURL/sendMessage'}\n"
       "nested: [{Auth_Header: 'Bearer zzq-bearer'}, {Authorization: 'Bearer zzq-authz'}]\n"
       "smtp: {password: zzq-pw, host: mail.example.invalid}\n"
       "log_files: []\nthresholds: {}\nprocesses:\n  - name: bot\n")


def _old_file(home, where):
    if where == "package":
        return cli.PACKAGE_CONFIG_FILE
    (home / ".stillrunning").mkdir()
    return home / ".stillrunning" / "stillrunning.yaml"


@pytest.mark.parametrize("where", ["package", "home"])
def test_the_token_move_is_said_once_and_a_chat_id_is_not_rotated(home, monkeypatch, capsys, where):
    _old_file(home, where).write_text(OLD, encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    assert json.loads((home / ".stillrunning" / "config.json").read_text())["token"] == "zzq-apitok"
    assert len(re.findall(r"\bmoved\b", err, re.I)) == 1, err
    assert "api_token (moved to ~/.stillrunning/config.json)" in err
    rotate = next(line for line in err.splitlines() if "rotate these" in line)
    assert "telegram_bot_token" in rotate and "anthropic_api_key" in rotate
    assert "telegram_chat_id" not in rotate and "email" not in rotate
    assert "telegram_chat_id" in err and "email" in err         # said, just not as secrets
    assert "zzq-" not in out + err


@pytest.mark.parametrize("where", ["package", "home"])
def test_emptied_sections_and_the_telegram_channel_are_not_kept(home, monkeypatch, capsys, where):
    _old_file(home, where).write_text(OLD, encoding="utf-8")
    run(monkeypatch, capsys, "status")
    kept = [home / ".stillrunning" / "stillrunning.yaml"]
    if where == "package":
        kept.append(home / ".stillrunning" / "backup" / "stillrunning-2.16.yaml")
    for path in kept:
        text = path.read_text(encoding="utf-8")
        assert yaml.safe_load(text) == {"smtp": {"host": "mail.example.invalid"}, "log_files": [],
                                        "thresholds": {}, "processes": [{"name": "bot"}]}, path
        assert "telegram" not in text


def test_another_alert_channel_is_kept(home, monkeypatch, capsys):
    cli.PACKAGE_CONFIG_FILE.write_text("alert_channel: silent\nemail: qa@example.invalid\n",
                                       encoding="utf-8")
    run(monkeypatch, capsys, "status")
    backup = home / ".stillrunning" / "backup" / "stillrunning-2.16.yaml"
    assert yaml.safe_load(backup.read_text(encoding="utf-8")) == {"alert_channel": "silent"}


# ── BUG-69 ──

OLD_BLOCK = ("# Added by stillrunning v2.5.0\ntry:\n    import stillrunning.venv_hook\n"
             "except ImportError:\n    pass\n# End stillrunning block\n")


@pytest.fixture
def user_site(monkeypatch, tmp_path):
    folder = tmp_path / "user-site"
    monkeypatch.setattr(cli, "_get_user_site_packages", lambda: folder)
    return folder


@pytest.mark.parametrize("protected", [False, True], ids=["first run", "already protected"])
def test_an_old_sitecustomize_block_is_rewritten_on_upgrade(home, monkeypatch, capsys, user_site,
                                                            protected):
    _claude_here(home)
    if protected:
        run(monkeypatch, capsys, "status")
    user_site.mkdir()
    path = user_site / "sitecustomize.py"
    path.write_text("import mine\n\n" + OLD_BLOCK + "\nimport also_mine\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    assert path.read_text(encoding="utf-8") == (
        "import mine\n\n" + cli._SITECUSTOMIZE_BLOCK + "\nimport also_mine\n")
    assert str(path) in err and str(path) not in out
    code, out, err = run(monkeypatch, capsys, "status")
    assert str(path) not in err                         # said once


@pytest.mark.parametrize("text", [
    OLD_BLOCK.replace("    pass\n", "    print('mine')\n"),
    OLD_BLOCK.replace("try:\n", "try:\n    import other\n"),
    "# Added by stillrunning v2.5.0\nimport mine\n",
    cli._SITECUSTOMIZE_BLOCK,
], ids=["edited", "edited inside", "no end line", "already current"])
def test_an_edited_sitecustomize_block_is_left_alone(home, monkeypatch, capsys, user_site, text):
    user_site.mkdir()
    path = user_site / "sitecustomize.py"
    path.write_text(text, encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert path.read_text(encoding="utf-8") == text


def test_the_upgrade_never_creates_sitecustomize(home, monkeypatch, capsys, user_site):
    _claude_here(home)
    run(monkeypatch, capsys, "status")
    assert not user_site.exists()


def test_no_auto_setup_leaves_the_old_sitecustomize_block(home, monkeypatch, capsys, user_site):
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    user_site.mkdir()
    path = user_site / "sitecustomize.py"
    path.write_text(OLD_BLOCK, encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert path.read_text(encoding="utf-8") == OLD_BLOCK


# ── BUG-67 ──

def test_the_readme_says_a_secret_in_a_url_path_is_not_recognised():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        text = " ".join(handle.read().split())
    at = text.find("stillrunning-2.16.yaml")
    assert at != -1
    note = text[max(0, at - 900):at + 900]
    assert "path of a web address" in note and "https://hooks.example.com/" in note
    assert "check" in note
