"""BUG-14, QA explore round (2026-12-21), commit (i): secrets left by 2.16.

X3-1a  Hook-only users never run a stillrunning command after the upgrade, so
       the 2.16 package-folder stillrunning.yaml (bot token, api_token,
       Anthropic key, e-mail) stayed 0644 in site-packages. The hook now makes
       it private (0600) on its first run and says so once.
X3-1b  With STILLRUNNING_NO_AUTO_SETUP=1 nothing on disk changes, but status,
       --doctor and the hook (once a day) warn and name the file.
X3-2   Secret keys are matched on whole words (passwd, pwd, credentials,
       private, auth*, dsn …), never inside harmless words (monkey, capital,
       keywords), and secrets inside URL values are left out too.
X3-3   A moved token is not listed under "rotate"; a different token already
       in config.json is said, not silently kept.
X3-6   The home-folder layout loses the secrets 2.17 never reads
       (anthropic_api_key …), and the notice names them.
"""
import json
import os
import shlex
import stat
import subprocess
import time

import pytest
import yaml

from stillrunning import cli
from test_bug2_missing_hook import _install_from_copy
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

POSIX = os.name != "nt"
OLD_CONFIG = ("api_token: zzq-apitok\ntelegram_bot_token: '123456:zzq-bot'\n"
              "telegram_chat_id: '42'\nanthropic_api_key: zzq-anth\nemail: qa@example.invalid\n"
              "processes: []\n")


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


# ── X3-1a / X3-1b: the hook ──

def _hook(entry, home_dir, line, **env):
    environment = {"HOME": str(home_dir), "PATH": "/usr/bin:/bin", **env}
    event = json.dumps({"tool_name": "Bash", "tool_input": {"command": line}, "cwd": str(home_dir)})
    return subprocess.run(shlex.split(entry["command"]), input=event, capture_output=True,
                          text=True, env=environment, timeout=60)


@pytest.mark.skipif(not POSIX, reason="file modes")
def test_the_hook_makes_the_old_package_config_private_and_says_so_once(tmp_path):
    home_dir, copy, entry, _ = _install_from_copy(tmp_path)
    old = copy / "stillrunning.yaml"
    old.write_text(OLD_CONFIG, encoding="utf-8")
    os.chmod(old, 0o644)
    r = _hook(entry, home_dir, "ls -la")
    assert r.returncode == 0, r.stderr[-500:]
    assert _mode(old) == 0o600
    message = json.loads(r.stdout)["systemMessage"]
    assert str(old) in message and "private" in message
    assert "zzq-" not in r.stdout + r.stderr
    again = _hook(entry, home_dir, "ls -la")
    assert str(old) not in again.stdout


@pytest.mark.skipif(not POSIX, reason="file modes")
def test_with_no_auto_setup_the_hook_changes_nothing_but_names_the_file_once_a_day(tmp_path):
    home_dir, copy, entry, _ = _install_from_copy(tmp_path)
    old = copy / "stillrunning.yaml"
    old.write_text(OLD_CONFIG, encoding="utf-8")
    os.chmod(old, 0o644)
    before = old.read_bytes()
    r = _hook(entry, home_dir, "ls -la", STILLRUNNING_NO_AUTO_SETUP="1")
    assert r.returncode == 0, r.stderr[-500:]
    assert _mode(old) == 0o644 and old.read_bytes() == before
    message = json.loads(r.stdout)["systemMessage"]
    assert str(old) in message and "0644" in message
    again = _hook(entry, home_dir, "ls -la", STILLRUNNING_NO_AUTO_SETUP="1")
    assert str(old) not in again.stdout


# ── X3-1b: status and --doctor ──

@pytest.mark.parametrize("argv", [["status"], ["--doctor"]])
def test_status_and_doctor_name_the_old_config_and_change_nothing(home, monkeypatch, capsys, argv):
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    old = cli.PACKAGE_CONFIG_FILE
    old.write_text(OLD_CONFIG, encoding="utf-8")
    if POSIX:
        os.chmod(old, 0o644)
    before = old.read_bytes()
    code, out, err = run(monkeypatch, capsys, *argv)
    assert old.read_bytes() == before
    if POSIX:
        assert _mode(old) == 0o644
        assert "0644" in out + err
    assert str(old) in out + err
    assert "zzq-" not in out + err


# ── X3-2: which keys and values are secrets ──

HAND_EDITED = """\
api_token: zzq-apitok
app_name: bot
keywords: [a, b]
monkey: banana
capital: paris
thresholds: {latency_url: 'https://hooks.example.invalid/hook'}
alerts: {webhook: 'https://api.telegram.org/botzzq-TGURL/sendMessage'}
smtp: {passwd: zzq-passwd, pwd: zzq-pwd, host: mail.example.invalid}
nested: [{Auth_Header: 'Bearer zzq-bearer'}, {Authorization: 'Bearer zzq-authz'}]
dsn: 'postgres://u:zzq-dsn@db/x'
db: {url: 'postgres://u:zzq-dburl@db/x'}
credentials: zzq-cred
private: zzq-priv
webhook2: 'https://example.invalid/x?token=zzq-qtok&a=1'
processes:
  - name: bot
    env: {DB_PASSWORD: zzq-dbpw, MODE: prod}
"""


def test_the_backup_drops_secrets_by_word_and_by_value_and_keeps_harmless_keys(
        home, monkeypatch, capsys):
    cli.PACKAGE_CONFIG_FILE.write_text(HAND_EDITED, encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    backup = home / ".stillrunning" / "backup" / "stillrunning-2.16.yaml"
    text = backup.read_text(encoding="utf-8")
    assert "zzq-" not in text, text
    data = yaml.safe_load(text)
    assert data["monkey"] == "banana" and data["capital"] == "paris" and data["keywords"] == ["a", "b"]
    assert data["smtp"]["host"] == "mail.example.invalid"
    assert data["processes"][0]["env"]["MODE"] == "prod"
    rotate = next(line for line in err.splitlines() if "rotate these" in line)
    for harmless in ("monkey", "capital", "keywords"):
        assert harmless not in rotate
    for name in ("passwd", "pwd", "Auth_Header", "Authorization", "dsn", "credentials", "private",
                 "webhook", "DB_PASSWORD"):
        assert name in rotate, name
    assert "secrets stillrunning recognises" in err
    assert "zzq-" not in out + err


# ── X3-3: moved tokens ──

def test_a_moved_token_is_not_listed_under_rotate(home, monkeypatch, capsys):
    cli.PACKAGE_CONFIG_FILE.write_text("api_token: zzq-apitok\nanthropic_api_key: zzq-a\n",
                                       encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    rotate = next(line for line in err.splitlines() if "rotate these" in line)
    assert "api_token" not in rotate and "anthropic_api_key" in rotate
    assert "api_token (moved to ~/.stillrunning/config.json)" in err


def test_a_different_token_already_in_config_json_is_said(home, monkeypatch, capsys):
    (home / ".stillrunning").mkdir()
    (home / ".stillrunning" / "config.json").write_text('{"token": "zzq-other"}', encoding="utf-8")
    cli.PACKAGE_CONFIG_FILE.write_text("api_token: zzq-apitok\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    assert "already had a different token" in err
    rotate = next(line for line in err.splitlines() if "rotate these" in line)
    assert "api_token" in rotate
    data = json.loads((home / ".stillrunning" / "config.json").read_text(encoding="utf-8"))
    assert data["token"] == "zzq-other"
    assert "zzq-" not in out + err


# ── X3-6: the home-folder layout ──

def test_the_home_config_loses_unused_secrets_and_the_notice_names_them(home, monkeypatch, capsys):
    config = home / ".stillrunning" / "stillrunning.yaml"
    config.parent.mkdir()
    config.write_text("api_token: zzq-apitok\nanthropic_api_key: zzq-anth\n"
                      "abuseipdb_api_key: zzq-abuse\ntelegram_bot_token: '1:zzq-bot'\n"
                      "processes: []\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    data = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    assert "anthropic_api_key" not in data and "abuseipdb_api_key" not in data
    assert "processes" in data
    canonical = json.loads((home / ".stillrunning" / "config.json").read_text(encoding="utf-8"))
    assert canonical["token"] == "zzq-apitok"
    rotate = next(line for line in err.splitlines() if "rotate these" in line)
    assert "anthropic_api_key" in rotate and "abuseipdb_api_key" in rotate
    assert "zzq-" not in out + err + config.read_text(encoding="utf-8")
