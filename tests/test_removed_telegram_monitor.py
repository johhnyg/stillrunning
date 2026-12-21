"""2.17.0 (BREAKING): Telegram and the server monitor are removed (D1a), and
an upgrade cleans Telegram secrets out of stillrunning's own config files (D2a).

- No Telegram code anywhere in the package (alerts, the command loop, `.env`
  readers). `stillrunning-intercept` stays: it is an install check.
- The server monitor (bare `stillrunning` with a config, `--add-server`,
  `stillrunning-guard`, `stillrunning-docker`) is gone. An old monitor config
  makes bare `stillrunning` say so and exit 1, so a service running it fails
  loudly instead of stopping quietly.
- Migration on the first 2.17 run: `telegram_*` and `email` keys leave
  stillrunning's config files, a token moves to ~/.stillrunning/config.json
  (0600) before the package-folder copy is deleted (BUG-34), a one-time
  notice says to revoke the bot, and `.env` files are never touched.
"""
import importlib.util
import io
import json
import os
import re
import sys

import pytest
import yaml

import stillrunning
from stillrunning import claude_hook, cli

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.dirname(os.path.abspath(stillrunning.__file__))
POSIX = os.name != "nt"


@pytest.fixture
def home(monkeypatch, tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.delenv("STILLRUNNING_NO_AUTO_SETUP", raising=False)
    monkeypatch.setenv("STILLRUNNING_NO_TELEMETRY", "1")
    empty = tmp_path / "empty-path"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    monkeypatch.chdir(folder)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    # The package folder's config: a writable folder of its own, empty to start.
    package_dir = tmp_path / "site-packages" / "stillrunning"
    package_dir.mkdir(parents=True)
    monkeypatch.setattr(cli, "PACKAGE_CONFIG_FILE", package_dir / "stillrunning.yaml")
    monkeypatch.setattr(cli, "_venv_install_silent", lambda: False)

    def monitor():
        raise AssertionError("the server monitor started")
    monkeypatch.setattr(cli, "main", monitor, raising=False)
    return folder


def run(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["stillrunning", *argv])
    code = 0
    try:
        cli.main_cli()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    out = capsys.readouterr()
    return code, out.out, out.err


# ── nothing of Telegram or the monitor is left ──

def test_no_telegram_left_in_the_package():
    """Nothing talks to Telegram or reads its credentials any more. The word
    itself stays only where 2.17 says Telegram was removed and strips the old
    `telegram_*` keys (cli.py, autosetup.py)."""
    banned = re.compile(r"(?i:api\.telegram\.org)|TELEGRAM_[A-Z]|(?i:def \w*telegram)")
    found, mentions = [], set()
    for folder, _dirs, files in os.walk(PACKAGE):
        for name in files:
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as handle:
                    for number, line in enumerate(handle, 1):
                        if banned.search(line):
                            found.append(f"{os.path.relpath(path, PACKAGE)}:{number}")
                        if re.search(r"telegram", line, re.I):
                            mentions.add(os.path.relpath(path, PACKAGE))
    assert found == []
    assert mentions <= {"cli.py", "autosetup.py"}


def test_monitor_modules_are_gone_and_the_rest_still_imports():
    assert importlib.util.find_spec("stillrunning.guard") is None
    assert importlib.util.find_spec("stillrunning.docker_agent") is None
    for name in ("stillrunning.intercept", "stillrunning.scan", "stillrunning.pkl_inspector",
                 "stillrunning.cve", "stillrunning.claude_hook"):
        assert importlib.util.find_spec(name) is not None, name
    assert not hasattr(stillrunning, "guard_main") and not hasattr(stillrunning, "docker_main")


def _console_scripts():
    if os.environ.get("STILLRUNNING_TEST_INSTALLED") == "1":
        from importlib import metadata
        return {ep.name for ep in metadata.distribution("stillrunning").entry_points
                if ep.group == "console_scripts"}
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        text = handle.read()
    block = text.split("[project.scripts]", 1)[1].split("\n[", 1)[0]
    return {line.split("=", 1)[0].strip() for line in block.splitlines() if "=" in line}


def test_monitor_daemons_are_no_longer_installed_commands():
    scripts = _console_scripts()
    assert "stillrunning-guard" not in scripts and "stillrunning-docker" not in scripts
    assert {"stillrunning", "stillrunning-intercept", "stillrunning-scan", "pkl-inspector"} <= scripts


# ── the monitor's entry points say it is gone ──

def test_bare_command_with_a_monitor_config_says_monitor_mode_was_removed(home, monkeypatch, capsys):
    (home / ".stillrunning").mkdir()
    (home / ".stillrunning" / "stillrunning.yaml").write_text(
        "app_name: bot\nprocesses:\n  - name: bot\n    session: bot\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys)
    assert code == 1
    assert "monitor mode was removed in 2.17.0" in out + err


def test_bare_command_without_a_monitor_config_shows_status(home, monkeypatch, capsys):
    (home / ".stillrunning").mkdir()
    (home / ".stillrunning" / "stillrunning.yaml").write_text(
        "alert_channel: silent\ntelemetry: false\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys)
    assert code == 0
    assert "protection" in out.lower()
    assert "monitor mode was removed" not in out + err


NOTHING_TO_RUN = "monitor mode was removed in 2.17.0; nothing to run"


def test_an_empty_monitor_config_says_nothing_to_run_in_one_line(home, monkeypatch, capsys):
    """What the 2.16 wizard wrote (processes: [], log_files: []) started the
    monitor with nothing to watch. 2.17 says so in one line, then shows status."""
    (home / ".stillrunning").mkdir()
    (home / ".stillrunning" / "stillrunning.yaml").write_text(
        "alert_channel: silent\nprocesses: []\nlog_files: []\n"
        "thresholds:\n  cpu_percent: 85\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys)
    assert code == 0
    lines = [line for line in (out + err).splitlines() if "monitor mode" in line]
    assert len(lines) == 1 and NOTHING_TO_RUN in lines[0]
    assert "protection" in out.lower()


def test_an_empty_monitor_config_in_the_package_folder_still_says_nothing_to_run(
        home, monkeypatch, capsys):
    """The package copy is deleted on the upgrade; its backup still counts."""
    cli.PACKAGE_CONFIG_FILE.write_text(
        "api_token: pkg-tok\nalert_channel: silent\nprocesses: []\nlog_files: []\n",
        encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert not cli.PACKAGE_CONFIG_FILE.exists()
    code, out, err = run(monkeypatch, capsys)
    assert code == 0 and NOTHING_TO_RUN in err


def test_add_server_says_it_was_removed(home, monkeypatch, capsys):
    code, out, err = run(monkeypatch, capsys, "--add-server", "--token", "t", "--name", "n")
    assert code == cli.EXIT_USAGE
    assert "removed in 2.17.0" in out + err


# ── migration on the first 2.17 run (D2a) ──

TELEGRAM_YAML = ("app_name: bot\ntoken: home-tok\ntelegram_bot_token: '123:abc'\n"
                 "telegram_chat_id: '42'\nemail: qa@example.invalid\nalert_channel: telegram\n")


def test_telegram_keys_leave_the_home_config_and_the_notice_shows_once(home, monkeypatch, capsys):
    config = home / ".stillrunning" / "stillrunning.yaml"
    config.parent.mkdir()
    config.write_text(TELEGRAM_YAML, encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    data = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    assert not {"telegram_bot_token", "telegram_chat_id", "email"} & set(data)
    assert data.get("alert_channel") != "telegram"
    assert "Telegram alerts were removed" in err and "@BotFather" in err
    canonical = home / ".stillrunning" / "config.json"
    assert json.loads(canonical.read_text(encoding="utf-8"))["token"] == "home-tok"
    code, out, err = run(monkeypatch, capsys, "status")
    assert "Telegram alerts were removed" not in err


def test_the_package_folder_config_is_deleted_after_its_token_is_safe(home, monkeypatch, capsys):
    package_config = cli.PACKAGE_CONFIG_FILE
    package_config.write_text("api_token: pkg-tok\ntelegram_bot_token: '1:x'\nprocesses: []\n",
                              encoding="utf-8")
    run(monkeypatch, capsys, "status")
    canonical = home / ".stillrunning" / "config.json"
    assert json.loads(canonical.read_text(encoding="utf-8"))["token"] == "pkg-tok"
    if POSIX:
        assert canonical.stat().st_mode & 0o777 == 0o600
    assert not package_config.exists()


def test_a_monitor_config_in_the_package_folder_still_says_monitor_mode_was_removed(
        home, monkeypatch, capsys):
    """The package copy is deleted on the upgrade, but its monitor settings
    (without secrets) are kept, so a service running `stillrunning` still fails."""
    cli.PACKAGE_CONFIG_FILE.write_text(
        "api_token: pkg-tok\ntelegram_bot_token: '1:x'\nanthropic_api_key: sk-x\n"
        "processes:\n  - name: bot\n    screen: bot\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys)
    assert code == 1 and "monitor mode was removed in 2.17.0" in err
    assert not cli.PACKAGE_CONFIG_FILE.exists()
    kept = (home / ".stillrunning" / "stillrunning.yaml").read_text(encoding="utf-8")
    assert "processes" in kept and "pkg-tok" not in kept and "1:x" not in kept and "sk-x" not in kept


def test_the_package_folder_config_is_backed_up_without_its_secrets_first(
        home, monkeypatch, capsys):
    """Before the delete: a 0600 copy in ~/.stillrunning/backup/ without the
    telegram_* keys, e-mail and api_token, and the notice says where it is."""
    cli.PACKAGE_CONFIG_FILE.write_text(
        "api_token: pkg-tok\ntelegram_bot_token: '1:x'\ntelegram_chat_id: '42'\n"
        "email: qa@example.invalid\napp_name: bot\nprocesses:\n  - name: bot\n    screen: bot\n",
        encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    assert not cli.PACKAGE_CONFIG_FILE.exists()
    backup = home / ".stillrunning" / "backup" / "stillrunning-2.16.yaml"
    assert backup.exists()
    if POSIX:
        assert backup.stat().st_mode & 0o777 == 0o600
    data = yaml.safe_load(backup.read_text(encoding="utf-8"))
    assert not {"telegram_bot_token", "telegram_chat_id", "email", "api_token"} & set(data)
    assert data["app_name"] == "bot" and data["processes"][0]["name"] == "bot"
    assert str(backup) in err


SECRET_NAME = re.compile(r"token|key|secret|password|api", re.I)


def _key_names(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _key_names(v)
    elif isinstance(value, list):
        for item in value:
            yield from _key_names(item)


def test_the_backup_holds_no_secret_of_any_kind(home, monkeypatch, capsys):
    """No key whose name has token, key, secret, password or api in it, at any
    depth. The notice names them (never their values) and says to rotate them."""
    cli.PACKAGE_CONFIG_FILE.write_text(
        "api_token: zzv-apitok\ntoken: zzv-tok\nanthropic_api_key: zzv-anth\n"
        "abuseipdb_api_key: zzv-abuse\nsmtp_password: zzv-pw\nclient_secret: zzv-sec\n"
        "telegram_bot_token: zzv-bot\ntelegram_chat_id: '42'\nemail: qa@example.invalid\n"
        "app_name: bot\nprocesses:\n  - name: bot\n    screen: bot\n    api_key: zzv-nested\n",
        encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    backup = home / ".stillrunning" / "backup" / "stillrunning-2.16.yaml"
    text = backup.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    leaked = [name for name in _key_names(data) if SECRET_NAME.search(name)]
    assert leaked == []
    assert "zzv-" not in text and "qa@example.invalid" not in text and "telegram" not in text
    assert data["app_name"] == "bot" and data["processes"][0]["name"] == "bot"
    for name in ("token", "anthropic_api_key", "abuseipdb_api_key", "smtp_password",
                 "client_secret", "api_key"):
        assert name in err
    assert "rotate these if you no longer use them" in err
    assert "zzv-" not in out + err and "qa@example.invalid" not in out + err
    # the monitor settings kept in the home config are filtered the same way
    kept = (home / ".stillrunning" / "stillrunning.yaml").read_text(encoding="utf-8")
    assert "zzv-" not in kept and "processes" in kept


def test_no_backup_means_no_delete(home, monkeypatch, capsys):
    """The backup folder cannot be made (a file is in its place): the package
    config stays, and the notice says so."""
    (home / ".stillrunning").mkdir()
    (home / ".stillrunning" / "backup").write_text("not a folder", encoding="utf-8")
    cli.PACKAGE_CONFIG_FILE.write_text("api_token: pkg-tok\ntelegram_bot_token: '1:x'\n",
                                       encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "status")
    assert cli.PACKAGE_CONFIG_FILE.exists()
    assert "could not" in err.lower() and str(cli.PACKAGE_CONFIG_FILE) in err
    assert f"Deleted {cli.PACKAGE_CONFIG_FILE}" not in err


def test_a_failed_delete_is_never_reported_as_done(home, monkeypatch, capsys):
    """Without root tricks: the package file cannot be removed. The notice
    must say the keys are still there, never that they were deleted."""
    package_config = cli.PACKAGE_CONFIG_FILE
    package_config.write_text("api_token: pkg-tok\ntelegram_bot_token: '1:x'\n", encoding="utf-8")
    real_remove = os.remove

    def refuse(path, *a, **k):
        if os.fspath(path) == str(package_config):
            raise PermissionError(13, "Permission denied")
        return real_remove(path, *a, **k)
    monkeypatch.setattr(os, "remove", refuse)
    code, out, err = run(monkeypatch, capsys, "status")
    assert package_config.exists()
    assert f"deleted from {package_config}" not in err
    assert "still" in err and str(package_config) in err and "@BotFather" in err


def test_the_monitor_message_does_not_say_nothing_changed(home, monkeypatch, capsys):
    """By the time it shows, the upgrade has already taken keys out."""
    (home / ".stillrunning").mkdir()
    (home / ".stillrunning" / "stillrunning.yaml").write_text(
        "telegram_bot_token: '1:x'\nprocesses:\n  - name: bot\n    screen: bot\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys)
    assert code == 1
    assert "nothing was changed" not in err
    assert "restore" in err


def test_a_missing_home_is_not_created_by_the_first_run(monkeypatch, capsys, tmp_path):
    """BUG-45 with automatic setup on: no HOME, no folder made, command runs."""
    missing = tmp_path / "no-such-home"
    monkeypatch.setenv("HOME", str(missing))
    monkeypatch.setenv("USERPROFILE", str(missing))
    monkeypatch.delenv("STILLRUNNING_NO_AUTO_SETUP", raising=False)
    monkeypatch.setenv("STILLRUNNING_NO_TELEMETRY", "1")
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    package_dir = tmp_path / "site-packages" / "stillrunning"
    package_dir.mkdir(parents=True)
    monkeypatch.setattr(cli, "PACKAGE_CONFIG_FILE", package_dir / "stillrunning.yaml")
    monkeypatch.chdir(tmp_path)
    code, out, err = run(monkeypatch, capsys, "status")
    assert not missing.exists()
    assert "Traceback" not in out + err


@pytest.mark.skipif(not POSIX, reason="a read-only folder cannot be made this way on Windows")
def test_a_package_config_that_cannot_be_deleted_is_reported(home, monkeypatch, capsys):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root deletes from a read-only folder")
    package_config = cli.PACKAGE_CONFIG_FILE
    package_config.write_text("api_token: pkg-tok\ntelegram_bot_token: '1:x'\n", encoding="utf-8")
    os.chmod(package_config.parent, 0o500)
    try:
        code, out, err = run(monkeypatch, capsys, "status")
    finally:
        os.chmod(package_config.parent, 0o700)
    canonical = home / ".stillrunning" / "config.json"
    assert json.loads(canonical.read_text(encoding="utf-8"))["token"] == "pkg-tok"
    assert str(package_config) in err and "could not" in err.lower()


def test_dot_env_files_are_never_touched(home, monkeypatch, capsys, tmp_path):
    env_files = [home / ".env", home / ".stillrunning" / ".env"]
    (home / ".stillrunning").mkdir()
    for path in env_files:
        path.write_text("TELEGRAM_BOT_TOKEN=1:x\nTELEGRAM_CHAT_ID=42\n", encoding="utf-8")
    before = [path.read_bytes() for path in env_files]
    (home / ".stillrunning" / "stillrunning.yaml").write_text(TELEGRAM_YAML, encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert [path.read_bytes() for path in env_files] == before


# ── `stillrunning cve` after the removal (the bot server's daily cron) ──

def test_cve_still_runs_after_the_removal(home, monkeypatch, capsys):
    project = home / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "cve", "--refresh", "--cwd", str(project))
    assert code in (0, 3, 10)                     # CLEAR, UNKNOWN (no network here), AFFECTED
    assert "Traceback" not in out + err
    code, out, err = run(monkeypatch, capsys, "cve", "--json", "--cwd", str(project))
    assert code == 0 and json.loads(out)["state"] in ("CLEAR", "UNKNOWN", "AFFECTED")
