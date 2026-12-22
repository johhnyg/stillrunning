"""BUG-91 (security): the clean-up of 2.16's config files is per file, not once
per home folder.

2.17.0 took the secrets out of an old stillrunning.yaml once, then marked the
whole home folder as done, even when a step had failed. A second virtualenv, a
repaired failure or a downgrade and second upgrade kept its bot token, API token
and Anthropic key; `status` said "run stillrunning setup", and setup answered
"protected", exit 0, and moved nothing.

Now the files decide: what still holds a secret is cleaned on every run and by
`setup`; what cannot be cleaned is said (once, then in status, --doctor and
setup), and setup neither says "protected" nor exits 0 while a secret remains.
"""
import json
import os

import pytest
import yaml

from stillrunning import autosetup, cli
from test_auto_setup import _claude_here, _marker, _our_hooks
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

OLD = ("api_token: zzq-apitok\ntelegram_bot_token: '123456:zzq-bot'\ntelegram_chat_id: '42'\n"
       "anthropic_api_key: zzq-anth\nemail: qa@example.invalid\napp_name: %s\nprocesses: []\n")
BROKEN = "api_token: zzq-apitok\n  telegram_bot_token: [zzq-bot\n"


@pytest.fixture
def machine(home, monkeypatch):
    """Claude Code is here; package(name) switches to that virtualenv's package folder."""
    _claude_here(home)

    def package(name, text=None):
        folder = home.parent / name / "stillrunning"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "stillrunning.yaml"
        monkeypatch.setattr(cli, "PACKAGE_CONFIG_FILE", path)
        if text is not None:
            path.write_text(text, encoding="utf-8")
        return path
    package.home = home
    package.home_yaml = home / ".stillrunning" / "stillrunning.yaml"
    package.canonical = home / ".stillrunning" / "config.json"
    package.backups = home / ".stillrunning" / "backup"
    return package


def _token(machine):
    return json.loads(machine.canonical.read_text(encoding="utf-8")).get("token")


# ── no failure needed: the second virtualenv ──

@pytest.mark.parametrize("command", ["status", "setup"])
def test_a_second_virtualenv_is_cleaned_too(machine, monkeypatch, capsys, command):
    first = machine("venv1", OLD % "one")
    run(monkeypatch, capsys, "status")
    assert not first.exists()
    second = machine("venv2", (OLD % "two").replace("zzq-anth", "zzq-anth2"))
    code, out, err = run(monkeypatch, capsys, command)
    assert code == 0 and not second.exists()
    assert str(second) in out + err and "@BotFather" in out + err       # its own notice
    assert "zzq-" not in out + err
    # neither backup overwrote the other, and neither holds a secret
    kept = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(machine.backups.iterdir())]
    assert sorted(k["app_name"] for k in kept) == ["one", "two"]
    assert "zzq-" not in "".join(p.read_text(encoding="utf-8") for p in machine.backups.iterdir())


def test_a_monitor_config_in_the_second_backup_is_still_found(machine, monkeypatch, capsys):
    machine("venv1", OLD % "one")
    run(monkeypatch, capsys, "status")
    machine.home_yaml.unlink(missing_ok=True)
    machine("venv2", OLD.replace("processes: []", "processes: [{name: bot}]") % "two")
    machine.home_yaml.write_text("alert_channel: silent\n", encoding="utf-8")   # keeps no copy there
    run(monkeypatch, capsys, "status")
    code, out, err = run(monkeypatch, capsys)
    assert code == 1 and "monitor mode was removed in 2.17.0" in err
    assert "stillrunning-2.16-2.yaml" in err


def test_a_downgrade_and_second_upgrade_is_cleaned_again(machine, monkeypatch, capsys):
    path = machine("venv1", OLD % "one")
    run(monkeypatch, capsys, "status")
    path.write_text(OLD % "one", encoding="utf-8")                  # 2.16 wrote it again
    machine.home_yaml.write_text("anthropic_api_key: zzq-new\nkeep: me\n", encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert not path.exists()
    assert yaml.safe_load(machine.home_yaml.read_text(encoding="utf-8")) == {"keep": "me"}
    assert len(list(machine.backups.iterdir())) == 1                # the same content: one backup


# ── a first clean-up that failed ──

def _broken_yaml(machine):
    path = machine("venv1", BROKEN)
    return path, lambda: path.write_text(OLD % "one", encoding="utf-8")


def _read_only_folder(machine):
    path = machine("venv1", OLD % "one")
    os.chmod(path.parent, 0o500)
    try:                    # root may write there anyway (not in a container without that right)
        (path.parent / "probe").write_text("x")
    except OSError:
        pass
    else:
        (path.parent / "probe").unlink()
        os.chmod(path.parent, 0o700)
        pytest.skip("this user can write to a read-only folder")
    return path, lambda: os.chmod(path.parent, 0o700)


def _undeletable(machine, monkeypatch):
    path = machine("venv1", OLD % "one")
    real, broken = os.remove, [True]

    def refuse(target, *a, **k):
        if broken and os.fspath(target) == str(path):
            raise PermissionError(13, "Permission denied")
        return real(target, *a, **k)
    monkeypatch.setattr(os, "remove", refuse)
    return path, broken.clear


def _broken_config_json(machine):
    path = machine("venv1", OLD % "one")
    machine.canonical.parent.mkdir(exist_ok=True)
    machine.canonical.write_text("{not json", encoding="utf-8")
    return path, machine.canonical.unlink


def _blocked_backup(machine):
    path = machine("venv1", OLD % "one")
    machine.backups.parent.mkdir(exist_ok=True)
    machine.backups.write_text("not a folder", encoding="utf-8")
    return path, machine.backups.unlink


CAUSES = ["broken_yaml", "read_only_folder", "undeletable", "broken_config_json", "blocked_backup"]


@pytest.fixture(params=CAUSES)
def failing(request, machine, monkeypatch):
    make = globals()["_" + request.param]
    path, fix = make(machine, monkeypatch) if request.param == "undeletable" else make(machine)
    done = []

    def once():
        if not done:
            done.append(True)
            fix()
    yield machine, path, once
    if path.parent.exists():
        os.chmod(path.parent, 0o700)


@pytest.mark.parametrize("command", ["status", "setup"])
def test_once_the_cause_is_fixed_the_next_run_cleans_it(failing, monkeypatch, capsys, command):
    machine, path, fix = failing
    code, out, err = run(monkeypatch, capsys, "status")
    assert path.exists() and "could not" in err.lower() and str(path) in err
    fix()
    code, out, err = run(monkeypatch, capsys, command)
    assert code == 0, out + err
    assert not path.exists()
    assert _token(machine) == "zzq-apitok"
    assert "zzq-" not in out + err


def test_setup_never_says_protected_while_a_secret_remains(failing, monkeypatch, capsys):
    machine, path, fix = failing
    for _ in range(2):                                  # the first time and every time after
        code, out, err = run(monkeypatch, capsys, "setup")
        text = out + err
        assert path.exists()
        assert code == 1, text
        assert "stillrunning: protected" not in text
        assert "not finished" in text and str(path) in text and "stillrunning setup" in text
        assert "zzq-" not in text
    assert _our_hooks(machine.home) == 1                # what could be done was done
    fix()
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and "stillrunning: protected" in out and "not finished" not in out + err


def test_a_failure_is_said_in_full_once_and_then_by_status_and_doctor(failing, monkeypatch, capsys):
    machine, path, fix = failing
    code, out, err = run(monkeypatch, capsys, "status")
    assert "could not" in err.lower()
    for command in ("status", "--doctor"):
        code, out, err = run(monkeypatch, capsys, command)
        # no notice on every command (a broken config.json has a warning of its own)
        assert [line for line in err.splitlines() if "config.json unreadable" not in line] == [], err
        assert str(path) in out and "stillrunning setup" in out


def test_a_failing_clean_up_does_not_undo_what_the_user_removed(failing, monkeypatch, capsys):
    machine, path, fix = failing
    run(monkeypatch, capsys, "status")
    run(monkeypatch, capsys, "uninstall")
    for _ in range(2):
        run(monkeypatch, capsys, "status")
    assert _our_hooks(machine.home) == 0
    assert "claude_hook" in json.loads(_marker(machine.home).read_text())["removed"]


# ── the home folder's own file ──

def test_a_token_that_cannot_move_stays_and_is_named(machine, monkeypatch, capsys):
    machine("venv1")
    machine.canonical.parent.mkdir()
    machine.canonical.write_text("{not json", encoding="utf-8")
    machine.home_yaml.write_text("api_token: zzq-apitok\nanthropic_api_key: zzq-anth\nkeep: me\n",
                                 encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "setup")
    assert yaml.safe_load(machine.home_yaml.read_text(encoding="utf-8")) == {
        "api_token": "zzq-apitok", "keep": "me"}
    assert code == 1 and "stillrunning: protected" not in out and str(machine.home_yaml) in out
    code, out, err = run(monkeypatch, capsys, "status")
    assert str(machine.home_yaml) in out and "stillrunning setup" in out
    machine.canonical.unlink()
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and _token(machine) == "zzq-apitok"
    assert yaml.safe_load(machine.home_yaml.read_text(encoding="utf-8")) == {"keep": "me"}


def test_a_clean_home_config_is_not_touched_or_mentioned(machine, monkeypatch, capsys):
    machine("venv1")
    machine.home_yaml.parent.mkdir()
    machine.home_yaml.write_text("# my comment\nalert_channel: silent\nprocesses: []\n", encoding="utf-8")
    before = machine.home_yaml.read_bytes(), machine.home_yaml.stat().st_mtime_ns
    for command in ("status", "setup", "status"):
        code, out, err = run(monkeypatch, capsys, command)
        assert code == 0 and "stillrunning.yaml" not in out + err
    assert (machine.home_yaml.read_bytes(), machine.home_yaml.stat().st_mtime_ns) == before


def test_no_auto_setup_still_changes_nothing(machine, monkeypatch, capsys):
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    path = machine("venv1", OLD % "one")
    machine.home_yaml.parent.mkdir()
    machine.home_yaml.write_text(OLD % "home", encoding="utf-8")
    before = path.read_bytes(), machine.home_yaml.read_bytes()
    code, out, err = run(monkeypatch, capsys, "status")
    assert (path.read_bytes(), machine.home_yaml.read_bytes()) == before
    assert str(path) in out and str(machine.home_yaml) in out
    assert not machine.canonical.exists()


def test_the_hook_never_opens_the_old_config(machine, monkeypatch, capsys):
    """The clean-up check belongs to the commands, not to every tool call."""
    path = machine("venv1", OLD % "one")
    run(monkeypatch, capsys, "hook", "--help")
    assert path.exists() and not autosetup.wanted(["hook"])
