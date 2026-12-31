"""BUG-119: a package config without a recognised secret was deleted without a
full copy, so a commented-out token, a list or plain text in it was gone, and
the notice did not say so. Now the whole file is saved first, always. The one
exception: a file that is byte for byte the example config stillrunning shipped
holds nothing of the user's.
BUG-120: the notice said a token "was not kept", though both copies hold it.
"""
import os
import stat
from pathlib import Path

import pytest

from stillrunning import autosetup
from test_bug91_cleanup_per_file import machine  # noqa: F401  (fixture)
from test_bug104_linked_package_config import refuse, saved
from test_bug104_nothing_else_changes import originals
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

HERE = Path(__file__).parent
SHIPPED = {"1.1.0": HERE / "fixtures" / "shipped_config_1.1.0.yaml",
           # 1.9.0 to 2.16.0. When this fails after an edit: add the new file's
           # hash to autosetup._SHIPPED_CONFIGS, and keep the old ones
           "1.9.0": HERE.parent / "stillrunning.yaml.example"}
NO_SECRET = {
    "comment": b"# api_token: zzq-old\napp_name: x\n",
    "list": b"- password: zzq-pw\n- 1\n",
    "text": b"zzq just words\n",
    "settings": b"app_name: x\r\nalert_channel: silent\r\n",
    "empty": b"",
}


def package(machine, data):  # noqa: F811
    path = machine("venv1")
    path.write_bytes(data)
    return path


# ── BUG-119 ──

@pytest.mark.parametrize("command", ["status", "setup"])
@pytest.mark.parametrize("name", NO_SECRET)
def test_the_whole_file_is_saved_before_it_goes(machine, monkeypatch, capsys, name, command):  # noqa: F811
    path = package(machine, NO_SECRET[name])
    code, out, err = run(monkeypatch, capsys, command)
    said = out + err
    assert code == 0 and not path.exists()
    [copy] = originals(machine)
    assert copy.read_bytes() == NO_SECRET[name]
    if os.name != "nt":
        assert stat.S_IMODE(copy.stat().st_mode) == 0o600
    assert saved(machine) == []             # nothing was taken out
    assert said.count(str(copy)) == 1 and "recognised no secret in it" in said and "yourself" in said
    assert "it kept secrets" not in said and "zzq" not in said
    code, out, err = run(monkeypatch, capsys, command)      # once
    assert str(copy) not in out + err and len(originals(machine)) == 1


def test_with_a_secret_the_notice_is_as_before(machine, monkeypatch, capsys):  # noqa: F811
    package(machine, b"email: qa@example.invalid\n")
    out = run(monkeypatch, capsys, "setup")[1]
    assert "it kept secrets in the package folder" in out and "recognised no secret" not in out
    assert len(originals(machine)) == len(saved(machine)) == 1


@pytest.mark.parametrize("name", NO_SECRET)
def test_not_saved_means_not_deleted(machine, monkeypatch, capsys, name):  # noqa: F811
    path = package(machine, NO_SECRET[name])
    repair = refuse(monkeypatch, "open", lambda p: "original-config-" in p)
    for _ in range(2):
        code, out, err = run(monkeypatch, capsys, "setup")
        assert code == 1 and "setup is not finished" in out and str(path) in out
        assert "so it was not deleted" in out and "protected Claude" not in out
        assert path.read_bytes() == NO_SECRET[name] and originals(machine) == []
    repair()
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and not path.exists() and originals(machine)[0].read_bytes() == NO_SECRET[name]


def test_a_file_that_cannot_be_deleted_leaves_no_copies(machine, monkeypatch, capsys):  # noqa: F811
    path = package(machine, NO_SECRET["comment"])
    refuse(monkeypatch, "remove", lambda p: p == str(path))
    for _ in range(2):
        out = run(monkeypatch, capsys, "setup")[1]
        assert "Could not delete" in out and path.exists() and originals(machine) == []


@pytest.mark.parametrize("done", [False, True])
def test_ctrl_c_around_the_delete_loses_nothing(machine, monkeypatch, capsys, done):  # noqa: F811
    path = package(machine, NO_SECRET["comment"])
    remove = os.remove

    def interrupted(target, *args, **kwargs):
        if os.fspath(target) != str(path):
            return remove(target, *args, **kwargs)
        if done:
            remove(target)
        raise KeyboardInterrupt
    with monkeypatch.context() as patch:
        patch.setattr(os, "remove", interrupted)
        try:
            run(patch, capsys, "status")
        except (KeyboardInterrupt, SystemExit):
            pass
    if done:
        assert originals(machine)[0].read_bytes() == NO_SECRET["comment"]
    else:
        assert path.read_bytes() == NO_SECRET["comment"] and originals(machine) == []


# ── the example config stillrunning shipped ──

def test_the_compared_files_have_their_exact_bytes():
    """Git on Windows turned them into CRLF, so the tests below compared a file
    stillrunning never shipped. .gitattributes keeps them as they are."""
    texts = [p for p in (HERE / "fixtures").rglob("*") if p.is_file() and p.suffix != ".gz"]
    texts += SHIPPED.values()
    changed = sorted({p.name for p in texts if b"\r" in p.read_bytes()})
    assert not changed, f"line ends changed by the checkout (see .gitattributes): {changed}"
    for version, path in SHIPPED.items():
        assert autosetup._is_shipped_config(path), f"{path.name} is not the {version} file"


@pytest.mark.parametrize("command", ["status", "setup"])
@pytest.mark.parametrize("version", SHIPPED)
def test_an_unchanged_shipped_config_goes_without_a_copy(machine, monkeypatch, capsys, version, command):  # noqa: F811
    path = package(machine, SHIPPED[version].read_bytes())
    code, out, err = run(monkeypatch, capsys, command)
    said = out + err
    assert code == 0 and not path.exists()
    assert f"Deleted {path}" in said and "unchanged example config" in said and "no copy was made" in said
    assert originals(machine) == saved(machine) == [] and not machine.backups.exists()
    assert not machine.home_yaml.exists()       # its example processes are nobody's settings
    # its bot token is a made-up one: no advice about it
    assert "BotFather" not in said and "rotate" not in said and "Telegram" not in said


@pytest.mark.parametrize("version", SHIPPED)
@pytest.mark.parametrize("change", ["one byte", "windows line ends", "one line more"])
def test_a_shipped_config_with_any_change_is_the_users(machine, monkeypatch, capsys, version, change):  # noqa: F811
    data = SHIPPED[version].read_bytes()
    data = {"one byte": data.replace(b"MyApp", b"MyApq", 1), "windows line ends": data.replace(b"\n", b"\r\n"),
            "one line more": data + b"# mine\n"}[change]
    path = package(machine, data)
    out = run(monkeypatch, capsys, "setup")[1]
    assert not path.exists() and originals(machine)[0].read_bytes() == data
    assert len(saved(machine)) == 1 and "no copy was made" not in out


def test_a_shipped_config_that_cannot_be_deleted_is_said(machine, monkeypatch, capsys):  # noqa: F811
    path = package(machine, SHIPPED["1.9.0"].read_bytes())
    refuse(monkeypatch, "remove", lambda p: p == str(path))
    code, out, err = run(monkeypatch, capsys, "setup")
    assert f"Could not delete {path}" in out and "no copy was made" not in out and path.exists()


def test_a_shipped_config_in_the_home_folder_stays_a_users_file(machine, monkeypatch, capsys):  # noqa: F811
    machine.home_yaml.parent.mkdir(mode=0o700, exist_ok=True)
    data = SHIPPED["1.9.0"].read_bytes()
    machine.home_yaml.write_bytes(data)
    run(monkeypatch, capsys, "setup")
    assert machine.home_yaml.exists() and originals(machine)[0].read_bytes() == data


# ── BUG-120 ──

@pytest.mark.parametrize("where", ["package", "home", "link"])
def test_a_second_token_was_not_moved(machine, monkeypatch, capsys, where):  # noqa: F811
    machine.home_yaml.parent.mkdir(mode=0o700, exist_ok=True)
    machine.canonical.write_text('{"token": "zzq-first"}', encoding="utf-8")
    path = machine.home_yaml if where == "home" else machine("venv1")
    real = path
    if where == "link":
        if os.name == "nt":
            pytest.skip("symlinks")
        real = machine.home / "sr-real.yaml"
        path.symlink_to(real)
    real.write_bytes(b"api_token: zzq-second\n")
    code, out, err = run(monkeypatch, capsys, "setup")
    assert f"the one in {path} was not moved there" in out and "not kept" not in out
    assert "zzq-" not in out + err
    for copies in (originals(machine), saved(machine)):
        assert b"zzq-second" in copies[0].read_bytes()
