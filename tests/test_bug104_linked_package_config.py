"""BUG-104 (security): the package folder's stillrunning.yaml is a link.

The upgrade deleted only the link, said the secrets were deleted and exited 0;
the real file kept them. Now the real file is cleaned first and the link goes
after that. It is the user's own file, so every value taken out of it is saved
first, in ~/.stillrunning/removed-secrets-<date>.yaml (0600), and the notice
says which keys, from which file, and where they are.
"""
import json
import os
import re
import stat

import pytest
import yaml

from stillrunning import autosetup
from test_bug91_cleanup_per_file import machine  # noqa: F401  (fixture)
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="symlinks and POSIX modes")

URL = "https://hooks.example.invalid/x?token=zzq-url"
REAL = {"api_token": "zzq-apitok", "telegram_bot_token": "123456:zzq-bot", "telegram_chat_id": "42",
        "anthropic_api_key": "zzq-anth", "email": "qa@example.invalid", "alert_channel": "telegram",
        "db": {"password": "zzq-pw", "host": "localhost"}, "hooks": ["plain", URL], "app_name": "mine",
        "only": {"secret": ["zzq-a", {"b": "zzq-b"}]}}
TAKEN = {"api_token": "zzq-apitok", "telegram_bot_token": "123456:zzq-bot", "telegram_chat_id": "42",
         "anthropic_api_key": "zzq-anth", "email": "qa@example.invalid", "alert_channel": "telegram",
         "db.password": "zzq-pw", "hooks[1]": URL, "only.secret": ["zzq-a", {"b": "zzq-b"}]}
KEPT = {"db": {"host": "localhost"}, "hooks": ["plain"], "app_name": "mine"}


@pytest.fixture
def linked(machine):  # noqa: F811
    """→ (the user's real file, the link in the package folder)."""
    link = machine("venv1")
    real = machine.home / "dotfiles" / "sr.yaml"
    real.parent.mkdir()
    real.write_text(yaml.safe_dump(REAL), encoding="utf-8")
    real.chmod(0o644)
    link.symlink_to(real)
    return real, link


def saved(machine):  # noqa: F811
    return sorted((machine.home / ".stillrunning").glob("removed-secrets-*"))


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def refuse(monkeypatch, name, wrong):
    """os.<name> fails for the paths `wrong` picks. → call it to repair."""
    real, broken = getattr(os, name), [True]

    def failing(*args, **kwargs):
        if broken and any(wrong(os.fspath(a)) for a in args if isinstance(a, (str, os.PathLike))):
            raise PermissionError(13, "Permission denied")
        return real(*args, **kwargs)
    monkeypatch.setattr(os, name, failing)
    return broken.clear


@pytest.mark.parametrize("command", ["status", "setup"])
def test_the_real_file_is_cleaned_and_the_link_goes(machine, linked, monkeypatch, capsys, command):  # noqa: F811
    real, link = linked
    code, out, err = run(monkeypatch, capsys, command)
    said = out + err
    assert code == 0
    assert not os.path.lexists(str(link))
    assert load(real) == KEPT
    assert json.loads(machine.canonical.read_text(encoding="utf-8"))["token"] == "zzq-apitok"
    assert "zzq-" not in "".join(p.read_text(encoding="utf-8") for p in machine.backups.iterdir())
    # every value is kept, readable only by the user
    [store] = saved(machine)
    assert load(store) == TAKEN
    assert stat.S_IMODE(store.stat().st_mode) == 0o600
    assert re.fullmatch(r"removed-secrets-\d{4}-\d\d-\d\d\.yaml", store.name)
    # and the notice says what, from where and where to; never a value
    assert str(real) in said and str(store) in said
    for key in TAKEN:
        assert key in said, key
    assert "history" in said and "zzq-" not in said
    code, out, err = run(monkeypatch, capsys, command)      # once
    assert code == 0 and str(real) not in out + err and len(saved(machine)) == 1


def test_a_saved_file_is_never_overwritten(machine, linked, monkeypatch, capsys):  # noqa: F811
    real, link = linked
    run(monkeypatch, capsys, "status")
    [first] = saved(machine)
    first.write_text("mine: now\n", encoding="utf-8")
    second = machine("venv2")
    real.write_text("anthropic_api_key: zzq-second\n", encoding="utf-8")
    second.symlink_to(real)
    run(monkeypatch, capsys, "status")
    assert not os.path.lexists(str(second))
    assert first.read_text(encoding="utf-8") == "mine: now\n"
    [other] = [p for p in saved(machine) if p != first]
    assert load(other) == {"anthropic_api_key": "zzq-second"}


def test_a_link_waiting_under_the_name_is_not_written_through(machine, linked, monkeypatch, capsys):  # noqa: F811
    folder = machine.home / ".stillrunning"
    folder.mkdir(exist_ok=True)
    name = autosetup.time.strftime("removed-secrets-%Y-%m-%d.yaml")
    (folder / name).symlink_to(machine.home / "elsewhere")
    run(monkeypatch, capsys, "status")
    assert not (machine.home / "elsewhere").exists()
    assert [load(p) for p in saved(machine) if not p.is_symlink()] == [TAKEN]


def _not_finished(machine, linked, monkeypatch, capsys):  # noqa: F811
    real, link = linked
    before = real.read_bytes()
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 1
    assert "setup is not finished" in out and "stillrunning: protected" not in out
    assert str(real) in out and str(link) in out
    assert "were deleted from" not in out + err and "zzq-" not in out + err
    # deleting the link would leave the secrets where they are, unnamed
    assert "or delete the file)" not in out and "not only the link" in out
    assert link.is_symlink() and real.read_bytes() == before
    code, out, err = run(monkeypatch, capsys, "status")
    assert str(link) in out and str(real) in out
    assert link.is_symlink()


def _finishes(machine, linked, monkeypatch, capsys):  # noqa: F811
    real, link = linked
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and not os.path.lexists(str(link))
    assert load(real) == KEPT
    assert [load(p) for p in saved(machine)] == [TAKEN]


def test_a_real_file_that_cannot_be_cleaned_keeps_its_link(machine, linked, monkeypatch, capsys):  # noqa: F811
    real, link = linked
    repair = refuse(monkeypatch, "replace", lambda path: path == str(real))
    _not_finished(machine, linked, monkeypatch, capsys)
    assert saved(machine) == []         # the values are still in the real file: no second copy piles up
    assert [p.name for p in real.parent.iterdir()] == [real.name]
    repair()
    _finishes(machine, linked, monkeypatch, capsys)


def test_nothing_is_cleaned_when_the_values_cannot_be_saved(machine, linked, monkeypatch, capsys):  # noqa: F811
    repair = refuse(monkeypatch, "open", lambda path: "removed-secrets-" in path)
    _not_finished(machine, linked, monkeypatch, capsys)
    repair()
    _finishes(machine, linked, monkeypatch, capsys)


def test_a_broken_real_file_keeps_its_link(machine, linked, monkeypatch, capsys):  # noqa: F811
    linked[0].write_text("api_token: zzq-x\n  telegram_bot_token: [zzq-y\n", encoding="utf-8")
    _not_finished(machine, linked, monkeypatch, capsys)


def test_a_link_that_cannot_be_deleted_is_said_honestly(machine, linked, monkeypatch, capsys):  # noqa: F811
    """The real file is clean by then: the message does not claim otherwise."""
    real, link = linked
    refuse(monkeypatch, "remove", lambda path: path == str(link))
    code, out, err = run(monkeypatch, capsys, "setup")
    assert load(real) == KEPT and [load(p) for p in saved(machine)] == [TAKEN]
    assert "Could not delete" in out and str(link) in out and str(saved(machine)[0]) in out
    assert "may hold secrets" not in out
    run(monkeypatch, capsys, "setup")
    assert len(saved(machine)) == 1


def test_a_real_file_without_secrets_is_not_touched(machine, linked, monkeypatch, capsys):  # noqa: F811
    real, link = linked
    real.write_text("# my comment\napp_name: mine\n", encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert not os.path.lexists(str(link)) and saved(machine) == []
    assert real.read_text(encoding="utf-8") == "# my comment\napp_name: mine\n"
    assert stat.S_IMODE(real.stat().st_mode) == 0o644


def test_two_virtualenvs_linking_to_one_file(machine, linked, monkeypatch, capsys):  # noqa: F811
    real, link = linked
    run(monkeypatch, capsys, "status")
    second = machine("venv2")
    second.symlink_to(real)
    code, out, err = run(monkeypatch, capsys, "status")
    assert not os.path.lexists(str(second)) and load(real) == KEPT and len(saved(machine)) == 1


def test_a_plain_package_config_goes_as_before(machine, monkeypatch, capsys):  # noqa: F811
    path = machine("venv1", yaml.safe_dump(REAL))
    code, out, err = run(monkeypatch, capsys, "status")
    # BUG-106: its values are saved too now
    assert not path.exists() and len(saved(machine)) == 1 and len(list(machine.backups.iterdir())) == 1


def test_two_removed_values_never_share_a_name(machine, linked, monkeypatch, capsys):  # noqa: F811
    linked[0].write_text("db.password: zzq-1\ndb: {password: zzq-2, host: h}\n", encoding="utf-8")
    run(monkeypatch, capsys, "status")
    assert sorted(load(saved(machine)[0]).values()) == ["zzq-1", "zzq-2"]
