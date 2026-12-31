"""BUG-106: the clean-up of the home config and of a plain package config lost
every value it took out except the stillrunning token: 2.16 upgraders lost their
Telegram token and e-mail address. Now both do what the clean-up of a linked
config does (BUG-104): the values and the whole file are saved first (0600), the
notice says where, and the home config keeps its comments, mode and owner.
"""
import json
import os
import stat

import pytest
import yaml

from test_bug91_cleanup_per_file import machine  # noqa: F401  (fixture)
from test_bug104_linked_package_config import KEPT, REAL, TAKEN, load, refuse, saved
from test_bug104_nothing_else_changes import COMMENTED, originals
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="symlinks and POSIX modes")


def place(machine, where, data, mode=0o644):  # noqa: F811
    """The config with `data` (bytes) at one of the places. → (the file, the path stillrunning knows)."""
    path = machine("venv1") if where == "package" else machine.home_yaml
    machine.home_yaml.parent.mkdir(mode=0o700, exist_ok=True)
    real = path
    if where == "home link":
        real = machine.home / "dotfiles" / "sr.yaml"
        real.parent.mkdir()
        path.symlink_to(real)
    real.write_bytes(data)
    real.chmod(mode)
    return real, path


HOME = ["home", "home link"]
ALL = HOME + ["package"]


# ── nothing is lost, and the notice says where it is ──

@pytest.mark.parametrize("command", ["status", "setup"])
@pytest.mark.parametrize("where", ALL)
def test_every_removed_value_is_saved(machine, monkeypatch, capsys, where, command):  # noqa: F811
    before = yaml.safe_dump(REAL).encode()
    real, path = place(machine, where, before)
    code, out, err = run(monkeypatch, capsys, command)
    said = out + err
    assert code == 0 and "zzq-" not in said
    [store], [copy] = saved(machine), originals(machine)
    assert load(store) == TAKEN and copy.read_bytes() == before
    assert {stat.S_IMODE(p.stat().st_mode) for p in (store, copy)} == {0o600}
    assert said.count(str(store)) == said.count(str(copy)) == 1 and "saved earlier" not in said
    # the advice of before is still there
    assert "rotate these" in said and "api_token (moved to ~/.stillrunning/config.json)" in said
    assert json.loads(machine.canonical.read_text(encoding="utf-8"))["token"] == "zzq-apitok"
    if where == "package":
        assert not path.exists()
    else:
        assert load(real) == KEPT and path.is_symlink() == (where == "home link")
    code, out, err = run(monkeypatch, capsys, command)      # once
    assert code == 0 and str(store) not in out + err
    assert len(saved(machine)) == len(originals(machine)) == 1


@pytest.mark.parametrize("where", HOME)
@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644])
def test_the_home_config_changes_only_where_it_must(machine, monkeypatch, capsys, where, mode):  # noqa: F811
    real, path = place(machine, where, COMMENTED, mode)
    code, out, err = run(monkeypatch, capsys, "status")
    assert real.read_bytes() == b"".join(line for line in COMMENTED.splitlines(True)
                                         if not line.startswith(b"telegram_bot_token"))
    assert stat.S_IMODE(real.stat().st_mode) == mode
    assert "check its comments" in out + err and "zzq-" not in out + err


def test_a_package_config_keeps_its_comments_in_the_copy(machine, monkeypatch, capsys):  # noqa: F811
    real, path = place(machine, "package", COMMENTED)
    run(monkeypatch, capsys, "status")
    assert not path.exists() and originals(machine)[0].read_bytes() == COMMENTED


def test_a_package_link_to_the_home_config(machine, monkeypatch, capsys):  # noqa: F811
    """QA P4: the home clean-up runs first and saved only the token."""
    real, path = place(machine, "home", yaml.safe_dump(REAL).encode())
    link = machine("venv1")
    link.symlink_to(real)
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and not os.path.lexists(str(link)) and load(real) == KEPT
    [store], [copy] = saved(machine), originals(machine)
    assert load(store) == TAKEN
    assert out.count(str(store)) == out.count(str(copy)) == 1 and "saved earlier" not in out


@pytest.mark.parametrize("where", ALL)
def test_without_secrets_nothing_is_saved(machine, monkeypatch, capsys, where):  # noqa: F811
    real, path = place(machine, where, b"# note\napp_name: x\n")
    run(monkeypatch, capsys, "status")
    assert saved(machine) == []
    if where != "package":      # that one goes, so it is saved whole (BUG-119)
        assert originals(machine) == [] and real.read_bytes() == b"# note\napp_name: x\n"


# ── a failure takes nothing out, and no copies pile up ──

def fails_then_finishes(machine, where, real, path, repair, monkeypatch, capsys):  # noqa: F811
    before = real.read_bytes()
    for _ in range(2):
        code, out, err = run(monkeypatch, capsys, "setup")
        assert code == 1 and "setup is not finished" in out and str(path) in out
        assert "zzq-" not in out + err and "were deleted from" not in out
        assert real.read_bytes() == before
        assert saved(machine) == originals(machine) == []
        if real.parent != machine.home_yaml.parent:
            assert [p.name for p in real.parent.iterdir()] == [real.name]
    repair()
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0 and load(saved(machine)[0]) == TAKEN
    assert originals(machine)[0].read_bytes() == before
    assert not path.exists() if where == "package" else load(real) == KEPT


@pytest.mark.parametrize("name", ["original-config-", "removed-secrets-"])
@pytest.mark.parametrize("where", ALL)
def test_nothing_goes_when_a_copy_cannot_be_saved(machine, monkeypatch, capsys, where, name):  # noqa: F811
    real, path = place(machine, where, yaml.safe_dump(REAL).encode())
    repair = refuse(monkeypatch, "open", lambda p: name in p)
    fails_then_finishes(machine, where, real, path, repair, monkeypatch, capsys)


def test_a_copy_that_cannot_be_saved_is_no_reason_to_delete_the_file(machine, monkeypatch, capsys):  # noqa: F811
    place(machine, "package", yaml.safe_dump(REAL).encode())
    refuse(monkeypatch, "open", lambda p: "removed-secrets-" in p)
    code, out, err = run(monkeypatch, capsys, "setup")
    assert "so it was not deleted" in out and "delete it yourself" not in out


@pytest.mark.parametrize("where, call", [("home", "replace"), ("home link", "replace"), ("package", "remove")])
def test_a_file_that_cannot_be_changed(machine, monkeypatch, capsys, where, call):  # noqa: F811
    real, path = place(machine, where, yaml.safe_dump(REAL).encode())
    repair = refuse(monkeypatch, call, lambda p: p == str(real))
    fails_then_finishes(machine, where, real, path, repair, monkeypatch, capsys)


@pytest.mark.parametrize("where", HOME)
@pytest.mark.parametrize("call", ["chown", "chmod"])
def test_an_owner_or_mode_that_cannot_be_kept(machine, monkeypatch, capsys, where, call):  # noqa: F811
    real, path = place(machine, where, yaml.safe_dump(REAL).encode())
    repair = refuse(monkeypatch, call, lambda p: os.path.basename(p).startswith(real.name + "."))
    fails_then_finishes(machine, where, real, path, repair, monkeypatch, capsys)


@pytest.mark.parametrize("where", HOME)
def test_a_read_only_home_config_is_left_alone(machine, monkeypatch, capsys, where):  # noqa: F811
    real, path = place(machine, where, yaml.safe_dump(REAL).encode(), 0o444)
    assert "read-only" in run(monkeypatch, capsys, "status")[2]
    fails_then_finishes(machine, where, real, path, lambda: real.chmod(0o644), monkeypatch, capsys)


@pytest.mark.parametrize("where", ALL)
@pytest.mark.parametrize("done", [False, True])
def test_ctrl_c_around_the_last_step_loses_nothing(machine, monkeypatch, capsys, where, done):  # noqa: F811
    real, path = place(machine, where, yaml.safe_dump(REAL).encode())
    before, name = real.read_bytes(), "remove" if where == "package" else "replace"
    call = getattr(os, name)

    def interrupted(*args):
        if os.fspath(args[-1]) != str(real):
            return call(*args)
        if done:
            call(*args)
        raise KeyboardInterrupt
    with monkeypatch.context() as patch:
        patch.setattr(os, name, interrupted)
        try:
            run(patch, capsys, "status")
        except (KeyboardInterrupt, SystemExit):
            pass
    if done:
        assert load(saved(machine)[0]) == TAKEN and originals(machine)[0].read_bytes() == before
        assert not path.exists() if where == "package" else load(real) == KEPT
    else:
        assert real.read_bytes() == before and saved(machine) == originals(machine) == []


@pytest.mark.parametrize("where", HOME)
def test_a_token_that_cannot_move_stays_and_the_rest_is_saved(machine, monkeypatch, capsys, where):  # noqa: F811
    text = b"# top\napi_token: zzq-apitok  # mine\nemail: qa@example.invalid\n# end\n"
    real, path = place(machine, where, text)
    machine.canonical.write_text("not json", encoding="utf-8")
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 1 and "it stays in" in out and "zzq-" not in out + err
    assert real.read_bytes() == b"# top\napi_token: zzq-apitok  # mine\n# end\n"
    assert load(saved(machine)[0]) == {"email": "qa@example.invalid"}
    run(monkeypatch, capsys, "setup")
    assert len(saved(machine)) == 1
