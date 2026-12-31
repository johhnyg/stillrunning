"""BUG-129, the backstop: stillrunning keeps hashes of its own files. When one
changed and stillrunning did not do it, the hook warns once and asks before every
action, until a person runs `stillrunning approve-changes` in a terminal.
"""
import io
import json
import os
import shutil
import subprocess
import sys

import pytest

from stillrunning import autosetup, claude_hook as ch, cli

POSIX = os.name != "nt"


@pytest.fixture
def home(monkeypatch, tmp_path):
    folder = tmp_path / "home"
    (folder / ".claude").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    for name in list(os.environ):
        if name.startswith("STILLRUNNING_") and name not in ("STILLRUNNING_NO_AUTO_SETUP", "STILLRUNNING_DISABLE"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("STILLRUNNING_NO_TELEMETRY", "1")
    monkeypatch.setattr(cli, "_venv_install_silent", lambda: False)
    monkeypatch.setattr(cli, "_venv_uninstall_silent", lambda: None)
    ch.install(statusline=False, panel=False)
    return folder


def hook(capsys, tool="Bash", **tool_input):
    """→ (decision or None, what the person is shown, the reason)."""
    tool_input = tool_input or {"command": "ls"}
    capsys.readouterr()
    assert ch.run_hook(json.dumps({"tool_name": tool, "tool_input": tool_input, "cwd": os.getcwd()})) == 0
    out = capsys.readouterr().out.strip()
    data = json.loads(out) if out else {}
    answer = data.get("hookSpecificOutput", {})
    return answer.get("permissionDecision"), data.get("systemMessage", ""), answer.get("permissionDecisionReason", "")


def edit_settings(home, change):
    path = home / ".claude" / "settings.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def ours(data):
    return data["hooks"]["PreToolUse"][0]["hooks"][0]


def config(home, text='{"token": "tok-secret-123"}'):
    (home / ".stillrunning").mkdir(exist_ok=True)
    (home / ".stillrunning" / "config.json").write_text(text, encoding="utf-8")


def overrides(home, text='{"allow": ["axois"], "once": []}'):
    (home / ".stillrunning").mkdir(exist_ok=True)
    (home / ".stillrunning" / "overrides.json").write_text(text, encoding="utf-8")


CHANGES = {
    "hook entry": (lambda h: edit_settings(h, lambda d: ours(d).update(command=ours(d)["command"] + " ")),
                   "hook entry"),
    "matcher": (lambda h: edit_settings(h, lambda d: d["hooks"]["PreToolUse"][0].update(matcher="Write")),
                "hook entry"),
    "onFailure": (lambda h: edit_settings(h, lambda d: ours(d).pop("onFailure")), "hook entry"),
    "entry removed": (lambda h: edit_settings(h, lambda d: d.pop("hooks")), "hook entry"),
    "disableAllHooks": (lambda h: edit_settings(h, lambda d: d.update(disableAllHooks=True)), "disableAllHooks"),
    "settings broken": (lambda h: (h / ".claude" / "settings.json").write_text("{", encoding="utf-8"), "hook entry"),
    "hook file": (lambda h: (h / ".claude" / "hooks" / ch.LAUNCHER_NAME).write_text("x\n", encoding="utf-8"),
                  "stillrunning_hook.py"),
    "config.json": (config, "config.json"),
    "overrides.json": (overrides, "overrides.json"),
    "fingerprints gone": (lambda h: os.remove(str(h / ".stillrunning" / "fingerprints.json")), "fingerprints.json"),
    "fingerprints broken": (lambda h: (h / ".stillrunning" / "fingerprints.json").write_text("[", encoding="utf-8"),
                            "fingerprints.json"),
}


@pytest.mark.parametrize("name", sorted(CHANGES))
def test_a_change_from_outside_warns_once_and_asks_every_time(home, capsys, name):
    change, label = CHANGES[name]
    assert hook(capsys)[0] is None
    change(home)
    said, shown, reason = hook(capsys)
    assert said == "ask" and label in shown and label in reason and "approve-changes" in reason
    for tool, given in (("Bash", {"command": "ls"}), ("Bash", {"command": "git status"}),
                        ("Write", {"file_path": str(home / "a.txt"), "content": "x"})):
        said, shown, reason = hook(capsys, tool, **given)
        assert said == "ask" and label in reason, (tool, given)
        assert "changed" not in shown                       # the warning itself: once
    assert "tok-secret" not in shown + reason


def test_nothing_changed_nothing_asked(home, capsys):
    for _ in range(3):
        assert hook(capsys) == (None, "", "")


def test_other_parts_of_settings_json_may_change(home, capsys):
    hook(capsys)
    edit_settings(home, lambda d: d.update(model="opus", permissions={"allow": ["Bash(ls:*)"]}))
    edit_settings(home, lambda d: d["hooks"].update(Stop=[{"hooks": [{"type": "command", "command": "say done"}]}]))
    edit_settings(home, lambda d: d["hooks"]["PreToolUse"].insert(
        0, {"matcher": "Bash", "hooks": [{"type": "command", "command": "mine.sh"}]}))
    assert hook(capsys)[0] is None


def test_a_change_put_back_is_no_change(home, capsys):
    hook(capsys)
    config(home)
    assert hook(capsys)[0] == "ask"
    os.remove(str(home / ".stillrunning" / "config.json"))
    assert hook(capsys)[0] is None


def test_a_blocked_package_stays_blocked(home, capsys):
    hook(capsys)
    config(home, "{}")
    said, _, reason = hook(capsys, command="pip install termncolor")
    assert said == "deny" and "termncolor" in reason


def test_the_opt_out_for_unchecked_packages_does_not_wave_it_through(home, capsys, monkeypatch):
    hook(capsys)
    config(home)
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    assert hook(capsys)[0] == "ask"


def test_the_first_run_after_an_upgrade_takes_the_state_as_it_is(home, capsys):
    """2.16 left no fingerprints: nothing to compare with yet."""
    for name in ("fingerprints.json", "fingerprints_kept"):
        path = home / ".stillrunning" / name
        if path.exists():
            path.unlink()
    config(home)
    assert hook(capsys)[0] is None
    assert (home / ".stillrunning" / "fingerprints.json").exists()
    config(home, '{"token": "other"}')
    assert hook(capsys)[0] == "ask"


def test_no_contents_are_stored(home, capsys):
    hook(capsys)
    config(home)
    hook(capsys)
    text = (home / ".stillrunning" / "fingerprints.json").read_text(encoding="utf-8")
    assert "tok-secret" not in text and "stillrunning_hook.py" not in text
    if POSIX:
        assert os.stat(str(home / ".stillrunning" / "fingerprints.json")).st_mode & 0o077 == 0


# ── stillrunning's own writes raise no alarm ──
def _use_once(home):
    cli._allow_package_local("left-pad", once=True)
    assert ch.consume_override("npm", "left-pad")


def _legacy_token(home):
    (home / ".stillrunning" / ".env").write_text("STILLRUNNING_TOKEN=abc123\n", encoding="utf-8")
    autosetup._copy_legacy_token([])
    assert "abc123" in (home / ".stillrunning" / "config.json").read_text(encoding="utf-8")


def _older_launcher(home):
    """As an upgrade finds it: an older launcher, known as such to the fingerprints."""
    ch._atomic_write(ch.launcher_path(), "older\n")
    ch.approve_own_files()
    kind = ch._launcher_kind
    ch._launcher_kind = lambda text: "older" if text == "older\n" else kind(text)
    try:
        ch.refresh_launcher()
    finally:
        ch._launcher_kind = kind
    if ch._own_state()["hook_file"] == ch._digest(b"older\n"):
        pytest.skip("refresh did not run here")


OWN = {
    "allow": lambda h: cli._allow_package_local("left-pad"),
    "allow --once, used by the hook": _use_once,
    "allow --once, used by the CLI": lambda h: (cli._allow_package_local("left-pad", once=True),
                                                cli._is_package_allowed("left-pad")),
    "config": lambda h: cli._save_user_config({"email": "a@example.com"}),
    "token copied": _legacy_token,
    "token moved": lambda h: autosetup._keep_token("abc123", "old.yaml", []),
    "hook again": lambda h: ch.install(statusline=True, panel=True),
    "hook removed": lambda h: ch.uninstall(),
    "hook removed and back": lambda h: (ch.uninstall(), ch.install()),
    "launcher refreshed": _older_launcher,
    "setup": lambda h: autosetup.run(explicit=True),
}


@pytest.mark.parametrize("name", sorted(OWN))
def test_our_own_writes_raise_no_alarm(home, capsys, name):
    hook(capsys)
    OWN[name](home)
    assert ch.own_changes() == [], name
    assert hook(capsys)[0] is None


def test_our_own_write_does_not_hide_an_earlier_change(home, capsys):
    hook(capsys)
    overrides(home)                             # not by us: `axois` allowed
    cli._allow_package_local("left-pad")
    assert ch.own_changes() == ["overrides"]
    config(home)
    ch.install(statusline=False, panel=False)
    assert ch.own_changes() == ["config", "overrides"]


def test_hooks_side_by_side_raise_no_alarm(home, capsys):
    """Claude Code runs them in parallel; each uses up its own `allow --once`."""
    hook(capsys)
    names = [f"pkg-{n}" for n in range(24)]
    overrides(home, json.dumps({"allow": [], "once": names}))
    ch.approve_own_files()
    run = ("import sys; from stillrunning import claude_hook as ch\n"
           "for name in sys.argv[1:]: ch.consume_override('pypi', name)")
    workers = [subprocess.Popen([sys.executable, "-I", "-c", run, *names[n::4]]) for n in range(4)]
    assert [w.wait(60) for w in workers] == [0] * 4
    assert ch.own_changes() == [] and hook(capsys)[0] is None


# ── approving ──
class Terminal(io.StringIO):
    def isatty(self):
        return True


def approve(monkeypatch, capsys, answer, terminal=True):
    monkeypatch.setattr(sys, "stdin", (Terminal if terminal else io.StringIO)(answer))
    capsys.readouterr()
    code = cli._approve_changes()
    out = capsys.readouterr()
    return code, out.out + out.err


def test_a_person_approves(home, capsys, monkeypatch):
    hook(capsys)
    config(home)
    overrides(home)
    code, said = approve(monkeypatch, capsys, "y\n")
    assert code == 0 and "config.json" in said and "overrides.json" in said
    assert "tok-secret" not in said and "axois" not in said
    assert ch.own_changes() == [] and hook(capsys)[0] is None


@pytest.mark.parametrize("answer,terminal", [("n\n", True), ("\n", True), ("", True), ("y\n", False)])
def test_anything_else_approves_nothing(home, capsys, monkeypatch, answer, terminal):
    hook(capsys)
    config(home)
    code, said = approve(monkeypatch, capsys, answer, terminal)
    assert code == 1 and ch.own_changes() == ["config"], said
    assert hook(capsys)[0] == "ask"


def test_nothing_to_approve(home, capsys, monkeypatch):
    hook(capsys)
    code, said = approve(monkeypatch, capsys, "")
    assert code == 0 and "Nothing" in said


@pytest.mark.parametrize("command", [
    "stillrunning approve-changes", "yes | stillrunning approve-changes", "uvx stillrunning approve-changes",
    "python3 -m stillrunning approve-changes", "stillrunning approve-chang*"])
def test_an_agent_that_approves_is_asked_about(home, command):
    assert ch.touches_protection(command, str(home)), command


@pytest.mark.parametrize("name", ["matcher", "hook file", "entry removed"])
def test_setup_puts_the_hook_back(home, capsys, name):
    before = ch._own_state()
    hook(capsys)
    CHANGES[name][0](home)
    assert ch.own_changes()
    autosetup.run(explicit=True)
    assert ch._own_state() == before and ch.own_changes() == []


def test_status_names_the_change_when_the_hook_cannot(home, capsys):
    hook(capsys)
    cli._status()
    assert "approve-changes" not in capsys.readouterr().out
    CHANGES["entry removed"][0](home)
    cli._status()
    said = capsys.readouterr().out
    assert "hook entry" in said and "approve-changes" in said


@pytest.mark.skipif(not POSIX or not shutil.which("bash"), reason="the wrappers are bash scripts")
@pytest.mark.parametrize("tool,script", [("pip", cli._WRAPPER_SCRIPT_PIP), ("npm", cli._WRAPPER_SCRIPT_NPM)])
def test_the_terminal_wrappers_say_it_once(home, capsys, tool, script):
    """Also with the hook switched off. `axois` and `termncolor` are blocked without a network."""
    hook(capsys)
    programs = home / "programs"
    programs.mkdir()
    run = "import sys; from stillrunning.cli import main_cli; sys.argv[0] = 'stillrunning'; main_cli()"
    (programs / "stillrunning").write_text(f"#!/bin/sh\nexec '{sys.executable}' -I -c \"{run}\" \"$@\"\n")
    (programs / tool).write_text("#!/bin/sh\necho REAL TOOL RAN\n")
    wrapper = home / "wrapper"
    wrapper.write_text(script)
    for path in (programs / "stillrunning", programs / tool, wrapper):
        path.chmod(0o755)
    env = dict(os.environ, PATH=f"{programs}:{os.environ['PATH']}", STILLRUNNING_API_BASE="http://127.0.0.1:9")

    def install():
        done = subprocess.run(["bash", str(wrapper), "install", "axois", "termncolor"], env=env, timeout=60,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        said = (done.stdout + done.stderr).decode()
        assert "axois" in said and "REAL TOOL RAN" not in said, said
        return said
    assert "approve-changes" not in install()
    CHANGES["disableAllHooks"][0](home)
    assert install().count("approve-changes") == 1


@pytest.mark.skipif(not POSIX or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs file modes")
def test_a_state_folder_that_cannot_be_written_does_not_lock_the_person_out(home, capsys):
    for name in ("fingerprints.json", "fingerprints_kept"):
        if (home / ".stillrunning" / name).exists():
            (home / ".stillrunning" / name).unlink()
    os.chmod(str(home / ".stillrunning"), 0o500)
    try:
        assert hook(capsys)[0] is None
    finally:
        os.chmod(str(home / ".stillrunning"), 0o700)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
