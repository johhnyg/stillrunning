"""BUG-45: four modules created ~/.stillrunning when imported (guard, hook,
intercept, docker_agent), so with HOME missing or read-only every command,
`import stillrunning` included, crashed with FileNotFoundError / PermissionError.
Importing now never touches the disk; the folder is created only when something
writes there, and if it cannot be, one line says why and the command carries on.

The Claude Code hook must stay fail-closed with a broken HOME: a known-bad
package is still denied and an unchecked one is asked about, never allowed,
both through the registered launcher and through `python -m`.
"""
import json
import os
import subprocess
import sys

import pytest

from test_bug2_missing_hook import _install_from_copy

POSIX = os.name != "nt"
UNREACHABLE_API = "http://127.0.0.1:9"      # nothing listens: every lookup fails, offline


def _env(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith("STILLRUNNING")}
    env.update(HOME=str(home), USERPROFILE=str(home), STILLRUNNING_API_BASE=UNREACHABLE_API,
               STILLRUNNING_NO_TELEMETRY="1")
    return env


def _read_only(folder):
    """Make `folder` read-only; skip when this process can write there anyway (root
    with CAP_DAC_OVERRIDE, Windows)."""
    if not POSIX:
        pytest.skip("read-only folders are a POSIX test")
    os.chmod(folder, 0o555)
    probe = os.path.join(str(folder), "probe")
    try:
        os.mkdir(probe)
    except PermissionError:
        return
    os.rmdir(probe)
    os.chmod(folder, 0o755)
    pytest.skip("this process can write into a read-only folder")


@pytest.fixture(params=["missing", "read-only"])
def broken_home(request, tmp_path):
    if request.param == "missing":
        yield tmp_path / "no-such-home"
        return
    home = tmp_path / "ro-home"
    home.mkdir()
    _read_only(home)
    yield home
    os.chmod(home, 0o755)


def _run(args, home, stdin=None):
    return subprocess.run([sys.executable] + args, input=stdin, capture_output=True, text=True,
                          encoding="utf-8", env=_env(home), cwd=str(home.parent), timeout=120)


def _event(command):
    return json.dumps({"session_id": "t", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                       "tool_input": {"command": command}, "cwd": os.getcwd()})


def _decision(stdout):
    out = json.loads(stdout) if stdout.strip() else {}
    return (out.get("hookSpecificOutput") or {}).get("permissionDecision", "allow")


# ── import never touches the disk ──
def test_importing_creates_nothing(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    r = _run(["-c", "import stillrunning, stillrunning.guard, stillrunning.intercept, "
                    "stillrunning.docker_agent, stillrunning.hook"], home)
    assert r.returncode == 0, r.stderr[-800:]
    assert os.listdir(str(home)) == []


@pytest.mark.parametrize("args", [
    ["-c", "import stillrunning"],
    ["-m", "stillrunning", "--version"],
    ["-m", "stillrunning", "status"],
], ids=["import", "version", "status"])
def test_a_broken_home_does_not_crash(broken_home, args):
    r = _run(args, broken_home)
    assert "Traceback" not in r.stderr, r.stderr[-800:]
    assert r.returncode == 0, (r.returncode, r.stderr[-800:])
    assert r.stderr.count("cannot create") <= 1, r.stderr


def test_a_write_says_why_once_and_carries_on(broken_home):
    code = ("from stillrunning import intercept\n"
            "print(intercept._increment_scan_usage(1))\n"
            "print(intercept._increment_scan_usage(1))\n")
    r = _run(["-c", code], broken_home)
    assert r.returncode == 0, r.stderr[-800:]
    assert r.stderr.count("cannot create") == 1, r.stderr
    assert "Set HOME to a writable folder" in r.stderr
    assert not os.path.exists(str(broken_home / ".stillrunning"))


def test_a_fresh_home_still_gets_its_state_folder(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    r = _run(["-c", "from stillrunning import intercept; intercept._increment_scan_usage(1)"], home)
    assert r.returncode == 0, r.stderr[-800:]
    assert (home / ".stillrunning" / "scan_usage.json").is_file()
    assert "cannot create" not in r.stderr


def test_a_missing_home_is_never_created(tmp_path):
    home = tmp_path / "no-such-home"
    r = _run(["-c", "from stillrunning import hook, intercept; hook._init_local_db(); "
                    "hook._remember_checked('x', 'clean'); intercept._increment_scan_usage(1)"], home)
    assert r.returncode == 0, r.stderr[-800:]
    assert not os.path.exists(str(home))


# ── the hook stays fail-closed ──
@pytest.mark.parametrize("command, expected", [
    ("npm install axois", {"deny"}),                 # on the hook's own list: no lookup needed
    ("pip install requests", {"ask", "deny"}),       # cannot be looked up here: never allowed
])
def test_python_m_hook_with_a_broken_home_fails_closed(broken_home, command, expected):
    r = _run(["-m", "stillrunning.claude_hook"], broken_home, stdin=_event(command))
    assert r.returncode == 0, (r.returncode, r.stderr[-800:])
    assert _decision(r.stdout) in expected, r.stdout


@pytest.mark.skipif(not POSIX, reason="the registered command line is POSIX-quoted here")
@pytest.mark.parametrize("state", ["missing", "read-only"])
@pytest.mark.parametrize("command, expected", [
    ("npm install axois", {"deny"}),
    ("pip install requests", {"ask", "deny"}),
])
def test_registered_launcher_with_a_broken_home_fails_closed(tmp_path, state, command, expected):
    import shlex
    home, _copy, entry, _hook = _install_from_copy(tmp_path)
    run_home = home
    if state == "missing":
        run_home = tmp_path / "no-such-home"          # the launcher path in settings stays absolute
    else:
        import shutil
        shutil.rmtree(str(home / ".stillrunning"), ignore_errors=True)
        _read_only(home)
    try:
        r = subprocess.run(shlex.split(entry["command"]), input=_event(command), capture_output=True,
                           text=True, encoding="utf-8", env=_env(run_home), timeout=120)
    finally:
        os.chmod(str(home), 0o755)
    assert r.returncode == 0, (r.returncode, r.stderr[-800:])
    assert _decision(r.stdout) in expected, r.stdout
