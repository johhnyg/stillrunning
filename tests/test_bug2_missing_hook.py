"""BUG-2: `pip uninstall stillrunning` without `--uninstall-hook-claude-code`
first left a registered hook whose script was gone. Python then exited 2
("can't open file"), and exit 2 from a PreToolUse hook blocks the tool call,
so every Bash/Write/Edit call in Claude Code was refused.

The hook is now registered through a small launcher outside site-packages
(~/.claude/hooks/stillrunning_hook.py). When the package's claude_hook.py is gone
(file not found, nothing else) it allows the call and says, on EVERY call,
that protection is off. Anything else still fails closed.
"""
import contextlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

from test_fail_closed import _ordinary_stack

PKG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "stillrunning")


@contextlib.contextmanager
def _as_home(home):
    """HOME, and USERPROFILE for Windows, point at the test home."""
    saved = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE")}
    os.environ["HOME"] = os.environ["USERPROFILE"] = str(home)
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _install_from_copy(tmp_path):
    """Install the hook from a throwaway copy of the package (as pip would
    have put it in site-packages); return (home, copy dir, registered entry, module)."""
    home = tmp_path / "home"
    home.mkdir()
    copy = tmp_path / "site-packages" / "stillrunning"
    shutil.copytree(PKG, copy, ignore=shutil.ignore_patterns("__pycache__"))
    spec = importlib.util.spec_from_file_location("bug2_claude_hook", str(copy / "claude_hook.py"))
    hook = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = hook          # as a real import would (the hook looks itself up)
    spec.loader.exec_module(hook)
    with _as_home(home):
        hook.install(statusline=False, panel=False)
    data = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))
    entries = [h for g in data["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert len(entries) == 1
    return home, copy, entries[0], hook


def _run_registered(command, home, shell_command=None, stdin=None, preexec_fn=None):
    """Run the exact command settings.json registers, as Claude Code does."""
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    if os.name == "nt":
        env.update(USERPROFILE=str(home), SYSTEMROOT=os.environ.get("SYSTEMROOT", ""))
    if stdin is None:
        stdin = json.dumps({"tool_name": "Bash", "tool_input": {"command": shell_command},
                            "cwd": os.getcwd()})
    return subprocess.run(shlex.split(command), input=stdin, capture_output=True, text=True,
                          encoding="utf-8", env=env, timeout=60, preexec_fn=preexec_fn)


# ── the bug ──
def test_removed_package_allows_tool_calls_and_says_so_every_time(tmp_path):
    home, copy, entry, _ = _install_from_copy(tmp_path)
    assert entry["onFailure"] == "block"            # fail-closed registration is kept
    shutil.rmtree(copy)                             # what `pip uninstall stillrunning` does
    for _ in range(3):                              # the notice is not a one-off
        r = _run_registered(entry["command"], home, "ls -la")
        assert r.returncode == 0, (r.returncode, r.stderr[-500:])
        out = json.loads(r.stdout)
        assert "hookSpecificOutput" not in out      # no deny, no ask: the call goes ahead
        notice = out["systemMessage"]
        assert "protection is off" in notice
        assert "--uninstall-hook-claude-code" in notice


# ── the launcher changes nothing while the package is installed ──
def test_launcher_still_runs_the_real_hook_while_the_package_is_installed(tmp_path):
    home, copy, entry, _ = _install_from_copy(tmp_path)
    r = _run_registered(entry["command"], home, "ls -la")
    assert r.returncode == 0 and r.stdout == "", (r.returncode, r.stdout, r.stderr[-500:])
    r = _run_registered(entry["command"], home, "npm i axois")   # hardcoded blocklist, no network
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_launcher_answers_exactly_as_the_hook_run_directly(tmp_path):
    """Same exit code and output through the launcher as `python -I -S claude_hook.py`,
    including the fail-closed exit 2 on input too deeply nested to parse.
    The deep input runs on an ordinary 8 MB stack, as in test_fail_closed: on
    Python 3.14+ with an unlimited stack it parses, is not a hook event, and
    both rightly exit 0 (python:3.15-slim CI)."""
    home, copy, entry, _ = _install_from_copy(tmp_path)
    parts = shlex.split(entry["command"])
    direct = " ".join(shlex.quote(p) for p in parts[:3] + parts[4:])    # drop the launcher
    deep = "[" * 100000 + "]" * 100000
    for stdin in ("{not json", deep, json.dumps({"tool_name": "Bash",
                  "tool_input": {"command": "npm i axois"}, "cwd": os.getcwd()})):
        stack = _ordinary_stack() if stdin is deep else None
        a = _run_registered(entry["command"], home, stdin=stdin, preexec_fn=stack)
        b = _run_registered(direct, home, stdin=stdin, preexec_fn=stack)
        untimed = lambda text: re.sub(r"\\u00b7 \d+ ms", "TIMING", text)  # noqa: E731
        assert (a.returncode, untimed(a.stdout)) == (b.returncode, untimed(b.stdout)), \
            (a.returncode, b.returncode)
    r = _run_registered(entry["command"], home, stdin=deep, preexec_fn=_ordinary_stack())
    assert r.returncode == 2, (r.returncode, r.stderr[-300:])


def test_deleting_stillrunning_data_folder_does_not_block_tool_calls(tmp_path):
    """The README says ~/.stillrunning may be deleted. With the hook still
    registered, Claude Code must keep working, and checks must still run."""
    home, copy, entry, _ = _install_from_copy(tmp_path)
    shutil.rmtree(home / ".stillrunning", ignore_errors=True)
    assert not (home / ".stillrunning").exists()
    r = _run_registered(entry["command"], home, "ls -la")
    assert r.returncode == 0 and r.stdout == "", (r.returncode, r.stdout, r.stderr[-500:])
    shutil.rmtree(home / ".stillrunning", ignore_errors=True)
    r = _run_registered(entry["command"], home, "npm i axois")   # still protected
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


# ── fail open ONLY when the hook file is not there ──
def test_a_hook_that_fails_to_load_blocks(tmp_path):
    home, copy, entry, _ = _install_from_copy(tmp_path)
    (copy / "claude_hook.py").write_text("raise RuntimeError('broken install')\n", encoding="utf-8")
    r = _run_registered(entry["command"], home, "ls -la")
    assert r.returncode == 2 and "failed to start" in r.stderr, (r.returncode, r.stderr[-500:])


def test_a_hook_path_that_is_not_a_file_blocks(tmp_path):
    home, copy, entry, _ = _install_from_copy(tmp_path)
    (copy / "claude_hook.py").unlink()
    (copy / "claude_hook.py").mkdir()
    r = _run_registered(entry["command"], home, "ls -la")
    assert r.returncode == 2 and "not a file" in r.stderr, (r.returncode, r.stderr[-500:])


def test_a_launcher_run_without_the_hook_path_blocks(tmp_path):
    home, copy, entry, _ = _install_from_copy(tmp_path)
    command = shlex.join(shlex.split(entry["command"])[:-1]) if hasattr(shlex, "join") \
        else " ".join(shlex.quote(p) for p in shlex.split(entry["command"])[:-1])
    r = _run_registered(command, home, "ls -la")
    assert r.returncode == 2 and "without the hook's path" in r.stderr, (r.returncode, r.stderr[-500:])


def test_touching_the_launcher_is_asked_about(tmp_path):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    with _as_home(home):
        launcher = hook.launcher_path()
        # Every spelling and operation, per OS: tests/test_windows_real.py ("the hook launcher").
        # A bare `C:\…` word is not used: unquoted, bash reads the backslashes as escapes.
        for command in (f"rm '{launcher}'", f"echo x > '{launcher}'",
                        "cd \"$X\" && echo x > .claude/hooks/stillrunning_hook.py"):
            assert hook.decide(command, env={})["action"] in ("ask", "deny"), command
        other = os.path.join(os.path.dirname(launcher), "my_own_hook.py")   # the user's own hooks
        assert hook.decide(f"echo x > '{other}'", env={})["action"] == "allow"
        assert not hook.protected_path(other)


# ── status and uninstall ──
def test_status_reports_off_once_the_package_is_gone(tmp_path):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    shutil.rmtree(copy)
    with _as_home(home):
        state, reason = hook.verify_install()
    assert state == "off" and "no longer exists" in reason


def test_status_reports_off_when_the_launcher_is_gone(tmp_path):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    with _as_home(home):
        assert hook.verify_install()[0] == "on"
        os.remove(hook.launcher_path())
        state, reason = hook.verify_install()
    assert state == "off" and "no longer exists" in reason


def test_uninstall_removes_the_launcher(tmp_path):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    launcher = home / ".claude" / "hooks" / "stillrunning_hook.py"
    assert launcher.is_file()
    with _as_home(home):
        hook.uninstall()
    assert not launcher.exists()
