"""2.17.0 (BREAKING, BUG-14): zero-question auto-setup replaces the setup wizard.

The first run of any stillrunning command (and `stillrunning setup` / `--setup`)
installs what it can with no questions and no network: the Claude Code hook
when Claude Code is here, the pip/npm wrappers only with a terminal or an
explicit `setup` (D3a). It says in one line what it did and how to undo it,
names the coding agents it does NOT cover, and never ends "installed but
unprotected" without saying so. Real data: 34 setups, 28 ended with no input,
8 finished unprotected. E-mail alerts are a separate opt-in command (BUG-14).

conftest.py sets STILLRUNNING_NO_AUTO_SETUP=1 for every other test; these
tests remove it.
"""
import builtins
import io
import json
import os
import subprocess
import sys

import pytest

from stillrunning import claude_hook, cli

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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
    monkeypatch.setenv("PATH", str(empty))          # no `claude`, `cursor`, … on PATH
    monkeypatch.chdir(folder)
    _no_terminal(monkeypatch)

    def monitor():                  # up to 2.16.0 `--autonomous` started it and never returned
        raise AssertionError("the server monitor started")
    monkeypatch.setattr(cli, "main", monitor, raising=False)
    # shell-install also writes sitecustomize.py into the interpreter's user site
    # (fixed at start-up, not under this HOME): never in tests.
    monkeypatch.setattr(cli, "_venv_install_silent", lambda: False)
    monkeypatch.setattr(cli, "_venv_uninstall_silent", lambda: None)
    return folder


def _no_terminal(monkeypatch):
    def no_input(prompt=""):
        raise EOFError
    monkeypatch.setattr(builtins, "input", no_input)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))


class _Terminal(io.StringIO):
    def isatty(self):
        return True


def run(monkeypatch, capsys, *argv):
    """main_cli in-process → (exit code, stdout, stderr)."""
    monkeypatch.setattr(sys, "argv", ["stillrunning", *argv])
    code = 0
    try:
        cli.main_cli()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    out = capsys.readouterr()
    return code, out.out, out.err


def _claude_here(home):
    (home / ".claude").mkdir()


def _our_hooks(home):
    path = home / ".claude" / "settings.json"
    if not path.exists():
        return 0
    data = json.loads(path.read_text())
    return sum(1 for group in data.get("hooks", {}).get("PreToolUse", [])
               for h in group.get("hooks", []) if claude_hook._is_ours(h.get("command", "")))


def _marker(home):
    return home / ".stillrunning" / "setup.json"


# ── the first run of any command sets up what it can ──

def test_first_run_installs_the_claude_code_hook_and_says_so(home, monkeypatch, capsys):
    _claude_here(home)
    code, out, err = run(monkeypatch, capsys, "status")
    assert code == 0
    assert _our_hooks(home) == 1
    assert claude_hook.verify_install()[0] == "on"
    lines = [line for line in err.splitlines() if line.startswith("stillrunning:")]
    assert len(lines) == 1, err
    assert "Claude Code" in lines[0] and "Undo: stillrunning uninstall" in lines[0]
    assert _marker(home).exists()


def test_setup_without_a_terminal_ends_protected(home, monkeypatch, capsys):
    _claude_here(home)
    code, out, err = run(monkeypatch, capsys, "--setup")
    assert code == 0, out + err
    assert claude_hook.verify_install()[0] == "on"


def test_setup_subcommand_without_a_terminal_ends_protected(home, monkeypatch, capsys):
    _claude_here(home)
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == 0, out + err
    assert claude_hook.verify_install()[0] == "on"


def test_bare_command_without_config_sets_up_and_reports(home, monkeypatch, capsys):
    _claude_here(home)
    code, out, err = run(monkeypatch, capsys)
    assert code == 0, out + err
    assert claude_hook.verify_install()[0] == "on"
    assert "[ON] Claude Code hook" in out


def test_nothing_to_protect_ends_not_protected_and_says_so(home, monkeypatch, capsys):
    code, out, err = run(monkeypatch, capsys, "--setup")
    assert code == cli.EXIT_NOT_PROTECTED
    text = out + err
    assert "NOT protected" in text
    assert "stillrunning: protected" not in text


@pytest.mark.skipif(not POSIX, reason="the home folder cannot be made read-only this way on Windows")
def test_unwritable_home_fails_loudly_and_never_claims_protection(home, monkeypatch, capsys):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root writes through a read-only folder")
    _claude_here(home)
    os.chmod(home / ".claude", 0o500)
    os.chmod(home, 0o500)
    try:
        code, out, err = run(monkeypatch, capsys, "setup")
    finally:
        os.chmod(home, 0o700)
        os.chmod(home / ".claude", 0o700)
    assert code in (1, cli.EXIT_NOT_PROTECTED)
    assert "stillrunning: protected" not in out + err


# ── no network from setup; e-mail only when asked for (BUG-14) ──

def test_setup_sends_nothing_to_early_signup(home, monkeypatch, capsys):
    import urllib.request
    sent = []

    def record(req, *args, **kwargs):
        sent.append((getattr(req, "full_url", str(req)), getattr(req, "data", None) or b""))
        raise OSError("no network in tests")
    monkeypatch.setattr(urllib.request, "urlopen", record)
    answers = ["1", "qa@example.invalid", "y"]
    monkeypatch.setattr(builtins, "input", lambda prompt="": answers.pop(0) if answers else "")
    _claude_here(home)
    run(monkeypatch, capsys, "--setup")
    assert not [url for url, _ in sent if "early-signup" in url]
    assert not [body for _, body in sent if b"qa@example.invalid" in body]


def test_alerts_email_is_opt_in_and_says_what_it_sends(home, monkeypatch, capsys):
    import urllib.request
    sent = []

    class Reply:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b"{}"

    def record(req, *args, **kwargs):
        sent.append((req.full_url, json.loads(req.data.decode("utf-8"))))
        return Reply()
    monkeypatch.setattr(urllib.request, "urlopen", record)
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")

    code, out, err = run(monkeypatch, capsys, "alerts", "status")
    assert code == 0 and "off" in out.lower() and sent == []

    code, out, err = run(monkeypatch, capsys, "alerts", "email", "qa@example.invalid")
    assert code == 0, out + err
    assert "qa@example.invalid" in out and "stillrunning.io" in out
    assert len(sent) == 1 and sent[0][1].get("email") == "qa@example.invalid"
    config = home / ".stillrunning" / "config.json"
    assert json.loads(config.read_text())["alerts_email"] == "qa@example.invalid"
    if POSIX:
        assert config.stat().st_mode & 0o777 == 0o600

    code, out, err = run(monkeypatch, capsys, "alerts", "status")
    assert "qa@example.invalid" in out

    code, out, err = run(monkeypatch, capsys, "alerts", "off")
    assert code == 0
    assert "alerts_email" not in json.loads(config.read_text())


def test_alerts_email_rejects_a_bad_address_and_sends_nothing(home, monkeypatch, capsys):
    import urllib.request
    sent = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: sent.append(a) or None)
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    code, out, err = run(monkeypatch, capsys, "alerts", "email", "not-an-address")
    assert code == cli.EXIT_USAGE and sent == []


# ── what never sets up, and what stays removed ──

@pytest.mark.parametrize("argv", [
    ["statusline"], ["shield", "--json"], ["panel", "--json"], ["--version"],
    ["--uninstall-hook-claude-code"], ["--uninstall-hook"], ["venv-uninstall"], ["uninstall"],
] + ([["shell-uninstall"]] if POSIX else []))
def test_these_commands_never_set_up(home, monkeypatch, capsys, argv):
    _claude_here(home)
    run(monkeypatch, capsys, *argv)
    assert _our_hooks(home) == 0


def test_the_claude_code_hook_command_never_sets_up(home, monkeypatch, capsys):
    _claude_here(home)
    monkeypatch.setattr(cli, "_run_claude_code_hook", lambda: None)
    run(monkeypatch, capsys, "hook")
    assert _our_hooks(home) == 0 and not _marker(home).exists()


@pytest.mark.parametrize("removal", [["--uninstall-hook-claude-code"], ["uninstall"]])
def test_what_the_user_removed_stays_removed(home, monkeypatch, capsys, removal):
    _claude_here(home)
    run(monkeypatch, capsys, "status")
    assert _our_hooks(home) == 1
    run(monkeypatch, capsys, *removal)
    assert _our_hooks(home) == 0
    run(monkeypatch, capsys, "status")
    assert _our_hooks(home) == 0


def test_no_auto_setup_in_the_environment_changes_nothing(home, monkeypatch, capsys):
    _claude_here(home)
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    run(monkeypatch, capsys, "status")
    assert _our_hooks(home) == 0 and not _marker(home).exists()


def test_a_hook_already_on_is_left_exactly_as_it_is(home, monkeypatch, capsys):
    _claude_here(home)
    claude_hook.install(panel=False)
    settings = home / ".claude" / "settings.json"
    before = settings.read_bytes()
    files = sorted(os.listdir(home / ".claude"))
    run(monkeypatch, capsys, "status")
    assert settings.read_bytes() == before
    assert sorted(os.listdir(home / ".claude")) == files
    assert _marker(home).exists()


# ── coding agents: covered or honestly not ──

@pytest.mark.parametrize("folder, name", [
    (".cursor", "Cursor"), (".codex", "Codex"), (".gemini", "Gemini CLI"),
    (".codeium/windsurf", "Windsurf"),
])
def test_agents_without_a_hook_are_named_as_not_covered(home, monkeypatch, capsys, folder, name):
    _claude_here(home)
    (home / folder).mkdir(parents=True)
    code, out, err = run(monkeypatch, capsys, "setup")
    lines = [line for line in (out + err).splitlines() if name in line]
    assert lines, out + err
    assert all("NOT covered" in line for line in lines), lines


def test_only_other_agents_found_is_not_protected(home, monkeypatch, capsys):
    (home / ".cursor").mkdir()
    code, out, err = run(monkeypatch, capsys, "setup")
    assert code == cli.EXIT_NOT_PROTECTED
    assert "Cursor" in out + err and "stillrunning: protected" not in out + err


# ── the pip/npm wrappers: only with a terminal or an explicit setup (D3a) ──

@pytest.mark.skipif(not POSIX, reason="the pip/npm wrappers are POSIX shell scripts")
def test_first_run_without_a_terminal_leaves_shell_files_alone(home, monkeypatch, capsys):
    _claude_here(home)
    (home / ".bashrc").write_text("# mine\n")
    code, out, err = run(monkeypatch, capsys, "status")
    assert (home / ".bashrc").read_text() == "# mine\n"
    assert not (home / ".stillrunning" / "bin" / "pip").exists()
    assert "stillrunning setup" in err            # says how to add the wrappers


@pytest.mark.skipif(not POSIX, reason="the pip/npm wrappers are POSIX shell scripts")
@pytest.mark.parametrize("how", ["terminal", "explicit"])
def test_wrappers_are_installed_with_a_terminal_or_explicit_setup(home, monkeypatch, capsys, how):
    _claude_here(home)
    (home / ".bashrc").write_text("# mine\n")
    if how == "terminal":
        monkeypatch.setattr(sys, "stdin", _Terminal(""))
        run(monkeypatch, capsys, "status")
    else:
        run(monkeypatch, capsys, "setup")
    assert (home / ".stillrunning" / "bin" / "pip").exists()
    assert (home / ".bashrc").read_text().startswith("# mine\n")
    assert len((home / ".bashrc").read_text()) > len("# mine\n")


# ── the old wizard flags say what replaced them ──

@pytest.mark.parametrize("flag", ["--autonomous", "--reconfigure"])
def test_removed_wizard_flags_say_what_replaced_them(home, monkeypatch, capsys, flag):
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    code, out, err = run(monkeypatch, capsys, flag)
    assert code == cli.EXIT_USAGE
    assert "stillrunning setup" in out + err


# ── two first runs at once ──

def test_two_first_runs_at_once_register_the_hook_once(home, tmp_path):
    _claude_here(home)
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    env.pop("STILLRUNNING_NO_AUTO_SETUP", None)
    if os.environ.get("STILLRUNNING_TEST_INSTALLED") != "1":
        env["PYTHONPATH"] = ROOT
    procs = [subprocess.Popen([sys.executable, "-m", "stillrunning", "status"], cwd=str(home),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=env) for _ in range(2)]
    for proc in procs:
        proc.communicate(timeout=120)
    assert _our_hooks(home) == 1
    json.loads((home / ".claude" / "settings.json").read_text())


# ── `stillrunning cve` (daily cron on the bot server) is unchanged ──
# Guards: these pass on main too. The cron runs `python -m stillrunning cve
# --refresh --cwd DIR` with no terminal; the first run after an upgrade (no
# marker yet) must print the same and exit the same as every later one.

def _cve_twice(home, monkeypatch, capsys, argv):
    _claude_here(home)
    first = run(monkeypatch, capsys, *argv)
    second = run(monkeypatch, capsys, *argv)
    return first, second


@pytest.mark.parametrize("argv", [
    ["cve", "--json"],
    ["cve"],
    ["cve", "--refresh", "--cwd", "."],
    ["cve", "--refresh", "--json", "--cwd", "."],
])
def test_cve_prints_and_exits_the_same_on_the_first_run(home, monkeypatch, capsys, argv):
    project = home / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    argv = [str(project) if a == "." else a for a in argv]
    (code1, out1, _), (code2, out2, _) = _cve_twice(home, monkeypatch, capsys, argv)
    assert code1 == code2

    def stable(text):                             # times and ages differ between runs
        import re
        return re.sub(r"\d+(?:\.\d+)?", "N", text)
    assert stable(out1) == stable(out2)
    if "--json" in argv:
        json.loads(out1)                          # stdout stays pure JSON


def test_cve_cron_line_still_names_the_same_command(home):
    from stillrunning import cve
    line = cve.cron_line(str(home))
    assert " -m stillrunning cve --refresh --cwd " in line
    assert line.endswith(cve.CRON_MARK)


def test_cve_runs_as_the_cron_runs_it(home, tmp_path):
    """`python -m stillrunning cve` in a fresh process with no terminal, as cron
    starts it (without --refresh, which needs api.osv.dev: the in-process tests
    above run --refresh with the network stubbed)."""
    _claude_here(home)
    project = home / "project"
    project.mkdir()
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "STILLRUNNING_NO_TELEMETRY": "1"}
    env.pop("STILLRUNNING_NO_AUTO_SETUP", None)
    if os.environ.get("STILLRUNNING_TEST_INSTALLED") != "1":
        env["PYTHONPATH"] = ROOT
    results = []
    for _ in range(2):
        proc = subprocess.run([sys.executable, "-m", "stillrunning", "cve", "--json", "--cwd", str(project)],
                              cwd=str(home), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              env=env, timeout=120)
        results.append((proc.returncode, proc.stdout))
        json.loads(proc.stdout)
    assert results[0][0] == results[1][0] == 0
