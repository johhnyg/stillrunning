"""BUG-48: when the vulnerability check could not run, `stillrunning scan` (what the
shell wrappers act on) exited 0 with ✓, and `stillrunning-intercept` printed
"✅ CLEAN — Proceeding with install"; with no terminal it went on "despite
warnings". The Claude Code hook asks in that case.

Now a package whose checks did not all run is never reported as clean: `scan`
exits 1 (the wrappers then ask on a terminal and stop without one), and the
intercept asks on a terminal, stops without one, and honours the same switches as
the wrappers: STILLRUNNING_ALLOW_UNVERIFIED=1 (warn, then install) and
STILLRUNNING_FAIL_CLOSED=1 (always stop). A package on the blocklist is still
stopped, and one whose checks all ran still installs.
"""
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading

import pytest

from stillrunning import claude_hook as ch, cli, intercept

NOT_LISTED = {"status": "ok", "registry": True}
CVE_FAILED = {"status": "failed", "why": "offline"}
CVE_NONE = {"status": "none"}
CVE_NONE_ANY = {"status": "none_any"}
CVE_CRITICAL = {"status": "critical", "top": {"id": "GHSA-9wx4-h78v-vm56", "fixed": "2.32.0",
                                              "severity": "CRITICAL"}}
CVE_UNKNOWN = {"status": "unknown_severity", "top": {"id": "GHSA-9wx4-h78v-vm56", "fixed": None}}
CVE_NONCRITICAL = {"status": "noncritical", "top": {"id": "GHSA-9wx4-h78v-vm56", "fixed": "2.32.0",
                                                    "severity": "MODERATE"}}
CVE_SOME_CRITICAL = {"status": "failed", "why": "range",
                     "some": {"id": "GHSA-9wx4-h78v-vm56", "severity": "CRITICAL"}}


@pytest.fixture
def engine(monkeypatch, tmp_path):
    """The blocklist and the vulnerability check, scripted; no network."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for name in ("STILLRUNNING_ALLOW_UNVERIFIED", "STILLRUNNING_FAIL_CLOSED", "STILLRUNNING_CVE_CHECK"):
        monkeypatch.delenv(name, raising=False)
    state = {"lookup": NOT_LISTED, "cve": CVE_FAILED, "cve_calls": 0}
    monkeypatch.setattr(ch, "lookup", lambda pkg, token=None, **k: dict(state["lookup"]))

    def cve(pkg, *a, **k):
        state["cve_calls"] += 1
        return dict(state["cve"])
    monkeypatch.setattr(ch, "cve_lookup", cve)
    return state


# ── stillrunning scan (the shell wrappers act on its exit code) ──
def test_scan_says_not_fully_checked_when_the_vulnerability_check_could_not_run(engine, capsys):
    rc = cli._scan_package("requests")
    out = capsys.readouterr().out
    assert rc == cli.EXIT_ERROR == 1, out
    assert "NOT fully checked" in out and "api.osv.dev could not be reached" in out, out
    assert "✓" not in out


def test_scan_is_0_when_every_check_ran(engine, capsys):
    engine["cve"] = CVE_NONE
    assert cli._scan_package("requests") == cli.EXIT_CLEAN
    assert "not on the blocklist" in capsys.readouterr().out


def test_scan_respects_the_vulnerability_check_being_switched_off(engine, monkeypatch):
    monkeypatch.setenv("STILLRUNNING_CVE_CHECK", "0")
    assert cli._scan_package("requests") == cli.EXIT_CLEAN
    assert engine["cve_calls"] == 0


def test_scan_of_a_blocked_package_is_still_10(engine):
    engine["lookup"] = {"status": "blocked", "advisory": None}
    for cve in (CVE_FAILED, CVE_NONE, CVE_CRITICAL):    # the check runs alongside; blocked wins
        engine["cve"] = cve
        assert cli._scan_package("requests") == cli.EXIT_BLOCKED


def test_scan_holds_a_critical_vulnerability_for_a_person(engine, capsys):
    engine["cve"] = CVE_CRITICAL
    rc = cli._scan_package("requests==2.31.0")
    out = capsys.readouterr().out
    assert rc == cli.EXIT_NEEDS_PERSON == 14, out       # the wrappers: a person decides, no opt-out
    assert "known vulnerability" in out and "GHSA-9wx4-h78v-vm56" in out and "2.32.0" in out, out
    assert "malicious" not in out and "✓" not in out, out


def test_scan_shows_a_noncritical_vulnerability_without_holding_it(engine, capsys):
    engine["cve"] = CVE_NONCRITICAL
    assert cli._scan_package("requests==2.31.0") == cli.EXIT_CLEAN
    out = capsys.readouterr().out
    assert "GHSA-9wx4-h78v-vm56" in out and "not held" in out, out


def test_scan_of_a_range_with_a_critical_version_in_reach_is_held(engine, capsys):
    engine["cve"] = CVE_SOME_CRITICAL
    assert cli._scan_package("requests>=2") == cli.EXIT_NEEDS_PERSON
    assert "GHSA-9wx4-h78v-vm56" in capsys.readouterr().out


def test_scan_holds_a_vulnerability_even_under_an_override(engine, capsys):
    engine["lookup"] = {"status": "override"}
    engine["cve"] = CVE_CRITICAL
    assert cli._scan_package("requests==2.31.0") == cli.EXIT_NEEDS_PERSON
    engine["cve"] = CVE_FAILED
    assert cli._scan_package("requests==2.31.0") == cli.EXIT_ERROR
    engine["cve"] = CVE_NONE
    assert cli._scan_package("requests==2.31.0") == cli.EXIT_CLEAN


# ── the same answer as the Claude Code hook, case by case ──
@pytest.mark.parametrize("cve", [CVE_NONE, CVE_NONE_ANY, CVE_FAILED, CVE_CRITICAL, CVE_UNKNOWN,
                                 CVE_NONCRITICAL, CVE_SOME_CRITICAL, {"status": "failed", "why": "timeout"},
                                 {"status": "failed", "why": "version"}])
@pytest.mark.parametrize("lookup", [NOT_LISTED, {"status": "ok", "registry": None}, {"status": "override"}])
@pytest.mark.parametrize("spec", ["requests==2.31.0", "requests"])
def test_scan_and_intercept_agree_with_the_hook(engine, capsys, cve, lookup, spec):
    engine["lookup"], engine["cve"] = lookup, cve
    hook = ch.decide("pip install " + spec, cwd=os.getcwd(), env={},
                     lookup_fn=lambda pkg: dict(lookup), cve_fn=lambda pkg: dict(cve))
    expected = ("allow", None) if hook["action"] == "allow" else ("ask", hook["protect"])
    rc = cli._scan_package(spec)
    name, _, version = spec.partition("==")
    verdict, _reason = intercept._engine_verdict("pip", name, version or None)
    capsys.readouterr()
    assert hook["action"] != "deny"
    assert {0: ("allow", None), 14: ("ask", True), 1: ("ask", False)}[rc] == expected, (rc, hook)
    assert {"OK": ("allow", None), "WARN": ("ask", True),
            "UNVERIFIED": ("ask", False)}[verdict] == expected, (verdict, hook)


def test_scan_manifest_counts_it_as_not_checked(engine, tmp_path, capsys):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.31.0\n", encoding="utf-8")
    rc = cli._scan_manifest(str(req))
    out = capsys.readouterr().out
    assert rc == cli.EXIT_ERROR, out
    assert "NOT fully checked" in out, out


# ── no vulnerability check outlives the call that started it (PR #23, macOS CI) ──
@pytest.fixture
def slow_cve(engine, monkeypatch):
    """A vulnerability check that takes a while; records whether it is still running."""
    state = {"running": 0}
    gate = threading.Event()

    def cve(pkg, *a, **k):
        state["running"] += 1
        gate.wait(0.5)
        state["running"] -= 1
        return dict(CVE_NONE)
    monkeypatch.setattr(ch, "cve_lookup", cve)
    yield state
    gate.set()


def test_scan_of_a_blocked_package_leaves_no_check_running(engine, slow_cve, capsys):
    engine["lookup"] = {"status": "blocked", "advisory": None}
    assert cli._scan_package("requests") == cli.EXIT_BLOCKED
    assert slow_cve["running"] == 0, "a vulnerability check is still running after scan returned"


def test_intercept_of_a_blocked_package_leaves_no_check_running(engine, slow_cve):
    engine["lookup"] = {"status": "blocked", "advisory": None}
    assert intercept._engine_verdict("pip", "requests")[0] == "BLOCKED"
    assert slow_cve["running"] == 0, "a vulnerability check is still running after the verdict"


def test_intercept_of_an_unchecked_package_leaves_no_check_running(engine, slow_cve):
    engine["lookup"] = {"status": "unverified", "why": "offline"}
    assert intercept._engine_verdict("pip", "requests")[0] == "UNVERIFIED"
    assert slow_cve["running"] == 0


# ── stillrunning-intercept ──
class _Pip:
    def __init__(self):
        self.ran = False

    def __call__(self, argv, *a, **k):
        self.ran = True

        class Done:
            returncode = 0
        return Done()


def _intercept(monkeypatch, capsys, tty=False, answer=None):
    pip = _Pip()
    monkeypatch.setattr(intercept.subprocess, "run", pip)
    monkeypatch.setattr(intercept.shutil if hasattr(intercept, "shutil") else __import__("shutil"),
                        "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(sys, "argv", ["stillrunning-intercept", "pip", "install", "requests"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)

    def ask(prompt=""):
        if answer is None:
            raise AssertionError("asked although nobody should be asked: " + prompt)
        return answer
    monkeypatch.setattr("builtins.input", ask)
    with pytest.raises(SystemExit) as done:
        intercept.main()
    return done.value.code, capsys.readouterr().out, pip.ran


def test_intercept_without_a_terminal_stops_an_unverified_install(engine, monkeypatch, capsys):
    code, out, ran = _intercept(monkeypatch, capsys)
    assert code == 1 and not ran, out
    assert "CLEAN" not in out and "NOT fully checked" in out, out
    assert "STILLRUNNING_ALLOW_UNVERIFIED=1" in out          # says how to go on anyway


def test_intercept_allow_unverified_warns_then_installs(engine, monkeypatch, capsys):
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    code, out, ran = _intercept(monkeypatch, capsys)
    assert code == 0 and ran, out
    assert "NOT fully checked" in out and "CLEAN" not in out, out


@pytest.mark.parametrize("answer, installs", [("n", False), ("y", True)])
def test_intercept_on_a_terminal_asks(engine, monkeypatch, capsys, answer, installs):
    code, out, ran = _intercept(monkeypatch, capsys, tty=True, answer=answer)
    assert ran is installs and code == (0 if installs else 1), out


def test_intercept_fail_closed_stops_without_asking(engine, monkeypatch, capsys):
    monkeypatch.setenv("STILLRUNNING_FAIL_CLOSED", "1")
    code, out, ran = _intercept(monkeypatch, capsys, tty=True)     # input() would raise
    assert code == 1 and not ran, out


def test_intercept_installs_when_every_check_ran_and_never_says_clean(engine, monkeypatch, capsys):
    engine["cve"] = CVE_NONE
    code, out, ran = _intercept(monkeypatch, capsys)
    assert code == 0 and ran, out
    assert "CLEAN" not in out and "not on the blocklist" in out, out


def test_intercept_still_blocks_a_listed_package(engine, monkeypatch, capsys):
    engine["lookup"] = {"status": "blocked", "advisory": None}
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    code, out, ran = _intercept(monkeypatch, capsys)
    assert code == 1 and not ran, out


def test_allow_unverified_does_not_wave_through_a_listed_package_with_an_override(engine, monkeypatch,
                                                                                   capsys):
    engine["lookup"] = {"status": "override_blocked"}
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    code, out, ran = _intercept(monkeypatch, capsys)
    assert code == 1 and not ran, out


def test_allow_unverified_does_not_wave_through_a_critical_vulnerability(engine, monkeypatch, capsys):
    engine["cve"] = CVE_CRITICAL
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    code, out, ran = _intercept(monkeypatch, capsys)
    assert code == 1 and not ran, out
    assert "GHSA-9wx4-h78v-vm56" in out and "CLEAN" not in out, out


# ── the real shell wrapper, running the real `stillrunning scan` ──
class _NotListed(http.server.BaseHTTPRequestHandler):
    """Plays stillrunning.io: every package is "not on the blocklist"."""
    def _answer(self):
        body = json.dumps({"verdict": "UNKNOWN", "status": "not_in_threat_database"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = _answer

    def log_message(self, *args):
        pass


@pytest.fixture
def blocklist_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _NotListed)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"), reason="bash wrappers")
@pytest.mark.parametrize("allow", [False, True])
def test_real_pip_wrapper_with_the_vulnerability_check_unreachable(tmp_path, blocklist_server, allow):
    """The blocklist answers "not listed"; PyPI and api.osv.dev cannot be reached
    (every https request goes to a closed local port). Before BUG-48 `scan` said
    ✓ and the wrapper installed. Now nobody at the keyboard → stopped; with
    STILLRUNNING_ALLOW_UNVERIFIED=1 → a warning, then installed."""
    home, wrap, tools, realdir, sysbin = (tmp_path / n for n in ("home", "wrap", "tools", "real", "sysbin"))
    for folder in (home, wrap, tools, realdir, sysbin):
        folder.mkdir()
    for tool in ("head", "grep", "dirname"):
        (sysbin / tool).symlink_to(shutil.which(tool))
    log = tmp_path / "calls.log"

    def exe(path, text):
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
        return path
    exe(tools / "stillrunning", f'#!/bin/bash\nexec "{sys.executable}" -m stillrunning "$@"\n')
    exe(realdir / "pip", f'#!/bin/bash\necho "RAN $@" >> "{log}"\n')
    script = exe(wrap / "pip", cli._WRAPPER_SCRIPT_PIP)
    env = {"PATH": ":".join(map(str, (wrap, tools, realdir, sysbin))), "HOME": str(home),
           "STILLRUNNING_API_BASE": blocklist_server, "STILLRUNNING_NO_TELEMETRY": "1",
           "https_proxy": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
           "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1",
           "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    if allow:
        env["STILLRUNNING_ALLOW_UNVERIFIED"] = "1"
    # what the wrapper is acting on: the real scan, through the same shim
    scan = subprocess.run([str(tools / "stillrunning"), "scan", "requests==2.31.0"], capture_output=True,
                          text=True, env=env, stdin=subprocess.DEVNULL, timeout=120)
    assert scan.returncode == 1, scan.stdout + scan.stderr
    assert "NOT fully checked" in scan.stdout and "api.osv.dev" in scan.stdout, scan.stdout + scan.stderr
    r = subprocess.run(["/bin/bash", str(script), "install", "requests==2.31.0"], capture_output=True,
                       text=True, env=env, stdin=subprocess.DEVNULL, timeout=120)
    ran = log.exists() and "RAN install requests==2.31.0" in log.read_text(encoding="utf-8")
    shown = r.stdout + r.stderr
    assert "could not run" in r.stderr, shown
    if allow:
        assert r.returncode == 0 and ran and "WARNING" in r.stderr, shown
    else:
        assert r.returncode == 1 and not ran and "Nobody is at the keyboard" in r.stderr, shown
