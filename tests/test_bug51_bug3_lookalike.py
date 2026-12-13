"""BUG-51 and BUG-3: names that are not what they look like.

BUG-51: a name the registry says does not exist (`reqeusts`) was treated as
"could not check", so STILLRUNNING_ALLOW_UNVERIFIED=1 installed it (hook,
intercept, wrappers). It is a finding: only a person at a terminal approves it.

BUG-3: a one-letter look-alike of a popular package that DOES exist passed
as "no known threat" everywhere. It now needs a person too, unless it is a
long-established package of its own (claude_hook.KNOWN_DISTINCT, built from
registry data) or the user allowed it (`stillrunning --allow`).

Also here: `scan` exits 14 for both (the wrappers' "a person decides" code, so
wrappers already installed stop at once); the wrappers' 14 message no longer
says "on the blocklist"; scan-manifest counts holds as "needs approval"
(BUG-53), ranks 14 above 1, and says why unsent checks were not sent (BUG-54).
"""
import os
import subprocess
import sys
import time

import pytest

from stillrunning import claude_hook as ch, cli, intercept

OK = {"status": "ok", "registry": True}
NOT_FOUND = {"status": "not_found"}
CVE_NONE = {"status": "none"}
CVE_CRITICAL = {"status": "critical", "top": {"id": "GHSA-9wx4-h78v-vm56", "fixed": "2.32.0",
                                              "severity": "CRITICAL"}}


@pytest.fixture
def engine(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for name in ("STILLRUNNING_ALLOW_UNVERIFIED", "STILLRUNNING_FAIL_CLOSED", "STILLRUNNING_CVE_CHECK",
                 "STILLRUNNING_HOOK_STRICT"):
        monkeypatch.delenv(name, raising=False)
    state = {"lookup": OK, "cve": CVE_NONE, "by_name": {}}

    def lookup(pkg, token=None, **k):
        return dict(state["by_name"].get(pkg["name"], state["lookup"]))

    def cve(pkg, *a, **k):
        return dict(state["by_name"].get(("cve", pkg["name"]), state["cve"]))
    monkeypatch.setattr(ch, "lookup", lookup)
    monkeypatch.setattr(ch, "cve_lookup", cve)
    state["lookup_fn"], state["cve_fn"] = lookup, cve
    return state


def hook(engine, command):
    return ch.decide(command, cwd=os.getcwd(), env={},
                     lookup_fn=engine["lookup_fn"], cve_fn=engine["cve_fn"])


# ── BUG-51: not on the registry is a finding ──
def test_hook_holds_a_name_the_registry_does_not_have(engine):
    engine["lookup"] = NOT_FOUND
    out = hook(engine, "pip install reqeusts")
    assert out["action"] == "ask" and out["protect"] is True, out["lines"]


def test_scan_of_a_name_the_registry_does_not_have_needs_a_person(engine, capsys):
    engine["lookup"] = NOT_FOUND
    assert cli._scan_package("reqeusts") == cli.EXIT_NEEDS_PERSON
    assert "is not on" in capsys.readouterr().out


def test_intercept_stops_a_missing_name_even_with_allow_unverified(engine, monkeypatch, capsys):
    engine["lookup"] = NOT_FOUND
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    code, out, ran = _intercept(monkeypatch, capsys, "reqeusts")
    assert code == 1 and not ran, out


# ── BUG-3: a look-alike of a popular package asks on its own ──
@pytest.mark.parametrize("eco, name, twin", [("pip", "reqeusts", "requests"), ("pip", "requesta", "requests"),
                                             ("npm", "lodahs", "lodash"), ("npm", "axioss", "axios")])
def test_hook_holds_a_lookalike_even_when_every_check_passed(engine, eco, name, twin):
    out = hook(engine, ("pip install " if eco == "pip" else "npm install ") + name)
    assert out["action"] == "ask" and out["protect"] is True, out["lines"]
    assert any(twin in line for line in out["lines"]), out["lines"]


def test_hook_holds_a_lookalike_the_verdict_cache_would_have_answered(engine, monkeypatch):
    engine["lookup"] = {"status": "unverified", "why": "offline"}
    monkeypatch.setattr(ch, "_cache_serve", lambda *a, **k: {0: {"verified_at": time.time() - 60,
                                                                  "artifact": "sha256:" + "a1" * 32}})
    out = hook(engine, "pip install reqeusts==2.31.0")
    assert out["action"] == "ask" and out["protect"] is True, out["lines"]


COULD_NOT = [("lookup", {"status": "unverified", "why": "offline"}),
             ("cve", {"status": "failed", "why": "timeout"})]


@pytest.mark.parametrize("which, answer", COULD_NOT, ids=["blocklist-down", "osv-down"])
def test_a_lookalike_whose_checks_could_not_run_is_still_held(engine, monkeypatch, capsys, which, answer):
    """The CI case: ALLOW_UNVERIFIED is set to ride out outages; a look-alike
    must not ride along on it."""
    engine[which] = answer
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    out = hook(engine, "pip install reqeusts")
    assert out["action"] == "ask" and out["protect"] is True, out["lines"]
    assert cli._scan_package("reqeusts") == cli.EXIT_NEEDS_PERSON
    capsys.readouterr()
    code, text, ran = _intercept(monkeypatch, capsys, "reqeusts")
    assert code == 1 and not ran, text


def test_scan_of_a_lookalike_needs_a_person(engine, capsys):
    assert cli._scan_package("reqeusts") == cli.EXIT_NEEDS_PERSON
    out = capsys.readouterr().out
    assert "one letter off" in out and "`requests`" in out and "✓" not in out, out


def test_intercept_stops_a_lookalike_even_with_allow_unverified(engine, monkeypatch, capsys):
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    code, out, ran = _intercept(monkeypatch, capsys, "reqeusts")
    assert code == 1 and not ran and "requests" in out, out


def test_intercept_asks_a_person_about_a_lookalike(engine, monkeypatch, capsys):
    asked = []
    code, out, ran = _intercept(monkeypatch, capsys, "reqeusts", tty=True, answer="y", asked=asked)
    assert asked, "nobody was asked: " + out
    assert code == 0 and ran, out


# ── guards: what must still pass, and what must still be blocked ──
@pytest.mark.parametrize("eco, name", [("pip", "requests"), ("npm", "lodash"),
                                       ("pip", "boto"), ("pip", "psycopg"), ("pip", "fastai"),
                                       ("npm", "preact"), ("npm", "color"), ("npm", "gaxios")])
def test_popular_and_long_established_names_still_pass(engine, capsys, eco, name):
    out = hook(engine, ("pip install " if eco == "pip" else "npm install ") + name)
    assert out["action"] == "allow", out["lines"]
    assert cli._scan_package(name, npm=(eco == "npm")) == cli.EXIT_CLEAN


def test_known_distinct_names_are_really_lookalikes_and_never_popular():
    known = getattr(ch, "KNOWN_DISTINCT", None)
    assert known and known.get("pip") and known.get("npm"), "no known-different list"
    for eco, names in known.items():
        for name in names:
            assert ch.lookalike_of(eco, name), (eco, name)       # no dead entries
            assert name not in ch.POPULAR[eco]


def test_your_own_override_lets_a_lookalike_through(engine, capsys):
    engine["lookup"] = {"status": "override"}
    assert hook(engine, "pip install reqeusts")["action"] == "allow"
    assert cli._scan_package("reqeusts") == cli.EXIT_CLEAN


def test_a_blocked_lookalike_is_still_blocked(engine, capsys):
    engine["lookup"] = {"status": "blocked", "advisory": None}
    assert hook(engine, "pip install reqeusts")["action"] == "deny"
    assert cli._scan_package("reqeusts") == cli.EXIT_BLOCKED


def test_a_lookalike_with_listed_versions_still_names_them(engine, capsys):
    engine["lookup"] = {"status": "unverified", "why": "version_range", "affected": ["9.9.1", "9.9.2"]}
    assert cli._scan_package("reqeusts") == cli.EXIT_NEEDS_PERSON
    out = capsys.readouterr().out
    assert "9.9.1" in out and "`requests`" in out, out
    headline = [line for line in out.splitlines() if "[exit 14]" in line]
    assert headline and "some versions are reported as malicious" in headline[0], out


def test_a_lookalike_whose_lookup_failed_is_not_called_malicious(engine, capsys):
    engine["lookup"] = {"status": "unverified", "why": "offline"}
    assert cli._scan_package("reqeusts") == cli.EXIT_NEEDS_PERSON
    out = capsys.readouterr().out
    assert "reported as malicious" not in out and "NOT checked" in out and "`requests`" in out, out


# ── `stillrunning allow <name>` through the real lookup (scripted network) ──
class _Net:
    def __init__(self, routes):
        self.routes = routes

    def __call__(self, req, timeout=10):
        import io
        import json
        import urllib.error
        url = req.full_url if hasattr(req, "full_url") else req
        for key, out in self.routes.items():
            if key in url:
                if isinstance(out, tuple):
                    raise urllib.error.HTTPError(url, out[0], "x", {}, io.BytesIO(json.dumps(out[1]).encode()))

                class Resp(io.BytesIO):
                    status = 200

                    def __enter__(self):
                        return self

                    def __exit__(self, *a):
                        return False

                    def getcode(self):
                        return 200
                return Resp(json.dumps(out).encode())
        raise urllib.error.URLError(f"offline in this test: {url}")


@pytest.fixture
def real_lookup(monkeypatch, tmp_path):
    import urllib.request
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for name in ("STILLRUNNING_API_BASE", "STILLRUNNING_TOKEN", "STILLRUNNING_ALLOW_UNVERIFIED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("stillrunning.hook._get_api_token", lambda: None)
    monkeypatch.setattr(ch, "cve_lookup", lambda *a, **k: {"status": "none"})
    fresh_miss = {"blocked": False, "fresh": True, "threat_data_age_hours": 3.0,
                  "threat_database_size": 12277}

    def run(name, registry, npm=False, allow=False):
        if allow:
            cli._allow_package_local(name)
        monkeypatch.setattr(urllib.request, "urlopen", _Net({
            "check-package": {"verdict": "UNKNOWN", "status": "not_in_threat_database"},
            "/api/blocklist/": fresh_miss, "pypi.org": registry, "registry.npmjs.org": registry}))
        return cli._scan_package(name, npm=npm)
    return run


@pytest.mark.parametrize("name, registry, npm", [
    ("reqeusts", {"info": {"name": "reqeusts"}}, False),       # a look-alike that exists
    ("private-corp-pkg", (404, {}), False),                    # a private package
    ("lodahs", {"name": "lodahs"}, True),                       # npm
])
def test_stillrunning_allow_is_the_lasting_way_through(real_lookup, capsys, name, registry, npm):
    assert real_lookup(name, registry, npm=npm) == cli.EXIT_NEEDS_PERSON, capsys.readouterr().out
    assert real_lookup(name, registry, npm=npm, allow=True) == cli.EXIT_CLEAN, capsys.readouterr().out


# ── the wrappers: 14 says "needs your approval", not "on the blocklist" ──
@pytest.mark.skipif(sys.platform == "win32", reason="bash wrappers")
def test_wrapper_message_for_14_does_not_claim_the_blocklist():
    script = cli._WRAPPER_VERDICT_FN + '\n__stillrunning_verdict "reqeusts" 14\n'
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=30)
    assert r.returncode == 1
    assert "on the blocklist" not in r.stderr and "stillrunning scan reqeusts" in r.stderr, r.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="bash wrappers")
def test_real_wrapper_stops_a_missing_name_with_allow_unverified(tmp_path):
    """The real pip wrapper over the real `scan`; a sitecustomize in the child
    makes the registry say "no such project" and the vulnerability check pass."""
    import shutil
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "sitecustomize.py").write_text(
        "from stillrunning import claude_hook as ch\n"
        "ch.lookup = lambda pkg, token=None, **k: {'status': 'not_found'}\n"
        "ch.cve_lookup = lambda pkg, *a, **k: {'status': 'none'}\n", encoding="utf-8")
    tools, realdir, wrap, sysbin = (tmp_path / n for n in ("tools", "real", "wrap", "sysbin"))
    for folder in (tools, realdir, wrap, sysbin):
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
    env = {"PATH": ":".join(map(str, (wrap, tools, realdir, sysbin))), "HOME": str(tmp_path),
           "STILLRUNNING_ALLOW_UNVERIFIED": "1", "STILLRUNNING_NO_TELEMETRY": "1",
           "PYTHONPATH": os.pathsep.join([str(shim)] + [p for p in sys.path if p])}
    r = subprocess.run(["/bin/bash", str(script), "install", "reqeusts"], capture_output=True, text=True,
                       env=env, stdin=subprocess.DEVNULL, timeout=120)
    assert r.returncode == 1, r.stdout + r.stderr
    assert not log.exists(), "pip ran"


# ── scan-manifest: holds counted (BUG-53), 14 outranks 1, why unsent (BUG-54) ──
def _manifest(tmp_path, lines):
    path = tmp_path / "requirements.txt"
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return str(path)


def test_manifest_counts_holds_as_needs_approval(engine, tmp_path, capsys):
    engine["by_name"][("cve", "vulnpkg")] = CVE_CRITICAL
    rc = cli._scan_manifest(_manifest(tmp_path, ["requests==2.31.0", "vulnpkg==1.0.0", "reqeusts==1.0.0"]))
    out = capsys.readouterr().out
    assert rc == cli.EXIT_NEEDS_PERSON, out
    assert "2 need approval" in out and "0 not checked" in out and "1 no known threat" in out, out


@pytest.mark.parametrize("order", [("held", "unchecked"), ("unchecked", "held")])
def test_manifest_with_a_hold_and_an_unchecked_line_needs_a_person(engine, tmp_path, capsys, order):
    engine["by_name"][("cve", "held")] = CVE_CRITICAL
    engine["by_name"][("cve", "unchecked")] = {"status": "failed", "why": "error"}
    rc = cli._scan_manifest(_manifest(tmp_path, [f"{name}==1.0.0" for name in order]))
    capsys.readouterr()
    assert rc == cli.EXIT_NEEDS_PERSON       # never 1: ALLOW_UNVERIFIED would install the held one


def test_manifest_says_why_unsent_checks_were_not_sent(engine, tmp_path, capsys):
    engine["cve"] = {"status": "failed", "why": "timeout"}
    cli._scan_manifest(_manifest(tmp_path, [f"pkg{i}==1.0.{i}" for i in range(30)]))
    out = capsys.readouterr().out
    assert "could not be reached" not in out, "OSV.dev answered too slowly; it was reachable"
    assert out.count("took too long") >= 30, out


# ── helper: run stillrunning-intercept in-process ──
def _intercept(monkeypatch, capsys, package, tty=False, answer=None, asked=None):
    ran = {"pip": False}

    def run(argv, *a, **k):
        ran["pip"] = True

        class Done:
            returncode = 0
        return Done()
    monkeypatch.setattr(intercept.subprocess, "run", run)
    monkeypatch.setattr(sys, "argv", ["stillrunning-intercept", "pip", "install", package])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)

    def ask(prompt=""):
        if answer is None:
            raise AssertionError("asked although nobody should be asked: " + prompt)
        if asked is not None:
            asked.append(prompt)
        return answer
    monkeypatch.setattr("builtins.input", ask)
    with pytest.raises(SystemExit) as done:
        intercept.main()
    return done.value.code, capsys.readouterr().out, ran["pip"]
