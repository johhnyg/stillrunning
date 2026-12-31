"""BUG-139, 140, 141, 143 and 145: a listed package or version that was named in a way
one of the checks did not read, and messages that did not say what to do.

Every test goes through a door a user has: the Claude Code hook, `scan-manifest`,
`stillrunning-intercept` (up to the real engine call, `ch.lookup`) or the terminal pip
wrapper. `vpkg` stands for a package of which only version 1.0.0 is listed.
"""
import os
import sqlite3
import sys
import time

import pytest

from stillrunning import claude_hook as ch, cli, intercept
from test_bug108_bom_and_unread_manifests import BAD, _scan, _write
from test_s135_claude_hook import run_wrapper

bash = pytest.mark.skipif(os.name == "nt", reason="bash wrapper")


def _judge(pkg, token=None, **_):
    """The blocklist: `axois` whole, `vpkg` and `@scope/pkg` at 1.0.0 only."""
    name, version = ch.normalize(pkg["eco"], pkg["name"]), pkg.get("version")
    if name in (BAD, "@scope/evil") or (name in ("vpkg", "v-pkg", "@scope/pkg") and version == "1.0.0"):
        return {"status": "blocked", "advisory": None, "registry": True}
    if name in ("vpkg", "v-pkg", "@scope/pkg") and not version and (pkg.get("spec") or pkg.get("uncertain")):
        return {"status": "unverified", "why": "version_range", "affected": ["1.0.0"], "registry": True}
    return {"status": "ok", "registry": True}


@pytest.fixture
def here(monkeypatch, tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    for name in ("STILLRUNNING_ALLOW_UNVERIFIED", "STILLRUNNING_FAIL_CLOSED", "PIP_CONSTRAINT", "PIP_REQUIREMENT",
                 "PIP_GROUP", "PIP_REQUIREMENTS_FROM_SCRIPT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("STILLRUNNING_CVE_CHECK", "0")
    monkeypatch.setattr(ch, "lookup", _judge)
    monkeypatch.chdir(project)
    return project


@pytest.fixture
def listed_offline(monkeypatch, tmp_path):
    """This machine's own list has `deep-dep` at 6.6.6 and all of `deep-evil`."""
    path = tmp_path / "list.sqlite"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE entries (eco TEXT, name TEXT, versions TEXT, advisory TEXT, PRIMARY KEY (eco, name))")
    conn.executemany("INSERT INTO entries VALUES ('pip', ?, ?, NULL)", [("deep-dep", "==6.6.6"), ("deep-evil", "*")])
    conn.commit()
    conn.close()
    monkeypatch.setattr(ch, "_offline_db", lambda: ("ok", str(path)))

    def lookup(pkg, token=None, **_):
        off = ch._offline_lookup(pkg["eco"], pkg["name"], pkg.get("version"))
        return off if off and off["status"] == "blocked" else _judge(pkg)
    monkeypatch.setattr(ch, "lookup", lookup)


def _hook(command, folder, env=None):
    """→ (allow | ask | deny, what the user sees)"""
    seen = []

    def lookup(pkg, *_a, **_k):
        seen.append((pkg["name"], pkg.get("version")))
        return ch.lookup(pkg)
    answer = ch.decide(command, cwd=str(folder), env=env or {}, lookup_fn=lookup)
    return answer["action"], seen


@pytest.fixture
def intercepted(here, monkeypatch, capsys):
    """Runs `stillrunning-intercept …` with the real engine; → (was the installer
    started, output, what the blocklist was asked)."""
    monkeypatch.setattr(intercept, "_increment_scan_usage", lambda n=1: 0)
    monkeypatch.setattr("shutil.which", lambda name, *a, **k: "/bin/" + name)
    monkeypatch.setattr(sys, "stdin", open(os.devnull))

    def go(*args):
        started, asked, judge = [], [], ch.lookup
        monkeypatch.setattr(intercept.subprocess, "run", lambda cmd, *a, **k: (
            started.append(cmd), type("Done", (), {"returncode": 0})())[1])
        monkeypatch.setattr(sys, "argv", ["stillrunning-intercept", *args])
        with monkeypatch.context() as patch:
            patch.setattr(ch, "lookup", lambda pkg, *a, **k: (
                asked.append((pkg["name"], pkg.get("version"))), judge(pkg))[1])
            with pytest.raises(SystemExit):
                intercept.main()
        return bool(started), capsys.readouterr().out, asked
    return go


# ── BUG-139: the version a constraints file pins ──

PINNED = {
    "-c after the name": {"r.txt": "vpkg\n-c p.txt\n"},
    "-c before the name": {"r.txt": "-c p.txt\nvpkg\n"},
    "-c in a nested file": {"r.txt": "vpkg\n-r n.txt\n", "n.txt": "-c p.txt\n"},
    "a range and a pin": {"r.txt": "vpkg>=0.5\n-c p.txt\n"},
    "extras": {"r.txt": "vpkg[x]\n-c p.txt\n"},
}


@pytest.mark.parametrize("files", PINNED.values(), ids=PINNED)
def test_a_listed_pin_is_blocked_wherever_c_stands(here, intercepted, capsys, files):
    _write(here, "p.txt", "vpkg==1.0.0\n")
    for name, body in files.items():
        _write(here, name, body)
    assert _hook("pip install -r r.txt", here)[0] == "deny"
    assert _scan(here / "r.txt", capsys)[0] == cli.EXIT_BLOCKED
    started, out, _ = intercepted("pip", "install", "-r", "r.txt")
    assert not started and "BLOCKED" in out, out


@pytest.mark.parametrize("args", [
    ["vpkg", "-c", "p.txt"], ["-c", "p.txt", "vpkg"], ["-cp.txt", "vpkg"], ["vpkg", "--constraint=p.txt"],
    ["-r", "v.txt", "-c", "p.txt"], ["-c", "p.txt", "-r", "v.txt"], ["vpkg", "-r", "only-c.txt"],
    ["-r", "v.txt", "-r", "only-c.txt"], ["-r", "only-c.txt", "-r", "v.txt"]], ids=" ".join)
def test_a_listed_pin_on_the_command_line_is_blocked(here, intercepted, args):
    _write(here, "p.txt", "vpkg==1.0.0\n")
    _write(here, "v.txt", "vpkg\n")
    _write(here, "only-c.txt", "-c p.txt\n")
    assert _hook("pip install " + " ".join(args), here)[0] == "deny"
    started, out, _ = intercepted("pip", "install", *args)
    assert not started and "BLOCKED" in out, out


def test_a_listed_pin_from_the_variable_is_blocked(here, intercepted, monkeypatch):
    _write(here, "p.txt", "vpkg==1.0.0\n")
    assert _hook("PIP_CONSTRAINT=p.txt pip install vpkg", here)[0] == "deny"
    assert _hook("pip install vpkg", here, {"PIP_CONSTRAINT": "p.txt"})[0] == "deny"
    monkeypatch.setenv("PIP_CONSTRAINT", "p.txt")
    started, out, _ = intercepted("pip", "install", "vpkg")
    assert not started and "BLOCKED" in out, out


@pytest.mark.parametrize("name, pin", [("v.pkg", "v-pkg"), ("v-pkg", "v_pkg"), ("V_Pkg", "v.pkg"), ("v-pkg", "v--pkg")])
def test_names_are_compared_as_pip_does(here, intercepted, capsys, name, pin):
    _write(here, "p.txt", f"{pin}==1.0.0\n")
    _write(here, "r.txt", f"{name}\n-c p.txt\n")
    assert _hook("pip install -r r.txt", here)[0] == "deny"
    assert _scan(here / "r.txt", capsys)[0] == cli.EXIT_BLOCKED
    assert not intercepted("pip", "install", "-r", "r.txt")[0]


def test_a_second_pin_does_not_hide_the_first(here, intercepted, capsys):
    _write(here, "p.txt", "vpkg==1.0.0; python_version<'4'\nvpkg==2.0.0; python_version>='4'\n")
    _write(here, "r.txt", "vpkg\n-c p.txt\n")
    assert _hook("pip install -r r.txt", here)[0] == "deny"
    assert _scan(here / "r.txt", capsys)[0] == cli.EXIT_BLOCKED
    assert not intercepted("pip", "install", "-r", "r.txt")[0]


def test_a_range_in_a_constraints_file_asks(here, intercepted, capsys):
    _write(here, "p.txt", "vpkg<2\n")
    _write(here, "r.txt", "vpkg\n-c p.txt\n")
    assert _hook("pip install -r r.txt", here)[0] == "ask"
    assert _scan(here / "r.txt", capsys)[0] == cli.EXIT_NEEDS_PERSON
    started, out, _ = intercepted("pip", "install", "-r", "r.txt")
    assert not started and "BLOCKED" not in out, out


def test_a_range_is_a_finding_the_opt_out_does_not_wave_through(here, intercepted, monkeypatch):
    monkeypatch.setenv("STILLRUNNING_ALLOW_UNVERIFIED", "1")
    assert not intercepted("pip", "install", "vpkg<2")[0]


@pytest.mark.parametrize("body", ["vpkg\n-c p.txt\n", "-c p.txt\nvpkg\n", "vpkg==2.0.0\n-c p.txt\n", "flask\n-c p.txt\n"])
def test_a_clean_pin_asks_nothing(here, intercepted, capsys, body):
    _write(here, "p.txt", "vpkg==2.0.0\nurllib3<3\n")
    _write(here, "r.txt", body)
    action, seen = _hook("pip install -r r.txt", here)
    assert action == "allow" and len(seen) == 1, seen
    assert _scan(here / "r.txt", capsys)[0] == 0
    assert intercepted("pip", "install", "-r", "r.txt")[0]


def test_one_commands_pins_do_not_reach_the_next(here):
    _write(here, "p.txt", "vpkg==1.0.0\n")
    assert _hook("pip install flask -c p.txt; pip install vpkg", here)[0] == "allow"
    assert _hook("pip install vpkg; pip install vpkg -c p.txt", here)[0] == "deny"
    _write(here, "ok.txt", "vpkg==2.0.0\n")
    for command in ("pip install vpkg -c ok.txt; pip install vpkg", "pip install vpkg; pip install vpkg -c ok.txt"):
        assert sorted(_hook(command, here)[1], key=str) == [("vpkg", "2.0.0"), ("vpkg", None)]


def test_a_pre_switch_after_the_name_counts_too(here):
    _write(here, "r.txt", "vpkg\n--pre\n")
    assert _hook("pip install -r r.txt", here)[0] == "ask"


# ── pins of packages nobody names: this machine's own list only ──

@pytest.mark.parametrize("pin", ["deep-dep==6.6.6", "Deep_Dep == 6.6.6", "deep.dep===6.6.6", "deep-evil==0.1", f"{BAD}==1.0"])
def test_a_listed_pin_nobody_names_is_blocked(here, listed_offline, intercepted, capsys, pin):
    _write(here, "p.txt", f"urllib3==2.0\n{pin}\nidna<4\n")
    _write(here, "r.txt", "flask\n-c p.txt\n")
    assert _hook("pip install -r r.txt", here)[0] == "deny"
    assert _hook("pip install flask -c p.txt", here)[0] == "deny"
    assert _scan(here / "r.txt", capsys)[0] == cli.EXIT_BLOCKED
    for args in (["-r", "r.txt"], ["flask", "-c", "p.txt"]):
        started, out, _ = intercepted("pip", "install", *args)
        assert not started and "BLOCKED" in out, out


def test_other_pins_nobody_names_are_not_looked_up(here, listed_offline, intercepted, capsys, monkeypatch):
    _write(here, "p.txt", "urllib3==2.0\ndeep-dep==6.6.5\ndeep-dep<9\nidna<4\n")
    _write(here, "r.txt", "flask\n-c p.txt\n")
    assert _hook("pip install -r r.txt", here) == ("allow", [("flask", None)])
    asked = []
    monkeypatch.setattr(cli, "_check_one", lambda eco, name, *a, _real=cli._check_one, **k: (
        asked.append(name), _real(eco, name, *a, **k))[1])
    assert _scan(here / "r.txt", capsys)[0] == 0 and asked == ["flask"]
    started, _, asked = intercepted("pip", "install", "-r", "r.txt")
    assert started and asked == [("flask", None)]


def test_a_large_constraints_file_stays_fast(here, listed_offline, capsys):
    known = here.parent / "home" / ".stillrunning"
    known.mkdir()
    (known / "known_bad_packages.json").write_text(
        '{"pip": {%s}}' % ", ".join(f'"bad-{n}": 1' for n in range(20000)), encoding="utf-8")
    _write(here, "p.txt", "".join(f"some-package-{n}==1.{n}\n" for n in range(20000)) + "deep-dep==6.6.6\n")
    _write(here, "r.txt", "flask\n-c p.txt\n")
    start = time.monotonic()
    assert _hook("pip install -r r.txt", here)[0] == "deny"
    assert _scan(here / "r.txt", capsys)[0] == cli.EXIT_BLOCKED
    assert time.monotonic() - start < 15         # about 1 s each; the hook has 25 s in all


# ── BUG-140: pip's newer ways to name packages (the spellings pip 26.3 accepts) ──

GROUPS = [["--group", "dev"], ["--group=dev"], ["--g", "dev"], ["--gro=dev"], ["six", "--group", "dev"],
          ["-r", "ok.txt", "--group", "dev"], ["--group", "pyproject.toml:dev"], ["six", "--group=dev"]]
SCRIPTS = [["--requirements-from-script", "s.py"], ["six", "--requirements-from-script=s.py"],
           ["--requirements-", "s.py"], ["--requirements-from", "s.py"], ["--requirements", "s.py"],
           ["--requirements=s.py"]]
SCRIPT = f'# /// script\n# dependencies = ["{BAD}"]\n# ///\n'


@pytest.fixture
def groups(here):
    _write(here, "ok.txt", "six\n")
    _write(here, "s.py", SCRIPT)
    _write(here, "pyproject.toml", f'[dependency-groups]\ndev = ["{BAD}"]\n')
    return here


@pytest.mark.parametrize("args", GROUPS + SCRIPTS, ids=" ".join)
def test_the_hook_asks_about_a_list_it_does_not_read(groups, args):
    assert _hook("pip install " + " ".join(args), groups)[0] == "ask"


@pytest.mark.parametrize("name", ["PIP_GROUP", "PIP_REQUIREMENTS_FROM_SCRIPT"])
def test_the_hook_asks_when_a_variable_names_the_list(groups, name):
    assert _hook(f"{name}=x pip install six", groups)[0] == "ask"
    assert _hook("pip install six", groups, {name: "x"})[0] == "ask"
    assert _hook("npm install lodash", groups, {name: "x"})[0] == "allow"


@pytest.mark.parametrize("command", ["uv add --group dev six", "poetry add --group dev six", "pdm add -G dev six"])
def test_a_group_to_add_to_asks_nothing(here, command):
    assert _hook(command, here)[0] == "allow"


@pytest.mark.parametrize("args", GROUPS, ids=" ".join)
def test_intercept_reads_the_groups(groups, intercepted, args):
    started, out, _ = intercepted("pip", "install", *args)
    assert not started and "BLOCKED" in out, out
    _write(groups, "pyproject.toml", '[dependency-groups]\ndev = ["six"]\n')
    started, out, asked = intercepted("pip", "install", *args)
    assert started and [name for name, _ in asked] == ["six"], (out, asked)


@pytest.mark.parametrize("args", SCRIPTS, ids=" ".join)
def test_intercept_stops_at_a_script(groups, intercepted, args):
    started, out, _ = intercepted("pip", "install", *args)
    assert not started and "NOT CHECKED" in out, out


@pytest.mark.parametrize("name", ["PIP_GROUP", "PIP_REQUIREMENTS_FROM_SCRIPT"])
def test_intercept_reads_the_variables(groups, intercepted, monkeypatch, name):
    monkeypatch.setenv(name, "dev")
    assert not intercepted("pip", "install", "six")[0]


@bash
@pytest.mark.parametrize("args", GROUPS, ids=" ".join)
def test_the_wrapper_scans_the_groups_file(tmp_path, args):
    _, calls = run_wrapper(tmp_path, "pip", ["install", *args])
    assert any(call.startswith("scan-manifest pyproject.toml") for call in calls), calls
    assert "scan dev" not in calls


@bash
@pytest.mark.parametrize("args", SCRIPTS[:4], ids=" ".join)
def test_the_wrapper_stops_at_a_script(tmp_path, args):
    r, calls = run_wrapper(tmp_path, "pip", ["install", *args])
    assert r.returncode == 1 and not any(call.startswith("RAN") for call in calls), calls
    assert "script" in r.stderr


@bash
@pytest.mark.parametrize("name", ["PIP_GROUP", "PIP_REQUIREMENTS_FROM_SCRIPT"])
def test_the_wrapper_reads_the_variables(tmp_path, name):
    r, calls = run_wrapper(tmp_path, "pip", ["install", "six"], env={name: "dev"})
    if name == "PIP_GROUP":
        assert any(call.startswith("scan-manifest pyproject.toml") for call in calls), calls
    else:
        assert r.returncode == 1 and not any(call.startswith("RAN") for call in calls), calls


def test_a_scripts_list_read_as_a_requirements_file_is_no_pass(groups, capsys):
    """pip 26 takes `--requirements s.py` as a script; its list stands in comments."""
    _write(groups, "s.txt", SCRIPT)
    rc, out = _scan(groups / "s.txt", capsys)
    assert rc == cli.EXIT_ERROR and "Couldn't check" in out, out


# ── the terminal wrapper, end to end with the real scan ──

@bash
@pytest.mark.parametrize("args", [["-r", "v.txt", "-c", "p.txt"], ["-c", "p.txt", "-r", "v.txt"], ["vpkg", "-c", "p.txt"],
                                  ["vpkg", "-r", "only-c.txt"], ["-r", "v.txt", "-r", "only-c.txt"]], ids=" ".join)
def test_the_wrappers_scans_together_find_the_pin(here, tmp_path, capsys, monkeypatch, args):
    """Each `scan` / `scan-manifest` the wrapper runs is replayed through the real command."""
    _write(here, "p.txt", "vpkg==1.0.0\n")
    _write(here, "v.txt", "vpkg\n")
    _write(here, "only-c.txt", "-c p.txt\n")
    monkeypatch.setattr("stillrunning.funnel.track_first_scan", lambda code: None)
    _, calls = run_wrapper(tmp_path, "pip", ["install", *args])
    codes = []
    for call in calls:
        if not call.startswith("RAN"):
            monkeypatch.setattr(sys, "argv", ["stillrunning", *call.split()])
            with pytest.raises(SystemExit) as stop:
                cli.main_cli()
            codes.append(stop.value.code)
    assert cli.EXIT_BLOCKED in codes, (calls, codes, capsys.readouterr())


# ── BUG-141: the version named is the version checked ──

@pytest.mark.parametrize("args", [
    ("pip", "install", "vpkg==1.0.0"), ("pip", "install", "vpkg===1.0.0"), ("pip", "install", "vpkg[x]==1.0.0"),
    ("uv", "add", "vpkg==1.0.0"), ("poetry", "add", "vpkg@1.0.0"), ("pip", "install", "-r", "r.txt"),
    ("npm", "install", "vpkg@1.0.0"), ("npm", "install", "other@npm:vpkg@1.0.0"), ("npm", "install"),
    ("poetry", "install")], ids=" ".join)
def test_intercept_checks_the_version_named(here, intercepted, args):
    _write(here, "r.txt", "vpkg==1.0.0\n")
    if args == ("npm", "install"):
        _write(here, "package.json", '{"dependencies": {"vpkg": "1.0.0"}}')
    if args == ("poetry", "install"):
        _write(here, "pyproject.toml", '[tool.poetry.dependencies]\nvpkg = "1.0.0"\n')
    started, out, asked = intercepted(*args)
    assert ("vpkg", "1.0.0") in asked and not started and "BLOCKED" in out, (asked, out)


@pytest.mark.parametrize("args", [("pip", "install", "vpkg==2.0.0"), ("pip", "install", "vpkg"), ("npm", "install", "vpkg@2.0.0"),
                                  ("npm", "install", "vpkg@latest"), ("pip", "install", "flask>=2", "six~=1.0")], ids=" ".join)
def test_intercept_starts_a_clean_version(intercepted, args):
    started, out, _ = intercepted(*args)
    assert started, out


@pytest.mark.parametrize("args", [("npm", "install", "vpkg@^1.0.0"), ("pip", "install", "vpkg>=0.5"), ("pip", "install", "vpkg~=1.0")])
def test_intercept_does_not_take_a_range_for_the_latest(intercepted, args):
    assert not intercepted(*args)[0]


MANIFESTS = {
    "[project]": ("pyproject.toml", '[project]\ndependencies = ["vpkg==1.0.0"]\n'),
    "[project] with a marker": ("pyproject.toml", '[project]\ndependencies = ["vpkg[x] == 1.0.0 ; python_version > \'3\'"]\n'),
    "extras": ("pyproject.toml", '[project.optional-dependencies]\nx = ["vpkg==1.0.0"]\n'),
    "group": ("pyproject.toml", '[dependency-groups]\nx = ["vpkg==1.0.0"]\n'),
    "build": ("pyproject.toml", '[build-system]\nrequires = ["vpkg==1.0.0"]\n'),
    "poetry": ("pyproject.toml", '[tool.poetry.dependencies]\nvpkg = "1.0.0"\n'),
    "poetry ==": ("pyproject.toml", '[tool.poetry.group.dev.dependencies]\nvpkg = "==1.0.0"\n'),
    "poetry table": ("pyproject.toml", '[tool.poetry.dependencies]\nvpkg = {version = "1.0.0", extras = ["x"]}\n'),
    "poetry list": ("pyproject.toml", '[tool.poetry.dependencies]\nvpkg = [{version = "2.0", python = "<3"}, {version = "1.0.0"}]\n'),
    "uv": ("pyproject.toml", '[tool.uv]\ndev-dependencies = ["vpkg==1.0.0"]\n'),
    # BUG-141 as well: the same gap in two more formats
    "Pipfile": ("Pipfile", '[packages]\nvpkg = "==1.0.0"\n'),
    "Pipfile, quoted": ("Pipfile", '[dev-packages]\n"vpkg" = "==1.0.0"\n'),
    "Pipfile, table": ("Pipfile", '[packages]\nvpkg = {version = "==1.0.0", extras = ["x"]}\n'),
    "Pipfile, dotted table": ("Pipfile", '[packages.vpkg]\nversion = "==1.0.0"\n'),
    "Pipfile, own category": ("Pipfile", '[docs]\nvpkg = "==1.0.0"\n'),
    "environment.yml": ("environment.yml", "dependencies:\n  - pip:\n    - vpkg==1.0.0\n"),
    "environment.yml, quoted": ("environment.yml", "dependencies:\n  - pip:\n    - \"vpkg[x]==1.0.0\"  # why\n"),
}


@pytest.mark.parametrize("name, body", MANIFESTS.values(), ids=MANIFESTS)
def test_scan_manifest_keeps_the_version(here, capsys, name, body):
    rc, out = _scan(_write(here, name, body), capsys)
    assert rc == cli.EXIT_BLOCKED, out
    assert _scan(_write(here, name, body.replace("1.0.0", "2.0.0")), capsys)[0] == 0


@pytest.mark.parametrize("name, body", [MANIFESTS["[project]"], MANIFESTS["Pipfile"], MANIFESTS["Pipfile, quoted"],
                                        MANIFESTS["Pipfile, table"]])
def test_the_version_is_kept_without_a_toml_reader(here, capsys, monkeypatch, name, body):
    for module in ("tomllib", "tomli"):
        monkeypatch.setitem(sys.modules, module, None)
    assert _scan(_write(here, name, body), capsys)[0] == cli.EXIT_BLOCKED


@pytest.mark.parametrize("name, body", [
    ("pyproject.toml", '[project]\ndependencies = ["vpkg>=0.5"]\n'),
    ("pyproject.toml", '[tool.poetry.dependencies]\nvpkg = "^1.0"\n'),
    ("pyproject.toml", '[tool.poetry.dependencies]\nvpkg = "~1.0"\n'),
    ("pyproject.toml", '[tool.poetry.dependencies]\nvpkg = "1.*"\n'),
    ("pyproject.toml", '[tool.poetry.dependencies]\nvpkg = ">=0.5,<2 || 3.0"\n'),
    ("Pipfile", '[packages]\nvpkg = "~=1.0"\n'),
    ("environment.yml", "dependencies:\n  - pip:\n    - vpkg<2\n"),
])
def test_a_range_in_a_manifest_is_not_the_latest_version(here, capsys, name, body):
    assert _scan(_write(here, name, body), capsys)[0] == cli.EXIT_NEEDS_PERSON


@pytest.mark.parametrize("name, body", [
    ("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.9"\nflask = "*"\nsix = {git = "https://x.example/six"}\n'),
    ("Pipfile", '[[source]]\nurl = "https://pypi.org/simple"\nname = "pypi"\n[packages]\nflask = "*"\n'
                '[scripts]\nstart = "python x.py"\n[requires]\npython_version = "3.12"\n'),
])
def test_ordinary_manifests_still_pass(here, capsys, name, body):
    rc, out = _scan(_write(here, name, body), capsys)
    assert rc == 0, out


# ── BUG-143: a message says what to do ──

def test_a_custom_index_says_why_and_what_to_do(here, capsys):
    _, out = _scan(_write(here, "r.txt", "--extra-index-url https://u:secret@download.example/whl\nflask\n"), capsys)
    assert "custom package index" in out and "public registry" in out and "review" in out, out
    assert "secret" not in out


@bash
def test_the_wrapper_does_not_blame_the_network_for_a_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "r.txt").write_text("-i https://download.example\n", encoding="utf-8")
    r, _ = run_wrapper(tmp_path, "pip", ["install", "-r", "r.txt"], scan_rc=1)
    assert r.returncode == 1 and "offline" not in r.stderr, r.stderr
    assert "stillrunning scan-manifest r.txt" in r.stderr
    r, _ = run_wrapper(tmp_path, "pip", ["install", "six"], scan_rc=1)
    assert "offline or server error" in r.stderr


# ── BUG-145: scoped npm names ──

@pytest.mark.parametrize("manager, verb", [("npm", "install"), ("npm", "i"), ("pnpm", "add"), ("bun", "add")])
@pytest.mark.parametrize("name", ["@scope/evil", "@scope/evil@3.1.0", "@scope/pkg@1.0.0"])
def test_intercept_looks_scoped_names_up(intercepted, manager, verb, name):
    started, out, asked = intercepted(manager, verb, name)
    assert not started and "BLOCKED" in out, (out, asked)
    assert [asked_name for asked_name, _ in asked] == ["@" + name[1:].split("@")[0]]


def test_a_clean_scoped_name_is_started(intercepted):
    started, out, asked = intercepted("npm", "install", "@types/node@20.1.0", "lodash")
    assert started and sorted(asked) == [("@types/node", "20.1.0"), ("lodash", None)], (out, asked)
