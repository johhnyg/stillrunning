"""BUG-108 (security): a byte order mark (BOM) hid a blocklisted package.

An editor that saves "UTF-8 with BOM" puts EF BB BF before the first line. pip
skips it; stillrunning read it as part of the first name. The hook then asked
instead of blocking, `scan-manifest` said "No packages found" (exit 0), and
`stillrunning-intercept` ran pip without a check. Also here:
- `-rFILE` and `--requirement=FILE` lines inside a file are followed, as pip does;
- a manifest that cannot be read is "couldn't check", never "No packages found";
- a file that includes itself ends in "couldn't check" / ask, not in a crash.
"""
import os
import sys
from pathlib import Path

import pytest

from stillrunning import claude_hook as ch, cli, intercept, manifest, panel

BOM = b"\xef\xbb\xbf"
BAD = "axois"
NESTED = ["-r bad.txt", "-rbad.txt", "--requirement bad.txt", "--requirement=bad.txt",
          "-r bad.txt  # why"]


@pytest.fixture
def here(monkeypatch, tmp_path):
    """An empty project folder; `axois` is on the blocklist, all else is not."""
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    for name in ("STILLRUNNING_ALLOW_UNVERIFIED", "STILLRUNNING_FAIL_CLOSED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("STILLRUNNING_CVE_CHECK", "0")
    monkeypatch.setattr(ch, "lookup", lambda pkg, token=None, **k: (
        {"status": "blocked", "reason": "on the blocklist"} if pkg["name"] == BAD
        else {"status": "ok", "registry": True}))
    monkeypatch.chdir(project)
    return project


def _write(folder, name, body, bom=False):
    path = folder / name
    path.write_bytes((BOM if bom else b"") + body.encode("utf-8"))
    return path


def _hook(command, folder):
    found = ch.parse_install_commands(command, cwd=str(folder))
    return [p["name"] for p in found["packages"]], [u["kind"] for u in found["unverifiable"]]


def _scan(path, capsys):
    rc = cli._scan_manifest(str(path))
    return rc, capsys.readouterr().out


# ── 1. the hook reads past a BOM ──

@pytest.mark.parametrize("command", [
    "pip install -r bom.txt", "pip install --requirement bom.txt", "pip install --requirement=bom.txt",
    "pip install -rbom.txt", "pip install -Ur bom.txt", "pip install -r - < bom.txt", "uv pip sync bom.txt"])
def test_the_hook_sees_the_first_package_behind_a_bom(here, command):
    _write(here, "bom.txt", BAD + "\n", bom=True)
    assert _hook(command, here) == ([BAD], [])


@pytest.mark.parametrize("outer_bom", [False, True])
@pytest.mark.parametrize("line", NESTED)
def test_the_hook_follows_every_nested_spelling(here, line, outer_bom):
    _write(here, "bad.txt", BAD + "\n", bom=True)
    _write(here, "outer.txt", f"{line}\nrequests\n", bom=outer_bom)
    assert _hook("pip install -r outer.txt", here) == ([BAD, "requests"], [])


def test_the_hook_blocks_a_blocklisted_package_behind_a_bom(here):
    _write(here, "bom.txt", BAD + "\n", bom=True)
    verdict = ch.decide("pip install -r bom.txt", cwd=str(here),
                        lookup_fn=lambda pkg, *a, **k: ch.lookup(pkg))
    assert verdict["action"] == "deny", verdict


def test_two_boms_still_ask(here):
    """pip refuses such a file, so nothing is guessed about it."""
    _write(here, "two.txt", "\ufeff" + BAD + "\n", bom=True)
    assert _hook("pip install -r two.txt", here) == ([], ["unparsed"])


# ── 2. every manifest parser reads past a BOM ──

MANIFESTS = {
    "requirements.txt": BAD + "\n",
    "pyproject.toml": f'[project]\nname = "x"\ndependencies = ["{BAD}"]\n',
    "Pipfile": f'[packages]\n{BAD} = "*"\n',
    "package.json": f'{{"dependencies": {{"{BAD}": "1.0.0"}}}}',
    "package-lock.json": f'{{"packages": {{"node_modules/{BAD}": {{"version": "1.0.0"}}}}}}',
    "pnpm-lock.yaml": f"packages:\n  {BAD}@1.0.0:\n",
    "environment.yml": f"dependencies:\n  - pip:\n    - {BAD}\n",
    "pixi.toml": f'[pypi-dependencies]\n{BAD} = "*"\n',
    "poetry.lock": f'[[package]]\nname = "{BAD}"\nversion = "1.0"\n',
    "uv.lock": f'[[package]]\nname = "{BAD}"\nversion = "1.0"\n',
}


@pytest.mark.parametrize("name", sorted(MANIFESTS))
def test_scan_manifest_blocks_behind_a_bom(here, capsys, name):
    rc, out = _scan(_write(here, name, MANIFESTS[name], bom=True), capsys)
    assert rc == cli.EXIT_BLOCKED, out


# ── 3. nested files in scan-manifest ──

@pytest.mark.parametrize("bom", [False, True])
@pytest.mark.parametrize("line", NESTED)
def test_scan_manifest_follows_every_nested_spelling(here, capsys, line, bom):
    _write(here, "bad.txt", BAD + "\n", bom=bom)
    rc, out = _scan(_write(here, "requirements.txt", f"requests\n{line}\n", bom=bom), capsys)
    assert rc == cli.EXIT_BLOCKED, out
    assert "1 blocked" in out and "0 not checked" in out


# ── 4. what cannot be read is never "No packages found" ──

UNREAD = {
    "requirements.txt": "???\n",
    "constraints.txt": "-r missing.txt\n",
    "pyproject.toml": '[project]\ndependencies = ["axois"\n',
    "Pipfile": "[packages]\n\"axois\" = \"*\"\n",
    "package.json": '{"dependencies": {"axois": "1.0.0"',
    "package-lock.json": '{"lockfileVersion": 1, "dependencies": {"axois": {"version": "1.0.0"}}}',
    "npm-shrinkwrap.json": "[]",
    "pnpm-lock.yaml": "packages:\n  /axois/1.0.0:\n    dev: false\n",
    "environment.yml": "dependencies:\n- axois\n",
    "environment.yaml": "dependencies: [axois]\n",
    "pixi.toml": '[feature.test.dependencies]\naxois = "*"\n',
    "poetry.lock": "[[package\nname = axois\n",
    "uv.lock": "not a lock file\n",
}


@pytest.mark.parametrize("name", sorted(UNREAD))
def test_scan_manifest_says_it_could_not_check(here, capsys, name):
    rc, out = _scan(_write(here, name, UNREAD[name]), capsys)
    assert rc == cli.EXIT_ERROR, out
    assert "Couldn't check" in out and "No packages found" not in out


@pytest.mark.parametrize("body, rc", [
    (UNREAD["pyproject.toml"], cli.EXIT_ERROR), ("???\n", cli.EXIT_ERROR),
    ('[tool.poetry.dependencies]\naxois = "*"\n', cli.EXIT_ERROR),
    (MANIFESTS["pyproject.toml"], cli.EXIT_BLOCKED),
    ('[project]\nname = "x"\ndependencies = []  # dependencies\n', 0), ("# none\n", 0)])
def test_without_a_toml_reader(here, capsys, monkeypatch, body, rc):
    """Python 3.10 and older have none: what the simple reader misses is said."""
    for module in ("tomllib", "tomli"):
        monkeypatch.setitem(sys.modules, module, None)
    got, out = _scan(_write(here, "pyproject.toml", body, bom=True), capsys)
    assert got == rc, out


@pytest.mark.parametrize("name", sorted(MANIFESTS))
def test_a_manifest_that_cannot_be_opened_could_not_be_checked(here, capsys, name):
    (here / name).mkdir()           # reading a folder fails, for root too
    rc, out = _scan(here / name, capsys)
    assert rc == cli.EXIT_ERROR, out
    assert "Couldn't check" in out and "No packages found" not in out


def test_one_unread_line_does_not_hide_the_others(here, capsys):
    rc, out = _scan(_write(here, "requirements.txt", "requests\n???\n"), capsys)
    assert rc == cli.EXIT_ERROR, out
    assert "line 2 of requirements.txt" in out and "1 not checked" in out
    rc, out = _scan(_write(here, "requirements.txt", f"{BAD}\n???\n"), capsys)
    assert rc == cli.EXIT_BLOCKED, out


def test_the_file_cannot_write_to_the_terminal(here, capsys):
    _rc, out = _scan(_write(here, "requirements.txt", "?\x1b[2J\n-r a\x1b[2Jb/c\x1b[2J.txt\n"), capsys)
    assert "Couldn't check" in out and "\x1b[2J" not in out


@pytest.mark.parametrize("name, body", [
    ("requirements.txt", "# nothing yet\n\n--pre\n"),
    ("requirements.txt", ""),
    ("pyproject.toml", '[project]\nname = "x"\ndependencies = []\n'),
    ("Pipfile", "[[source]]\nurl = \"x\"\n\n[packages]\n\n[dev-packages]\n# none\n[requires]\npython_version = \"3.12\"\n"),
    ("package.json", '{"name": "x"}'),
    ("package-lock.json", '{"lockfileVersion": 3, "packages": {"": {"name": "x"}}}'),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n  .: {}\n"),
    ("environment.yml", "name: x\nchannels:\n- conda-forge\ndependencies:\n  - pip\n"),
    ("environment.yml", "name: x\ndependencies: []\n"),
    ("pixi.toml", '[project]\nname = "x"\n\n[dependencies]\n'),
    ("poetry.lock", 'package = []\n\n[metadata]\nlock-version = "2.0"\n'),
    ("uv.lock", "version = 1\n"),
])
def test_a_manifest_that_really_is_empty_still_says_so(here, capsys, name, body):
    rc, out = _scan(_write(here, name, body, bom=True), capsys)
    assert rc == 0, out
    assert "No packages found" in out


def test_a_version_on_its_own_line_is_no_unread_line(here, capsys):
    rc, out = _scan(_write(here, "requirements.txt", "requests \\\n  ==2.32.0 \\\n  --hash=sha256:aa\n"), capsys)
    assert rc == 0, out


@pytest.mark.parametrize("body", ["???\n", "-r missing.txt\n", "requests\n???\n"])
def test_the_hook_asks_about_what_it_cannot_read(here, body):
    _write(here, "requirements.txt", body)
    verdict = ch.decide("pip install -r requirements.txt", cwd=str(here),
                        lookup_fn=lambda pkg, *a, **k: ch.lookup(pkg))
    assert verdict["action"] == "ask", verdict


def test_the_panel_calls_it_unreadable(here):
    _write(here, "pyproject.toml", UNREAD["pyproject.toml"])
    rows, packages = panel.project_packages(here)
    assert [row["unreadable"] for row in rows] == [True] and packages == []


# ── stillrunning-intercept ──

@pytest.fixture
def wrapped(here, monkeypatch, capsys):
    """Runs `stillrunning-intercept …`; → (exit code, was the installer started, output)."""
    monkeypatch.setattr(intercept, "check_pypi_package",
                        lambda n: ("BLOCKED", "listed") if n == BAD else ("CLEAN", ""))
    monkeypatch.setattr(intercept, "check_npm_package", intercept.check_pypi_package)
    monkeypatch.setattr(intercept, "_increment_scan_usage", lambda n=1: 0)
    monkeypatch.setattr("shutil.which", lambda name, *a, **k: "/bin/" + name)
    monkeypatch.setattr(sys, "stdin", open(os.devnull))

    def go(*args):
        started = []

        def run(cmd, *a, **k):
            started.append(cmd)
            return type("Done", (), {"returncode": 0})()
        monkeypatch.setattr(intercept.subprocess, "run", run)
        monkeypatch.setattr(sys, "argv", ["stillrunning-intercept", *args])
        with pytest.raises(SystemExit) as stop:
            intercept.main()
        return stop.value.code, bool(started), capsys.readouterr().out
    return go


def test_intercept_blocks_behind_a_bom(here, wrapped):
    _write(here, "bom.txt", BAD + "\n", bom=True)
    rc, started, out = wrapped("pip", "install", "-r", "bom.txt")
    assert (rc, started) == (1, False), out
    assert "BLOCKED" in out


@pytest.mark.parametrize("args, name, body", [
    (("pip", "install", "-r", "reqs.txt"), "reqs.txt", "???\n"),
    (("pip", "install", "-r", "reqs.txt"), "reqs.txt", "requests\n-r missing.txt\n"),
    (("pip", "install", "-r", "reqs.pip"), "reqs.pip", BAD + "\n"),
    (("npm", "install"), "package.json", UNREAD["package.json"]),
])
def test_intercept_stops_on_what_it_cannot_read(here, wrapped, args, name, body):
    _write(here, name, body)
    rc, started, out = wrapped(*args)
    assert (rc, started) == (1, False), out
    assert "NOT CHECKED" in out and name in out


def test_intercept_lets_an_empty_file_through(here, wrapped):
    _write(here, "reqs.txt", "# none\n")
    assert wrapped("pip", "install", "-r", "reqs.txt")[:2] == (0, True)


# ── 5. loops of includes ──

def _loop(folder, kind):
    if kind == "itself":
        _write(folder, "requirements.txt", "requests\n-r requirements.txt\n")
    else:
        _write(folder, "requirements.txt", "requests\n-r b.txt\n")
        _write(folder, "b.txt", "flask\n-r ./c.txt\n")
        _write(folder, "c.txt", "-rrequirements.txt\ndjango\n")
    return folder / "requirements.txt"


@pytest.mark.parametrize("kind", ["itself", "three files"])
def test_scan_manifest_stops_at_a_loop(here, capsys, kind):
    rc, out = _scan(_loop(here, kind), capsys)
    assert rc == cli.EXIT_ERROR, out
    assert "Couldn't check" in out and "loop" in out
    assert f"{1 if kind == 'itself' else 3} no known threat" in out


def test_a_loop_does_not_hide_a_blocked_package(here, capsys):
    rc, out = _scan(_write(here, "requirements.txt", f"-r requirements.txt\n{BAD}\n"), capsys)
    assert rc == cli.EXIT_BLOCKED, out


@pytest.mark.parametrize("kind, reads", [("itself", 1), ("three files", 3)])
def test_the_hook_stops_at_a_loop_and_asks(here, kind, reads):
    _loop(here, kind)
    opened = []

    def read(path):
        opened.append(path)
        return ch._default_read(path)
    found = ch.parse_install_commands("pip install -r requirements.txt", cwd=str(here), read_file=read)
    assert [u["kind"] for u in found["unverifiable"]] == ["requirements_unread"]
    assert len(opened) == reads


def test_the_same_file_twice_is_no_loop(here, capsys):
    _write(here, "base.txt", "requests\n")
    _write(here, "a.txt", "-r base.txt\n")
    path = _write(here, "requirements.txt", "-r base.txt\n-r a.txt\n")
    assert _scan(path, capsys)[0] == 0
    assert _hook("pip install -r requirements.txt", here)[1] == []


def test_many_includes_of_the_same_files_stay_quick(here, monkeypatch):
    """Each file is read once. Two lines on each of 8 levels were 511 reads,
    and every level more doubled that."""
    for n in range(8):
        _write(here, f"r{n}.txt", f"-r r{n + 1}.txt\n-r r{n + 1}.txt\n")
    _write(here, "r8.txt", BAD + "\n")
    reads, read_text = [], Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: (reads.append(self), read_text(self, *a, **k))[1])
    assert {s.name for s in manifest.parse_manifest(here / "r0.txt")} == {BAD}
    assert len(reads) == 9
