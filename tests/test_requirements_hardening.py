"""BUG-121 to BUG-127: what pip reads in a requirements file, stillrunning reads
too, or it says that it could not (security).

One reader (`stillrunning/reqfile.py`) takes pip's steps in pip's order. The hook
asks about everything it does not know; `scan-manifest` says "Couldn't check"
(exit 1) and `stillrunning-intercept` stops. The tests go through the hook,
`scan-manifest`, `stillrunning-intercept` and the terminal pip wrapper.
"""
import os
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

from stillrunning import claude_hook as ch, cli, reqfile
from stillrunning.manifest import read_manifest
from test_bug108_bom_and_unread_manifests import BAD, _hook, _scan, _write, here, wrapped  # noqa: F401
from test_s135_claude_hook import run_wrapper

EVIL = "https://evil.example/simple"
DEFAULT = ["https://pypi.org/simple", "https://pypi.org/simple/", "https://PyPI.org/Simple",
           "HTTPS://PYPI.ORG/SIMPLE/"]
NOT_DEFAULT = ["http://pypi.org/simple", "https://pypi.org/simple/x", "https://pypi.org/simple//",
               "https://pypi.org@evil.example/simple", "https://u:p@pypi.org/simple",
               "https://pypi.org.evil.example/simple", "https://pypi.org/simple?x=1", "https://pypi.org:444/simple"]


@pytest.fixture
def bad(here):  # noqa: F811
    _write(here, "bad.txt", BAD + "\n")
    return here


def _decide(command, folder):
    return ch.decide(command, cwd=str(folder), lookup_fn=lambda pkg, *a, **k: ch.lookup(pkg))["action"]


# ── what pip installs from is followed ──

FOLLOWED = {
    "split option": "--requi\\\nrement bad.txt\n",
    "split short option": "-\\\nr bad.txt\n",
    "split name": f"{BAD[:3]}\\\n{BAD[3:]}\n",
    "file on the next line": "-r \\\nbad.txt\n",
    "split file name": "-r ba\\\nd.txt\n",
    "extras on the next line": f"{BAD}\\\n[extra]\n",
    "-r in a constraints file": "-c c.txt\n",
    "--constraint": "--constraint c.txt\n",
    "--constraint=": "--constraint=c.txt\n",
    "-cFILE": "-cc.txt\n",
    "--cons": "--cons c.txt\n",
    "--pre -c": "--pre -c c.txt\n",
    "form feed ends a line": f"flask\x0c{BAD}\n",
    "line separator ends a line": f"flask\u2028{BAD}\n",
}


@pytest.mark.parametrize("body", FOLLOWED.values(), ids=FOLLOWED)
def test_every_reader_finds_the_package(bad, wrapped, capsys, body):  # noqa: F811
    _write(bad, "c.txt", "-r bad.txt\n")
    path = _write(bad, "requirements.txt", "requests\n" + body)
    names, asks = _hook("pip install -r requirements.txt", bad)
    assert BAD in names and not asks
    assert _decide("pip install -r requirements.txt", bad) == "deny"
    rc, out = _scan(path, capsys)
    assert rc == cli.EXIT_BLOCKED and "0 not checked" in out, out
    rc, started, out = wrapped("pip", "install", "-r", "requirements.txt")
    assert (rc, started) == (1, False) and "BLOCKED" in out, out


# ── what cannot be known is said, never passed ──

UNKNOWN = {
    "custom index": f"-i {EVIL}\n",
    "custom index after --pre": f"--pre --extra-index-url {EVIL}\n",
    "short form of --extra-index-url": f"--extra-index {EVIL}\n",
    "short form of --index-url": f"--ind {EVIL}\n",
    "hidden --pypi-url": f"--pypi-url={EVIL}\n",
    "find-links": "--find-links https://evil.example/\n",
    "short form of --find-links": "--find https://evil.example/\n",
    "-iURL": f"-i{EVIL}\n",
    "split index option": f"--index-\\\nurl {EVIL}\n",
    "index in a constraints file": "-c idx.txt\n",
    "web address in a constraints file": "-c url.txt\n",
    "missing constraints file": "-c nowhere.txt\n",
    "constraints file that loops": "-c loop.txt\n",
    "constraints file on the web": "-c https://evil.example/c.txt\n",
    "requirements file on the web": "-r https://evil.example/r.txt\n",
    "requirements file as file:": "-r file:///nowhere/r.txt\n",
    "unknown option": "--frobnicate\n",
    "unknown short option": "-Z\n",
    "ambiguous option": "--re bad.txt\n",
    "switch with a value": "--pre=yes\n",
    "option without its value": "--index-url\n",
    "word left over": "--pre flask\n",
    "broken quote": '--no-binary ":all:\n',
    "variable in a name": "${PACKAGE}\n",
    "variable in a file name": "-r ${WHERE}/bad.txt\n",
    "variable in an address": "--extra-index-url https://${TOKEN}@pypi.org/simple\n",
    "text after a name": "flask extra words\n",
}


@pytest.mark.parametrize("body", UNKNOWN.values(), ids=UNKNOWN)
def test_every_reader_says_it_could_not_check(bad, wrapped, capsys, body):  # noqa: F811
    _write(bad, "idx.txt", f"--extra-index-url {EVIL}\n")
    _write(bad, "url.txt", "requests @ https://evil.example/requests-1.0-py3-none-any.whl\n")
    _write(bad, "loop.txt", "-c loop.txt\n")
    path = _write(bad, "requirements.txt", "requests\n" + body)
    names, asks = _hook("pip install -r requirements.txt", bad)
    assert "requests" in names and asks
    assert _decide("pip install -r requirements.txt", bad) == "ask"
    rc, out = _scan(path, capsys)
    assert rc == cli.EXIT_ERROR and "Couldn't check" in out, out
    rc, started, out = wrapped("pip", "install", "-r", "requirements.txt")
    assert (rc, started) == (1, False) and "NOT CHECKED" in out, out


@pytest.mark.parametrize("body", UNKNOWN.values(), ids=UNKNOWN)
def test_what_is_unknown_does_not_hide_a_blocked_package(bad, capsys, body):
    path = _write(bad, "requirements.txt", body + BAD + "\n")
    assert _scan(path, capsys)[0] == cli.EXIT_BLOCKED
    assert _decide("pip install -r requirements.txt", bad) == "deny"


COOKIES = {
    "first line": b"# -*- coding: utf-7 -*-\nrequests\n",
    "second line": b"# mine\n# coding=utf-7\nrequests\n",
    "moved down by carriage returns": b"# a\r# b\r# c\r# coding: utf-7\nrequests\n",
    "after a name and a carriage return": b"# a\rflask # coding: utf-7\nrequests\n",
    "another code": b"# coding: utf_16_le\nrequests\n",
}
NOT_UTF8 = {"UTF-16": "requests\n".encode("utf-16"), "UTF-32": "requests\n".encode("utf-32"),
            "latin-1": "# Zo\xeb\nrequests\n".encode("latin-1")}


@pytest.mark.parametrize("raw", {**COOKIES, **NOT_UTF8}.values(), ids={**COOKIES, **NOT_UTF8})
def test_a_file_in_another_encoding_is_no_pass(here, wrapped, capsys, raw):  # noqa: F811
    path = here / "requirements.txt"
    path.write_bytes(raw)
    assert _hook("pip install -r requirements.txt", here)[1]
    rc, out = _scan(path, capsys)
    assert rc == cli.EXIT_ERROR and "Couldn't check" in out, out
    assert wrapped("pip", "install", "-r", "requirements.txt")[:2] == (1, False)


def test_a_file_too_long_to_read_whole_asks(here):  # noqa: F811
    _write(here, "requirements.txt", "requests\n" + "# filler\n" * 230_000 + BAD + "\n")
    assert _hook("pip install -r requirements.txt", here)[1]


@pytest.mark.parametrize("filler", [" " * 300_000 + "x", "#" * 300_000, "a/" * 150_000 + " x", "a\\\n" * 100_000,
                                    "# " * 150_000 + "coding:"], ids=["spaces", "#", "slashes", "backslashes", "comment"])
def test_a_file_built_to_be_slow_is_read_quickly(here, filler):  # noqa: F811
    """pip's own comment pattern needs minutes for the first one."""
    path = _write(here, "requirements.txt", f"six{filler}\n{BAD}\n")
    began = time.monotonic()
    assert BAD in _hook("pip install -r requirements.txt", here)[0]
    assert BAD in [spec.name for spec in read_manifest(path)[0]]
    assert time.monotonic() - began < 8


# ── ordinary files pass as before ──

HASH = "--hash=sha256:" + "a" * 64
ORDINARY = {
    "pip-compile with hashes": (
        "#\n# This file is autogenerated by pip-compile with Python 3.12\n# by the following command:\n#\n"
        "#    pip-compile --generate-hashes --output-file=requirements.txt requirements.in\n#\n"
        f"requests[socks]==2.32.0 \\\n    {HASH} \\\n    {HASH}\n    # via -r requirements.in\n"
        f"flask==3.0.0 ; python_version >= \"3.8\" \\\n    {HASH}\n    # via\n    #   -r requirements.in\n    #   requests\n"),
    "pip-compile with its index": "--index-url https://pypi.org/simple\n--no-binary :none:\n\nrequests==2.32.0\n",
    "pip freeze": "flask==3.0.0\nrequests==2.32.0\nzope.interface==6.0\nruamel.yaml.clib==0.2.8\n",
    "poetry export": f'flask==3.0.0 ; python_version >= "3.8" and python_version < "4.0" \\\n    {HASH}\n',
    "uv pip compile": ("# This file was autogenerated by uv via the following command:\n"
                       "#    uv pip compile requirements.in -o requirements.txt\nflask==3.0.0\n    # via -r requirements.in\n"),
    "utf-8 coding line": "# -*- coding: utf-8 -*-\n# Zo\u00eb\nrequests\n",
    "constraints file with pins": "-c pins.txt\nrequests\n",
    "options": ("--pre\n--prefer-binary\n--require-hashes\n--no-index\n--only-binary=:all:\n--no-binary :none:\n"
                "--use-feature fast-deps\nrequests>=2,<3  # why\n"),
    "loose spacing": "  requests  >= 2 , < 3\n\tflask  [async] >=1.0\n\r\n\r\nzope.interface~=6.0;python_version>'3'\n",
    "local paths": "-e .\n./lib\n-e ./lib[dev]\n../x/y-1.0-py3-none-any.whl\nrequests\n",
    "local archive in a folder": "vendor/y-1.0-py3-none-any.whl\nrequests\n",
}


@pytest.mark.parametrize("body", ORDINARY.values(), ids=ORDINARY)
def test_ordinary_files_do_not_ask(here, wrapped, capsys, body):  # noqa: F811
    _write(here, "pins.txt", f"idna==3.7\nurllib3<3\nflask[async]==3.0.0 \\\n    {HASH}\n")
    path = _write(here, "requirements.txt", body)
    names, asks = _hook("pip install -r requirements.txt", here)
    assert names and BAD not in names and not asks
    rc, out = _scan(path, capsys)
    assert rc == 0 and "Couldn't check" not in out, out
    assert wrapped("pip", "install", "-r", "requirements.txt")[:2] == (0, True)


@pytest.mark.parametrize("url", DEFAULT)
@pytest.mark.parametrize("line", ["-i {}", "--index-url={}", "--extra-index-url {}", "--pypi-url {}"])
def test_the_default_index_is_no_custom_index(here, wrapped, capsys, line, url):  # noqa: F811
    path = _write(here, "requirements.txt", line.format(url) + "\nrequests\n")
    assert _hook("pip install -r requirements.txt", here) == (["requests"], [])
    assert _hook(f"pip install {line.format(url)} requests", here) == (["requests"], [])
    assert _hook(f"PIP_INDEX_URL={url} pip install requests", here) == (["requests"], [])
    assert _scan(path, capsys)[0] == 0
    assert wrapped("pip", "install", *line.format(url).split(), "requests")[:2] == (0, True)


@pytest.mark.parametrize("url", NOT_DEFAULT)
def test_an_address_that_only_looks_like_it_is_custom(here, wrapped, capsys, url):  # noqa: F811
    path = _write(here, "requirements.txt", f"-i {url}\nrequests\n")
    assert _hook("pip install -r requirements.txt", here)[1] == ["custom_index"]
    assert _hook(f"pip install -i '{url}' requests", here)[1] == ["custom_index"]
    assert _scan(path, capsys)[0] == cli.EXIT_ERROR
    assert wrapped("pip", "install", "-i", url, "requests")[:2] == (1, False)


def test_a_constraint_on_a_named_package_is_the_version_checked(here, capsys, monkeypatch):  # noqa: F811
    seen = []
    monkeypatch.setattr(ch, "lookup", lambda pkg, token=None, **k: (
        seen.append((pkg["name"], pkg.get("version"))), {"status": "ok", "registry": True})[1])
    _write(here, "pins.txt", "requests==9.9.9\nurllib3==8.8.8\n")
    assert _scan(_write(here, "requirements.txt", "requests\n-c pins.txt\n"), capsys)[0] == 0
    assert ("requests", "9.9.9") in seen and "urllib3" not in dict(seen)


# ── the command line ──

@pytest.mark.parametrize("args", [["-c", "c.txt"], ["-cc.txt"], ["--constraint", "c.txt"], ["--constraint=c.txt"],
                                  ["--cons", "c.txt"], ["--constrai=c.txt"], ["-Uc", "c.txt"], ["-qUcc.txt"]], ids=" ".join)
def test_a_constraints_file_on_the_command_line_is_read(bad, wrapped, args):  # noqa: F811
    _write(bad, "c.txt", "-r bad.txt\n")
    names, asks = _hook("pip install requests " + " ".join(args), bad)
    assert (sorted(names), asks) == ([BAD, "requests"], [])
    rc, started, out = wrapped("pip", "install", "requests", *args)
    assert (rc, started) == (1, False) and "BLOCKED" in out, out


def test_pins_in_a_constraints_file_are_not_installs(here, wrapped):  # noqa: F811
    _write(here, "c.txt", "idna==3.7\n")
    assert _hook("pip install -c c.txt requests", here) == (["requests"], [])
    assert wrapped("pip", "install", "-c", "c.txt", "requests")[:2] == (0, True)


@pytest.mark.parametrize("args", [["-c", "nowhere.txt"], ["-c", "https://evil.example/c.txt"], ["-c", "idx.txt"],
                                  ["-r", "nowhere.txt"], ["-r", "https://evil.example/r.txt"],
                                  ["--extra-index", EVIL], [f"--ind={EVIL}"], ["--pypi-url", EVIL], ["--extra", EVIL],
                                  ["--find", "https://evil.example/"], ["-Ui", EVIL], [f"-qi{EVIL}"]], ids=" ".join)
def test_a_command_that_cannot_be_judged_stops(here, wrapped, args):  # noqa: F811
    _write(here, "idx.txt", f"-i {EVIL}\n")
    names, asks = _hook("pip install requests " + " ".join(args), here)
    assert "requests" in names and asks
    rc, started, out = wrapped("pip", "install", "requests", *args)
    assert (rc, started) == (1, False) and "NOT CHECKED" in out, out


@pytest.mark.parametrize("command", ["PIP_CONSTRAINT=c.txt pip install requests",
                                     "PIP_CONSTRAINT='pins.txt c.txt' python -m pip install requests",
                                     "export PIP_CONSTRAINT=c.txt; pip install requests",
                                     "PIP_CONSTRAINT=c.txt pipx install requests",
                                     "uv pip install --constraints c.txt requests"])
def test_the_hook_reads_the_constraints_a_variable_names(bad, command):
    _write(bad, "c.txt", "-r bad.txt\n")
    _write(bad, "pins.txt", "urllib3<3\n")
    names, asks = _hook(command, bad)
    assert (sorted(names), asks) == ([BAD, "requests"], [])


def test_a_constraints_variable_from_outside_the_command(bad):
    _write(bad, "c.txt", "-r bad.txt\n")

    def parse(command, value):
        found = ch.parse_install_commands(command, cwd=str(bad), env={"PIP_CONSTRAINT": value})
        return [p["name"] for p in found["packages"]], [u["kind"] for u in found["unverifiable"]]
    assert sorted(parse("pip install requests", "c.txt")[0]) == [BAD, "requests"]
    assert parse("pip install requests", "nowhere.txt")[1]
    assert parse("npm install lodash", "nowhere.txt") == (["lodash"], [])      # pip's, not npm's
    assert parse("ls", "nowhere.txt") == ([], [])


@pytest.mark.parametrize("name", ["PIP_CONSTRAINT", "PIP_REQUIREMENT"])
def test_intercept_reads_the_files_a_variable_names(bad, wrapped, monkeypatch, name):  # noqa: F811
    _write(bad, "c.txt", "-r bad.txt\n")
    monkeypatch.setenv(name, "c.txt")
    rc, started, out = wrapped("pip", "install", "requests")
    assert (rc, started) == (1, False) and "BLOCKED" in out, out


# ── BUG-127: any file after -r is a requirements file ──

NAMES = ["requirements", "requirements.lock", "requirements.pip", "reqs.list", "package.json", "uv.lock"]


@pytest.mark.parametrize("name", NAMES)
def test_intercept_reads_any_file_named_after_r(bad, wrapped, name):  # noqa: F811
    _write(bad, name, "requests==2.32.0\n")
    assert wrapped("pip", "install", "-r", name)[:2] == (0, True)
    _write(bad, name, f"requests\n{BAD}\n")
    rc, started, out = wrapped("pip", "install", "-r", name)
    assert (rc, started) == (1, False) and "BLOCKED" in out, out


def test_uv_reads_a_pyproject_after_r_as_pyproject(here, wrapped):  # noqa: F811
    _write(here, "pyproject.toml", '[project]\nname = "x"\ndependencies = ["requests"]\n')
    assert wrapped("uv", "pip", "install", "-r", "pyproject.toml")[:2] == (0, True)
    assert wrapped("pip", "install", "-r", "pyproject.toml")[:2] == (1, False)     # pip reads it line by line
    _write(here, "pyproject.toml", f'[project]\nname = "x"\ndependencies = ["{BAD}"]\n')
    rc, started, out = wrapped("uv", "pip", "install", "-r", "pyproject.toml")
    assert (rc, started) == (1, False) and "BLOCKED" in out, out


# ── pyproject.toml: every table that names packages (BUG-124, BUG-125) ──

PROJECT = '[project]\nname = "x"\ndependencies = ["requests"]\n'
TABLES = {
    "dependency-groups": '[dependency-groups]\ndev = ["pytest", "{}>=1"]\n',
    "included group": '[dependency-groups]\nall = [{{include-group = "Dev_Tools"}}]\ndev-tools = ["{}"]\n',
    "build-system": '[build-system]\nrequires = ["setuptools", "{}"]\n',
    "optional": '[project.optional-dependencies]\nx = ["{}"]\n',
    "poetry": '[tool.poetry.dependencies]\npython = "^3.8"\n{} = "*"\n',
    "poetry group": '[tool.poetry.group.dev.dependencies]\n{} = "*"\n',
    "poetry old dev": '[tool.poetry.dev-dependencies]\n{} = "*"\n',
    "uv dev": '[tool.uv]\ndev-dependencies = ["{}"]\n',
    "pdm dev": '[tool.pdm.dev-dependencies]\nx = ["{}"]\n',
}


@pytest.mark.parametrize("table", TABLES.values(), ids=TABLES)
def test_pyproject_tables_are_read(here, wrapped, capsys, table):  # noqa: F811
    for before in ("", PROJECT if "[project." not in table else ""):
        path = _write(here, "pyproject.toml", before + table.format(BAD))
        rc, out = _scan(path, capsys)
        assert rc == cli.EXIT_BLOCKED and "0 not checked" in out, out
        rc, started, out = wrapped("pdm", "install")
        assert (rc, started) == (1, False) and "BLOCKED" in out, out
        rc, out = _scan(_write(here, "pyproject.toml", before + table.format("flask")), capsys)
        assert rc == 0 and "Couldn't check" not in out, out


DAMAGED = {
    "dependencies as text": '[project]\ndependencies = "termcolor"\n',
    "dependencies as a table": '[project]\ndependencies = {termcolor = "*"}\n',
    "optional as text": '[project.optional-dependencies]\nx = "termcolor"\n',
    "optional as a list": '[project]\noptional-dependencies = ["termcolor"]\n',
    "a number in the list": '[project]\ndependencies = ["requests", 5]\n',
    "an option in the list": '[project]\ndependencies = ["-r bad.txt"]\n',
    "requires as text": '[build-system]\nrequires = "termcolor"\n',
    "groups as a list": 'dependency-groups = ["termcolor"]\n',
    "group as text": '[dependency-groups]\ndev = "termcolor"\n',
    "unknown table in a group": '[dependency-groups]\ndev = [{path = "x"}]\n',
    "group that is not there": '[dependency-groups]\ndev = [{include-group = "x"}]\n',
    "poetry as a list": '[tool.poetry]\ndependencies = ["termcolor"]\n',
    "poetry group as text": '[tool.poetry.group]\ndev = "termcolor"\n',
    "uv dev as text": '[tool.uv]\ndev-dependencies = "termcolor"\n',
    "pdm dev as a list": '[tool.pdm]\ndev-dependencies = ["termcolor"]\n',
    "project as text": 'project = "termcolor"\n',
}


@pytest.mark.parametrize("body", DAMAGED.values(), ids=DAMAGED)
def test_a_damaged_table_is_no_pass(here, capsys, body):  # noqa: F811
    rc, out = _scan(_write(here, "pyproject.toml", body), capsys)
    assert rc == cli.EXIT_ERROR and "Couldn't check" in out, out
    top = f'dependency-groups = {{x = ["{BAD}"]}}\n' if "dependency-groups" not in body else ""
    if top and not body.startswith("project ="):
        rc, out = _scan(_write(here, "pyproject.toml", top + body), capsys)
        assert rc == cli.EXIT_BLOCKED, out          # and it hides nothing


@pytest.mark.parametrize("table", TABLES.values(), ids=TABLES)
def test_without_a_toml_reader_no_table_is_skipped(here, capsys, monkeypatch, table):  # noqa: F811
    for module in ("tomllib", "tomli"):
        monkeypatch.setitem(sys.modules, module, None)
    before = PROJECT if "[project." not in table else ""
    rc, out = _scan(_write(here, "pyproject.toml", before + table.format(BAD)), capsys)
    assert rc in (cli.EXIT_ERROR, cli.EXIT_BLOCKED), out


def test_older_pythons_get_a_toml_reader():
    text = (Path(cli.__file__).parents[1] / "pyproject.toml")
    if not text.exists():
        pytest.skip("tested as an installed wheel")
    assert '"tomli>=1.1.0; python_version < \'3.11\'"' in text.read_text(encoding="utf-8")


# ── the terminal pip wrapper ──

@pytest.mark.skipif(os.name == "nt", reason="bash wrapper")
@pytest.mark.parametrize("args, scan", [
    (["--requirem", "x.txt"], "scan-manifest x.txt"), (["--requireme=x.txt"], "scan-manifest x.txt"),
    (["-Ur", "x.txt"], "scan-manifest x.txt"), (["-qUrx.txt"], "scan-manifest x.txt"),
    (["-c", "x.txt"], "scan-manifest --constraints x.txt"), (["-cx.txt"], "scan-manifest --constraints x.txt"),
    (["--constraint=x.txt"], "scan-manifest --constraints x.txt"),
    (["--cons", "x.txt"], "scan-manifest --constraints x.txt"),
    (["-Uc", "x.txt"], "scan-manifest --constraints x.txt")], ids=str)
def test_the_wrapper_checks_every_spelling(tmp_path, args, scan):
    r, calls = run_wrapper(tmp_path, "pip", ["install", "six", *args])
    assert r.returncode == 0 and scan + " --with=six" in calls and "scan x.txt" not in calls, calls
    r, calls = run_wrapper(tmp_path, "pip", ["install", *args], scan_rc=10)
    assert r.returncode == 1 and not any(c.startswith("RAN") for c in calls), calls


@pytest.mark.skipif(os.name == "nt", reason="bash wrapper")
def test_the_wrapper_reads_the_files_a_variable_names(tmp_path):
    env = {"PIP_CONSTRAINT": "a.txt b.txt", "PIP_REQUIREMENT": "r.txt"}
    r, calls = run_wrapper(tmp_path, "pip", ["install", "six"], env=env)
    assert {"scan-manifest --constraints a.txt", "scan-manifest --constraints b.txt",
            "scan-manifest r.txt"} <= {call.split(" --with")[0] for call in calls}, calls


@pytest.mark.skipif(os.name == "nt", reason="bash wrapper")
@pytest.mark.parametrize("args", [["--extra-index", EVIL], [f"--ind={EVIL}"], ["--pypi-url", EVIL], ["-Ui", EVIL],
                                  ["--find", "https://evil.example/"], [f"-qi{EVIL}"]], ids=" ".join)
def test_the_wrapper_stops_at_a_custom_index(tmp_path, args):
    r, calls = run_wrapper(tmp_path, "pip", ["install", "six", *args])
    assert r.returncode == 1 and not any(c.startswith("RAN") for c in calls)
    assert "custom package index" in r.stderr


@pytest.mark.skipif(os.name == "nt", reason="bash wrapper")
@pytest.mark.parametrize("url", DEFAULT)
def test_the_wrapper_accepts_the_default_index(tmp_path, url):
    for args, env in ((["-i", url], {}), ([f"--index-url={url}"], {}), ([], {"PIP_INDEX_URL": url})):
        r, calls = run_wrapper(tmp_path, "pip", ["install", *args, "six"], env=env)
        assert r.returncode == 0 and calls[0] == "scan six" and calls[1].startswith("RAN"), (calls, r.stderr)
    r, calls = run_wrapper(tmp_path, "pip", ["install", "six"], env={"PIP_EXTRA_INDEX_URL": f"{url} {EVIL}"})
    assert r.returncode == 1, calls


@pytest.mark.parametrize("body, rc", [("idna==3.7\n", 0), (f"{BAD}==1.0\n", cli.EXIT_BLOCKED), ("-r bad.txt\n", cli.EXIT_BLOCKED),
                                      (f"-i {EVIL}\n", cli.EXIT_ERROR)])
def test_scan_manifest_as_constraints(bad, capsys, monkeypatch, body, rc):
    """What the wrapper runs: the pins are no installs (a listed one is held
    against this machine's own list all the same), a `-r` inside is."""
    _write(bad, "c.txt", body)
    monkeypatch.setattr("stillrunning.funnel.track_first_scan", lambda code: None)
    monkeypatch.setattr(sys, "argv", ["stillrunning", "scan-manifest", "--constraints", "c.txt"])
    with pytest.raises(SystemExit) as stop:
        cli.main_cli()
    assert stop.value.code == rc, capsys.readouterr()


# ── a "/" or, on Windows, a "\\" in the version does not make a name a path ──

@pytest.fixture(params=["posix", "nt"])
def system(request, monkeypatch):
    """The reader as it decides on Linux and on Windows, tested on both."""
    monkeypatch.setattr(reqfile, "os", types.SimpleNamespace(name=request.param))
    return request.param


@pytest.mark.parametrize("mark", ["/", "\\ ", "\\x", "/a.b", "\\ \x1d", "\\ \x1e"])
@pytest.mark.parametrize("start", ["", "[x]", "==1.0", ">=1.0", ">0", "!=3", "<9", "<=9", "~=1", "===1.0", "[x]>=1", "(>=1", ">=1,!=3"])
def test_a_separator_in_the_version_hides_no_name(bad, system, start, mark):
    """pip 23.0.1 installs `axois>=1/`; the line was taken for a local file."""
    if start in ("", "[x]") and mark[:2] != "\\ ":
        pytest.skip("a real path: axois/a.b")
    _write(bad, "o.txt", f"flask\n{BAD}{start}{mark}{')' if '(' in start else ''}\n")
    names, asks = _hook("pip install -r o.txt", bad)
    assert BAD in names or asks, (names, asks)
    specs, problems = read_manifest(bad / "o.txt")
    assert problems or BAD in [s.name for s in specs if not s.is_local], specs


@pytest.mark.parametrize("line", ["vendor/x-1.0.whl", "vendor/x", "a=b/x-1.0.whl", "C~1/x-1.0.zip"])
def test_a_path_is_still_a_path(bad, system, line):
    for text in [line] + ([line.replace("/", "\\")] if system == "nt" else []):
        _write(bad, "o.txt", text + "\n")
        assert _hook("pip install -r o.txt", bad) == ([], []), text
        specs, problems = read_manifest(bad / "o.txt")
        assert not problems and [s.is_local for s in specs] == [True], text


# ── the hook as Claude Code runs it: one file, no package ──

def test_the_bare_hook_script_reads_requirements(bad):
    code = ("import runpy, sys; m = runpy.run_path(sys.argv[1], run_name='x');"
            "r = m['parse_install_commands']('pip install -r o.txt', cwd=sys.argv[2]);"
            "print([p['name'] for p in r['packages']], [u['kind'] for u in r['unverifiable']])")
    _write(bad, "o.txt", "--requi\\\nrement bad.txt\n")
    r = subprocess.run([sys.executable, "-I", "-S", "-c", code, ch.__file__, str(bad)],
                       capture_output=True, text=True, timeout=30)
    assert r.stdout.strip() == f"['{BAD}'] []", r.stdout + r.stderr


def test_the_hook_asks_when_its_reader_is_gone(bad, monkeypatch):
    monkeypatch.setattr(ch, "_REQFILE", [], raising=False)
    monkeypatch.setitem(sys.modules, "stillrunning.reqfile", None)
    monkeypatch.delattr("stillrunning.reqfile", raising=False)
    monkeypatch.setattr(ch, "__file__", str(bad / "claude_hook.py"))
    assert _hook("pip install -r bad.txt", bad)[1] == ["requirements_unread"]
