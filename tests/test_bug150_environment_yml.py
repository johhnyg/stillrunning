"""BUG-150: an entry of environment.yml that is not a plain package name was skipped
without a word. conda writes the list under `pip:` to a requirements file next to
environment.yml and gives that to pip, so each entry must be read as pip reads it,
and whatever cannot be read must be said.
"""
import random
import time

import pytest

from stillrunning import cli
from test_bug108_bom_and_unread_manifests import BAD, _scan, _write
from test_hardening2 import here, intercepted  # noqa: F401 (fixtures)

pytest.importorskip("yaml")             # a dependency of stillrunning; not in every test image


def _yml(*entries, conda=("numpy",)):
    """An ordinary environment.yml with these lines under `pip:`."""
    return "".join(["name: x\nchannels:\n  - conda-forge\ndependencies:\n", *(f"  - {name}\n" for name in conda),
                    "  - pip\n  - pip:\n", *(f"    - {entry}\n" for entry in entries)])


# ── files the list names are followed ──

FOLLOWED = ["-r reqs.txt", "-rreqs.txt", "--requirement reqs.txt", "--requirement=reqs.txt", "--requirem reqs.txt",
            '"-r reqs.txt"', "'-r reqs.txt'", "-r ./reqs.txt", "-r reqs.txt  # why", "-r sub/outer.txt"]


@pytest.mark.parametrize("entry", FOLLOWED)
@pytest.mark.parametrize("before", [True, False])
def test_a_requirements_file_is_followed(here, capsys, entry, before):  # noqa: F811
    _write(here, "reqs.txt", f"six\n{BAD}\n")
    (here / "sub").mkdir()
    _write(here, "sub/outer.txt", "-r ../reqs.txt\n")
    body = _yml(entry, "flask") if before else _yml("flask", entry)
    rc, out = _scan(_write(here, "environment.yml", body), capsys)
    assert rc == cli.EXIT_BLOCKED, out
    assert "1 blocked" in out and "0 not checked" in out, out


def test_a_clean_requirements_file_passes(here, capsys):  # noqa: F811
    _write(here, "reqs.txt", "six\nrequests==2.32.0\n")
    rc, out = _scan(_write(here, "environment.yml", _yml("flask", "-r reqs.txt")), capsys)
    assert rc == 0 and "4 no known threat" in out, out


@pytest.mark.parametrize("entry", ["-c pins.txt", "-cpins.txt", "--constraint=pins.txt", '"-c pins.txt"'])
def test_a_constraints_file_decides_the_version(here, capsys, entry):  # noqa: F811
    _write(here, "pins.txt", "vpkg==1.0.0\nother==3\n")
    body = _yml("vpkg", entry)
    rc, out = _scan(_write(here, "environment.yml", body), capsys)
    assert rc == cli.EXIT_BLOCKED, out
    _write(here, "pins.txt", "vpkg==2.0.0\nother==3\n")
    rc, out = _scan(_write(here, "environment.yml", body), capsys)
    assert rc == 0, out


# ── what is not understood is said ──

UNREAD = ["-r missing.txt", "-r https://x.example/r.txt", "-c missing.txt", "-r environment.yml",
          "-i https://download.example/simple", "--index-url=https://download.example/simple",
          "--extra-index-url https://download.example/simple", "--find-links https://download.example/whl",
          "--no-binary flask", "--only-binary=flask", "--prefer-binary", "--no-index", "--require-hashes",
          "-f ./wheels", "--pre", "--trusted-host download.example", "--no-such-option", "-r",
          "$PKG", "${PKG}", "flask six", "???", "flask: 1.0", "[flask, axois]", "{flask: axois}", "- axois"]


@pytest.mark.parametrize("entry", UNREAD)
def test_an_entry_that_is_not_understood_is_said(here, capsys, entry):  # noqa: F811
    rc, out = _scan(_write(here, "environment.yml", _yml("flask", entry, "six")), capsys)
    assert rc == cli.EXIT_ERROR, out
    assert "Couldn't check" in out and "line 9 of environment.yml" in out and " 0 not checked" not in out, out
    assert "3 no known threat" in out, out         # the others are still looked up


@pytest.mark.parametrize("entry", ["--pre", "--trusted-host x.example", "-r", "???", "$PKG", "-i https://x.example"])
def test_it_is_said_without_any_other_package(here, capsys, entry):  # noqa: F811
    rc, out = _scan(_write(here, "environment.yml", _yml(entry, conda=())), capsys)
    assert rc == cli.EXIT_ERROR and "Couldn't check" in out, out


@pytest.mark.parametrize("entry", ["--pre --extra-index-url https://u:secret@x.example/simple", "-i https://u:secret@x.example",
                                   "--trusted-host x.example -f https://u:secret@x.example", "--nope=secret", "flask secret",
                                   "-r https://u:secret@x.example/r.txt", "-e git+https://u:secret@x.example/r.git#egg=secret",
                                   "https://x.example/f.whl?token=secret", "flask @ https://secret@x.example/f.whl",
                                   "git+ssh://u:se@secret@x.example/r.git", "https://u:se/secret@x.example/f.whl"])
def test_a_message_never_shows_what_the_entry_holds(here, capsys, entry):  # noqa: F811
    rc, out = _scan(_write(here, "environment.yml", _yml("flask", entry)), capsys)
    assert rc == cli.EXIT_ERROR and "line 9 of" in out and "secret" not in out, out


def test_no_password_in_any_output(here, capsys, intercepted):  # noqa: F811
    url = "https://u:secret@x.example/r.conda?token=secret#secret"
    _write(here, "reqs.txt", f"-e git+{url}\nr @ {url}\n")
    for body in (_yml("flask", conda=("numpy", url)), _yml("flask", "-r reqs.txt"), _yml("flask", url)):
        rc, out = _scan(_write(here, "environment.yml", body), capsys)
        assert rc == cli.EXIT_ERROR and "x.example/r.conda" in out and "secret" not in out, out
        started, out, _ = intercepted("conda", "install")
        assert not started and "x.example/r.conda" in out and "secret" not in out, out


def test_a_list_used_many_times_is_read_once(here, capsys):  # noqa: F811
    body = "x: &p\n" + "  - axois\n" * 2000 + "dependencies:\n" + "  - pip: *p\n" * 2000
    before = time.monotonic()
    rc, out = _scan(_write(here, "environment.yml", body), capsys)
    assert rc == cli.EXIT_BLOCKED and time.monotonic() - before < 10, out


ADDRESSES = ["-e git+https://x.example/r.git#egg=r", "git+https://x.example/r.git", "https://x.example/r.git",
             "--editable=git+https://x.example/r.git", "'-e git+https://x.example/r.git@v1.0'", "r @ https://x.example/r.git",
             "r[y] @ git+https://x.example/r.git ; python_version > '3'", "-e 'r @ git+https://x.example/r.git'",
             "git+ssh://git@x.example/r.git", "-e git+git@x.example:me/r.git", "-e git@x.example:me/r.git",
             "HTTPS://x.example/r.git", "file://x.example/r.git"]


@pytest.mark.parametrize("entry", ADDRESSES)
def test_an_address_could_not_be_checked(here, capsys, entry):  # noqa: F811
    for conda in ((), ("numpy",)):
        rc, out = _scan(_write(here, "environment.yml", _yml(entry, conda=conda)), capsys)
        assert rc == cli.EXIT_ERROR, out
        assert "Couldn't check: line %d of environment.yml" % (7 + len(conda)) in out, out
        assert "x.example" in out and "r.git" in out, out


def test_a_listed_name_with_an_address_is_still_blocked(here, capsys):  # noqa: F811
    rc, out = _scan(_write(here, "environment.yml", _yml("flask", BAD + " @ https://x.example/f.whl")), capsys)
    assert rc == cli.EXIT_BLOCKED and "x.example" in out, out


def test_a_very_long_line_is_read_in_time(here, capsys):  # noqa: F811
    for line in ("a" * 40_000, "@" * 40_000, "a@" * 20_000, "a.-+" * 10_000 + "://x", "git+" * 10_000):
        before = time.monotonic()
        _scan(_write(here, "environment.yml", _yml("-e " + line, line)), capsys)
        assert time.monotonic() - before < 5, line[:8]


def test_an_address_among_the_conda_packages_could_not_be_checked(here, capsys):  # noqa: F811
    body = _yml("flask", conda=("numpy", "https://x.example/linux-64/r-1.0.conda"))
    rc, out = _scan(_write(here, "environment.yml", body), capsys)
    assert rc == cli.EXIT_ERROR and "line 6 of" in out and "x.example" in out, out


@pytest.mark.parametrize("line", ["git+https://x.example/r.git", "-e git+https://x.example/r.git", "--pre", "--trusted-host x.example",
                                  "--no-binary :all:"])
@pytest.mark.parametrize("entry", ["-r reqs.txt", "-r outer.txt"])
def test_an_included_file_is_read_as_strictly(here, capsys, entry, line):  # noqa: F811
    """main stopped at every `-r` line: what it holds must not slip through now."""
    _write(here, "reqs.txt", f"six\n{line}\n")
    _write(here, "outer.txt", "-r reqs.txt\n")
    rc, out = _scan(_write(here, "environment.yml", _yml("flask", entry)), capsys)
    assert rc == cli.EXIT_ERROR and "line 2 of reqs.txt" in out, out


@pytest.mark.parametrize("pin, want", [("vpkg==1.0.0", cli.EXIT_BLOCKED), ("vpkg<2", cli.EXIT_NEEDS_PERSON), (BAD, cli.EXIT_BLOCKED),
                                       (BAD + "<9", cli.EXIT_BLOCKED), ("vpkg==2.0.0", 0)])
def test_a_pin_nobody_names_is_looked_up(here, capsys, pin, want):  # noqa: F811
    """It may come in as a dependency, and main stopped at every `-c` line."""
    _write(here, "pins.txt", pin + "\n")
    rc, out = _scan(_write(here, "environment.yml", _yml("flask", "-c pins.txt")), capsys)
    assert rc == want, out


@pytest.mark.parametrize("entry", ["-e .", "-e ./x", ".", "./x", "-e ../lib[extra]", "./x-1.0.whl"])
def test_a_folder_is_named_as_not_looked_up(here, capsys, entry):  # noqa: F811
    """The same answer as for a requirements.txt with that line."""
    want, _ = _scan(_write(here, "r.txt", f"flask\n{entry}\n"), capsys)
    rc, out = _scan(_write(here, "environment.yml", _yml("flask", entry, conda=())), capsys)
    assert rc == want and "Not looked up (1)" in out, out


@pytest.mark.parametrize("body", [
    "name: x\ndependencies:\n  - numpy\n  - $PKG\n",
    "name: x\ndependencies:\n  - numpy\n  - [axois]\n",
    "name: x\ndependencies:\n  - numpy\n  - sel(linux): axois\n",
    "name: x\ndependencies:\n  - numpy\n  -r reqs.txt\n",
    "name: x\ndependencies:\n  - numpy\n  - pip: axois\n",
    "name: x\ndependencies: axois\n",
    "base: &b\n  dependencies: [axois]\n<<: *b\n",
    "name: x\n---\ndependencies: [axois]\n",
    "- axois\n",
    "name: 'x\ndependencies:\n  - axois\n",
])
def test_other_lines_that_are_not_understood_are_said(here, capsys, body):  # noqa: F811
    rc, out = _scan(_write(here, "environment.yml", body), capsys)
    assert rc == cli.EXIT_ERROR and "Couldn't check" in out, out


def test_a_file_that_is_not_utf8_is_said(here, capsys):  # noqa: F811
    for data in ("dependencies: [numpy]\n".encode("utf-16"), b"name: caf\xe9\ndependencies: [numpy]\n"):
        (here / "environment.yml").write_bytes(data)
        rc, out = _scan(here / "environment.yml", capsys)
        assert rc == cli.EXIT_ERROR and "UTF-8" in out, out


# ── every way YAML has to write the same list ──

@pytest.mark.parametrize("body", [
    "dependencies:\n- numpy\n- axois\n- pip:\n  - flask\n",
    "dependencies:\n- numpy\n- pip:\n  - flask\n  - axois\n",
    "dependencies: [numpy, axois]\n",
    "dependencies:\n  - pip: [flask, axois]\n",
    "dependencies:\n  - pip: [flask,\n      axois]\n",
    "dependencies:\n  - 'pip': ['flask', \"axois\"]\n",
    "dependencies:\n  - pip :\n    - flask\n    - axois\n",
    "dependencies:\n  - pip:\n    - flask\n    - |\n      six\n      axois\n",
    "dependencies:\n  - pip:\n    - flask\n    -\n      axois\n",
    "dependencies:\n  - pip:\n    - flask\n    - \"ax\\x6fis\"\n",
    "x: &p [flask, axois]\ndependencies:\n  - pip: *p\n",
    "\"dependencies\":\n  - axois\n",
    "{\"dependencies\": [\"axois\"]}\n",
    "dependencies:\n  - pip:\n    - flask\n  - axois\n",
    "dependencies: [axois]\ndependencies: [numpy]\n",
])
def test_every_spelling_of_the_list_is_read(here, capsys, body):  # noqa: F811
    rc, out = _scan(_write(here, "environment.yml", body), capsys)
    assert rc == cli.EXIT_BLOCKED, out


@pytest.mark.parametrize("entry", ["vpkg  # ==1.0.0", "vpkg # why", "vpkg==2.0.0 # not 1.0.0"])
def test_a_comment_is_not_a_version(here, intercepted, entry):  # noqa: F811
    _write(here, "environment.yml", _yml(entry, conda=()))
    started, out, asked = intercepted("conda", "install")
    assert started, out
    assert asked == [("vpkg", "2.0.0" if "==2" in entry else None)], out


def test_ordinary_files_pass(here, capsys):  # noqa: F811
    for body in (
        _yml("flask", "requests==2.32.0", "uvicorn[standard]>=0.20", "six; python_version > '3'",
             "-i https://pypi.org/simple", "six --hash=sha256:aa"),
        "name: x\nchannels: [conda-forge]\ndependencies:\n  - pandas=2.2\n  - numpy>=1.2,<3  # [linux]\n"
        "  - libgcc-ng=13.2.0=h807b86a_2\n  # - old\n  - pip\n\n  - pip:\n      - flask\nprefix: /opt/conda/envs/x\n"
        "variables:\n  A: b\n",
        "%YAML 1.2\n---\nname: x\ndependencies:\n- pandas\n- pip:\n  - flask\n...\n",
    ):
        rc, out = _scan(_write(here, "environment.yml", body), capsys)
        assert rc == 0 and "0 not checked" in out, out


# ── stillrunning-intercept ──

@pytest.mark.parametrize("entry", ["-r reqs.txt", "-c missing.txt", "--pre", "-i https://x.example", "$PKG"])
def test_intercept_does_not_start_the_installer(here, intercepted, entry):  # noqa: F811
    _write(here, "reqs.txt", BAD + "\n")
    _write(here, "environment.yml", _yml("flask", entry))
    started, out, _ = intercepted("conda", "install")
    assert not started, out
    assert ("BLOCKED" if "reqs" in entry else "NOT CHECKED") in out, out


@pytest.mark.parametrize("entry", ADDRESSES + ["-r git.txt"])
def test_intercept_names_the_address_and_asks(here, intercepted, monkeypatch, entry):  # noqa: F811
    _write(here, "git.txt", "git+https://x.example/r.git\n")
    _write(here, "environment.yml", _yml("flask", entry))
    started, out, _ = intercepted("conda", "install")       # nobody at the keyboard
    assert not started and "NOT CHECKED" in out and "x.example" in out, out
    for answer in ("n", "", "y"):
        asked = []
        monkeypatch.setattr("sys.stdin", type("Terminal", (), {"isatty": lambda self: True})())
        monkeypatch.setattr("builtins.input", lambda text="", answer=answer: (asked.append(text), answer)[1])
        started, out, _ = intercepted("conda", "install")
        assert len(asked) == 1 and "Install anyway" in asked[0] and "x.example" in out, out
        assert started == (answer == "y"), out


# ── random lists: the same answer as the requirements file conda would write ──

def test_the_answer_is_that_of_the_requirements_file(here, capsys):  # noqa: F811
    pick = random.Random(150)
    _write(here, "bad.txt", BAD + "\n")
    _write(here, "good.txt", "six\n")
    _write(here, "pins.txt", "vpkg==1.0.0\n")
    lines = ["flask", "vpkg", "vpkg==1.0.0", "vpkg<2", "vpkg==2.0.0", "six>=1 ; python_version>'3'", "x[y]==1", BAD,
             "-r bad.txt", "-r good.txt", "-c pins.txt", "-r nope.txt", "-i https://x.example", "-e .", "./x", "$P",
             "--no-such", "flask \\", "# note", "a b", "'open"]
    exits = set()
    for _ in range(300):
        chosen = [pick.choice(lines) for _ in range(pick.randint(1, 4))]
        # an environment.yml also has pins looked up that nobody names
        want = cli._scan_manifest(str(_write(here, "r.txt", "\n".join(chosen) + "\n")), with_packages=["vpkg"])
        listed = capsys.readouterr().out
        quoted = ["'" + line.replace("'", "''") + "'" for line in chosen]
        got, out = _scan(_write(here, "environment.yml", _yml(*quoted, conda=())), capsys)
        assert got == want, (chosen, listed, out)
        exits.add(got)
    assert exits >= {0, cli.EXIT_ERROR, cli.EXIT_BLOCKED, cli.EXIT_NEEDS_PERSON}
