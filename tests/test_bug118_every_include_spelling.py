"""BUG-118 (security): pip reads more spellings of `-r FILE` than stillrunning did.

`--pre -r bad.txt` on one line, and the short forms pip accepts (`--requirem
bad.txt`), name a requirements file too. The hook, `scan-manifest` and
`stillrunning-intercept` skipped them without a word, so a blocklisted package
in that file was installed.
"""
import pytest

from stillrunning import claude_hook as ch, cli, intercept
from test_bug108_bom_and_unread_manifests import BAD, _hook, _scan, _write, here, wrapped  # noqa: F401

SHORT = ["--requirem", "--requireme", "--requiremen", "--requirement"]
LINES = (["--pre -r bad.txt", "--pre -rbad.txt", "--pre --requirement bad.txt", "--pre --requirement=bad.txt",
          "--prefer-binary --pre -r bad.txt", "--trusted-host example.org -r bad.txt",
          "--no-binary :all: -r bad.txt", "--pre\t-r\tbad.txt", '--pre -r "bad.txt"', "--requirement='bad.txt'",
          "-r bad.txt --pre", "--pre -r bad.txt  # why"]
         + [f"{flag} bad.txt" for flag in SHORT] + [f"{flag}=bad.txt" for flag in SHORT])


@pytest.fixture
def bad(here):  # noqa: F811
    _write(here, "bad.txt", BAD + "\n")
    return here


# ── a line inside a requirements file ──

@pytest.mark.parametrize("line", LINES)
def test_the_hook_follows_the_line(bad, line):
    _write(bad, "outer.txt", f"requests\n{line}\n")
    names, _asks = _hook("pip install -r outer.txt", bad)
    assert sorted(names) == [BAD, "requests"]
    verdict = ch.decide("pip install -r outer.txt", cwd=str(bad), lookup_fn=lambda pkg, *a, **k: ch.lookup(pkg))
    assert verdict["action"] == "deny", verdict


@pytest.mark.parametrize("line", LINES)
def test_scan_manifest_follows_the_line(bad, capsys, line):
    rc, out = _scan(_write(bad, "requirements.txt", f"requests\n{line}\n"), capsys)
    assert rc == cli.EXIT_BLOCKED, out
    assert "0 not checked" in out


@pytest.mark.parametrize("line", LINES)
def test_intercept_follows_the_line(bad, wrapped, line):  # noqa: F811
    _write(bad, "outer.txt", f"requests\n{line}\n")
    rc, started, out = wrapped("pip", "install", "-r", "outer.txt")
    assert (rc, started) == (1, False), out
    assert "BLOCKED" in out


def test_two_files_on_one_line_are_both_read(bad, capsys):
    """pip reads only the first; reading both can only find more."""
    _write(bad, "good.txt", "flask\n")
    path = _write(bad, "requirements.txt", "-r good.txt -r bad.txt\n")
    assert _scan(path, capsys)[0] == cli.EXIT_BLOCKED
    assert _hook("pip install -r requirements.txt", bad)[0] == ["flask", BAD]


@pytest.mark.parametrize("line", ["--pre -r missing.txt", "--requirem missing.txt", '--pre -r "bad.txt'])
def test_a_file_that_cannot_be_read_is_said(bad, capsys, line):
    path = _write(bad, "requirements.txt", f"requests\n{line}\n")
    rc, out = _scan(path, capsys)
    assert rc == cli.EXIT_ERROR and "Couldn't check: line 2 of requirements.txt" in out, out
    assert _hook("pip install -r requirements.txt", bad)[1] != []


@pytest.mark.parametrize("line", ["--pre", "--require-hashes", "--no-binary :all:", "--prefer-binary --pre",
                                  "--use-feature fast-deps", "--no-index"])
def test_other_options_name_no_file(here, capsys, line):  # noqa: F811
    path = _write(here, "requirements.txt", f"requests\n{line}\n")
    rc, out = _scan(path, capsys)
    assert rc == 0, out
    assert _hook("pip install -r requirements.txt", here) == (["requests"], [])


def test_a_file_with_hashes_reads_as_before(here, capsys):  # noqa: F811
    """What `pip-compile --generate-hashes` writes: option lines that end in a backslash."""
    path = _write(here, "requirements.txt", "requests==2.32.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n"
                                            "    # via -r requirements.in\nflask==3.0.0 \\\n    --hash=sha256:cc\n")
    rc, out = _scan(path, capsys)
    assert rc == 0 and "2 no known threat" in out and "0 not checked" in out, out
    assert _hook("pip install -r requirements.txt", here) == (["requests", "flask"], [])


@pytest.mark.parametrize("body", ["-r\n", "--pre -r \\\nbad.txt\n"])
def test_an_option_without_its_file_is_no_pass(bad, capsys, body):
    path = _write(bad, "requirements.txt", body)
    assert _scan(path, capsys)[0] != 0
    names, asks = _hook("pip install -r requirements.txt", bad)
    assert BAD in names or asks


def test_pre_beside_the_file_still_counts(bad):
    """`--pre` decides which version the names in that file resolve to."""
    _write(bad, "outer.txt", "--pre -r bad.txt\n")
    found = ch.parse_install_commands("pip install -r outer.txt", cwd=str(bad))
    _write(bad, "apart.txt", "--pre\n-r bad.txt\n")
    apart = ch.parse_install_commands("pip install -r apart.txt", cwd=str(bad))
    strip = [{k: v for k, v in p.items() if k != "raw"} for p in found["packages"]]
    assert strip == [{k: v for k, v in p.items() if k != "raw"} for p in apart["packages"]] and strip


# ── the command line ──

COMMANDS = ([["--pre", "-r", "bad.txt"], ["-Ur", "bad.txt"], ["-Urbad.txt"], ["--pre", "-rbad.txt"]]
            + [[flag, "bad.txt"] for flag in SHORT] + [[f"{flag}=bad.txt"] for flag in SHORT])


@pytest.mark.parametrize("args", COMMANDS, ids=" ".join)
def test_the_hook_follows_the_command(bad, args):
    names, _asks = _hook("pip install requests " + " ".join(args), bad)
    assert sorted(names) == [BAD, "requests"]


@pytest.mark.parametrize("args", COMMANDS, ids=" ".join)
def test_intercept_follows_the_command(bad, wrapped, args):  # noqa: F811
    rc, started, out = wrapped("pip", "install", "requests", *args)
    assert (rc, started) == (1, False), out
    assert "BLOCKED" in out


def test_intercept_reads_only_requirement_options_as_files():
    found = intercept.extract_packages_and_manifests(
        ["install", "--require-hashes", "-U", "--pre", "-q", "requests"], "pip")
    assert found == (["requests"], [])
