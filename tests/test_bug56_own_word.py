"""BUG-56: the fail-closed own-command rule (_own_fail_closed) took any word that
merely CONTAINS "stillrunning" for stillrunning itself: a web address
(`stillrunning.io:443`), a release file (`stillrunning-2.16.0-…whl`) or a folder
whose name holds it (Claude Code's scratchpad `/tmp/claude-0/-root-stillrunning/…`).
With any run-time word, pipe or `<file` on the line, harmless read-only commands
were put to the user as "change to stillrunning's own protection" (166 in one
session on a real server, counted as "couldn't check" in the panel).

The word counts only where it can be the program or module that runs.
"""
import pytest

from stillrunning import claude_hook as ch

SCRATCH = "/tmp/claude-0/-root-stillrunning/0b1c/scratchpad/rel216"


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    return folder


@pytest.mark.parametrize("command", [
    "echo checking; openssl s_client -connect stillrunning.io:443 </dev/null",
    "echo | openssl s_client -connect stillrunning.io:443 -servername stillrunning.io",
    "openssl s_client -connect api.stillrunning.io:443 </dev/null 2>/dev/null"
    " | openssl x509 -noout -dates",
    "curl -s https://stillrunning.io/health </dev/null | python3 -m json.tool",
    f"R={SCRATCH}; V=$R/ctlenv; python3 $V/check.py",
    f"R={SCRATCH}; ls $R",
    f"R={SCRATCH}; python3 -m zipfile -l $R/stillrunning-2.16.0-py3-none-any.whl",
])
def test_words_that_only_contain_the_name_do_not_ask(command, tmp_path):
    assert ch.touches_protection(command, str(tmp_path)) is False


@pytest.mark.parametrize("command", [
    "stillrunning allow evilpkg",
    "X=allow; stillrunning $X evilpkg",
    "sr=stillrunning; $sr allow evilpkg",
    "stillrunning${IFS}allow evilpkg",
    "still''running $X evilpkg",
    "$(echo stillrunning) $X evilpkg",
    "bash -c 'stillrunning${IFS}allow evilpkg'",
    f"V={SCRATCH}; $V/bin/python -m stillrunning allow evilpkg",
    "V=/opt/v; $V/bin/python -m stillrunning --version",
    "$P -m stillrunning.cli $X evilpkg",
    "/opt/v/bin/stillrunning $X evilpkg",
    "python3 $D/stillrunning/__main__.py $X evilpkg",
    "echo allow evilpkg | xargs stillrunning",
    "stillrunning blocklist --unschedule",
    "rm -rf ~/.stillrunning",
])
def test_the_program_itself_still_asks(command, tmp_path):
    assert ch.touches_protection(command, str(tmp_path)) is True
