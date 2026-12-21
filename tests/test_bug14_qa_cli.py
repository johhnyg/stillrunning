"""BUG-14, QA explore round (2026-12-21), commit (ii): setup and the command line.

X1-1  A failed Claude Code hook install (broken settings.json) said "fix the file
      and run this again", but setup had recorded "protected" (the wrappers
      counted), so running again never retried. It is now "partial", and the
      next command retries.
X1-2  The first screen said "protected" and, right under it, "NOT PROTECTED YET
      … run shell-install" for wrappers that were just installed.
X5-4  `alerts` promised a weekly digest that is not sent.
X5-6  --doctor still checked the removed process monitor, disk and memory.
X5-7  `--add-server x` got argparse's "invalid choice: 'x'".
X1-3  sitecustomize.py said "Added by stillrunning v2.5.0" and the README never
      named it.
"""
import io
import json
import os
import sys

import pytest

from stillrunning import cli
from test_auto_setup import _claude_here, _marker, _our_hooks, _Terminal, home, run  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSIX = os.name != "nt"


# ── X1-1 ──

def _outcome(home):
    return json.loads(_marker(home).read_text(encoding="utf-8")).get("outcome")


@pytest.mark.skipif(not POSIX, reason="the pip/npm wrappers are POSIX shell scripts")
def test_a_failed_hook_install_is_retried_on_the_next_command(home, monkeypatch, capsys):
    _claude_here(home)
    settings = home / ".claude" / "settings.json"
    broken = '{"model": "opus", "hooks": {'
    settings.write_text(broken, encoding="utf-8")
    (home / ".bashrc").write_text("# mine\n")
    monkeypatch.setattr(sys, "stdin", _Terminal(""))
    code, out, err = run(monkeypatch, capsys, "status")
    assert _outcome(home) == "partial"
    assert "partly protected" in err
    assert "then run any stillrunning command" in err
    assert settings.read_text(encoding="utf-8") == broken       # never touched while broken

    settings.write_text('{"model": "opus"}', encoding="utf-8")       # the person fixes it
    code, out, err = run(monkeypatch, capsys, "status")
    assert _our_hooks(home) == 1
    assert _outcome(home) == "protected"


# ── X1-2 ──

@pytest.mark.skipif(not POSIX, reason="the pip/npm wrappers are POSIX shell scripts")
def test_the_first_screen_does_not_contradict_itself(home, monkeypatch, capsys):
    (home / ".bashrc").write_text("# mine\n")
    monkeypatch.setattr(sys, "stdin", _Terminal(""))
    code, out, err = run(monkeypatch, capsys, "status")
    assert "new bash/zsh terminals (open one" in err
    assert "source ~/.stillrunning/activate.sh" in err
    assert "NOT PROTECTED YET" not in out
    assert "stillrunning shell-install" not in out
    assert "open a new terminal" in out.lower()


# ── X5-4 ──

def test_alerts_promise_no_digest_that_is_not_sent(home, monkeypatch, capsys):
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    code, out, err = run(monkeypatch, capsys, "alerts", "--help")
    assert code == 0
    assert "weekly digest" not in out.lower()
    assert "none are sent yet" in " ".join(out.split())
    code, out, err = run(monkeypatch, capsys, "alerts", "status")
    assert "weekly digest" not in out.lower() and "none are sent yet" in out


def test_alerts_email_says_nothing_is_sent_yet(home, monkeypatch, capsys):
    import urllib.request

    class Reply:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b"{}"
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: Reply())
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    code, out, err = run(monkeypatch, capsys, "alerts", "email", "qa@example.invalid")
    assert code == 0
    assert "weekly digest to" not in out and "none are sent yet" in out


# ── X5-6 ──

def test_doctor_no_longer_checks_the_removed_monitor(home, monkeypatch, capsys):
    import urllib.request

    def offline(*args, **kwargs):
        raise OSError("offline in tests")
    monkeypatch.setattr(urllib.request, "urlopen", offline)
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    code, out, err = run(monkeypatch, capsys, "--doctor")
    for gone in ("Process monitor", "disk space", "memory", "/6]"):
        assert gone not in out, gone


# ── X5-7 ──

@pytest.mark.parametrize("argv", [["--add-server", "x"], ["--add-server=x"], ["--add-server"],
                                  ["status", "--add-server", "x"],
                                  ["--add-serv"], ["--add-serv", "x"], ["--ad=x"]])
def test_add_server_in_any_form_says_it_was_removed(home, monkeypatch, capsys, argv):
    monkeypatch.setenv("STILLRUNNING_NO_AUTO_SETUP", "1")
    code, out, err = run(monkeypatch, capsys, *argv)
    assert code == cli.EXIT_USAGE
    assert "removed in 2.17.0" in out + err
    assert "invalid choice" not in out + err


# ── X1-3 ──

def test_sitecustomize_header_is_current_and_old_blocks_still_come_out(monkeypatch, tmp_path):
    assert "v2.5.0" not in cli._SITECUSTOMIZE_BLOCK
    assert "venv-uninstall" in cli._SITECUSTOMIZE_BLOCK
    site = tmp_path / "user-site"
    site.mkdir()
    old_block = ("# Added by stillrunning v2.5.0\ntry:\n    import stillrunning.venv_hook\n"
                 "except ImportError:\n    pass\n# End stillrunning block\n")
    (site / "sitecustomize.py").write_text("import mine\n\n" + old_block)
    monkeypatch.setattr(cli, "_get_user_site_packages", lambda: site)
    assert cli._venv_uninstall() == 0
    assert (site / "sitecustomize.py").read_text().strip() == "import mine"


def test_the_readme_names_sitecustomize_and_how_to_remove_it():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        text = handle.read()
    at = text.find("sitecustomize.py")
    assert at != -1
    section = text[at - 400:at + 1200]
    assert "stillrunning venv-uninstall" in section and "virtualenv" in section.lower()
