"""BUG-164: `conda env create` and `conda env update` read a file; its packages are checked
before conda starts, by stillrunning-intercept and by the conda shell wrapper."""
import os
import subprocess

import pytest

from stillrunning import cli
from test_hardening2 import here, intercepted, listed_offline  # noqa: F401

BAD = "dependencies:\n  - python=3.12\n  - pip:\n    - deep-dep==6.6.6\n"
GOOD = "dependencies:\n  - numpy\n  - pip:\n    - flask==3.0.0\n"
HALF = "dependencies:\n  - numpy\n  - pip:\n    - git+https://example.com/x.git\n"
NAMED = [["-f", "prod.yml"], ["--file", "prod.yml"], ["--file=prod.yml"], ["-fprod.yml"], ["-n", "web", "-f", "prod.yml"], ["--fi", "prod.yml"], ["-f", "prod.yml", "--prune"],
         ["-qf", "prod.yml"], ["-f=prod.yml"]]


@pytest.mark.parametrize("verb", ["create", "update"])
@pytest.mark.parametrize("args", NAMED, ids=" ".join)
def test_a_listed_package_in_the_file_stops_conda(here, intercepted, listed_offline, verb, args):  # noqa: F811
    (here / "prod.yml").write_text(BAD, encoding="utf-8")
    started, out, asked = intercepted("conda", "env", verb, *args)
    assert not started and "deep-dep" in out and ("deep-dep", "6.6.6") in asked


@pytest.mark.parametrize("args", [["env", "create"], ["env", "update", "-n", "web"], ["--debug", "env", "create"]])
def test_without_a_name_it_is_environment_yml(here, intercepted, listed_offline, args):  # noqa: F811
    (here / "environment.yml").write_text(BAD, encoding="utf-8")
    started, out, _ = intercepted("conda", *args)
    assert not started and "deep-dep" in out


@pytest.mark.parametrize("args", [["-f", "half.yml"], ["-f", "missing.yml"], ["-f", "https://example.com/env.yml"], ["someone/theirs"], ["-f", "good.yml", "-f", "half.yml"], []])
def test_what_cannot_be_read_asks(here, intercepted, listed_offline, args):  # noqa: F811
    (here / "half.yml").write_text(HALF, encoding="utf-8")
    (here / "good.yml").write_text(GOOD, encoding="utf-8")
    started, out, _ = intercepted("conda", "env", "create", *args)
    assert not started and "NOT CHECKED" in out


@pytest.mark.parametrize("args", [["env", "create", "-f", "good.yml"], ["env", "list"], ["env", "remove", "-n", "web"], ["env", "create", "--help"], ["env", "export", "-f", "bad.yml"]])
def test_the_rest_starts_as_before(here, intercepted, listed_offline, args):  # noqa: F811
    (here / "good.yml").write_text(GOOD, encoding="utf-8")
    (here / "bad.yml").write_text(BAD, encoding="utf-8")
    assert intercepted("conda", *args)[0]


# ── the conda shell wrapper ──

def _conda(tmp_path, *args, rc=0):
    """→ (exit code, what `stillrunning` and `conda` were called with)"""
    log, tools = tmp_path / "calls", tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    for name, text in (("conda", 'echo "RAN $*" >> "$LOG"'), ("stillrunning", f'echo "$*" >> "$LOG"; exit {rc}')):
        (tools / name).write_text("#!/bin/bash\n" + text + "\n")
        (tools / name).chmod(0o755)
    (tmp_path / "hook.sh").write_text(cli._CONDA_ACTIVATE_SCRIPT)
    log.write_text("")
    done = subprocess.run(["bash", "-c", '. ./hook.sh; conda "$@"', "x", *args], cwd=str(tmp_path), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          env={"PATH": f"{tools}:/usr/bin:/bin", "LOG": str(log)}, timeout=30)
    return done.returncode, log.read_text().splitlines(), done.stderr


@pytest.mark.skipif(os.name == "nt", reason="posix shell wrapper (not supported on Windows, README Platforms)")
class TestWrapper:
    @pytest.mark.parametrize("verb", ["create", "update"])
    @pytest.mark.parametrize("args", NAMED, ids=" ".join)
    def test_it_scans_the_file_first(self, tmp_path, verb, args):
        (tmp_path / "prod.yml").write_text(BAD)
        assert _conda(tmp_path, "env", verb, *args)[1] == ["scan-manifest --conda prod.yml", " ".join(["RAN env", verb, *args])]
        code, calls, _ = _conda(tmp_path, "env", verb, *args, rc=10)
        assert code == 1 and calls == ["scan-manifest --conda prod.yml"]

    def test_without_a_name_it_is_environment_yml(self, tmp_path):
        (tmp_path / "environment.yml").write_text(BAD)
        assert _conda(tmp_path, "env", "create", rc=10)[:2] == (1, ["scan-manifest --conda environment.yml"])
        assert _conda(tmp_path, "--debug", "env", "create", rc=10)[:2] == (1, ["scan-manifest --conda environment.yml"])

    @pytest.mark.parametrize("args", [["-f", "https://example.com/env.yml"], ["someone/theirs"]])
    def test_a_web_address_is_not_started_unasked(self, tmp_path, args):
        code, calls, said = _conda(tmp_path, "env", "create", *args)
        assert code == 1 and not any("RAN" in c for c in calls) and "looked up" in said

    @pytest.mark.parametrize("args", [["env", "list"], ["env", "remove", "-n", "web"], ["env", "create", "--help"], ["list"], ["activate", "web"]])
    def test_the_rest_starts_as_before(self, tmp_path, args):
        assert _conda(tmp_path, *args, rc=10)[:2] == (0, [" ".join(["RAN", *args])])

    def test_install_is_checked_as_before(self, tmp_path):
        assert _conda(tmp_path, "install", "numpy=1.2", "-y")[1] == ["scan numpy", "RAN install numpy=1.2 -y"]


@pytest.mark.parametrize("text, code", [(BAD, 10), (HALF, 1), (GOOD, 0)])
def test_scan_manifest_reads_any_name_as_an_environment_file(here, listed_offline, monkeypatch, text, code):  # noqa: F811
    (here / "prod.yml").write_text(text, encoding="utf-8")
    monkeypatch.setattr("stillrunning.funnel.track_first_scan", lambda code: None)
    monkeypatch.setattr("sys.argv", ["stillrunning", "scan-manifest", "--conda", "prod.yml"])
    with pytest.raises(SystemExit) as stop:
        cli.main_cli()
    assert stop.value.code == code
