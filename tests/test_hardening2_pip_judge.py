"""BUG-139 and BUG-140 with real pip as the judge: pip works out what a random mix of
requirements files, constraints files, groups and names installs (from wheels made here,
no network). Whenever that is the listed version, no check may let the command pass.

`vpkg` 1.0.0 is listed, 2.0.0 is not; `user` depends on `vpkg`, whatever its version.
CI runs a small fixed sample; `-m slow` runs the full one.
"""
import json
import os
import random
import subprocess
import sys
import zipfile

import pytest

from stillrunning import claude_hook as ch, cli
from test_hardening2 import _hook, here, intercepted, listed_offline  # noqa: F401
from test_s135_claude_hook import run_wrapper

NAMES = ["vpkg", "v_pkg", "V.Pkg", "vpkg[x]"]


def _wheel(folder, name, version, needs=""):
    info = f"{name}-{version}.dist-info"
    with zipfile.ZipFile(folder / f"{name}-{version}-py3-none-any.whl", "w") as wheel:
        wheel.writestr(f"{name}.py", "")
        wheel.writestr(f"{info}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n{needs}")
        wheel.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nGenerator: x\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        wheel.writestr(f"{info}/RECORD", "")


@pytest.fixture
def shop(tmp_path):
    folder = tmp_path / "wheels"
    folder.mkdir()
    for name in ("vpkg", "other"):
        for version in ("1.0.0", "2.0.0"):
            _wheel(folder, name, version, "Provides-Extra: x\n")
    _wheel(folder, "user", "1.0", "Requires-Dist: vpkg\n")
    return folder


def _mix(rng, folder, groups):
    """Writes random files; → the arguments after `pip install`."""
    def pin():
        name = rng.choice(NAMES[:1])
        return rng.choice([f"{name}==1.0.0", f"{name} == 1.0", f"{name}===1.0.0", f"{name}==2.0.0", "other==1.0.0",
                           f"{name}==1.0.0; python_version>'3'", f"{name}==1.0.0; python_version<'3'", ""])

    def want():
        return rng.choice([rng.choice(NAMES), rng.choice(NAMES) + rng.choice([">=1", "<3", "<2", "==1.0.0", "~=1.0"]),
                           "user", "user", "other", "other>=1", "# nothing"])
    for name in ("c1.txt", "c2.txt"):
        extra = ["-r r3.txt"] if name == "c2.txt" and rng.random() < .3 else []
        (folder / name).write_text("\n".join([pin() for _ in range(rng.randint(0, 2))] + extra) + "\n", encoding="utf-8")
    (folder / "r3.txt").write_text(want() + "\n", encoding="utf-8")
    for name in ("r1.txt", "r2.txt"):
        lines = [want() for _ in range(rng.randint(0, 2))]
        lines += [rng.choice(["-c c1.txt", "-cc1.txt", "--constraint=c2.txt", "--cons c1.txt"])] if rng.random() < .5 else []
        rng.shuffle(lines)
        (folder / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    (folder / "pyproject.toml").write_text('[dependency-groups]\ndev = ["%s"]\n' % rng.choice(
        ["other", "user", "vpkg", "vpkg==1.0.0", "vpkg<2"]), encoding="utf-8")
    options = [["-r", "r1.txt"], ["-rr2.txt"], ["-c", "c1.txt"], ["--constraint=c2.txt"], ["vpkg"], ["user"], ["other"]]
    options += [["--group", "dev"], ["--gro=dev"]] if groups else []
    chosen = rng.sample(options, rng.randint(1, 4))
    return [word for option in chosen for word in option]


def _installs(args, shop, folder, report):
    """What real pip would install: {name: version}, or None when it refuses."""
    if report.exists():
        report.unlink()
    env = dict(os.environ, PIP_NO_INDEX="1", PIP_FIND_LINKS=str(shop), PIP_DISABLE_PIP_VERSION_CHECK="1")
    done = subprocess.run([sys.executable, "-m", "pip", "install", "--dry-run", "--ignore-installed", "-q",
                           "--report", str(report), *args], cwd=str(folder), env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if done.returncode:
        return None
    return {one["metadata"]["name"]: one["metadata"]["version"]
            for one in json.loads(report.read_text(encoding="utf-8"))["install"]}


def _wrapper_passes(args, tmp_path, monkeypatch):
    """The wrapper's own scan calls, answered by the real command."""
    _, calls = run_wrapper(tmp_path, "pip", ["install", *args])
    for call in calls:
        if call.startswith("RAN"):
            continue
        monkeypatch.setattr(sys, "argv", ["stillrunning", *call.split()])
        with pytest.raises(SystemExit) as stop:
            cli.main_cli()
        if stop.value.code not in (0, 13):
            return False
    return True


def _judge(here, shop, intercepted, monkeypatch, tmp_path, seed, count):  # noqa: F811
    monkeypatch.setattr("stillrunning.funnel.track_first_scan", lambda code: None)
    # as in real life a listed version is on this machine's own list, or nothing knows the pin of a dependency
    monkeypatch.setattr(ch, "_offline_lookup", lambda eco, name, version: (
        {"status": "blocked", "advisory": None, "local": True}
        if ch.normalize(eco, name) in ("vpkg", "v-pkg") and version in ("1.0.0", "1.0") else None))
    judge = ch.lookup
    monkeypatch.setattr(ch, "lookup", lambda pkg, token=None, **k: judge(dict(
        pkg, name="vpkg" if ch.normalize("pip", pkg["name"]) == "v-pkg" else pkg["name"],
        version="1.0.0" if pkg.get("version") == "1.0" else pkg.get("version")), token))
    help_text = subprocess.run([sys.executable, "-m", "pip", "install", "--help"], capture_output=True, text=True).stdout
    rng, missed, bad, real_run = random.Random(seed), [], 0, subprocess.run
    for at in range(count):
        args = _mix(rng, here, "--group" in help_text)
        got = _installs(args, shop, here, tmp_path / "report.json")
        if not got or got.get("vpkg") != "1.0.0":
            continue
        bad += 1
        started = intercepted("pip", "install", *args)[0]
        monkeypatch.setattr(subprocess, "run", real_run)    # `intercepted` puts a stand-in there, for everybody
        passed = [door for door, passes in (
            ("hook", _hook("pip install " + " ".join(args), here)[0] == "allow"), ("intercept", started),
            ("wrapper", os.name != "nt" and _wrapper_passes(args, tmp_path, monkeypatch))) if passes]
        if passed:
            missed.append((at, passed, args, {p.name: p.read_text(encoding="utf-8") for p in sorted(here.iterdir())}))
    assert not missed, "\n".join(map(str, missed[:20]))
    assert bad >= count // 12, f"only {bad} of {count} mixes install the listed version: the test proves too little"


def test_pip_is_the_judge(here, shop, intercepted, monkeypatch, tmp_path):  # noqa: F811
    _judge(here, shop, intercepted, monkeypatch, tmp_path, 1, 24)


@pytest.mark.slow
@pytest.mark.parametrize("seed", range(2, 6))
def test_pip_is_the_judge_full(here, shop, intercepted, monkeypatch, tmp_path, seed):  # noqa: F811
    _judge(here, shop, intercepted, monkeypatch, tmp_path, seed, 150)
