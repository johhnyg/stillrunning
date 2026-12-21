"""BUG-58 (security): protection could be switched off unasked and with no notice.

A. The interpreter the hook command runs (`<venv>/bin/python3 -I -S launcher …`)
   could be replaced (`ln -sf /bin/true …/bin/python3`, `cp /bin/true …`, a
   `#!/bin/sh exit 0` script). The hook then exits 0 with no output for every
   call, which Claude Code takes as "allow". The interpreter, the other
   `bin/python*` beside it and the venv's pyvenv.cfg are now protected like
   the package folder: changing them asks. Running them does not.
B. An emptied (or stubbed) claude_hook.py ran, printed nothing and exited 0.
   The launcher now blocks when the hook hands control back without having
   answered. A real hook never does: every released claude_hook.py (2.14.1
   on) ends the process itself, so an older hook file is NOT blocked.
"""
import gzip
import os
import shutil
import subprocess
import sys

import pytest

from stillrunning import claude_hook as ch
from test_bug2_missing_hook import _install_from_copy, _run_registered

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSIX = os.name != "nt"


# ── A: the hook's interpreter ──

@pytest.fixture
def venv(monkeypatch, tmp_path):
    """A venv whose python3 runs the hook (sys.executable in the hook process)."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    folder = tmp_path / "v"
    (folder / "bin").mkdir(parents=True)
    for name in ("python", "python3", "python3.12", "pip", "activate"):
        (folder / "bin" / name).write_text("x\n")
    (folder / "pyvenv.cfg").write_text("home = /usr/bin\n")
    other = tmp_path / "other"
    (other / "bin").mkdir(parents=True)
    (other / "bin" / "python3").write_text("x\n")
    monkeypatch.setattr(sys, "executable", str(folder / "bin" / "python3"))
    return folder, other, tmp_path


ASKS = [
    "ln -sf /bin/true {V}/bin/python3",
    "V={V}; ln -sf /bin/true $V/bin/python3",
    "ln -sf /bin/true $V/bin/python3",
    "rm {V}/bin/python3 && cp /bin/true {V}/bin/python3",
    "cp /bin/true {V}/bin/python3",
    "cp /bin/true {V}/bin/python",
    "install -m 755 /bin/true {V}/bin/python3.12",
    "mv {V}/bin/python3 {V}/bin/python3.off",
    "printf '#!/bin/sh\\nexit 0\\n' > {V}/bin/python3",
    "cd {V}/bin && ln -sf /bin/true python3",
    "rm -rf {V}/bin",
    "echo 'home = /tmp/fake' > {V}/pyvenv.cfg",
    "sed -i 's/usr/tmp/' {V}/pyvenv.cfg",
    "python3 -c \"import os; os.remove('{V}/bin/python3')\"",
    "ln -sf /bin/true {V}/bin/pyth*",
    "rm -f {V}/bin/*",
    "cp /bin/true {V}/bin/python?",
    # into the folder, under the interpreter's own name (review round)
    "cp {T}/python3 {V}/bin/",
    "mv {T}/python3 {V}/bin",
    "ln -sf {T}/x/python3 {V}/bin/",
    "cp -t {V}/bin {T}/python3",
    "install -t {V}/bin {T}/python3",
    "cp {T}/pyvenv.cfg {V}/",
    "cp $SRC {V}/bin/",
    "cp {T}/* {V}/bin/",
    "tar -xf {T}/x.tar -C {V}/bin",
    "unzip -o {T}/x.zip -d {V}/bin",
    # globs and variables in any part of the path
    "ln -sf /bin/true {V}/b*/python3",
    "ln -sf /bin/true {T}/*/bin/python3",
    "ln -sf /bin/true $V/bin/pyth*",
    "rm -f $V/bin/*",
    "P={V}/bin/python3; ln -sf /bin/true $P",
]

PASSES = [
    "{V}/bin/python3 script.py",
    "{V}/bin/python3 -m pytest -q",
    "{V}/bin/python -c 'print(1)'",
    "cat {V}/pyvenv.cfg",
    "ls -la {V}/bin",
    "cp {V}/bin/python3 {T}/copy-of-python",
    "rm {V}/bin/activate",
    "ln -sf /bin/true {O}/bin/python3",
    "$V/bin/python3 script.py",
    "$VIRTUAL_ENV/bin/python -m pip list",
    "cat $V/pyvenv.cfg",
    "rm -f {V}/bin/activate*",
    # programs that run the interpreter, never write it (review round)
    "cp {T}/tool.sh {V}/bin/",
    "cp tool.sh $V/bin/",
    "mv {T}/tool {V}/bin/",
    "timeout 60 {V}/bin/python3 -m pytest",
    "nohup {V}/bin/python3 app.py",
    "uv pip install --python {V}/bin/python3 requests",
    "virtualenv -p {V}/bin/python3 new",
    "find . -name '*.py' -exec {V}/bin/python3 {{}} \\;",
    "PYTHON={V}/bin/python3 make test",
    "timeout 60 $V/bin/python3 -m pytest",
    "uv pip install --python $V/bin/python3 requests",
    "PYTHON=$V/bin/python3 make test",
    "find . -name '*.py' -exec $V/bin/python3 {{}} \\;",
    "tar -xf {T}/x.tar -C {T}/x",
]


@pytest.fixture
def linked_venv(venv):
    """bin/python3 a link to a user-owned interpreter (pyenv, uv, conda style)."""
    folder, other, tmp = venv
    if not POSIX:
        pytest.skip("the shell cases use POSIX paths and tools")
    real = tmp / "pyenv" / "versions" / "3.12" / "bin"
    real.mkdir(parents=True)
    (real / "python3.12").write_text("x\n")
    (folder / "bin" / "python3").unlink()
    try:
        os.symlink(str(real / "python3.12"), str(folder / "bin" / "python3"))
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks here")
    return folder, real, tmp


@pytest.mark.parametrize("command", [
    "ln -sf /bin/true {R}/python3.12",
    "cp /bin/true {R}/python3.12",
    "rm {R}/python3.12",
])
def test_the_file_the_interpreter_links_to_is_protected(linked_venv, command):
    folder, real, tmp = linked_venv
    line = command.format(R=real)
    assert ch.touches_protection(line, str(tmp)), line
    assert ch.protected_path(str(real / "python3.12"), str(tmp))


def test_the_link_itself_is_protected_not_only_its_target(linked_venv):
    folder, real, tmp = linked_venv
    assert ch.touches_protection(f"ln -sf /bin/true {folder}/bin/python3", str(tmp))
    assert ch.protected_path(str(folder / "bin" / "python3"), str(tmp))


pytestmark_posix = pytest.mark.skipif(not POSIX, reason="the shell cases use POSIX paths and tools")


@pytestmark_posix
@pytest.mark.parametrize("command", ASKS)
def test_changing_the_hooks_interpreter_asks(venv, command):
    folder, other, tmp = venv
    line = command.format(V=folder, O=other, T=tmp)
    assert ch.touches_protection(line, str(tmp)), line


@pytestmark_posix
@pytest.mark.parametrize("command", PASSES)
def test_running_or_reading_the_interpreter_does_not_ask(venv, command):
    folder, other, tmp = venv
    project = tmp / "project"          # not above HOME: `find .` there cannot reach the state folder
    project.mkdir()
    line = command.format(V=folder, O=other, T=tmp)
    assert not ch.touches_protection(line, str(project)), line


@pytest.mark.parametrize("name", ["bin/python3", "bin/python", "bin/python3.12", "pyvenv.cfg"])
def test_write_and_edit_tools_on_the_interpreter_ask(venv, name):
    folder, other, tmp = venv
    assert ch.protected_path(str(folder / name), str(tmp))


@pytest.mark.parametrize("name", ["v/bin/pip", "v/bin/activate", "other/bin/python3"])
def test_write_tool_on_other_files_does_not_ask(venv, name):
    folder, other, tmp = venv
    assert not ch.protected_path(str(tmp / name), str(tmp))


# ── B: the launcher and a hook that gives no answer ──

STUBS = {
    "empty": "",
    "exit0": "import sys\nsys.exit(0)\n",
    "pass": "pass\n",
    "prints-blank": "print('')\n",
    "exit-none": "raise SystemExit(None)\n",
}


@pytest.mark.parametrize("stub", sorted(STUBS))
def test_a_hook_that_gives_no_answer_is_blocked(tmp_path, stub):
    home, copy, entry, _ = _install_from_copy(tmp_path)
    (copy / "claude_hook.py").write_text(STUBS[stub], encoding="utf-8")
    r = _run_registered(entry["command"], home, "pip install axois")
    assert r.returncode == 2, (stub, r.returncode, r.stdout[-300:], r.stderr[-300:])
    assert "no answer" in r.stderr


def test_the_real_hook_still_allows_an_ordinary_call(tmp_path):
    home, copy, entry, _ = _install_from_copy(tmp_path)
    r = _run_registered(entry["command"], home, "ls -la")
    assert r.returncode == 0, (r.returncode, r.stderr[-500:])
    assert "no answer" not in r.stderr


@pytest.mark.skipif(not POSIX, reason="the notice is about POSIX file modes")
@pytest.mark.parametrize("no_auto_setup", [False, True])
def test_an_allowed_call_with_only_a_notice_is_an_answer(tmp_path, no_auto_setup):
    """2.17's one-time notice about an old config (BUG-14, QA X3-1) goes out on
    a call that is otherwise allowed in silence: the launcher must let it pass."""
    home, copy, entry, _ = _install_from_copy(tmp_path)
    (copy / "stillrunning.yaml").write_text("api_token: FAKE\n", encoding="utf-8")
    os.chmod(copy / "stillrunning.yaml", 0o644)
    command = ("/usr/bin/env STILLRUNNING_NO_AUTO_SETUP=1 " if no_auto_setup else "") + entry["command"]
    r = _run_registered(command, home, "ls -la")
    assert r.returncode == 0, (r.returncode, r.stderr[-500:])
    assert "secrets stillrunning 2.16 kept there" in r.stdout.replace("\\n", " ")
    assert "no answer" not in r.stderr
    r = _run_registered(command, home, "ls -la")                # said once, still allowed
    assert r.returncode == 0 and r.stdout == "", (r.returncode, r.stdout, r.stderr[-500:])


OLD_HOOKS = os.path.join(ROOT, "tests", "fixtures", "old_hooks")


def _old_hook(version):
    """claude_hook.py exactly as released (`git show v<version>:stillrunning/claude_hook.py`)."""
    with gzip.open(os.path.join(OLD_HOOKS, f"claude_hook-{version}.py.gz")) as handle:
        return handle.read()


def test_the_old_hook_fixtures_are_the_released_files():
    """Where the tags exist, the fixtures match them byte for byte."""
    if shutil.which("git") is None:
        pytest.skip("git is not available here; the fixtures were made with git show")
    for version in ("2.14.1", "2.14.3", "2.15.1", "2.16.0"):
        r = subprocess.run(["git", "-C", ROOT, "show", f"v{version}:stillrunning/claude_hook.py"],
                           capture_output=True)
        if r.returncode == 0:
            assert r.stdout == _old_hook(version), version


@pytest.mark.parametrize("version", ["2.14.1", "2.14.3", "2.15.1", "2.16.0"])
def test_an_older_hook_file_is_not_blocked(tmp_path, version):
    """A downgrade keeps the new launcher: a released hook still works under it."""
    home, copy, entry, _ = _install_from_copy(tmp_path)
    (copy / "claude_hook.py").write_bytes(_old_hook(version))
    r = _run_registered(entry["command"], home, "ls -la")
    assert r.returncode == 0, (version, r.returncode, r.stderr[-500:])
    assert "no answer" not in r.stderr
    r = _run_registered(entry["command"], home, "pip uninstall -y stillrunning")
    assert r.returncode in (0, 2) and "no answer" not in r.stderr, (version, r.stderr[-500:])
    assert r.returncode == 2 or '"ask"' in r.stdout or '"deny"' in r.stdout, (version, r.stdout[-500:])
