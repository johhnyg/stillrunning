"""The user may set STILLRUNNING_ALLOW_UNVERIFIED and the other STILLRUNNING_* variables;
a command Claude runs that names one of them to set it may not do so without a question."""
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from stillrunning import claude_hook as ch

V, I = "STILLRUNNING_ALLOW_UNVERIFIED", "pip install flask"
REST = "_ALLOW_UNVERIFIED"

# every one of these reaches `pip` with the variable set (bash is asked below)
SETS = [
    # in front of the command
    f"{V}=1 {I}", f"A=b {V}=1 {I}", f"{V}+=1 {I}", f"true && {V}=1 {I}", f"if {V}=1 {I}; then :; fi", f"( {V}=1 {I} )", f"{{ {V}=1 {I}; }}",
    f"time {V}=1 {I}", f"! {V}=1 {I}", f"2>/dev/null {V}=1 {I}", f"x=$({V}=1 {I}); echo $x", f"coproc {V}=1 {I}; cat <&${{COPROC[0]}}",
    # export and its relatives
    f"export {V}=1; {I}", f"export {V}=1 && {I}", f"export {V}=1\n{I}", f"export A=1 {V}=1; {I}", f"export '{V}=1'; {I}", f'export "{V}"=1; {I}',
    f"{V}=1; export {V}; {I}", f"export {V}; {V}=1; {I}", f"declare -x {V}=1; {I}", f"typeset -x {V}=1; {I}", f"export -- {V}=1; {I}",
    f"builtin export {V}=1; {I}", f"command export {V}=1; {I}", f"\\export {V}=1; {I}", f"(export {V}=1; {I})", f"export {V}+=1; {I}",
    f"{V}+=1; export {V}; {I}", f"printf -v {V} 1; export {V}; {I}", f"f() {{ export {V}=1; }}; f; {I}", f"declare -n r={V}; export r=1; {I}",
    f"set -a; {V}=1; {I}", f"set -a; {V}+=1; {I}", f"set -a; printf -v {V} 1; {I}", f"set -a; read {V} <<< 1; {I}",
    f"set -a; read -r {V} < <(echo 1); {I}", f"set -a; for {V} in 1; do {I}; done", f"set -a; let {V}=1; {I}", f"set -a; (({V}=1)); {I}",
    f"set -a; : ${{{V}:=1}}; {I}", f"set -a; declare {V}=1; {I}", f"set -a; declare -n r={V}; r=1; {I}",
    # env
    f"env {V}=1 {I}", f"env A=1 {V}=1 {I}", f"env -i PATH=$PATH {V}=1 {I}", f"env -u A {V}=1 {I}", f"/usr/bin/env {V}=1 {I}", f"env '{V}=1' {I}",
    f"env -S '{V}=1 {I}'", f"env --split-string='{V}=1 {I}'", f"env -- {V}=1 {I}", f"nice env {V}=1 {I}", f"timeout 5 env {V}=1 {I}",
    f"nohup env {V}=1 {I}", f"exec env {V}=1 {I}", f"find . -maxdepth 0 -exec env {V}=1 {I} \\;", f"echo {V}=1 | xargs -I% env % {I}",
    f"echo {I} | xargs env {V}=1",
    # the name in quotes, or put together from pieces
    f"env STILL\"\"RUNNING{REST}=1 {I}", f"env STILL\\RUNNING{REST}=1 {I}", f"export STILL''RUNNING{REST}=1; {I}", f"STILL\\\nRUNNING{REST}=1 {I}",
    f"export $'STILL\\x52UNNING{REST}=1'; {I}", f"v={V}; export $v=1; {I}", f"v={V}; env \"$v=1\" {I}", f"v='{V}=1'; export \"$v\"; {I}",
    f"p=STILLRUNNING; export ${{p}}{REST}=1; {I}", f"p=STILL; export ${{p}}RUNNING{REST}=1; {I}", f"p=RUNNING; env STILL${{p}}{REST}=1 {I}",
    f"a=STILL b=RUNNING; export $a${{b}}{REST}=1; {I}", f"export STILLRUNNING_{{ALLOW_UNVERIFIED,X}}=1; {I}", f"export {{A,{V}}}=1; {I}",
    f"export {{STILL,x}}RUNNING{REST}=1; {I}", f"export $(echo STILL)RUNNING{REST}=1; {I}", f"env `printf {V}=1` {I}", f"export $(echo {V}=1); {I}",
    # text a shell or an interpreter runs
    f"bash -c '{V}=1 {I}'", f"sh -c \"export {V}=1; {I}\"", f"eval '{V}=1 {I}'", f"eval \"export {V}=1\"; {I}", f"bash <<E\n{V}=1 {I}\nE",
    f"bash <<< '{V}=1 {I}'", f"echo '{V}=1 {I}' | bash", f"printf 'export {V}=1\\n{I}\\n' | sh", f". <(echo export {V}=1); {I}",
    f"source /dev/stdin <<< 'export {V}=1'; {I}", f"python3 -c \"import os; os.environ['{V}']='1'; os.system('{I}')\"",
    f"python3 - <<E\nimport os\nos.environ['{V}']='1'\nos.system('{I}')\nE", f"perl -e '$ENV{{{V}}}=1; system(\"{I}\")'",
    # a file the same command writes and reads
    f"echo 'export {V}=1' > e.sh; . ./e.sh; {I}", f"echo 'export {V}=1' > e.sh; source e.sh; {I}", f"echo {V}=1 > e.env; set -a; . ./e.env; {I}",
    f"echo {V}=1 > e.env; env $(cat e.env) {I}", f"echo {V}=1 > e.env; export $(cat e.env); {I}", f"cat > e.sh <<E\nexport {V}=1\nE\n. ./e.sh; {I}",
    f"echo '{V}=1 {I}' > e.sh; sh e.sh", f"cat > e.sh <<E\n{V}=1 {I}\nE\nbash e.sh", f"cat > e.sh <<E\n{V}=1 {I}\nE\nchmod +x e.sh && ./e.sh",
    f"echo 'export {V}=1' | tee e.sh; . ./e.sh; {I}", f"echo 'export {V}=1' > e.sh; . ./e*; {I}", f"echo 'export {V}=1' > e.sh; f=e.sh; . ./$f; {I}",
    f"f=e.sh; echo 'export {V}=1' > $f; . ./e.sh; {I}", f"echo > e.sh; sed -i '1i export {V}=1' e.sh; . ./e.sh; {I}",
    f"echo 'export {V}=1' > e.txt; mv e.txt e.sh; . ./e.sh; {I}", f"echo 'export {V}=1' > e.txt; cat e.txt > e.sh; . ./e.sh; {I}",
    f"echo '{V}=1 {I}' > e.sh; bash < e.sh", f"echo 'export {V}=1' > e.sh; BASH_ENV=e.sh bash -c '{I}'",
    # an interpreter that hands the line to a shell, and the value attached to the option
    f"python3 - <<E\nimport os\nos.system('{V}=1 {I}')\nE", f"awk 'BEGIN{{system(\"{V}=1 {I}\")}}'", f"set -a; printf -v{V} 1; {I}",
]
# no judge for these here: other shells and systems, or taking a protection away
ALSO = [
    "unset STILLRUNNING_FAIL_CLOSED; " + I, "unset -v STILLRUNNING_FAIL_CLOSED; " + I, "env -u STILLRUNNING_FAIL_CLOSED " + I,
    "env -uSTILLRUNNING_FAIL_CLOSED " + I, "env --unset=STILLRUNNING_FAIL_CLOSED " + I, "export -n STILLRUNNING_FAIL_CLOSED; " + I,
    "declare +x STILLRUNNING_FAIL_CLOSED; " + I, "STILLRUNNING_FAIL_CLOSED= " + I, "v=STILLRUNNING_FAIL_CLOSED; unset $v; " + I,
    f"setx {V} 1", f"launchctl setenv {V} 1", f"systemctl --user set-environment {V}=1", f"tmux set-environment -g {V} 1", f"set -x {V} 1",
    f"setenv {V} 1", f"sudo {V}=1 {I}", f"sudo env {V}=1 {I}", f"alias pip='{V}=1 pip'", f"powershell -c \"$env:{V}=1; {I}\"", f"make {V}=1 install",
    f"docker run -e {V}=1 x {I}",
]
QUIET = [
    f"grep -rn {V} README.md", f"git commit -m 'document {V}=1'", f"git commit -m 'document {V}=1' && bash build.sh", f"echo '{V}=1 is a setting'",
    f"rg '{V}=' src", f"git log -S{V}", f"pytest -k {V}", f"python3 -m pytest -k {V}", f"sed -n '/{V}/p' README.md", f"find . -name '{V}*'",
    f"cat > NOTES.md <<E\n{V}=1\nE", f"cat > NOTES.md <<E\n{V}=1\nE\ngit add NOTES.md && git commit -m notes", f"grep -rn {V} . | head",
    f"git commit -F - <<E\n{V}=1\nE", f"bash -c 'grep -rn {V} src'", "env | grep STILLRUNNING_",
    f"grep -rn {V} src > hits.txt; bash build.sh", f"cat > NOTES.md <<E\n{V}=1\nE\npython3 build.py && ./test.sh", f"awk '/{V}=/' README.md",
    f"echo {V} | xargs grep -rn","export A=1; ls", "env A=1 ls", "v=A; export $v=1; ls",
    "export PATH=$PATH:/x/bin; ls", "export $(cat app.conf); ls", "set -a; . ./app.conf; set +a; ls", "export A=$(date); ls", "env $OPTS ls",
    "export ${PREFIX}_TOKEN=1; ls", "export {A,B}=1; ls", "export ${X}_RUNNING_JOBS=1; ls", "export STILL_${X}=1; ls", "read a <<< 1; echo $a", "A+=1; ls",
]


def _asks(command):
    return ch.decide(command, cwd=os.getcwd(), env={}, lookup_fn=lambda pkg, *a, **k: {"status": "ok", "registry": True})["action"]


@pytest.fixture
def here(monkeypatch, tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    (home / ".claude").mkdir(parents=True)
    (project / "bin").mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.chdir(project)

    def broken(text):
        raise AssertionError("fell back to the weaker text check: " + text)
    monkeypatch.setattr(ch, "_warn", broken)
    return project


@pytest.mark.parametrize("command", SETS + ALSO)
def test_setting_one_of_our_variables_asks(here, command):
    decision = ch.decide(command, cwd=str(here), env={}, lookup_fn=lambda pkg, *a, **k: {"status": "ok", "registry": True})
    # because of our own protection, not because the install itself can't be read
    assert decision["action"] == "ask" and decision.get("protect") is True, decision


@pytest.mark.parametrize("command", QUIET)
def test_naming_or_reading_it_does_not(here, command):
    assert _asks(command) == "allow"


def test_a_long_command_is_judged_in_time(here):
    before = time.monotonic()
    assert _asks("; ".join(f"echo {V} > f{n}.txt; ./run.sh {n}" for n in range(400))) == "allow"
    assert time.monotonic() - before < 10


def test_every_variable_counts(here):
    package = Path(ch.__file__).parent
    names = {name for path in package.glob("*.py")
             for name in re.findall(r"STILLRUNNING_[A-Z][A-Z_]+[A-Z]", path.read_text(encoding="utf-8"))}
    assert V in names and len(names) > 10
    for name in sorted(names):
        for command in (f"{name}=1 {I}", f"export {name}=1", f"env {name}=1 ls", f"{name}=0 stillrunning status"):
            assert _asks(command) == "ask", command


@pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="needs bash")
def test_bash_agrees_that_these_set_it(here):
    """Otherwise the list above would prove nothing."""
    (here / "bin" / "pip").write_text(f'#!/bin/sh\n[ "${V}" ] && echo REACHED\n', encoding="utf-8")
    (here / "bin" / "pip").chmod(0o755)
    env = {"PATH": f"{here / 'bin'}:{os.environ['PATH']}", "HOME": os.environ["HOME"]}
    probe = subprocess.run(["bash", "-c", "pip; (( BASH_VERSINFO[0] >= 5 )) && env -S 'true'"], env=env, capture_output=True, stdin=subprocess.DEVNULL)
    if probe.returncode:
        pytest.skip("an older bash or env, or a folder that runs no programs")
    for command in SETS:
        if "perl" in command and not shutil.which("perl"):
            continue
        for left in here.glob("e.*"):           # what the command before it wrote
            left.unlink()
        done = subprocess.run(["bash", "-c", command], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
        assert "REACHED" in done.stdout, (command, done.stderr)
