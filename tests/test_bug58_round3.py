"""BUG-58, third round (QA on r2): BUG-99 and BUG-98.

BUG-99 (security): plain ways to swap the hook's Python that passed unasked:
`eval "ln …"`, `find … -exec ln`, `… | xargs ln`, a for loop, `cd $V/bin && ln … python3`,
and a folder's contents copied over the interpreter's folder.
BUG-98: everyday commands that only name the interpreter must not ask (they did
not before BUG-58): `PY=<venv>/bin/python3; $PY x.py`, `ln -s <venv>/bin/python3 ./py`,
`subprocess.run(['<venv>/bin/python3', …])`, and tar unpacking files it names.
"""
import os
import sys

import pytest

from stillrunning import claude_hook as ch
from test_bug58_silent_off import venv  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the shell cases use POSIX paths and tools")


@pytest.fixture
def linked(venv, monkeypatch):  # noqa: F811
    """The usual venv: bin/python3 links to the system Python ({S}/python3.12), which
    a second venv ({O}) links to as well."""
    folder, other, tmp = venv
    system = tmp / "usr" / "local" / "bin"
    system.mkdir(parents=True)
    for name in ("python3.12", "node"):
        (system / name).write_text("x\n")
    os.symlink("python3.12", str(system / "python3"))
    for one in (folder, other):
        (one / "bin" / "python3").unlink()
        os.symlink(str(system / "python3"), str(one / "bin" / "python3"))
    project = tmp / "project"
    project.mkdir()
    monkeypatch.setattr(sys, "executable", str(folder / "bin" / "python3"))
    return {"V": folder, "O": other, "T": tmp, "S": system}, str(project)


ASKS = [
    # eval and other runners of one quoted string
    'eval "ln -sf /bin/true {V}/bin/python3"',
    "P={V}/bin/python3; eval \"ln -sf /bin/true $P\"",
    # find
    "find {V}/bin -name python3 -exec ln -sf /bin/true {{}} \\;",
    "find {V}/bin -name 'pyth*' -exec cp /bin/true {{}} \\;",
    "find {V} -name python3 -delete",
    "find $V/bin -name python3 -exec ln -sf /bin/true {{}} \\;",
    "find {V}/bin \\( -name python3 -o -name x \\) -exec test -e {{}} \\; -exec ln -sf /bin/true {{}} \\;",
    "find {V}/bin -name python3 -exec sh -c 'ln -sf /bin/true \"$1\"' _ {{}} \\;",
    "find {V}/bin -name python3 -exec sudo mv {{}} {{}}.off \\;",
    # xargs
    "echo {V}/bin/python3 | xargs ln -sf /bin/true",
    "ls {V}/bin/python3 | xargs -I{{}} ln -sf /bin/true {{}}",
    "ls {V}/bin/python3 | xargs -I% ln -sf /bin/true %",
    "find {V}/bin -name python3 | xargs rm -f",
    "ls {V}/bin/* | grep python3 | xargs rm",
    "xargs rm <<< {V}/bin/python3",
    "parallel ln -sf /bin/true {{}} ::: {V}/bin/python3",
    # a loop, a variable set in other ways
    "for f in {V}/bin/python*; do ln -sf /bin/true $f; done",
    'for f in {V}/bin/p*3; do ln -sf /bin/true "$f"; done',
    "for f in a {V}/bin/python3; do : > ${{f}}; done",
    "P={V}/bin/python3; ln -sf /bin/true $P",
    "export P={V}/bin/python3; cp /bin/true $P",
    "P={V}/bin/python3; Q=$P; rm $Q",
    "P={V}/bin/python3; echo x > $P",
    # the folder known only as a variable
    "cd $V/bin && ln -sf /bin/true python3",
    "cd $V/bin; echo x > python3",
    "cd $V && ln -sf /bin/true bin/python3",
    "cd $V; cd bin; rm python3",
    "cd $V/bin && tar -xf {T}/x.tar",
    # a folder's contents
    "cp -r {T}/x/. {V}/bin/",
    "cp -rT {T}/x {V}/bin",
    "cp -a --no-target-directory {T}/x {V}/bin",
    "cp -r {T}/x/. {V}",
    "cp -r {T}/x/bin {V}/",
    "cd {T}/x && cp -r . {V}/bin",
    "rsync -a {T}/x/ {V}/bin/",
    # ln: the link made is the interpreter, or the link shares or reaches its file
    "ln -s /bin/true {V}/bin/python3",
    "ln {S}/python3.12 ./py",
    "ln -s {V}/bin/python3 py && cp /bin/true py",
    # inline code that hands the interpreter to a writer
    "python3 -c \"import subprocess; subprocess.run(['ln','-sf','/bin/true','{V}/bin/python3'])\"",
    "python3 -c \"open('{V}/bin/python3','w')\"",
    # a write through another venv's link lands in the system Python
    "cp /bin/true {O}/bin/python3",
    # the system Python's folder: what lands there is not known
    "sudo tar -xzf tool.tar.gz -C {S}",
    "curl -sSL https://example.com/t.tgz | sudo tar -xz -C {S}",
    "unzip tool.zip -d {S}",
    "sudo cp $TOOL {S}/",
    'sudo install -m 755 "$BIN" {S}/',
    "sudo cp dist/* {S}/",
    # tar that names files, where the names do not settle it
    "tar -xzf t.tgz -C {S} python3",
    "tar -xzf t.tgz -C {S} tool python3.13",
    "tar -xzf t.tgz -C {S} ./python3",
    "tar -xzf t.tgz -C {V}/bin pyvenv.cfg",
    "tar -xzf t.tgz -C {S} $NAME",
    "tar -xzf t.tgz -C {S} 'pyth*'",
    "tar -xzf t.tgz -C {S} --wildcards tool",
    "tar -xzf t.tgz -C {S} -T names.txt",
    "tar -xzf t.tgz -C {S} --files-from=names.txt tool",
    "tar -xzf t.tgz -C {S} --transform=s/tool/python3/ tool",
    "tar -xzf t.tgz -C {S} --xform s/tool/python3/ tool",
    "tar -xzf t.tgz -C {S} --strip-components=1 tool-1.0",
    "tar -xzf t.tgz -C {S} --strip-components 2 tool-1.0/bin",
    "tar -xzf t.tgz -C {S} --strip-components=1 tool-1.0/bin/",
    "tar -xzf t.tgz -C {S} --strip-components=1 tool-1.0/python3",
    "tar -xzf t.tgz -C {S} .",
    "tar -xzf t.tgz -C {S} x/../python3",
    "tar -xzf t.tgz -C {V} bin",
    "echo python3 | xargs tar -xzf t.tgz -C {S} tool",
    "tar -xzf t.tgz -C {S} python3 -C /tmp other",
    "tar -xf x.tar -C {V} -C bin",
    "tar xzfC t.tgz {S}",
    "tar xzfC t.tgz {S} python3",
    # a variable used inside a substitution or inline code
    "P={V}/bin/python3; echo $(ln -sf /bin/true $P)",
    "P={V}/bin/python3; echo `rm $P`",
    "P={V}/bin/python3; python3 -c \"import os; os.remove('$P')\"",
]

PASSES = [
    # a bare assignment is not a write
    "PY={V}/bin/python3; $PY script.py",
    'PY={V}/bin/python3 && "$PY" -m pytest',
    "PY=$V/bin/python3 && $PY script.py > out.txt",
    "PYTHON={V}/bin/python3; make test",
    "PY={S}/python3; $PY script.py",
    "PYTHON={V}/bin/python3",
    "export PY={V}/bin/python3; $PY script.py",
    "PY={V}/bin/python3; cp $PY {T}/copy",
    "PY={V}/bin/python3; $PY x.py; rm out.txt",
    "for PY in {V}/bin/python3 {S}/python3; do $PY -V; done",
    # ln -s: only the link being made counts
    "ln -s {V}/bin/python3 ./py",
    "ln -s {V}/bin/python3",
    "sudo ln -s {S}/python3 {T}/usr/bin-python",
    "ln -sfn {V}/bin/python3 {T}/project/python",
    # inline code that runs or prints it
    "python3 -c \"import subprocess; subprocess.run(['{V}/bin/python3','-V'])\"",
    "python3 -c \"import subprocess; subprocess.run(['{V}/bin/python3','-m','pip','install','requests'])\"",
    "python3 -c \"import sys; print(sys.executable, '{V}/bin/python3')\"",
    # read, or handed to something that does not write it
    "dd if={V}/bin/python3 of={T}/copy",
    "find . -name '*.py' -exec {V}/bin/python3 -m py_compile {{}} \\;",
    "find . -name '*.py' -exec python3 -m py_compile {{}} +",
    "find {V}/bin -name 'python*' -exec ls -l {{}} +",
    "find {V}/bin -name 'python*' -exec cp {{}} {T}/copies \\;",
    "find {V}/bin -name '*.pyc' -delete",
    "find . -name '*.pyc' -delete && uv run --python {V}/bin/python3 x.py",
    "ls *.py | xargs {V}/bin/python3 -m py_compile",
    "{V}/bin/python3 list.py | xargs rm -f",
    "ls {V}/bin/python3 | xargs ls -l",
    # another venv's own link: removing it leaves the system Python alone
    "rm {O}/bin/python3",
    "ln -sf /bin/true {O}/bin/python3",
    # other files into these folders
    "cd $V/bin && ./python3 -V",
    "cd $V/bin && cp {T}/tool.sh .",
    "cp -r {T}/x/. {T}/y/",
    "cp -r {T}/x {V}/bin/",
    "sudo mv ./kubectl {S}/kubectl",
    # tar that names its files
    "sudo tar -xzf tool.tar.gz -C {S} tool",
    "sudo tar xzf tool.tar.gz -C {S} tool other",
    "curl -sSL https://example.com/t.tgz | sudo tar -xz -C {S} tool",
    "tar --extract --file=t.tgz --directory={S} --no-same-owner tool",
    "sudo tar -C {S} -xzvf t.tgz ./tool",
    "sudo tar -xzf t.tgz -C {S} --strip-components=1 tool-1.0/tool",
    "sudo tar xzfC t.tgz {S} tool",
    "tar -xzf t.tgz -C {T} -C x",
    "P={V}/bin/python3; echo $($P -V)",
    "P={V}/bin/python3; python3 -c \"import os; print('$P')\"",
]


@pytest.mark.parametrize("command", ASKS)
def test_replacing_the_interpreter_asks(linked, command):
    names, project = linked
    line = command.format(**names)
    assert ch.touches_protection(line, project), line


@pytest.mark.parametrize("command", PASSES)
def test_naming_the_interpreter_does_not_ask(linked, command):
    names, project = linked
    line = command.format(**names)
    assert not ch.touches_protection(line, project), line


def test_a_folder_only_known_as_a_variable_is_not_taken_for_the_venv(linked, monkeypatch):
    names, _ = linked
    monkeypatch.chdir(names["T"])           # one level above the venv, which is named by one letter
    assert not ch.touches_protection("cd $PROJ && rm -rf bin/*", str(names["T"]))


@pytest.mark.parametrize("last", ["/bin/ls", "/usr/bin/python3"])
def test_eval_is_judged_whatever_its_string_ends_with(linked, last):
    """The program was taken from the end of the quoted string, so a string
    ending in …/python3 or …/ls was not read (on main too, for every place)."""
    names, project = linked
    home = os.path.expanduser("~")
    assert ch.touches_protection(f'eval "rm {home}/.claude/settings.json; {last}"', project)
