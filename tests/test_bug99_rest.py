"""The rest of BUG-99 (QA on BUG-58 round 3): plain ways to swap the hook's Python
that passed unasked although the same form aimed at claude_hook.py asked.

A folder or half a name held in a variable, a link to the folder made in the
same command, `bash -c '… $0' <python>`, inline code after `cd $V/bin`, and tar
unpacking `bin/python3` from one folder higher.
"""
import os

import pytest

from stillrunning import claude_hook as ch
from test_bug58_round3 import linked  # noqa: F401  (fixture)
from test_bug58_silent_off import venv  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the shell cases use POSIX paths and tools")

ASKS = [
    # the folder in a variable
    "B={V}/bin; ln -sf /bin/true $B/python3",
    "B={V}/bin; ln -sf /bin/true \"${{B}}/python3\"",
    "export B={V}/bin; cp /bin/true $B/python3",
    "B={V}/bin; rm -f $B/python*",
    "B={V}/bin; echo x > $B/python3",
    "B={V}/bin; cp {T}/x/python3 $B/",
    "B={V}/bin; cp {T}/x/python3 $B",
    "B={V}/bin && cd $B && ln -sf /bin/true python3",
    "D={V}; B=$D/bin; ln -sf /bin/true $B/python3",
    "B={V}/bin; tar -xf {T}/x.tar -C $B",
    "B={V}/bin; eval \"ln -sf /bin/true $B/python3\"",
    # set twice: either value may be the one in use
    "B={V}/bin; [ -d x ] && B=/tmp; ln -sf /bin/true $B/python3",
    # half the name in a variable
    "P={V}/bin/python; ln -sf /bin/true ${{P}}3",
    "P={V}/bin/pyth; ln -sf /bin/true ${{P}}on3",
    "N=python; ln -sf /bin/true {V}/bin/${{N}}3",
    # the other ways to write a variable
    "P={V}/bin/python3; ln -sf /bin/true \"${{P:-x}}\"",
    "P={V}/bin/python3; ln -sf /bin/true ${{P-x}}",
    "P={V}/bin/python3; ln -sf /bin/true ${{P:=x}}",
    "ln -sf /bin/true ${{P:-{V}/bin/python3}}",
    # a link to the folder, made in the same command
    "ln -s {V}/bin d; ln -sf /bin/true d/python3",
    "ln -s {V}/bin d && cd d && rm python3",
    "ln -s {V} d2; ln -sf /bin/true d2/bin/python3",
    "ln -s {V}/bin {T}/; ln -sf /bin/true {T}/bin/python3",
    "ln -sfn {V}/bin d; cp {T}/x/python3 d/",
    "ln -s {V}/bin d; echo x > ./d/python3",
    "ln -s {V}/bin; rm -f bin/python3",
    "ln -s -t {T}/x {V}/bin; rm -f {T}/x/bin/python3",
    "B={V}/bin; ln -s $B d; ln -sf /bin/true d/python3",
    # the words after `bash -c '…'`
    "bash -c 'ln -sf /bin/true $0' {V}/bin/python3",
    "sh -c 'ln -sf /bin/true \"$1\"' _ {V}/bin/python3",
    "sudo bash -ec 'rm -f \"$@\"' _ {V}/bin/python3",
    "bash -c 'ln -sf /bin/true $0/python3' {V}/bin",
    "bash -c 'rm -f \"$@\"' _ {V}/bin/python3 a b c d e f",
    "B={V}/bin; echo $(rm $B/python3)",
    # inline code after cd
    "cd $V/bin && python3 -c \"import os; os.remove('python3'); os.symlink('/bin/true','python3')\"",
    "cd $V && python3 -c \"import os; os.remove('bin/python3')\"",
    "B={V}/bin; cd $B && python3 -c \"open('python3','w')\"",
    # tar that names Python from a folder higher up
    "tar -xzf t.tgz -C {T}/usr/local bin/python3",
    "tar -xzf t.tgz -C {T}/usr/local bin",
    "tar -xzf t.tgz -C {T} usr/local/bin/python3",
    "tar -xzf t.tgz -C {T}/usr/local ./bin/python3.12",
    "tar -xzf t.tgz -C {T}/usr/local --strip-components=1 pkg/bin/python3",
    "cd {T}/usr/local && sudo tar -xzf /tmp/t.tgz bin/python3",
]

PASSES = [
    "B={V}/bin; $B/python3 script.py",
    "B={V}/bin; ls -l $B/python3 > list.txt",
    "B={V}/bin; cp $B/python3 {T}/copy",
    "B={V}/bin; cp {T}/tool.sh $B/",
    "B={V}/bin; rm -f $B/tool",
    "B={V}/bin; cd $B && ./python3 -V",
    "B=build; rm -rf $B/python3",
    "B=build/bin; rm -f $B/tool; mkdir -p $B",
    "V=3.12; rm -rf .venv$V",
    "P=python; $P${{V}} -m venv x",
    "P={V}/bin/python; ${{P}}3 -V > v.txt",
    "PY=${{PY:-{V}/bin/python3}}; $PY x.py > out.txt",
    "ln -s {V}/bin d; ls d/python3; d/python3 -V",
    "ln -s {V}/bin d; rm d",
    "ln -s {V} .venv; .venv/bin/python3 -m pip list > out.txt",
    "ln -s {T}/x d; rm -f d/python3",
    # a link to the file itself: removing, moving or replacing the link leaves the interpreter alone
    "ln -s {V}/bin/python3 py && ./py -V && rm py",
    "ln -s {V}/bin/python3 py; ln -sfn {S}/node py",
    "ln -s {V}/bin/python3 py; mv py py2",
    "ln -s {V}/bin/python3; cp {T}/tool.sh .",
    "ln -s {V}/bin/python3 {T}/x/; rm {T}/x/python3",
    # the same for a link to the folder
    "ln -s {V}/bin d; mv d e",
    "ln -s {V}/bin d; ln -sfn {T}/x d",
    "ln -s {V} env; rm env; ln -s {T}/x env",
    # the link lands inside the folder named: the folder itself is not the interpreter's
    "ln -s {V}/bin; rm -f python3",
    "ln -s {V}/bin {T}/x/; rm -f {T}/x/python3",
    "ln -s -t {T}/x {V}/bin; rm -f {T}/x/python3",
    "bash -c '$0 -V' {V}/bin/python3",
    "bash -c 'rm -f \"$1\"' _ build.log",
    "bash -c '\"$1\" x.py > \"$2\"' _ {V}/bin/python3 out.txt",
    "cd $V/bin && python3 -c \"import os; os.remove('build.log')\"",
    "cd $V/bin && python3 -c \"print('python3')\"",
    "cd $PROJ && python3 -c \"import os; os.remove('python3')\"",
    # an archive that names nothing, one folder up: as before (Go, Node)
    "sudo tar -C {T}/usr/local -xzf go1.23.linux-amd64.tar.gz",
    "sudo tar -xJf node.tar.xz -C {T}/usr/local --strip-components=1",
    "sudo tar -C {T}/usr/local -xzf go.tgz go",
    "sudo tar -C {T}/usr/local -xzf t.tgz bin/tool share",
    "sudo tar -C {T}/usr/local -xzf t.tgz lib/python3",
    "tar -czf b.tgz -C {T}/usr/local bin/python3",
    "tar -tzf t.tgz -C {T}/usr/local bin/python3",
]


@pytest.mark.parametrize("command", ASKS)
def test_replacing_the_interpreter_asks(linked, command):  # noqa: F811
    names, project = linked
    line = command.format(**names)
    assert ch.touches_protection(line, project), line


@pytest.mark.parametrize("command", PASSES)
def test_everyday_commands_do_not_ask(linked, command):  # noqa: F811
    names, project = linked
    line = command.format(**names)
    assert not ch.touches_protection(line, project), line


def test_a_name_in_a_nested_shell_stays_there(linked):  # noqa: F811
    """`$1` of the inner shell is not `$1` of the command line."""
    names, project = linked
    line = "bash -c '\"$1\" -V' _ {V}/bin/python3; rm $1".format(**names)
    assert not ch.touches_protection(line, project), line
