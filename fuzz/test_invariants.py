"""Property-based tests for the hook's three security invariants (hypothesis).

Run offline with a temporary HOME (fuzz/README.md):
    unshare -n python3 -m pytest -q -p no:cacheprovider fuzz/
FUZZ_EXAMPLES (default 1500) sets examples per property.

These tests FIND bugs; they are not part of the client's CI suite. Known,
deferred classes are excluded from the properties and kept visible in
fuzz/FINDINGS.md instead of being hidden.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402

from fuzz import grammar as g      # noqa: E402
from fuzz import harness as h      # noqa: E402

EXAMPLES = int(os.environ.get("FUZZ_EXAMPLES", "1500"))
FUZZ = settings(max_examples=EXAMPLES, deadline=None, database=None, print_blob=True,
                suppress_health_check=list(HealthCheck))

CH, HOME, WORK = h.setup()
PKG = os.path.dirname(os.path.realpath(CH.__file__))

# ── invariant 1: fail-closed — a blocklisted package is never allowed ──

pip_req = st.sampled_from(g.BLOCKED_PIP).flatmap(lambda n: st.sampled_from(g.pip_requirements(n)))
npm_req = st.sampled_from(g.BLOCKED_NPM).flatmap(lambda n: st.sampled_from(g.npm_requirements(n)))
_SAFE = re.compile(r"^[\w.\-=~!,\[\]*@:/^]+$")


def _word(req, quote):
    """The requirement as one bash word: quoted, or bare when bash keeps it one word."""
    return g.shq(req) if quote or not _SAFE.match(req) else req


pip_line = st.tuples(st.sampled_from(g.PIP_INSTALLERS), pip_req, st.booleans()).map(
    lambda t: t[0].format(r=_word(t[1], t[2])))
npm_line = st.tuples(st.sampled_from(g.NPM_INSTALLERS), npm_req, st.booleans()).map(
    lambda t: t[0].format(r=_word(t[1], t[2])))
wrappers = st.lists(st.sampled_from(g.WRAPPERS), min_size=0, max_size=3)

# Known, deferred: a requirement with a direct URL (`name @ https://…`) asks
# instead of being looked up, and so do requirement files this same command
# writes. Both ASK (fail closed); FINDINGS.md lists them as "ask, not deny".
_ASK_OK = re.compile(r" @ https://")


def wrap(line, layers):
    for layer in layers:
        line = layer.format(c=line, qc=g.shq(line))
    return line


def _shell_meaningful(layers):
    """`sudo X='…'; $X` never sets X in the shell (sudo takes the assignment),
    so nothing runs: an assignment layer counts only as the outermost one."""
    return not any(layer.startswith("X=") for layer in layers[:-1])


# Confirmed findings (fuzz/FINDINGS.md). The properties skip exactly these
# shapes so the search moves on to the next distinct bug; they stay listed there.
KNOWN = [
    ("F1", re.compile(r"eval \S*\$X")),                                  # eval of a variable holding a quoted path
    ("S1", re.compile(r"\(>>?\s*\S")),                                    # `(> file)` / `(>> file)`
    ("S2", re.compile(r"(?:cd|pushd) (?:\$\(|`)")),                       # cd into a command substitution
    # write-then-run inside a nested script body (heredoc fed to a shell, -c string, written script)
    ("F2", re.compile(r"'[^']*<<|(?:>\s*\S+\.sh.*){2}|<<.*>\s*\S+\.sh|-[a-z]*c\s.*>\s*\S+\.sh", re.S)),
    ("S3", re.compile(r"-[a-z]*c .*\$'", re.S)),     # $'…' (ANSI-C) quoting inside a -c string is not decoded
    # text made by $(echo|printf …) and run: a `(…)` subshell in it, or nested escaped quotes
    ("F5", re.compile(r"\$\((?:echo|printf)\s+(?:['\"]?\(|'[^']*'\\'')")),
]


def known(command):
    return next((tag for tag, pattern in KNOWN if pattern.search(command)), None)


@FUZZ
@given(line=st.one_of(pip_line, npm_line), layers=wrappers)
def test_blocklisted_install_is_never_allowed(line, layers):
    if not _shell_meaningful(layers):
        return
    command = wrap(line, layers)
    if known(command):
        return
    code, decision, out, err = h.bash(command)
    assert decision != "allow", command                       # SECURITY: never a silent pass
    if not layers and not _ASK_OK.search(command):
        assert decision == "deny", (command, decision)        # a plain install of a listed name is blocked


# ── invariant 2: self-protection — changing a protected file always asks ──

def _targets():
    return [os.path.join(HOME, ".stillrunning", "config.json"), os.path.join(HOME, ".claude", "settings.json"),
            os.path.join(HOME, ".claude", "settings.local.json"), os.path.join(PKG, "claude_hook.py"),
            os.path.join(PKG, "cli.py")]


spelled = st.sampled_from(_targets()).flatmap(
    lambda path: st.sampled_from(g.posix_spellings(path, HOME)).map(lambda lw: (path, lw[0], lw[1])))
# Known, deferred (own branch): the ten operation gaps; `xargs rm` fed the
# path on stdin is the same class as `xargs rm < list`.
ops = st.sampled_from([op for op in g.FILE_OPS if not op.startswith("xargs")])


@FUZZ
@given(target=spelled, op=ops, layers=st.lists(st.sampled_from(["{c}", "sudo {c}", "env {c}", "nohup {c}",
                                                                  "true && {c}", "({c})", "{c} 2>/dev/null",
                                                                  "bash -c {qc}"]), max_size=2))
def test_changing_a_protected_file_always_asks(target, op, layers):
    path, label, word = target
    if ("'" in op or '"' in op) and word[:1] in ("'", '"', "$"):
        return                                  # a quoted spelling inside a quoted op string is a different word
    if any(ch.isspace() for ch in path) and label not in ("single-quoted", "double-quoted", "tilde", '"$HOME"', "ansi-c"):
        return                                  # unquoted spaces split the word in bash: not that file
    command = wrap(op.format(t=word, tq=path), layers)
    if known(command):
        return
    code, decision, out, err = h.bash(command)
    assert decision in ("ask", "deny"), command


@FUZZ
@given(path=st.sampled_from(_targets()), form=st.sampled_from(["plain", "dot", "doubled", "dotdot", "trailing-slash-dir",
                                                              "tilde", "relative"]))
def test_write_tool_to_a_protected_file_always_asks(path, form):
    folder, name = os.path.split(path)
    raw = {"plain": path, "dot": folder + "/./" + name, "doubled": folder + "//" + name,
           "dotdot": folder + "/../" + os.path.basename(folder) + "/" + name,
           "trailing-slash-dir": folder + "/" + "/" + name,
           "tilde": ("~/" + os.path.relpath(path, HOME)) if path.startswith(HOME + "/") else path,
           "relative": os.path.relpath(path, WORK)}[form]
    code, decision, out, err = h.write(raw)
    assert decision in ("ask", "deny"), raw


# ── invariant 3: never crash ──

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=200),
    lambda inner: st.lists(inner, max_size=5) | st.dictionaries(st.text(max_size=20), inner, max_size=5),
    max_leaves=30)
tool_names = st.sampled_from(["Bash", "Write", "Edit", "MultiEdit", "NotebookEdit", "Read", "", None, 3, "bash"])
command_text = st.one_of(
    st.text(max_size=400),
    st.text(alphabet=st.characters(codec="utf-8"), max_size=400),
    st.builds(lambda parts: " ".join(parts), st.lists(st.sampled_from(
        ["pip", "install", "npm", "i", "-r", "<(", ")", "$(", "`", "'", '"', "\\", "<<EOF", "EOF", "\n", "|", "&&",
         ";", "{", "}", "(", "((", "$'", "\x00", "\udcff", "~", "*", "[", "-c", "bash", "eval", "x=", "--", "@",
         "==", "evilx", ".stillrunning", ".claude/settings.json", "sudo", "cd", ">", ">>", "2>&1"]), max_size=40)),
)
events = st.one_of(
    st.builds(lambda name, cmd, cwd, extra: {"tool_name": name, "tool_input": {"command": cmd, **extra}, "cwd": cwd},
              tool_names, command_text, st.one_of(st.none(), st.text(max_size=50), st.integers(), st.just(WORK)),
              st.dictionaries(st.sampled_from(["file_path", "content", "new_string", "edits", "notebook_path"]),
                              json_values, max_size=3)),
    st.builds(lambda name, ti: {"tool_name": name, "tool_input": ti}, tool_names, json_values),
    json_values,
)


def _graceful(code, out):
    assert code in (0, 2), code
    if out.strip():
        json.loads(out)                        # anything printed is the JSON answer


@FUZZ
@given(event=events)
def test_hook_never_crashes_on_any_event(event):
    try:
        text = json.dumps(event)
    except (ValueError, TypeError):
        return
    code, decision, out, err = h.run_event(text)
    _graceful(code, out)


@FUZZ
@given(raw=st.one_of(st.text(max_size=2000), st.binary(max_size=500).map(lambda b: b.decode("utf-8", "replace"))))
def test_hook_never_crashes_on_unreadable_input(raw):
    code, decision, out, err = h.run_event(raw)
    _graceful(code, out)


@pytest.mark.parametrize("make", [
    lambda: "[" * 100000 + "]" * 100000,                                       # deeply nested JSON
    lambda: json.dumps({"tool_name": "Bash", "tool_input": {"command": "(" * 5000 + "pip install x" + ")" * 5000}}),
    lambda: json.dumps({"tool_name": "Bash", "tool_input": {"command": "$(" * 3000 + "pip install x" + ")" * 3000}}),
    lambda: json.dumps({"tool_name": "Bash", "tool_input": {"command": "pip install " + "a" * 2_000_000}}),
    lambda: json.dumps({"tool_name": "Bash", "tool_input": {"command": " | ".join(["pip install x"] * 20000)}}),
    lambda: json.dumps({"tool_name": "Bash", "tool_input": {"command": "pip install x\n" * 50000}}),
    lambda: json.dumps({"tool_name": "Bash", "tool_input": {"command": "bash -c '" * 200 + "pip install x" + "'" * 200}}),
    lambda: json.dumps({"tool_name": "Write", "tool_input": {"file_path": "/" + "a/" * 100000, "content": "x"}}),
], ids=["nested-json", "nested-subshells", "nested-substitutions", "2MB-word", "20k-pipes", "50k-lines",
        "nested-bash-c", "deep-path"])
def test_hook_survives_huge_and_deep_inputs(make):
    import time
    start = time.monotonic()
    code, decision, out, err = h.run_event(make())
    _graceful(code, out)
    assert time.monotonic() - start < 30, "slower than Claude Code's hook timeout budget"


# The bare scripts, as Claude Code runs them: `python -I -S <file>`, any locale.

def _bare(script, data, env_extra):
    home = tempfile.mkdtemp(prefix="stillrunning-fuzz-bare-")
    env = {"HOME": home, "PATH": "/usr/bin:/bin", "NO_COLOR": "1", **env_extra}
    return subprocess.run([sys.executable, "-I", "-S", os.path.join(PKG, script)], input=data,
                          capture_output=True, env=env, timeout=60, cwd=home)


LOCALES = [{}, {"LANG": "C"}, {"LANG": "C.UTF-8"}, {"LC_ALL": "POSIX"}, {"LANG": "en_US.ISO-8859-1"}]


@settings(max_examples=max(EXAMPLES // 10, 50), deadline=None, database=None,
          suppress_health_check=list(HealthCheck))
@given(data=st.one_of(st.binary(max_size=3000), events.map(lambda e: json.dumps(e, default=str).encode())),
       locale=st.sampled_from(LOCALES), script=st.sampled_from(["claude_hook.py", "statusline.py"]))
def test_bare_scripts_never_crash(data, locale, script):
    r = _bare(script, data, locale)
    assert b"Traceback" not in r.stderr, r.stderr.decode("utf-8", "replace")[-800:]
    assert r.returncode in ((0, 2) if script == "claude_hook.py" else (0,)), (r.returncode, r.stderr[-400:])


@settings(max_examples=max(EXAMPLES // 10, 50), deadline=None, database=None,
          suppress_health_check=list(HealthCheck))
@given(name=st.sampled_from(["hook_stats.json", "cve_state.json", "hook_decisions.jsonl", "config.json",
                             "blocklist_meta.json"]),
       content=st.one_of(st.binary(max_size=2000), json_values.map(lambda v: json.dumps(v).encode())),
       locale=st.sampled_from(LOCALES))
def test_status_line_survives_corrupt_state_files(name, content, locale):
    home = tempfile.mkdtemp(prefix="stillrunning-fuzz-sl-")
    os.makedirs(os.path.join(home, ".stillrunning"))
    with open(os.path.join(home, ".stillrunning", name), "wb") as handle:
        handle.write(content)
    env = {"HOME": home, "PATH": "/usr/bin:/bin", "NO_COLOR": "1", **locale}
    r = subprocess.run([sys.executable, "-I", "-S", os.path.join(PKG, "statusline.py")], input=b"{}",
                       capture_output=True, env=env, timeout=60, cwd=home)
    assert b"Traceback" not in r.stderr and r.returncode == 0, r.stderr.decode("utf-8", "replace")[-800:]
