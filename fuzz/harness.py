"""Drive the real hook entry point (run_hook) offline, exactly as Claude Code
does: a PreToolUse JSON event in, the printed decision out.

Safety: HOME is a fresh temporary folder (never the real ~/.stillrunning or
~/.claude), every STILLRUNNING_* switch is cleared, urllib cannot reach the
network, and the blocklist lookup is fuzz.grammar.stub_lookup. Nothing a
fuzzer generates is ever executed.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

_STATE = {}


def _no_network(*args, **kwargs):
    raise OSError("network disabled in the fuzz harness")


def setup():
    """Idempotent. Returns (hook module, home, work folder)."""
    if _STATE:
        return _STATE["ch"], _STATE["home"], _STATE["work"]
    base = tempfile.mkdtemp(prefix="stillrunning-fuzz-")
    home = os.path.join(base, os.environ.get("FUZZ_HOME_NAME", "home"))
    work = os.path.join(base, "work")
    for folder in (home, work, os.path.join(work, "sub")):
        os.makedirs(folder, exist_ok=True)
    for key in [k for k in os.environ if k.startswith("STILLRUNNING_")]:
        del os.environ[key]
    os.environ.update({"HOME": home, "USERPROFILE": home, "STILLRUNNING_DISABLE": "1",
                       "STILLRUNNING_CVE_CHECK": "0", "NO_COLOR": "1"})
    urllib.request.urlopen = _no_network
    from stillrunning import claude_hook as ch
    from fuzz.grammar import stub_lookup
    assert os.path.realpath(ch._home()) == os.path.realpath(home), "HOME isolation failed"
    ch.lookup = stub_lookup                      # decide() uses the module-level lookup
    with open(os.path.join(work, "existing-reqs.txt"), "w", encoding="utf-8") as handle:
        handle.write("requests==2.31.0\nevilx==1.0\n")
    # the protected places, as real files, so realpath sees them
    for rel in (".stillrunning/config.json", ".stillrunning/hook_stats.json", ".claude/settings.json",
                ".claude/settings.local.json"):
        path = os.path.join(home, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "a").close()
    _STATE.update(ch=ch, home=home, work=work)
    return ch, home, work


def run_event(event):
    """→ (exit code, decision: "allow" | "ask" | "deny", stdout, stderr).
    No output at all means Claude Code proceeds: that is "allow"."""
    ch, _, _ = setup()
    text = event if isinstance(event, str) else json.dumps(event)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ch.run_hook(text)
    stdout = out.getvalue()
    decision = "allow"
    if stdout.strip():
        answer = json.loads(stdout)
        decision = answer.get("hookSpecificOutput", {}).get("permissionDecision", "allow")
    if code == 2:
        decision = "deny"                      # exit 2 blocks the tool call in Claude Code
    return code, decision, stdout, err.getvalue()


def bash(command, cwd=None):
    _, _, work = setup()
    return run_event({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd or work})


def write(path, content="x", cwd=None):
    _, _, work = setup()
    return run_event({"tool_name": "Write", "tool_input": {"file_path": path, "content": content},
                      "cwd": cwd or work})
