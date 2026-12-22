"""BUG-2 round 3 (QA BUG-41): after an upgrade, the launcher in ~/.claude/hooks
is still the one an older version wrote. It works, so status must not say OFF:
it says ON and advises `stillrunning --hook-claude-code`. Anything that is not
a launcher stillrunning ever wrote is still OFF ("was modified").

The launcher text is frozen: changing it means adding the new hash to
KNOWN_LAUNCHERS and keeping every older one.
"""
import hashlib

import pytest

from test_bug2_missing_hook import _as_home, _install_from_copy, _run_registered

R1_SHA256 = "377c54d3f4ca066082b56b4f3b49d28898099996a2269d61c35a1173b11126a0"   # fix-BUG-2 r1, f258451
R2_SHA256 = "d439d845f77e2cbb48f1218168ea9f610b8ea482727a2c6be851b436d0549642"   # fix-BUG-2 r2, 1475976 (2.15.0-2.16.0)
R3_SHA256 = "cb5a619b8123c08ea74d9f3c84fa2368e9c806ff6bb3020268e418c55b5bbaae"   # BUG-58: no answer blocks

# What BUG-58 changed at the end of the launcher (R2 → R3).
_R2_TAIL = '''except SystemExit:
    raise
except BaseException as exc:     # the hook failed to load: never let the call through
    block("the hook failed to start (" + type(exc).__name__ + ")")
'''
_R3_TAIL = '''except SystemExit as exc:
    if exc.code not in (None, 0):
        raise
except BaseException as exc:     # the hook failed to load: never let the call through
    block("the hook failed to start (" + type(exc).__name__ + ")")
# Every stillrunning hook ends the process itself once it has answered. Getting
# here means it gave no answer (an emptied or replaced file): never allow (BUG-58).
block("the hook (" + hook + ") gave no answer; it may have been changed. Repair it in a "
      "terminal: pip install --force-reinstall stillrunning")
'''


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _r2_launcher(hook):
    """The exact launcher 2.15.0 to 2.16.0 wrote."""
    assert hook.LAUNCHER_SOURCE.endswith(_R3_TAIL)
    text = hook.LAUNCHER_SOURCE[:-len(_R3_TAIL)] + _R2_TAIL
    assert _sha(text) == R2_SHA256
    return text


def _r1_launcher(hook):
    """The exact launcher fix-BUG-2 r1 wrote (it did not pass --via-launcher)."""
    text = _r2_launcher(hook).replace('sys.argv = [hook, "--via-launcher"]', "sys.argv = [hook]")
    assert _sha(text) == R1_SHA256
    return text


def test_launcher_text_is_frozen(tmp_path):
    _, _, _, hook = _install_from_copy(tmp_path)
    current = _sha(hook.LAUNCHER_SOURCE)
    assert current == R3_SHA256, ("LAUNCHER_SOURCE changed: add its sha256 to KNOWN_LAUNCHERS, keep "
                                  "every older one, and update this test")
    assert hook.KNOWN_LAUNCHERS[current] == "current"
    assert R1_SHA256 in hook.KNOWN_LAUNCHERS               # never drop an older launcher
    assert R2_SHA256 in hook.KNOWN_LAUNCHERS and hook.KNOWN_LAUNCHERS[R2_SHA256] != "current"


def test_the_2_15_launcher_is_on_with_advice(tmp_path):
    """Users upgrading from 2.15/2.16 keep that launcher: it works, status advises a refresh."""
    home, copy, entry, hook = _install_from_copy(tmp_path)
    with _as_home(home):
        with open(hook.launcher_path(), "w", encoding="utf-8") as handle:
            handle.write(_r2_launcher(hook))
        state, reason = hook.verify_install()
        assert state == "on", reason
        assert "older version" in (hook.reregister_advice() or "")


def test_launcher_from_an_older_version_is_on_with_advice(tmp_path):
    from stillrunning import layers
    home, copy, entry, hook = _install_from_copy(tmp_path)
    with _as_home(home):
        with open(hook.launcher_path(), "w", encoding="utf-8") as handle:
            handle.write(_r1_launcher(hook))
        state, reason = hook.verify_install()
        assert state == "on", reason
        advice = hook.reregister_advice()
        assert advice and "older version" in advice      # the command: status "next step" (BUG-42)
        hook.install(statusline=False, panel=False)       # refresh: current launcher, no advice
        assert hook.verify_install()[0] == "on" and hook.reregister_advice() is None
    r = _run_registered(entry["command"], home, "npm i axois")
    assert '"permissionDecision": "deny"' in r.stdout


def test_status_layer_for_an_older_launcher_is_on_with_next_step(tmp_path, monkeypatch):
    from stillrunning import claude_hook as ch, layers, panel
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    ch.install(statusline=False, panel=False)
    with open(ch.launcher_path(), "w", encoding="utf-8") as handle:
        handle.write(_r1_launcher(ch))
    layer = layers.protection_layers()[0]
    assert layer["state"] == layers.ON, layer["reason"]
    assert "older version" in layer["reason"] and layer["next"] == "stillrunning --hook-claude-code"
    assert panel.protection()["state"] == "on"
    assert any("older version" in p for p in panel.protection()["problems"])


@pytest.mark.parametrize("change", [
    lambda text: "",
    lambda text: text + "\n",                                      # one byte off is not "known"
    lambda text: text.replace("sys.exit(0)", "sys.exit(2)"),
    lambda text: "import sys\nsys.exit(0)\n",
], ids=["emptied", "extra-newline", "edited", "always-allow"])
def test_unknown_launcher_content_is_still_off(tmp_path, change):
    home, copy, entry, hook = _install_from_copy(tmp_path)
    with _as_home(home):
        with open(hook.launcher_path(), "w", encoding="utf-8") as handle:
            handle.write(change(_r1_launcher(hook)))
        state, reason = hook.verify_install()
    assert state == "off" and "modified" in reason, reason
