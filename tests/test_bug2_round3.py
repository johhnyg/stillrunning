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
R2_SHA256 = "d439d845f77e2cbb48f1218168ea9f610b8ea482727a2c6be851b436d0549642"   # fix-BUG-2 r2, 1475976


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _r1_launcher(hook):
    """The exact launcher fix-BUG-2 r1 wrote (it did not pass --via-launcher)."""
    text = hook.LAUNCHER_SOURCE.replace('sys.argv = [hook, "--via-launcher"]', "sys.argv = [hook]")
    assert _sha(text) == R1_SHA256
    return text


def test_launcher_text_is_frozen(tmp_path):
    _, _, _, hook = _install_from_copy(tmp_path)
    current = _sha(hook.LAUNCHER_SOURCE)
    assert current == R2_SHA256, ("LAUNCHER_SOURCE changed: add its sha256 to KNOWN_LAUNCHERS, keep "
                                  "every older one, and update this test")
    assert hook.KNOWN_LAUNCHERS[current] == "current"
    assert R1_SHA256 in hook.KNOWN_LAUNCHERS               # never drop an older launcher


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
