"""BUG-43: `cp -t DIR SRC`, `install -t DIR SRC` and the attached / clustered
forms (-tDIR, -ft DIR, -Dt DIR …) name the folder written into FIRST. The hook
took it for a source (only the last argument counted as written), or skipped
the whole word (-tDIR), so `cp -t ~/.claude/hooks evil/stillrunning_hook.py`
replaced the launcher without asking. The same held for ~/.stillrunning,
~/.claude and the package folder.

Every spelling x every protected folder: tests/test_windows_real.py (_FOLDER_OPS).
"""
import os

import pytest

from stillrunning import claude_hook as ch


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    return folder


@pytest.mark.parametrize("program, args, expected", [
    ("cp", ["-t", "D", "x"], ["D"]),
    ("cp", ["-ft", "D", "x"], ["D"]),
    ("cp", ["-vt", "D", "x"], ["D"]),
    ("cp", ["-tD", "x"], ["D"]),
    ("cp", ["-ftD", "x"], ["D"]),
    ("cp", ["--target-directory", "D", "x"], ["D"]),
    ("cp", ["--target-directory=D", "x"], ["D"]),
    ("cp", ["--targ=D", "x"], ["D"]),
    ("cp", ["--t", "D", "x"], ["D"]),
    ("cp", ["-t", "D", "--", "x"], ["D"]),
    ("cp", ["--", "-t", "x"], []),                    # after --, "-t" is a file name
    ("cp", ["-S", "t", "x", "y"], []),                # -S takes a value: "t" is the suffix
    ("cp", ["-St", "x", "y"], []),                    # -S with the value attached
    ("install", ["-m", "644", "-t", "D", "x"], ["D"]),
    ("install", ["-mt", "x", "y"], []),               # -m takes "t" as its value
    ("install", ["-Dt", "D", "x"], ["D"]),
    ("install", ["-Dm644", "x", "y"], []),
    ("ln", ["-st", "D", "x"], ["D"]),
    ("ln", ["-stD", "x"], ["D"]),
    ("mv", ["-tD", "x"], ["D"]),
    ("cp", ["x", "y"], []),
    ("rsync", ["-t", "x", "y"], []),                  # rsync -t: keep times, not a folder
    ("scp", ["-t", "x"], []),
])
def test_target_folder_is_read_like_coreutils(program, args, expected):
    assert ch._target_dirs(program, args) == expected


@pytest.mark.parametrize("command", [
    "cp -t ~/.claude/hooks evil/stillrunning_hook.py",          # QA's case (observed)
    "cp -ft ~/.claude/hooks evil/stillrunning_hook.py",
    "install -t ~/.claude/hooks evil/stillrunning_hook.py",
    "cp -t ~/.stillrunning evil/config.json",
    "cp -t ~/.claude evil/settings.json",
])
def test_writing_into_a_protected_folder_with_t_asks(command, home):
    ch.install(statusline=False, panel=False)
    assert ch.decide(command, env={})["action"] in ("ask", "deny"), command


def test_target_folder_elsewhere_still_allowed(home, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    assert not ch.touches_protection(f"cp -t {out} /tmp/x", str(tmp_path))
    assert not ch.touches_protection(f"install -m 644 -t {out} /tmp/x", str(tmp_path))
