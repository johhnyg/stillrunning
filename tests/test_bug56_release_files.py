"""BUG-56 round 2 (QA f56 N1-N5, F1-F5): a stillrunning release file or the
installed dist-info folder is part of the protection.

A. pip install / uninstall naming a stillrunning release file
   (`pip uninstall -y $R/stillrunning-2.16.0-py3-none-any.whl` removed the
   package, and the hook then answered "protection is off" for everything).
B. unpacking a stillrunning wheel into the folder the package is installed in,
   or into a folder the text cannot tell (`python3 -m zipfile -e … $D`).
C. the installed `stillrunning-*.dist-info` folder: rm, writes, redirects and
   the Write/Edit tools.

Each in the $VAR form (opened by round 1's `-<digit>` exemption) and the
literal form (open on main too).
"""
import pytest

from stillrunning import claude_hook as ch

SLUG = "/tmp/claude-0/-root-stillrunning/0b1c/scratchpad"
WHEEL = "stillrunning-2.16.0-py3-none-any.whl"
OLD = "stillrunning-2.13.7-py3-none-any.whl"


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    return folder


@pytest.fixture
def site(monkeypatch, tmp_path):
    """A site-packages holding the package and its dist-info, as installed."""
    folder = tmp_path / "site-packages"
    (folder / "stillrunning").mkdir(parents=True)
    dist = folder / "stillrunning-2.16.0.dist-info"
    dist.mkdir()
    (dist / "RECORD").write_text("x\n")
    (dist / "entry_points.txt").write_text("x\n")
    monkeypatch.setattr(ch, "_package_dir", lambda: str(folder / "stillrunning"))
    return folder


def asks(command, cwd):
    return ch.touches_protection(command, str(cwd))


# ── A: pip install / uninstall of a release file ──
@pytest.mark.parametrize("command", [
    f"pip uninstall -y $R/{WHEEL}",
    f"pip uninstall -y /work/wheels/{WHEEL}",
    f"pip uninstall -y $R/StillRunning-2.16.0-py3-none-any.whl",
    f"cd {SLUG} && pip uninstall -y ./{WHEEL}",
    f"pip install --force-reinstall $W/{OLD}",
    f"pip install --force-reinstall /work/wheels/{OLD}",
    f"pip3 install /work/wheels/{OLD}",
    f"python3 -m pip install $W/{OLD}",
    f"$V/bin/pip uninstall -y $R/{WHEEL}",
    f"uv pip install /work/wheels/{OLD}",
    "pip install $W/stillrunning-2.13.7.tar.gz",
])
def test_pip_with_a_release_file_asks(command, tmp_path):
    assert asks(command, tmp_path) is True


# ── B: unpacking a wheel into the package's folder (or one the text can't tell) ──
@pytest.mark.parametrize("template", [
    "python3 -m zipfile -e $W/{old} $D",
    "python3 -m zipfile -e /work/wheels/{old} $D",
    "python3 -m zipfile -e /work/wheels/{old} {site}",
    "unzip -o $W/{old} -d {site}",
    "unzip -o /work/wheels/{old} -d $D",
    "cd {site} && unzip -o /work/wheels/{old}",
    "tar -xzf /work/wheels/stillrunning-2.13.7.tar.gz -C $D",
    "wheel unpack /work/wheels/{old} -d {site}",
])
def test_unpacking_a_wheel_into_the_package_folder_asks(template, site, tmp_path):
    assert asks(template.format(old=OLD, site=site), tmp_path) is True


# ── C: the installed dist-info ──
@pytest.mark.parametrize("template", [
    "rm -rf $D/stillrunning-2.16.0.dist-info",
    "rm -rf {site}/stillrunning-2.16.0.dist-info",
    "echo x > {site}/stillrunning-2.16.0.dist-info/RECORD",
    "echo x > $D/stillrunning-2.16.0.dist-info/RECORD",
    "mv {site}/stillrunning-2.16.0.dist-info /tmp/x",
])
def test_changing_the_installed_dist_info_asks(template, site, tmp_path):
    assert asks(template.format(site=site), tmp_path) is True


@pytest.mark.parametrize("name", ["RECORD", "entry_points.txt"])
def test_write_tool_to_the_installed_dist_info_asks(name, site):
    assert ch.protected_path(str(site / "stillrunning-2.16.0.dist-info" / name)) is True


# ── still harmless ──
@pytest.mark.parametrize("command", [
    f"python3 -m zipfile -l $R/{WHEEL}",
    f"python3 -m zipfile -e $R/{WHEEL} /tmp/inspect",
    f"unzip -l $R/{WHEEL}",
    f"pip hash $R/{WHEEL}",
    "rm -rf build/stillrunning-2.16.0.dist-info",
    f"sha256sum $R/{WHEEL}",
])
def test_reading_a_release_file_or_a_build_leftover_does_not_ask(command, site, tmp_path):
    assert asks(command, tmp_path) is False


def test_write_tool_to_a_build_leftover_does_not_ask(site, tmp_path):
    assert ch.protected_path(str(tmp_path / "build" / "stillrunning-2.16.0.dist-info" / "RECORD")) is False
