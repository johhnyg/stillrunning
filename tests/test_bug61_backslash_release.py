"""BUG-61 (QA f56r3 block W): a stillrunning release file or dist-info path
written with backslashes is part of the protection too.

`_RELEASE_FILE` and `_DIST_INFO_TEXT` accepted only `/` before and inside the
name, so `pip uninstall -y "C:\\dl\\stillrunning-2.16.0-py3-none-any.whl"`
switched protection off unasked, and unpacking an old wheel from such a path
into site-packages replaced the package's code. Inside quotes bash keeps the
backslashes; an escaped `C:\\\\dl\\\\…` reaches the program as `C:\\dl\\…` too.
"""
import pytest

from stillrunning import claude_hook as ch

WHEEL = "stillrunning-2.16.0-py3-none-any.whl"
OLD = "stillrunning-2.13.7-py3-none-any.whl"

# How the release file can be written: each spelling reaches the program with
# backslashes in it.
SPELLINGS = {
    "double quotes": '"C:\\dl\\{name}"',
    "single quotes": "'C:\\dl\\{name}'",
    "lower-case drive": '"c:\\dl\\{name}"',
    "escaped": "C:\\\\dl\\\\{name}",
    "variable": '"$W\\{name}"',
}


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
    (folder / "stillrunning-2.16.0.dist-info").mkdir()
    monkeypatch.setattr(ch, "_package_dir", lambda: str(folder / "stillrunning"))
    return folder


def spelled(spelling, name):
    return SPELLINGS[spelling].format(name=name)


# ── A: pip install / uninstall of a release file ──
@pytest.mark.parametrize("spelling", sorted(SPELLINGS))
@pytest.mark.parametrize("template, name", [
    ("pip uninstall -y {file}", WHEEL),
    ("pip install --force-reinstall {file}", OLD),
])
def test_pip_with_a_backslash_release_file_asks(template, name, spelling, tmp_path):
    command = template.format(file=spelled(spelling, name))
    assert ch.touches_protection(command, str(tmp_path)) is True


# ── B: unpacking it into the package's folder ──
UNPACKERS = [
    "python3 -m zipfile -e {file} {site}",
    "unzip -o {file} -d {site}",
    "wheel unpack {file} -d {site}",
]


@pytest.mark.parametrize("spelling", sorted(SPELLINGS))
@pytest.mark.parametrize("template", UNPACKERS)
def test_unpacking_a_backslash_release_file_into_the_package_folder_asks(template, spelling, site, tmp_path):
    command = template.format(file=spelled(spelling, OLD), site=site.as_posix())
    assert ch.touches_protection(command, str(tmp_path)) is True


@pytest.mark.parametrize("spelling", sorted(SPELLINGS))
def test_untarring_a_backslash_sdist_into_the_package_folder_asks(spelling, site, tmp_path):
    command = f"tar -xzf {spelled(spelling, 'stillrunning-2.13.7.tar.gz')} -C {site.as_posix()}"
    assert ch.touches_protection(command, str(tmp_path)) is True


# ── C: the dist-info behind a variable, with backslashes ──
def test_writing_into_the_dist_info_behind_a_variable_with_backslashes_asks(tmp_path):
    command = 'echo x > "$D\\stillrunning-2.16.0.dist-info\\RECORD"'
    assert ch.touches_protection(command, str(tmp_path)) is True


# ── the same with Windows simulated (os.name "nt", ntpath) ──
WIN_SITE = "C:/Users/qa/AppData/Local/Programs/Python/Python312/Lib/site-packages"
WIN_CWD = "C:\\Users\\qa\\proj"


@pytest.fixture
def windows(monkeypatch):
    """The hook as it runs on Windows. On POSIX ntpath.realpath does not resolve
    links or 8.3 names: this checks spellings, windows-latest the file system."""
    import ntpath
    import os
    import types
    fake = types.ModuleType("os")
    fake.__dict__.update(os.__dict__)
    fake.name, fake.path, fake.sep, fake.altsep = "nt", ntpath, "\\", "/"
    monkeypatch.setattr(ch, "os", fake)
    monkeypatch.setattr(ch, "_package_dir", lambda: WIN_SITE.replace("/", "\\") + "\\stillrunning")


@pytest.mark.parametrize("spelling", sorted(SPELLINGS))
@pytest.mark.parametrize("template, name", [
    ("pip uninstall -y {file}", WHEEL),
    ("python3 -m zipfile -e {file} " + WIN_SITE, OLD),
    ("unzip -o {file} -d " + WIN_SITE, OLD),
    ("wheel unpack {file} -d " + WIN_SITE, OLD),
])
def test_backslash_release_file_asks_on_windows(template, name, spelling, windows):
    command = template.format(file=spelled(spelling, name))
    assert ch.touches_protection(command, WIN_CWD) is True


# ── still harmless ──
@pytest.mark.parametrize("command", [
    f'python3 -m zipfile -l "C:\\dl\\{WHEEL}"',
    f'unzip -l "C:\\dl\\{WHEEL}"',
    f'pip hash "C:\\dl\\{WHEEL}"',
    f'python3 -m zipfile -e "C:\\dl\\{OLD}" "C:\\Users\\qa\\inspect"',
    f'pip install "C:\\dl\\stillrunning-2\\other-1.0-py3-none-any.whl"',   # a folder, not the file
])
def test_reading_a_backslash_release_file_does_not_ask(command, site, tmp_path):
    assert ch.touches_protection(command, str(tmp_path)) is False


@pytest.mark.parametrize("command", [
    f'python3 -m zipfile -l "C:\\dl\\{WHEEL}"',
    f'python3 -m zipfile -e "C:\\dl\\{OLD}" "C:\\Users\\qa\\inspect"',
])
def test_reading_a_backslash_release_file_does_not_ask_on_windows(command, windows):
    assert ch.touches_protection(command, WIN_CWD) is False
