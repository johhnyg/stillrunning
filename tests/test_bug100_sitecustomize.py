"""BUG-100 (QA on BUG-83): the upgrade rewrites our old block in the user's
sitecustomize.py and says nothing else in the file changed. It did: 0600 became
0644, CRLF line endings became LF, and a file of the user's called
sitecustomize.tmp was overwritten and gone.
"""
import os
import stat

import pytest

from stillrunning import cli
from test_bug83_setup_text import OLD_BLOCK, user_site  # noqa: F401  (fixture)
from test_removed_telegram_monitor import home, run  # noqa: F401  (fixture)

OLD = OLD_BLOCK.encode()
NEW = cli._SITECUSTOMIZE_BLOCK.encode()
posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


def crlf(data):
    return data.replace(b"\n", b"\r\n")


@pytest.fixture
def path(home, user_site):  # noqa: F811
    user_site.mkdir()
    file = user_site / "sitecustomize.py"
    file.write_bytes(b"import mine\n\n" + OLD)
    return file


@posix_only
@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644, 0o755], ids=oct)
def test_the_file_mode_is_kept(path, monkeypatch, capsys, mode):  # noqa: F811
    path.chmod(mode)
    old_umask = os.umask(0o022)
    try:
        run(monkeypatch, capsys, "status")
    finally:
        os.umask(old_umask)
    assert NEW in path.read_bytes()
    assert oct(stat.S_IMODE(path.stat().st_mode)) == oct(mode)


@pytest.mark.parametrize("before, after", [
    (crlf(b"import mine\n\n") + OLD + crlf(b"\nx = 1\n"), crlf(b"import mine\n\n") + NEW + crlf(b"\nx = 1\n")),
    (crlf(b"import mine\n" + OLD + b"x = 1\n"), crlf(b"import mine\n" + NEW + b"x = 1\n")),
    (b"a = 1\r\nb = 2\n" + OLD + b"c = 3", b"a = 1\r\nb = 2\n" + NEW + b"c = 3"),
    (b"\xef\xbb\xbfimport mine\n" + OLD, b"\xef\xbb\xbfimport mine\n" + NEW),
], ids=["CRLF around our LF block", "CRLF everywhere", "mixed, no last newline", "byte order mark"])
def test_the_users_own_lines_keep_every_byte(path, monkeypatch, capsys, before, after):  # noqa: F811
    path.write_bytes(before)
    code, out, err = run(monkeypatch, capsys, "status")
    assert path.read_bytes() == after
    assert str(path) in err


def test_the_users_own_tmp_file_stays(path, monkeypatch, capsys):  # noqa: F811
    mine = path.with_suffix(".tmp")
    mine.write_bytes(b"my notes\n")
    run(monkeypatch, capsys, "status")
    assert NEW in path.read_bytes()
    assert mine.exists() and mine.read_bytes() == b"my notes\n"
    assert sorted(p.name for p in path.parent.iterdir()) == ["sitecustomize.py", "sitecustomize.tmp"]


@pytest.mark.parametrize("step", ["replace", "chmod", "chown"])
def test_a_failure_leaves_the_file_and_folder_as_they_were(path, monkeypatch, capsys, step):  # noqa: F811
    """`chown`: run with sudo, a 0600 file must not end up readable by root only."""
    if not hasattr(os, step):
        pytest.skip("no os." + step + " here")
    before, asked = path.read_bytes(), []

    def fails(*args, **kwargs):
        asked.append(args)
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(os, step, fails)
    assert cli._refresh_sitecustomize() == []
    monkeypatch.undo()
    assert asked, "os." + step + " was not used"
    if step == "chown":
        assert asked[0][1:] == (path.stat().st_uid, path.stat().st_gid)
    assert path.read_bytes() == before
    assert [p.name for p in path.parent.iterdir()] == ["sitecustomize.py"]


def test_a_block_that_is_there_twice_is_left_alone(path, monkeypatch, capsys):  # noqa: F811
    """Once with each line ending counts as twice."""
    both = OLD + crlf(OLD)
    path.write_bytes(both)
    run(monkeypatch, capsys, "status")
    assert path.read_bytes() == both
