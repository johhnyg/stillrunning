"""Create the state folder (~/.stillrunning) only when something writes there.

BUG-45: modules used to create it when imported, so with HOME missing or
read-only every command crashed. A writer calls ensure_dir() first; when the
folder cannot be created it says why once (stderr) and the caller skips its write.
Stdlib only.
"""
import os
import sys

_warned = set()


def ensure_dir(folder, parents=False):
    """True when `folder` exists or was created. Never creates a missing HOME:
    only the last component is made unless `parents` (a folder the user named)."""
    folder = os.fspath(folder)
    try:
        if parents:
            os.makedirs(folder, exist_ok=True)
        else:
            os.mkdir(folder)
        return True
    except FileExistsError as exc:
        if os.path.isdir(folder):
            return True
        problem = exc
    except OSError as exc:
        problem = exc
    if folder not in _warned:
        _warned.add(folder)
        why = getattr(problem, "strerror", None) or str(problem)
        print(f"stillrunning: cannot create {folder} ({type(problem).__name__}: {why}); carrying on "
              f"without local state. Set HOME to a writable folder.", file=sys.stderr)
    return False
