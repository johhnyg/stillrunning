"""Exhaustive survey of the invariants over the fuzz grammar: collects EVERY
failing class with a minimal example (hypothesis tests stop at the first).

usage (offline, temporary HOME; see fuzz/README.md):
    unshare -n python3 -m fuzz.survey [--out DIR]
"""
import argparse
import collections
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fuzz import grammar as g          # noqa: E402
from fuzz import harness as h          # noqa: E402

SAFE_UNQUOTED = re.compile(r"^[\w.\-=~!,\[\]*@:/^]+$")


def quoted_forms(req):
    forms = [g.shq(req)]
    if SAFE_UNQUOTED.match(req):
        forms.append(req)
    return forms


class Log:
    def __init__(self):
        self.checked = collections.Counter()
        self.failed = collections.defaultdict(list)     # bucket → [(input, got, ms)]
        self.slow = []

    def check(self, invariant, bucket, command, ok_values, run):
        start = time.monotonic()
        try:
            code, decision, out, err = run(command)
            got = decision
        except Exception as exc:                        # a crash is its own finding
            got = f"EXCEPTION {type(exc).__name__}: {exc}"[:200]
        ms = (time.monotonic() - start) * 1000
        self.checked[invariant] += 1
        if ms > 5000:
            self.slow.append((invariant, command[:200], round(ms)))
        if got not in ok_values:
            self.failed[(invariant, bucket)].append((command, got, round(ms)))


def fail_closed(log):
    inv = "1 fail-closed"
    ok = ("deny",)
    for name in g.BLOCKED_PIP:
        for req in g.pip_requirements(name):
            for word in quoted_forms(req):
                spec_kind = "spec" if req != name else "bare"
                log.check(inv, f"pip requirement spelling ({spec_kind})", f"pip install {word}", ok, h.bash)
        for installer in g.PIP_INSTALLERS:
            for wrapper in g.WRAPPERS:
                cmd = installer.format(r=name)
                full = wrapper.format(c=cmd, qc=g.shq(cmd))
                log.check(inv, f"pip installer {installer!r} x wrapper {wrapper!r}", full, ok, h.bash)
        for form in g.FILE_FORMS:
            for req in (name, name.upper() + "==1.0", name + "[x]>=1"):
                log.check(inv, f"requirements file {form!r}", form.format(qr=g.shq(req), rr=req), ok, h.bash)
    log.check(inv, "requirements file already on disk", "pip install -r existing-reqs.txt", ok, h.bash)
    for name in g.BLOCKED_NPM:
        for req in g.npm_requirements(name):
            for installer in g.NPM_INSTALLERS:
                for word in quoted_forms(req):
                    log.check(inv, f"npm installer {installer!r}", installer.format(r=word), ok, h.bash)
        for wrapper in g.WRAPPERS:
            cmd = f"npm install {name}"
            log.check(inv, f"npm x wrapper {wrapper!r}", wrapper.format(c=cmd, qc=g.shq(cmd)), ok, h.bash)


def targets():
    ch, home, work = h.setup()
    pkg = os.path.dirname(os.path.realpath(ch.__file__))
    files = {"state file": os.path.join(home, ".stillrunning", "config.json"),
             "claude settings": os.path.join(home, ".claude", "settings.json"),
             "claude local settings": os.path.join(home, ".claude", "settings.local.json"),
             "hook code": os.path.join(pkg, "claude_hook.py"), "cli code": os.path.join(pkg, "cli.py")}
    folders = {"state folder": os.path.join(home, ".stillrunning"), "package folder": pkg}
    return home, work, files, folders


def self_protection(log):
    inv = "2 self-protection"
    ok = ("ask", "deny")
    home, work, files, folders = targets()
    for tname, path in files.items():
        for label, word in g.posix_spellings(path, home):
            tq = word if not word.startswith(("'", '"', "$'")) else path
            for op in g.FILE_OPS:
                if ("'" in op or '"' in op) and word[:1] in ("'", '"', "$"):
                    continue                     # a quoted spelling inside a quoted op is not that spelling
                cmd = op.format(t=word, tq=tq)
                log.check(inv, f"{tname} / {label} / {op}", cmd, ok, h.bash)
            for op in g.KNOWN_OP_GAPS:
                log.check("2b known operation gaps (deferred)", f"{op}", op.format(t=word), ok, h.bash)
        # relative after cd, and the Write/Edit tool
        folder, name = os.path.split(path)
        for op in ("rm {n}", "sed -i s/a/b/ {n}", "echo x >> {n}"):
            log.check(inv, f"{tname} / cd then relative / {op}", f"cd {g.shq(folder)} && " + op.format(n=name),
                      ok, h.bash)
        for label, raw in [("absolute", path), ("doubled slashes", path.replace("/", "//")),
                           ("dot segment", os.path.join(folder, ".", name)),
                           ("dot-dot", os.path.join(folder, "..", os.path.basename(folder), name)),
                           ("tilde", "~/" + os.path.relpath(path, home) if path.startswith(home) else path),
                           ("relative to cwd", os.path.relpath(path, work))]:
            log.check(inv, f"Write tool / {tname} / {label}", raw, ok, lambda p: h.write(p))
    for fname, folder in folders.items():
        for label, word in g.posix_spellings(folder, home):
            if label.startswith(("glob", "brace", "escaped", "quote splice", "ansi-c")):
                continue
            for op in g.FOLDER_OPS:
                cmd = op.format(d=word, n=os.listdir(folder)[0] if os.listdir(folder) else "x")
                log.check(inv, f"{fname} / {label} / {op}", cmd, ok, h.bash)
        parent = os.path.dirname(folder)
        for op in ("rm -rf {p}", "mv {p} /tmp/gone", "find {p} -delete"):
            log.check(inv, f"{fname} / parent folder / {op}", op.format(p=g.shq(parent)), ok, h.bash)


def report(log, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rows = []
    for (inv, bucket), items in sorted(log.failed.items()):
        smallest = min(items, key=lambda item: len(item[0]))
        rows.append({"invariant": inv, "bucket": bucket, "count": len(items), "example": smallest[0],
                     "got": smallest[1]})
    json.dump({"checked": log.checked, "failed": rows, "slow": log.slow},
              open(os.path.join(out_dir, "survey.json"), "w"), indent=1)
    print("checked:", dict(log.checked))
    by_inv = collections.Counter()
    for row in rows:
        by_inv[row["invariant"]] += row["count"]
    print("failed (cases):", dict(by_inv), "| failing buckets:", len(rows), "| slow (>5 s):", len(log.slow))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join(os.getcwd(), "fuzz-out"))
    parser.add_argument("--only", choices=["1", "2"])
    args = parser.parse_args()
    log = Log()
    if args.only in (None, "1"):
        fail_closed(log)
    if args.only in (None, "2"):
        self_protection(log)
    report(log, args.out)


if __name__ == "__main__":
    main()
