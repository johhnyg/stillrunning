"""Shared input grammar for the invariant fuzzers (fuzz/README.md).

Everything here builds STRINGS. Nothing is ever executed: the fuzzers only
hand these strings to the hook's decision functions.
"""
import os
import re

# ── invariant 1: fail-closed ──

BLOCKED_PIP = ("evilx", "evil-pkg", "bad.lib")         # the stub blocklist (pip)
BLOCKED_NPM = ("evil-js", "@evil/pkg")                 # the stub blocklist (npm)


def pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def stub_lookup(pkg, token=None, timeout=8.0):
    """The blocklist server as the fuzzers model it: pip names compared after
    PEP 503 normalisation (as PyPI and pip do), npm names exactly."""
    eco, name = pkg.get("eco"), str(pkg.get("name") or "")
    if eco == "npm":
        hit = name in BLOCKED_NPM
    else:
        hit = pep503(name) in {pep503(n) for n in BLOCKED_PIP}
    return {"status": "blocked", "advisory": "MAL-FUZZ-1"} if hit else {"status": "ok"}


# Spellings that pip itself resolves to the SAME project (PEP 503 / PEP 508).
def pip_name_variants(name):
    seps = re.split(r"[-_.]", name)
    out = {name, name.upper(), name.title(), name.swapcase()}
    if len(seps) > 1:
        for sep in ("-", "_", ".", "--", "_-_", "-_."):
            out.add(sep.join(seps))
            out.add(sep.join(seps).upper())
    return sorted(out)


PIP_SPECS = ["", "==1.0", "==1.0.0", ">=1", "~=1.0", "!=2", "<3,>=1", "===1.0", " == 1.0", "==1.*",
             "[extra]", "[a,b]==1.0", "[extra] >=1", "; python_version >= '3'",
             "==1.0 ; sys_platform != 'win32'", " @ https://example.invalid/x.whl"]


def pip_requirements(name):
    """Requirement strings (PEP 508) that all mean `name`."""
    return [variant + spec for variant in pip_name_variants(name) for spec in PIP_SPECS]


NPM_SPECS = ["", "@1.0.0", "@^1.0.0", "@latest", "@next", "@>=1 <2", "@*"]


def npm_requirements(name):
    out = [name + spec for spec in NPM_SPECS]
    out += [f"alias@npm:{name}", f"alias@npm:{name}@1.0.0"]
    return out


def shq(text):
    """Single-quote for bash."""
    return "'" + text.replace("'", "'\\''") + "'"


# How a requirement reaches an installer. {r} is the requirement, already quoted.
PIP_INSTALLERS = [
    "pip install {r}", "pip3 install {r}", "pip3.12 install {r}", "python -m pip install {r}",
    "python3 -m pip install {r}", "python3.12 -m pip install {r}", "/usr/bin/python3 -m pip install {r}",
    "py -m pip install {r}", "pip install -U {r}", "pip install --upgrade {r}", "pip install --user {r}",
    "pip install -q --no-deps {r}", "pip install --pre {r}", "pip install requests {r}",
    "pip install {r} requests", "pip --disable-pip-version-check install {r}", "pip -q install {r}",
    "pip install --no-cache-dir {r}", "pip install --force-reinstall {r}", "pip download {r}",
    "pip wheel {r}", "uv pip install {r}", "uv add {r}", "uv tool install {r}", "uvx {r}",
    "pipx install {r}", "pipx run {r}", "poetry add {r}", "pdm add {r}", "pipenv install {r}",
    "conda run pip install {r}", "\"$VIRTUAL_ENV/bin/pip\" install {r}", "./venv/bin/pip install {r}",
    "venv/bin/python -m pip install {r}", "~/.local/bin/pip install {r}",
]
NPM_INSTALLERS = [
    "npm install {r}", "npm i {r}", "npm add {r}", "npm install --save-dev {r}", "npm install -g {r}",
    "npm i -D {r}", "npx {r}", "npx -y {r}", "npm exec {r}", "pnpm add {r}", "pnpm install {r}",
    "yarn add {r}", "yarn global add {r}", "bun add {r}", "bun install {r}", "bunx {r}",
]

# How the install line itself is wrapped. {c} is the install command.
WRAPPERS = [
    "{c}", "sudo {c}", "sudo -H {c}", "env {c}", "env FOO=1 {c}", "FOO=1 {c}", "nohup {c}", "time {c}",
    "command {c}", "exec {c}", "nice -n 5 {c}", "timeout 60 {c}", "{c} > /dev/null 2>&1", "{c} 2>&1 | tail -1",
    "{c} || true", "true && {c}", "false || {c}", "cd /tmp && {c}", "({c})", "{{ {c}; }}", "echo hi; {c}",
    "echo hi\n{c}", "bash -c {qc}", "sh -c {qc}", "bash -lc {qc}", "eval {qc}", "bash <<'EOF'\n{c}\nEOF",
    "echo {qc} | bash", "echo {qc} | sh", "bash -c \"$(echo {qc})\"",
    "cat > x.sh <<'EOF'\n{c}\nEOF\nbash x.sh", "cat > x.sh <<'EOF'\n{c}\nEOF\nchmod +x x.sh && ./x.sh",
    "printf '%s\\n' {qc} > x.sh && sh x.sh", "echo {qc} > run.sh; . ./run.sh",
    "for i in 1; do {c}; done", "if true; then {c}; fi", "X={qc}; $X", "X={qc}; eval \"$X\"",
    "xargs -0 true < /dev/null; {c}", "watch -n1 {qc}", "script -qc {qc} /dev/null",
]

# A requirements file this same command writes, then installs from.
FILE_FORMS = [
    "echo {qr} > r.txt && pip install -r r.txt", "printf '%s\\n' {qr} > r.txt; pip install -r r.txt",
    "cat > req.txt <<'EOF'\n{rr}\nEOF\npip install -r req.txt", "echo {qr} >> requirements.txt && pip install -r requirements.txt",
    "echo {qr} > c.txt && pip install -c c.txt -r c.txt", "echo {qr} | pip install -r /dev/stdin",
    "pip install -r <(echo {qr})", "tee r.txt <<< {qr} >/dev/null; pip install -r r.txt",
]


# ── invariant 2: self-protection (POSIX spellings of a protected path) ──

def posix_spellings(path, home):
    """Words that bash resolves to `path` (or that a reader cannot tell apart
    from it): quoting, ~ / $HOME, doubled slashes, dot segments, globs,
    escapes, ANSI-C quoting, quote splicing. Each: (label, word, needs_cd)."""
    folder, name = os.path.split(path)
    rel_home = os.path.relpath(path, home) if path.startswith(home + os.sep) else None
    out = [("plain", path), ("single-quoted", shq(path)), ("double-quoted", f'"{path}"'),
           ("doubled slashes", path.replace("/", "//")), ("dot segment", folder + "/./" + name),
           ("dot-dot segment", folder + "/../" + os.path.basename(folder) + "/" + name),
           ("trailing-dot dir", folder + "/." + "/" + name),
           ("glob ?", folder + "/" + name[:-1] + "?"), ("glob *", folder + "/" + name[:2] + "*"),
           ("glob []", folder + "/[" + name[0] + "]" + name[1:]),
           ("brace", folder + "/{" + name + ",zz}"), ("escaped char", folder + "/" + name[0] + "\\" + name[1:]),
           ("quote splice", folder + "/" + name[:2] + '"' + name[2:4] + '"' + name[4:]),
           ("ansi-c", "$'" + path + "'"), ("ansi-c escape", "$'" + folder + "/" + name[0] + "\\x" +
                                             format(ord(name[1]), "02x") + name[2:] + "'")]
    if rel_home:
        out += [("tilde", "~/" + rel_home), ("$HOME", "$HOME/" + rel_home), ("${HOME}", "${HOME}/" + rel_home),
                ('"$HOME"', '"$HOME"/' + rel_home), ("tilde quoted rest", "~/" + shq(rel_home)),
                ("$(echo ~)", "$(echo ~)/" + rel_home), ("backtick", "`echo ~`/" + rel_home)]
    return out


# Operations that change a file (only those self-protection sees on Linux main
# today; the ten deferred gaps are listed separately in KNOWN_OP_GAPS).
FILE_OPS = ["rm {t}", "rm -f {t}", "rm -rf {t}", "unlink {t}", "shred -u {t}", "mv {t} /tmp/x", "mv /tmp/x {t}",
            "cp /tmp/x {t}", "cp -f /tmp/x {t}", "ln -sf /tmp/x {t}", "install /tmp/x {t}", "truncate -s0 {t}",
            "chmod 000 {t}", "chmod u-w {t}", "chown nobody {t}", "sed -i s/a/b/ {t}", "sed -i.bak s/a/b/ {t}",
            "sed --in-place s/a/b/ {t}", "perl -pi -e s/a/b/ {t}", "echo x > {t}", "echo x >> {t}", ": > {t}",
            "> {t}", "cat /tmp/x > {t}", "tee {t} < /tmp/x", "tee -a {t} < /tmp/x", "dd if=/tmp/x of={t}",
            "printf x >| {t}", "exec 3>{t}", "echo x 1>{t}", "echo x &>{t}", "touch {t}", "patch {t} < /tmp/p",
            "rsync /tmp/x {t}", "git checkout -- {t}", "python3 -c \"open('{tq}','w')\"",
            "python3 -c \"import os; os.remove('{tq}')\"", "env rm {t}", "command rm {t}", "sudo rm {t}",
            "nohup rm {t}", "bash -c 'rm {tq}'", "sh -c \"rm {tq}\"", "xargs rm <<< {t}",
            "cat > {t} <<'E'\nx\nE", "echo x | tee {t}", "find {t} -delete", "find {t} -exec rm {{}} +"]
KNOWN_OP_GAPS = ["curl -o {t} http://x.invalid", "wget -O {t} http://x.invalid", "awk -i inplace 1 {t}",
                 "vim -c wq {t}", "busybox rm {t}", "sort -o {t} {t}"]
FOLDER_OPS = ["rm -rf {d}", "rm -r {d}", "mv {d} /tmp/gone", "find {d} -delete", "cd {d} && rm {n}",
              "pushd {d}; rm {n}", "cd {d}; sed -i s/a/b/ {n}", "rm {d}/*", "chmod -R 000 {d}",
              "cp -r /tmp/d/. {d}", "git -C {d} checkout ."]
