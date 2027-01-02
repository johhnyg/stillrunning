# Changelog

> Older entries record what each release said at the time. Not available
> today: Telegram approve/deny buttons ("interactive approvals"), Telegram
> two-way control, two-way email and reply-to-alert AI answers, the Monday
> weekly report, and email alerts (mail is off on the server). The Windows
> installer is not tested. SIEM, SSO and compliance were tier flags only,
> never built.

## Unreleased (not published)

### The server monitor and Telegram are gone (2.17.0, BREAKING, D1/D2)

- **BREAKING: monitor mode was removed.** Bare `stillrunning` no longer starts the process
  watchdog, the resource/latency/health-file/log loops, the SSH shield (fail2ban, iptables,
  AbuseIPDB) or the Telegram command bot. It now sets up and shows `status`. With an old
  monitor config (processes, log files or a health file) it says "monitor mode was removed
  in 2.17.0" and **exits 1**, so a service that ran it fails visibly instead of quietly.
  A monitor config with nothing to watch (what the 2.16 wizard wrote: `processes: []`)
  prints one line, "monitor mode was removed in 2.17.0; nothing to run", then the status,
  and exits 0. To keep the monitor, pin `stillrunning<2.17` and restore your full config (the upgrade
  below has already taken keys out of it).
- **BREAKING: `stillrunning-guard` and `stillrunning-docker` are no longer installed**, and
  `--add-server` exits 2 and says it was removed. `stillrunning.load_config`,
  `guard_main` and `docker_main` left the package's exports.
- **Nothing sends to Telegram any more.** The alerts from the import hook,
  `stillrunning-scan` and `stillrunning-intercept` are gone, and nothing reads
  `TELEGRAM_*` from `.env` files. `stillrunning-intercept` itself stays (it is an install
  check, not a monitor) and now reads the token the same way every command does.
- **Upgrade, on the first 2.17 run in each virtualenv** (skipped with `STILLRUNNING_NO_AUTO_SETUP=1`):
  `telegram_bot_token`, `telegram_chat_id` and `email` are taken out of
  `~/.stillrunning/stillrunning.yaml`. A token in the package folder's `stillrunning.yaml`
  is copied to `~/.stillrunning/config.json` (0600) and read back, the file is copied to
  `~/.stillrunning/backup/stillrunning-2.16.yaml` (0600, without `telegram_*`, `email` and
  any secret at any depth, by name or by value: see the QA round below; the
  notice names the file and lists the keys left out, never their values, with "rotate
  these if you no longer use them"), and only then is that file deleted (BUG-34: secrets
  in site-packages). If the backup cannot be written, the file is not deleted. Monitor settings from it, without
  secrets, are kept in `~/.stillrunning/stillrunning.yaml`. If it cannot be deleted
  (root-owned), that is said and the command carries on. A one-time notice says to revoke
  the bot with @BotFather. `.env` files are never changed.
- `stillrunning cve` (`--refresh`, `--schedule`, `--cwd`, `--json`) is unchanged.

### Setup with no questions; e-mail alerts only when asked for (2.17.0, BREAKING, BUG-14)

- **BREAKING: the setup wizard is gone.** The first run of any `stillrunning` command, or
  `stillrunning setup` (`--setup` still works), installs the Claude Code hook when Claude
  Code is on this machine and, in a terminal or with `stillrunning setup`, the pip/npm
  wrappers for bash and zsh. No questions, no network. One line says what is protected and
  how to undo it; coding agents it found but does not cover (Cursor, Codex, Windsurf, Gemini
  CLI, Aider, VS Code agents) are named as NOT covered. Of 34 wizard runs, 28 ended with no
  input and 8 finished unprotected.
- **It never ends "installed but unprotected" silently:** `stillrunning setup` exits 4 and
  says why when nothing checks installs, 1 when a step failed. The automatic run writes to
  stderr only and never changes a command's own output or exit code (`cve --json`, `scan`).
- **What you remove stays removed.** `stillrunning uninstall` (new) removes every layer, and
  it and `--uninstall-hook-claude-code` / `shell-uninstall` are remembered in
  `~/.stillrunning/setup.json`. `STILLRUNNING_NO_AUTO_SETUP=1` skips the automatic run.
- **BREAKING: `--autonomous` and `--reconfigure` were removed.** They exit 2 and say what
  replaced them. `--autonomous` used to start the server monitor and never return (BUG-5).
- **E-mail alerts are opt-in (BUG-14).** Setup no longer sends anything to
  `/api/early-signup`, so no address leaves the machine unless you run
  `stillrunning alerts email ADDRESS`, which says what it sends first and stores the address
  in `~/.stillrunning/config.json` (0600). `alerts off` and `alerts status` too. None are
  sent yet (mail is off on the server), and every `alerts` command says so.

### QA round on the 2.17.0 changes (BUG-14, 2026-12-21)

- **An old 2.16 config with secrets is made private at once.** The Claude Code hook runs
  before any `stillrunning` command does, so it now sets the package folder's
  `stillrunning.yaml` to 0600 and says so once. With `STILLRUNNING_NO_AUTO_SETUP=1` nothing
  is changed: the hook (once a day), `status` and `--doctor` name the file and say to run
  `stillrunning setup`.
- **Secrets are recognised by name word and by value.** `api` on its own no longer counts
  (`api_url` is kept); `token`, `key`, `secret`, `password`, `auth…`, `dsn`, `cookie` and
  names ending in them do, and so do values with a password in a URL, a Telegram bot URL,
  a bearer token or a token in a query string. A token moved to `config.json` is not listed
  under "rotate"; a different token already there is said. `anthropic_api_key` and
  `abuseipdb_api_key` are taken out of `~/.stillrunning/stillrunning.yaml` too, and listed.
- **A failed Claude Code hook install is retried.** With a broken `settings.json`, setup
  ends "partly protected … NOT protected: Claude Code (…)", `setup` exits 1, and the next
  command tries again.
- **The first screen does not contradict itself.** New wrappers say "new bash/zsh
  terminals (open one, or run: source ~/.stillrunning/activate.sh)", and `status` says
  the same instead of "run shell-install".
- `--doctor` drops the process-monitor, disk and memory checks (4 steps now).
  `--add-server` in any form exits 2 with "removed in 2.17.0".
- `sitecustomize.py`: the block's header no longer says v2.5.0 and names
  `stillrunning venv-uninstall`; older blocks are still removed. The README explains it.
- **The hook gives one verdict per package** (a ⚠ line with "blocklist: no known threat"
  as a detail, not ✓ and then ⚠), and a look-alike asks "Did you mean `requests`?"
  instead of offering `stillrunning allow` for the typo.

### Protection can no longer be switched off without a word (BUG-58, security)

- **The hook's interpreter is protected.** Replacing the Python the hook command runs
  (`ln -sf /bin/true <venv>/bin/python3`, `cp`, `mv`, a stub script), another `python*`
  beside it, the file it links to (pyenv, uv, conda), or the `pyvenv.cfg` it reads now
  asks, like a change to the package folder. So does copying, moving or unpacking a file
  under an interpreter's name into its folder, or a whole folder's contents over it. The
  same change made through `eval`, `find -exec`, `xargs`, a `for` loop, a variable or
  `cd $V/bin` asks too (BUG-99). Running, reading, naming or linking to the interpreter does
  not (`PY=<venv>/bin/python3; $PY x.py`, `ln -s <venv>/bin/python3 ./py`), nor does copying
  other files into the folder (BUG-98). If the virtualenv links to a system Python in
  `/usr/local/bin`, that folder counts as well: unpacking an archive or copying `$TOOL` or
  `dist/*` there asks, because it could overwrite Python. `tar` that names the files it
  unpacks, none of them Python, does not ask.
- **`eval "…"` is always read.** A string that ended in a path such as `/bin/ls` or
  `…/python3` was not, so a change to stillrunning's settings inside it passed unasked.
- **A hook that gives no answer is blocked.** If `claude_hook.py` was emptied or replaced
  and hands control back without answering, the launcher blocks the call and says how to
  repair it (`pip install --force-reinstall stillrunning`), instead of letting it through.
  Every released hook (2.14.1 on) still works under the new launcher. The launcher text
  changed; one written by 2.15.0 to 2.16.0 keeps working until it is refreshed.
- **An older launcher is refreshed by itself.** The first stillrunning command after the
  upgrade replaces it and says so. The refresh writes only that file, not `settings.json`,
  and only over a launcher stillrunning itself once wrote. With
  `STILLRUNNING_NO_AUTO_SETUP=1`, or if you only use Claude Code and run no stillrunning
  command, it stays; run `stillrunning --hook-claude-code` then.

### Requirements files are read the way pip reads them; what is not known fails closed (BUG-121, BUG-122, BUG-123, BUG-126, BUG-127, security)

- **One reader for all.** The Claude Code hook, `scan-manifest` and `stillrunning-intercept` each
  had their own; now they share one that takes pip's steps in pip's order. It knows the options
  pip 23 to 26 accept. For everything else the hook asks, `scan-manifest` says "Couldn't check"
  (exit 1) and `stillrunning-intercept` asks or stops: an unknown or ambiguous option, a
  `${VARIABLE}`, an open quote, a file that is not UTF-8 (or says so in a `coding:` line), a file
  from a web address, a missing file, or one too long for the hook to read whole.
- **Constraints files (`-c`) are read**, in a requirements file, on the command line and from
  `PIP_CONSTRAINT`. pip installs what a `-r` line in one names, and that was not checked. How its
  pins are checked: see BUG-139 below.
- **A custom package index is noticed anywhere on a line**, in pip's short forms
  (`--extra-index URL`) and as `--pypi-url`. `scan-manifest` now exits 1 for a file that uses one,
  and `stillrunning-intercept` asks or stops. Exactly `https://pypi.org/simple` (or `/simple/`)
  is the default and asks nothing, on the command line and in variables too.
- **Words and options split over lines with a backslash are joined** as pip joins them.
- **`stillrunning-intercept` reads any file named after `-r` as a requirements file**, whatever its
  name, and no longer stops when it is clean. `uv pip install -r pyproject.toml` is read as a
  pyproject file. It also reads the files named in `PIP_REQUIREMENT`.
- **The terminal `pip` wrapper** knows the same short forms, `-Ur FILE`, `-c`, `PIP_CONSTRAINT` and
  `PIP_REQUIREMENT`. An installed wrapper is replaced by `stillrunning shell-install`.
- **A `/` in the version (`name>=1/`), or a `\` on Windows, no longer makes the line count as a
  local file.** pip before 24.1 installs such a line; it was skipped without a word.

### Every table of `pyproject.toml` that names packages is read (BUG-124, BUG-125, security)

- `scan-manifest` and `stillrunning-intercept` said "No packages found" about
  `[dependency-groups]`, `[build-system] requires`, Poetry's groups and uv's `dev-dependencies`.
  They are checked now.
- Dependencies that are not a list (`dependencies = "requests"`) were looked up letter by letter.
  A table that is not in the right form is "Couldn't check", exit 1; the rest is still checked.
- **New dependency on Python 3.8 to 3.10 only: `tomli`**, so `pyproject.toml` can be read there too.
  Python 3.11 and newer have their own reader and install nothing extra.

### More ways to change stillrunning's own files ask first (BUG-129, security)

The Claude Code hook asks before a command changes stillrunning's or Claude Code's protected
files (the settings that switch the hook on, the hook file, `~/.stillrunning`, the installed
package). These forms passed without a question:

- **`perl -0pi` and `perl -0777pi`** (also `ruby`) count as editing the file in place.
- **`cd -`, `popd` and `pushd` without a folder** may lead back to any folder visited earlier in
  the same command, so a file named after them is looked for in each of those.
- **Files git itself writes:** `--output`, `git archive -o`, `git bundle create` and
  `git format-patch -o`.
- **Unpacking (`tar`, `unzip`, `python -m tarfile` / `zipfile`) inside `~/.claude` or a folder
  below it.**
- **Unpacking into the home folder:** the archive's own list is read (for at most 1.5 seconds),
  and it asks when that list reaches a protected file or a `.claude/settings.json`, also through a
  link or `--strip-components`. It also asks when the list cannot be told: a missing, damaged or
  piped archive, one that an earlier part of the same command may have changed (`curl -O … && tar
  -x … -C ~`), or an option that renames files. Other archives are unpacked into the home folder
  without a question, as before.
- **A `cd` that may have failed** (`cd ~/.claude; cd /missing; rm settings.json`): the shell is
  then still in the first folder, so a file named after it is looked for there too. That goes for
  every folder, also the home folder (`cd ~; cd /missing; rm -rf .claude`).
- **Copying over the home folder** (BUG-146): `cp -r`, `cp --parents`, `mv`, `rsync` and `scp -r` ask
  when the source holds something that lands on a protected file, such as a dotfiles folder with
  `.claude/settings.json` in it. They also ask when that cannot be told: a source that is not there
  yet, on another machine or in an unknown variable, or one that an earlier part of the same command
  may have changed. `cp -r build ~` does not ask.
- **Comments are read the way bash reads them** (BUG-157): what stands behind a `#` no longer hides the
  command before it, or the line after it. `pip install flask # web` no longer asks.
- **Targets in a variable** (BUG-158): `$HOME`, `$PWD` and variables set in the same command are filled in,
  also for `cd`. A copy whose target can't be worked out and could be your home folder or `~/.claude`
  asks, when the source would change protected files there. `cp -r build "$OUT"` does not ask.
- **`rsync --delete`** (BUG-159) into the home folder or `~/.claude` asks, whatever the source holds.
- **`disableAllHooks` in `~/.claude/settings.json`** (BUG-147): `status`, `setup`, `--doctor`, the side
  panel and `shield` say the hook is OFF, and the warning says to take that setting out.
  `stillrunning setup` leaves it alone, and exits 1 while it is set.
- **A second line of defence.** The hook keeps fingerprints (hashes, never contents) of its own
  entry in `~/.claude/settings.json`, `disableAllHooks`, its hook file, `config.json` and
  `overrides.json`. When one of them was changed by something other than stillrunning, it warns
  once and then asks about every shell command and file edit Claude Code makes until you settle
  it: `stillrunning approve-changes` in your own terminal if the change was yours, `stillrunning
  setup` to put the hook back. `status`, `setup` and the terminal wrappers say it too, also when
  the hook is switched off. **If you edit one of these files by hand, run `stillrunning
  approve-changes` afterwards.** It is not tamper-proof: a program that can write these files can
  write the fingerprints too.

### The version that gets installed is the version checked (BUG-139, BUG-141, security)

- **The version a constraints file pins is checked by every check**: the Claude Code hook,
  `scan-manifest`, `stillrunning-intercept` and the terminal `pip` wrapper, wherever `-c` stands, in
  any file of the command and in `PIP_CONSTRAINT`. A listed version is blocked. With a version range
  the hook asks when some versions of the package are listed. `a.b`, `a_b` and `a-b` are one name.
- **A listed version pinned for a package nobody names is blocked too**, because it may be installed as
  a dependency. These pins are only compared with the blocklists on your own machine (the built-in
  names, and the offline list if you made one with `stillrunning blocklist --refresh`); nothing is
  looked up online for them, so long constraints files stay fast.
- **`--pre` in a requirements file counts for the names before it**, too.
- **`stillrunning-intercept` checks the version you name** (`pkg==1.0.0`, `pkg@1.0.0`, an
  `alias@npm:pkg@1.0.0`, or in a file). It checked the latest one. It asks about a range that may
  reach a listed version.
- **`scan-manifest` keeps the versions** in `pyproject.toml`, `Pipfile` and the pip list of
  `environment.yml`. In a `Pipfile` it also reads quoted names and your own categories.
- **The pip list of an `environment.yml` is read the way pip reads it** (BUG-150): files named with
  `-r` and `-c` are followed, and a custom index, `--pre` or anything else that can't be read is
  "Couldn't check" with its line number, never skipped. So is a package from a web or git address:
  `scan-manifest` exits 1, and `stillrunning-intercept` names the address (without a password in it)
  and asks. The same goes for the files the list names. Every version pinned in a `-c` file is looked
  up. Local folders are "Not looked up". Lists written as `[a, b]` or without indentation are read too.

### Dependency groups, scripts and scoped npm names (BUG-140, BUG-145, security)

- **`pip install --group` and `--requirements-from-script`** (pip 25.1 and 26), their short forms,
  `PIP_GROUP` and `PIP_REQUIREMENTS_FROM_SCRIPT`: the hook asks. `stillrunning-intercept` and the
  terminal `pip` wrapper check the whole `pyproject.toml` for a group, and stop at a script. pip 26
  also takes `--requirements FILE` as a script; a script's own list is now "Couldn't check".
- **`stillrunning-intercept npm install @scope/name`** skipped scoped names without a word.

- **The hook asks about more ways to set or remove a `STILLRUNNING_*` variable** (security): also
  `NAME+=1`, `env -u NAME`, `find -exec env NAME=1`, a name put together from pieces, and a script the
  same command writes and runs. These variables are yours to set, not Claude's. Searching for one, or
  naming it in a commit message, doesn't ask.

### Text that is handed to a shell is checked, or asks (BUG-166, security)

- Pipes into a shell, `xargs`, `parallel`, `find -exec`, `<`, `<(…)`, `eval`, `sh -c` and `while read`
  loops that run what they read follow one rule. Text the hook can read (`echo`, `printf`, a
  here-document, an existing file, a variable set in the same command) is judged like a typed command, so
  a listed package in it is **blocked**. Text it can't read asks.
- New questions you may see: `bash -c "ls $DIR"` when `DIR` isn't set in the same command, and
  `xargs -I{} sh -c 'wc -l {}'`. Write `xargs sh -c 'wc -l "$1"' _` instead: a fixed script with the file
  names as arguments doesn't ask.
- Not asked about: `$HOME`, `$PWD` and `$USER`; shell setup lines such as `eval "$(ssh-agent -s)"` and those
  of conda, pyenv, direnv and brew; commands that run elsewhere (`ssh`, `docker exec`); `bash run.sh`.

### `conda env create` and `conda env update` are checked first (BUG-164, security)

- `stillrunning-intercept conda env …` and the `conda` shell wrapper read the file (`environment.yml`, or the
  one named with `-f`, whatever its name) before conda starts. A listed package stops it; a file that can't
  be read, or an environment from a web address, needs your approval. New: `scan-manifest --conda FILE`.
  Run `stillrunning shell-install` again to get the new wrapper.

### Uninstall never leaves a hook entry without its file (BUG-162)

- Registering the hook twice with a change to `settings.json` in between made the uninstall put our own entry
  back and delete the hook file, which blocks every command in Claude Code. The entry is now always taken
  out, also after a registration by 2.16.0. If an entry stillrunning doesn't recognise still names the hook
  file, the file stays and the uninstall says so.

### Messages that say what to do (BUG-143)

- A custom package index: `scan-manifest` says why it matters and what you can do.
- The terminal wrappers said "offline or server error" about a file they could not fully check. They
  now name the command that shows the reason.
- The terminal wrapper changes need a new wrapper: `stillrunning shell-install`.

### `--pre -r FILE` and `--requirem FILE` lines in requirements files are followed (BUG-118, security)

- **`-r FILE` after other options on the same line (`--pre -r more.txt`) and the short forms
  pip accepts (`--requirem more.txt`)** were skipped without a word, so a blocklisted package in
  that file was installed. The Claude Code hook, `scan-manifest` and `stillrunning-intercept`
  now read the file, also when its name is in quotes. On the command line the hook and
  `stillrunning-intercept` know the short forms too, and `stillrunning-intercept` also reads
  `-Ur FILE`.

### Files with a BOM, `-rFILE` and `--requirement=FILE` are read; unreadable or looping files fail closed (BUG-108, security)

- **Files saved as "UTF-8 with BOM" are read like any other.** The invisible mark in front of
  the first line hid the first package of a requirements file, and every package of most other
  manifests. The Claude Code hook asked instead of blocking, `scan-manifest` said "No packages
  found" (exit 0), and `stillrunning-intercept` started the installer without a check.
- **`-rFILE` and `--requirement=FILE` lines inside a requirements file are followed**, as pip
  does. The hook skipped the first, `scan-manifest` both.
- **"Couldn't check" instead of "No packages found".** A manifest, or a line of a requirements
  file, that cannot be read makes `scan-manifest` exit 1, and `stillrunning-intercept` asks (or
  stops when nobody is at the keyboard). A blocklisted package in the rest of the file still
  gives exit 10. An npm lockfile in the old format (version 1) and, on Python 3.10 and older
  without `tomli`, a `pyproject.toml` whose dependencies the simple reader misses also count as
  "couldn't check".
- **Requirements files that include each other in a loop** no longer crash `scan-manifest`: it
  exits 1, and the hook asks.

### Old secrets are cleaned per file, not once per home folder (BUG-91, security)

- **Every old config file is cleaned, whenever it turns up.** The clean-up ran once and then
  marked the whole home folder as done, so a second virtualenv, a first try that failed, or a
  downgrade and second upgrade kept their bot token, API token and keys. Now the files
  decide: any command (and `stillrunning setup`) cleans what still holds a secret.
- **`stillrunning setup` does not say "protected" and exits 1 while a secret remains.** It
  names the file and the reason. A clean-up that fails is explained once, not on every
  command; `status` and `--doctor` keep naming the file, `~/.stillrunning/stillrunning.yaml`
  included.
- A second backup never overwrites the first (`stillrunning-2.16-2.yaml`, …).

### A package-folder config that is a link keeps no secrets (BUG-104, security)

- **When `stillrunning.yaml` in the package folder is a link, the file it leads to is
  cleaned, then the link is deleted.** Before, only the link was deleted: the real file kept
  the tokens while the notice said they were gone and `setup` exited 0.
- **Nothing is lost.** Before the file changes, two new files are saved in `~/.stillrunning/`
  (0600, never overwritten): `original-config-<date>.yaml`, the whole file byte for byte, and
  `removed-secrets-<date>.yaml`, the values taken out. The notice names the real file, the
  keys taken out and both saved files.
- **Only the entries that hold secrets leave.** The other settings and the comment lines stay
  byte for byte, also the comment lines inside a block that is removed whole. So a secret in a
  comment stays: check for those yourself. Only in the saved copy, and the notice says so:
  - a comment on the same line as a removed setting;
  - comments inside a removed block that cannot stay there safely (they would become part of
    the text above them);
  - all comments, when a secret shares its line with something else: the file is then rewritten.
- If a run is interrupted before it can say where the copies are, the next one that deletes the
  link names them.
- The file keeps its mode and owner. If they cannot be kept, or the file is read-only, it is
  left alone. The Claude Code hook no longer changes the mode of a config that is a link.
- If the real file cannot be cleaned, or the values cannot be saved, nothing is taken out, the
  link stays, and `setup` says "not finished" and exits 1. It is tried again next time.
- A file with no secrets in it is not changed.
- **Known limit:** a hard link (the same file under a second name) is not recognised. The
  package folder's name for it is deleted, and the file keeps its secrets under the other.

### The upgrade from 2.16 loses none of your old values (BUG-106)

- **Every value the clean-up takes out is saved first**, also from
  `~/.stillrunning/stillrunning.yaml` and from a normal config in the package folder. Before,
  only the stillrunning token was kept; the Telegram token, the e-mail address and other keys
  were gone. The two files are the same as above (`original-config-<date>.yaml` and
  `removed-secrets-<date>.yaml`, 0600), and the notice says where they are.
- **The home config is cleaned like a linked one:** its other settings, comments, mode and
  owner stay, and a read-only file is left alone (`setup` says "not finished" and exits 1).
  A secret in a comment stays too: check for those yourself.
- **A config in the package folder is saved whole before it is deleted, also when stillrunning
  recognises no secret in it** (BUG-119). A commented-out token, a list or plain text in it was
  gone before. Only the unchanged example config that came with stillrunning (1.1.0 to 2.16.0)
  is deleted without a copy; the notice says which it was.
- If a copy cannot be saved, nothing is taken out or deleted, and `setup` exits 1.
- When `~/.stillrunning/config.json` already has another token, the notice says the old one
  "was not moved there" instead of "was not kept": it is in the saved copies (BUG-120).

### Faster on very long commands

- `rm` with 2,000 names, 300 `cp` or 300 `find` in one line take about as long as before
  the check on the hook's Python was added (that check had doubled it). No decision changed.

### More ways to swap the hook's Python ask first (rest of BUG-99, security)

- `B=<venv>/bin; ln -sf x $B/python3`, `${P}3`, `"${P:-x}"`, a link to the folder made in the
  same command, `bash -c '… $0' <python>`, and `cd $V/bin && python3 -c "os.remove('python3')"`
  passed without a question.
- `tar -x -C /usr/local bin/python3` (or `bin`) asks too. Archives unpacked there without
  naming Python, such as Go or Node, do not.

### Reinstalling, Python 3.8/3.9 and linked settings (BUG-92, BUG-93, BUG-94)

- **A Claude Code hook whose Python is gone repairs itself.** After deleting the virtualenv
  and installing stillrunning in a new one, the next stillrunning command registers the hook
  again and says so. Only when the file is gone: a hook you removed, a deleted settings entry
  or a changed launcher is left alone, and `STILLRUNNING_NO_AUTO_SETUP=1` switches it off.
- **Python 3.8 and 3.9 no longer print "import-time checks are OFF" on nearly every
  command.** Standard-library modules were taken for packages there.
- **A `~/.stillrunning/stillrunning.yaml` that is a link is cleaned where the link points.**
  Before, only the link was replaced and the real file kept its secrets. The notice names the
  real file, and says so if it cannot be written.

### Polish after the QA rounds (BUG-83 to BUG-85, BUG-87 to BUG-90, BUG-55, BUG-69, BUG-81)

- **An install that waits for you is never counted as "no known threat".** The status line
  counts each package once, with its worst state: "1 held for approval" when a check found
  something (a known vulnerability, a look-alike, a name not on the registry, a change to
  stillrunning itself), "1 couldn't check" when a check did not run. `shield` and the
  decision log have one entry per held package, with the evidence of both checks.
- **The question says "could not verify this command" only when a check did not run.**
  Otherwise it opens with "stillrunning is holding this install for your approval".
- `status` gives the Claude Code advice only when Claude Code is on the machine. "Partly
  protected" is three short lines: what is on, what is not and why, and the next step.
- The upgrade notice says a token move once and no longer tells you to rotate a chat id or
  an e-mail address. Sections emptied by the clean-up and `alert_channel: telegram` are not
  kept. The README says which secrets the clean-up cannot recognise (BUG-67).
- An unedited `# Added by stillrunning v2.5.0` block in `sitecustomize.py` is rewritten to
  the current one, which says how to remove it. The rest of the file keeps every byte, its
  mode and its owner, and no other file in that folder is touched (BUG-100).
- Showing another notice no longer marks the "registered by an older version" notice as shown.

### Look-alikes and names the registry does not have need a person (BUG-51, BUG-3, BREAKING, 2026-12-13)

- **BREAKING: `scan` exits 14, not 3, for a name that is not on the registry.** "Not on
  the registry" was treated as "could not check", so `STILLRUNNING_ALLOW_UNVERIFIED=1` let
  `reqeusts` install through the terminal wrappers and `stillrunning-intercept`, and the
  Claude Code hook's ask turned into an allow. It is now a finding, like a critical
  vulnerability: only a person at the keyboard approves it, and it is never remembered.
  Wrappers installed before this release already stop on 14. For a private package,
  `stillrunning allow <name>` is the lasting way through.
- **A one-letter look-alike of a popular package needs a person even when every check
  passed** (hook, `scan` / `scan-manifest` exit 14, intercept), including when the answer
  comes from the hook's local verdict cache, and `STILLRUNNING_ALLOW_UNVERIFIED=1` does not
  apply. A blocked look-alike is still blocked. 86 long-established packages that only look
  like one (`preact`, `boto`, `psycopg`, `color`, …) are left alone; the list was built from
  PyPI and npm registry data. `stillrunning allow <name>` stops the question for any other.
- **Wrappers: exit 14 no longer says "is on the blocklist"**, which was wrong for a
  vulnerability, a look-alike or a missing name. It says the install needs your approval
  and which command shows why (`scan-manifest` for a requirements file). A 3 from an older
  stillrunning is treated like 14. Run `stillrunning shell-install` again to get the new
  wording.
- **`scan-manifest`:** a line that needs a person (14) now outranks a line that could not be
  checked (1), so a wrapper with `STILLRUNNING_ALLOW_UNVERIFIED=1` no longer installs a file
  that has both. The summary counts these lines as "need approval", not "not checked"
  (BUG-53). Lines not sent because OSV.dev kept timing out say it "took too long to
  answer", not "could not be reached" (BUG-54).

### `scan-manifest` no longer waits for OSV.dev line by line (BUILD-8, 2026-12-13)

Speed only; every verdict and exit code is unchanged.

- With api.osv.dev unreachable or very slow, `scan-manifest` waited for each
  line's vulnerability check in turn: 50 lines took about 45 s.
- Now it starts the checks at once (8 at a time, as the Claude Code hook
  does), beside the blocklist lookups, under one limit for the whole file:
  30 s plus 0.1 s per line, at most 90 s (400 lines: 70 s, enough for every
  line while OSV.dev answers within 1.4 s). When the first 8 checks all find
  OSV.dev unreachable, it stops asking. The same 50 lines take about 5 s.
- A check not finished in time is reported as "not checked — the time
  allowed for the check ran out" (exit 1), never as a pass.

## 2.16.0 — December 13, 2026

**BREAKING (BUG-48):** `stillrunning scan` exit 0 now means every
check ran: not on the blocklist, and the vulnerability check ran. The pip/npm
wrappers and `stillrunning-intercept` now stop when a check can't run and
nobody is at the keyboard, where before they installed.
`STILLRUNNING_ALLOW_UNVERIFIED=1` is the way out: it installs with a warning.
It never applies to a blocklisted package or a critical vulnerability.

### `scan`, the terminal wrappers and `stillrunning-intercept` no longer pass what could not be checked (BUG-48, BREAKING, 2026-12-13)

Changes behaviour: some installs that went ahead now ask, or stop when nobody
is at the keyboard. **`stillrunning scan` exit 0 changes meaning.**

- **Before:** `stillrunning scan` looked a package up on the blocklist only.
  "Not listed" exited 0 with ✓ even when the vulnerability check (OSV.dev)
  could not run, so the pip and npm wrappers installed without asking.
  `stillrunning-intercept` printed "✅ CLEAN", and with no terminal went on
  "despite warnings". In the same case the Claude Code hook asks.
- **Now** `scan`, `scan-manifest` and `stillrunning-intercept` also run the
  vulnerability check, alongside the lookup and with the hook's rules:
  - **The check could not run:** `scan` exits 1 ("NOT fully checked") and
    names what could not be verified. The wrappers ask on a terminal and stop
    without one; `STILLRUNNING_ALLOW_UNVERIFIED=1` installs with a warning,
    and `STILLRUNNING_FAIL_CLOSED=1` always stops.
  - **A critical or unknown-severity known vulnerability** (or one in reach
    of a range): `scan` exits 14. Only a person at the keyboard can approve
    it; `STILLRUNNING_ALLOW_UNVERIFIED=1` does not apply.
  - **Non-critical vulnerabilities** are shown as "not held" and still exit 0.
- `stillrunning-intercept` follows the same rules as the wrappers, and never
  says "CLEAN". Its ✓ line says "not on the blocklist (this is not a
  guarantee)".
- **Exit 0 now means** "not on the blocklist, and the vulnerability check ran"
  (or was switched off with `STILLRUNNING_CVE_CHECK=0`). A script that read
  exit 0 as "not on the blocklist" now sees 1 or 14 in the cases above.
- **Where OSV.dev is blocked** (a proxy or firewall), wrapper installs now ask
  or stop where they used to go ahead, as the hook already did. Set
  `STILLRUNNING_ALLOW_UNVERIFIED=1` to keep installing with a warning.
- Unchanged: the blocklist verdicts (10 blocked, 11 suspicious, 3 not on the
  registry), and that "existence on PyPI not verified" alone does not hold an
  install (as in the hook).

## 2.15.1 — December 13, 2026

Fixes since 2.15.0, newest first. One changes what is asked: `cp -t` and
`install -t` copying a protected file *out* are no longer asked about
(BUILD-2). Nothing else changes what is checked or blocked.

### The client runs with a missing or read-only HOME (BUG-45, PR #21)

- Four modules (guard, hook, intercept, docker_agent) created
  `~/.stillrunning` when imported, so with HOME missing or read-only every
  command, `import stillrunning` included, crashed with FileNotFoundError or
  PermissionError.
- Importing now never touches the disk. The folder is created only when
  something writes there; if it cannot be, one line on stderr says why and the
  command carries on without local state.
- The Claude Code hook stays fail-closed with a broken HOME: a known-bad
  package is still denied and one it could not check is asked about, never
  allowed.

### Each fix command is named once (BUG-44, PR #20; BUG-46, PR #21)

Text only.

- With no layer checking installs, `status` named each fix command twice and
  `--doctor` three times. The footer now names a command only when no layer
  shows it as its next step; the doctor's problem line points at the layer
  above.
- The footer says what to do in words ("run the next step shown above for the
  Claude Code hook (or for the terminal wrappers)") instead of promising a
  command and then pointing elsewhere.
- `--setup`, ending unprotected, no longer lists both fix commands again after
  the layers and the footer.

### `cp -t` / `install -t`: the other words are read as sources (BUILD-2, PR #20)

- `cp -t /tmp/out ~/.claude/settings.json` was asked about although it only
  reads settings.json. With `-t DIR` (any spelling), every other word of `cp`
  or `install` is a source, as without `-t` every word but the last is.
- A protected `-t` folder is still asked about (BUG-43). `mv` (removes its
  source) and `ln` (links through it) are unchanged.

### Build and docs (PR #16, #19)

- README: the broken Glama badge is replaced by a text link.
- Tests: the three stale tests assert today's behaviour and are no longer
  skipped; tests that reach OSV.dev carry a `network` marker; the release
  workflow's wheel check tests the built wheel.

### The threat list's age is no longer guessed after a day without a lookup (2026-12-13)

Display only; nothing checked or blocked changes.

- The hook learns how old the server's threat list is only when it looks a
  package up. The panel, the status line and `stillrunning shield` added the
  time since then to that age, so after 10 days without an install the panel
  said the list was "updated about 10 days ago" while the server's list was
  hours old (it updates daily).
- Now, once the hook last heard more than 24 h ago, all three say the age is
  unknown and when this machine last checked, in amber: status line
  "list age unknown, checked 9d ago"; panel and `stillrunning shield`
  "age unknown, last checked 9 days ago". Within 24 h nothing changes.
- `stillrunning shield --json`: new field `blocklist.checked_hours`;
  `blocklist.age_hours` is null once that is over 24 (schema 1, fields only
  added).

## 2.15.0 — December 13, 2026

Seven batches since 2.14.3, newest first below. Four change behaviour: the
uninstall fix changes how the hook is registered and lets a call through when
the package has been removed (below), the offline blocklist changes what is
blocked (below), the hook failing closed changes what is blocked (a crash or
timeout of the hook now blocks, and a command over the 128K-character limit is
asked about), and setup changes the exit code of `--setup` (BREAKING, below).
The other three change nothing that is checked or blocked.

### Uninstall no longer blocks Claude Code; launcher checks (PR #13, #14, 2026-12-13)

- **`pip uninstall stillrunning` no longer blocks every Claude Code tool call
  (BUG-2).** Before, settings.json kept running a claude_hook.py that no
  longer existed; Python exited 2 and every Bash/Write/Edit call was refused
  until settings.json was edited by hand. The hook is now registered through a
  small launcher in `~/.claude/hooks/stillrunning_hook.py`, outside
  site-packages and `~/.stillrunning`. Run `stillrunning --hook-claude-code`
  once after upgrading to switch an existing registration to the launcher.
  - Package removed (hook file not found): the call goes ahead and Claude Code
    shows "protection is off" on every call. This is the only case that lets a
    call through.
  - Any other launcher problem (missing or wrong path, unreadable file, a hook
    that fails to load) blocks the call.
  - `--uninstall-hook-claude-code` removes the launcher after settings.json no
    longer names it.
- **status, `--doctor` and the panel detect old, unreadable and modified
  launchers (BUG-36, BUG-39, BUG-40, BUG-41).** A hook registered by 2.14.3 or
  older still runs claude_hook.py directly, so `pip uninstall` would still
  block; status says so and names the fix. The hook shows "off" unless both
  the launcher and the hook exist.
- **Self-protection covers the launcher and `-t DIR` (BUG-43).** The hook asks
  before anything changes or deletes the launcher or `~/.claude/hooks`; your
  other hooks there are untouched. `cp -t DIR SRC`, `install -t DIR SRC` and
  the attached forms (`-tDIR`, `-ft DIR`, `-Dt DIR`) are now read as writing
  into DIR, for every protected folder.
- **The remedy is shown once (BUG-42).** status, `--doctor` and the panel no
  longer repeat `stillrunning --hook-claude-code` inside the reason and again
  on the next-step line. Text only.
- **By design (BUG-37, BUG-38):** a crash or timeout of the hook still blocks
  the call; the registration's onFailure is block.
- Not covered: a deleted venv or interpreter (exit 127), tracked separately.

### Offline blocklist; no downgrade when the lookup cannot complete (2026-11-25)

A contract test of the hook against the hosted MCP server found that when an
anonymous user's free lookups are used up, a burst of installs is
rate-limited at the edge, and the hook then asked about every package,
including known-malicious ones, instead of blocking them.

- **`stillrunning blocklist --refresh / --schedule / --status`**: builds an
  offline list of every malicious pip and npm package OSV.dev knows (about
  11 MB of SQLite; the build downloads ~250 MB, uses ~180 MB of memory for about
  a minute, single-threaded at the lowest priority). A package on it is
  **blocked with no network call**, whatever the state of stillrunning.io or
  the registry. Names are normalized as the hook does (PEP 503 for pip; npm
  lower case), so case and separator spellings match.
- The list's manifest carries an HMAC with a per-machine key. If it, the key
  or the database does not check out, **every install is blocked** with a
  message naming the rebuild command. Without a list the hook works as before.
- **Stricter (BREAKING):** a package with some versions reported as
  malicious, installed with no exact version, is now **blocked** when the
  version that would install cannot be worked out (it used to ask). When the
  latest version can be worked out it is checked as before, so `npm install
  axios` or `chalk` still installs a release that is not listed. That version
  is checked against the offline list too (the hosted list can lag it), and a
  pinned version inside a listed numeric range is blocked offline.
  Installed with a version range or wildcard, `--pre` or a constraints file,
  such a package is asked about, never allowed on the hosted lookup's word
  alone (the hosted list can lag the offline one).
- A list more than 3 days old (or with no build time, or a build time in the
  future) warns on every install check (it still blocks everything on it);
  `stillrunning blocklist --status` exits 3 and says STALE.
- A refresh that would drop an ecosystem, or shrink one by more than half, is
  refused and the current list stays.
- The offline list is asked first, for every package, before any network
  lookup starts, so a listed package is never left to a lookup that times out;
  and the verdict cache never answers for a package on the offline list (or for
  anything while the list fails its check).
- `stillrunning blocklist --refresh --force` accepts a refresh that was
  refused for dropping an ecosystem or shrinking by more than half (an empty
  list is still refused).
- An error while asking the offline list about one package blocks that
  package (it could make the whole decision fall back to "ask"); a verified
  list that SQLite cannot read (no `sqlite3` module, a broken file) blocks
  instead of falling back to the hosted lookup. With no list at all the hosted
  lookup runs as before.
- The Claude Code hook asks a person before an agent may run
  `stillrunning blocklist --force`, `--unschedule` or `--schedule`, spelled out
  or as any prefix argparse could accept (`--f`, `--u`, `--uns`, `--sch`, …,
  with or without `=value`). `--schedule` always asks because the line it
  writes is built from the current `HOME` and Python: `HOME=/tmp/x stillrunning
  blocklist --schedule`, or a run from a throwaway venv, would put a refresh
  line in place that never runs. Three commands now refuse (exit 2, nothing
  changed) unless a person is at a terminal: `blocklist --refresh --force`,
  `blocklist --unschedule` (removing the line leaves the offline list to age
  silently), and `blocklist --schedule` when it would replace an existing
  refresh line that differs from the one it would write. "A person at a
  terminal" means stdin is a terminal **and** a random 4-character code,
  printed on the controlling terminal (`/dev/tty`), is typed back there within
  two minutes. This stops blind input only: piped input (`echo … |`,
  `printf … |`, `yes |`), no terminal at all, a typed-ahead guess, and
  `script -qc '…' /dev/null` with stdin from `/dev/null` all refuse, because
  the code is new each time and shown only on the terminal. It cannot tell a
  person from a program that runs the command on a pseudo-terminal and reads
  what it prints: `expect`, Python's `pty` module, or plain bash (a `coproc`
  around `script -qf`, reading the code from script's output and writing it
  back) all pass. No check made on the machine itself can tell those apart. The
  real guard is the Claude Code hook, which asks a person before an agent runs
  the spellings of these commands it can read (the known limits below list the
  ones it cannot); a script file or a decoded payload that does it is
  indirect execution (below). A `--schedule` the hook does not see can put a
  refresh line built from another HOME in place when none exists yet; the
  offline list then ages, and `stillrunning blocklist --status` shows how old
  it is. Adding the first refresh line, finding
  the identical line, and `--unschedule` with nothing scheduled need no
  terminal. Which prefixes argparse passes on to the subcommand depends on the
  Python release, not only on the minor version: `blocklist --u` and `--un`
  reach `--unschedule` on 3.15.2 and 3.12.14, and are rejected as ambiguous
  (with `--uninstall-hook*`) on 3.8 and 3.12.3, so the hook asks for all of
  them; the next items say which spellings of the command are covered. Forced refreshes stay on
  record in the manifest's history; a manifest removed while the database or
  key is still there counts as tampering; `introduced: "0.0.0"` (any all-zero
  spelling) means every version.
- The hook's own-command rules find `blocklist … --force/--unschedule` and
  `whitelist … add/remove` wherever they stand among the command's words, so an
  option with a value (`--token x`, `--name x`) before, between or after them
  no longer hides them (the whitelist rule had the same gap before this
  release). A failed first build no longer leaves a database without a
  manifest (read as tampering), and any 0.0.0 pre-release (`0.0.0-0`,
  `0.0.0-alpha`, `0.0.0a0`) as an `introduced` version means every version.
- **Own commands: fail-closed with a read-only allow-list.** A simple
  command in which the word `stillrunning` stands outside quotes (in any word:
  the program, a module, a package spec, a path) and which carries a run-time
  word is asked about, unless its program is one of these read-only tools:
  `grep`, `rg` (not with `--pre`), `ls`, `cat`, `head`, `tail`, `echo`,
  `printf`, `wc`, `find` (not with `-exec`, `-execdir`, `-ok`, `-okdir`,
  `-delete`, `-fprint*`, `-fls`), and `git log` / `diff` / `show` / `status`
  (not with `git -c`, `--output`, `--ext-diff`, `--textconv`); `xargs` handing
  words to one of these is read-only too. Every other program asks: unknown
  programs, wrappers (`nohup`, `stdbuf`, `sudo -u`, `env -i`, `flock`,
  `setsid`, `chrt`, `taskset`, `ssh host`, …), interpreters (`python3.13t`, …)
  and launchers (`uvx`, `uv run -m`, `pipx run`, `parallel`, …). Matching them
  one by one always left one out (reviews 8 and 9).
  - **run-time words:** `$X`, `${…}`, `$(…)`, backticks, `"$@"` (unquoted or inside
    double quotes; a `$` inside single quotes, `awk '{print $1}'`, is not one), brace lists and
    ranges (`--unschedul{e,e}`), globs (`*`, `?`, `[…]`; `name[extras]` is a
    package name, not a glob), and input given to that command by `xargs`,
    `parallel`, a pipe, `<`, a here-string (`<<<`) or a here-document. They count in the command that holds
    the word `stillrunning` (`stillrunning scan x && echo $?` does not ask), and
    for a variable that holds it (`sr=stillrunning; $sr $X evil`) anywhere in the
    line.
  - **quotes:** text in quotes is data (`git commit -m "stillrunning: fix $X"`,
    `pytest -k "stillrunning and $X"` do not ask), except text handed to a shell
    to run as a quoted argument (`bash -c '…'`, `sh -c "…"`, `ssh host '…'`,
    `script -qc '…'`, `xargs -I{} sh -c '… {}'`) or as a here-document or
    here-string to a shell (`bash <<EOF`, `bash <<<'…'`, `sh -s <<<'…'`,
    `at now <<<'…'`), which is judged as a command of its own whatever its
    spacing (tabs, `{a,b,c}`, `a${IFS}b`, a single word) and however it is
    attached (`script -qc'…'`, `script --command='…'`, `env -S'…'`, `su -c'…'`;
    a word ending in a shell's name, `…; : /bin/sh`, is still read). Inside the
    string each command is judged on its own, so `bash -c 'stillrunning${IFS}…'`
    asks while `ssh host 'cd $HOME/app && stillrunning scan .'` and
    `bash -c 'stillrunning scan .; echo $?'` do not. Shell strings nested more
    than three deep are not followed; at that depth any string that names
    stillrunning's switches or protected files asks; so is the inside of `$(…)`, and a
    `$(…)` that prints the word counts for the command around it
    (`$(echo stillrunning) $X evil` asks). The `$(…)` and backtick spans are
    found before quotes are read, so a `$(` or backtick inside single quotes
    still counts as a run-time word in a command that names stillrunning
    (`chrt 1 stillrunning --token '$(' … ')'` asks; so does
    `awk '{print $(NF)}' ~/stillrunning/x.txt`, a false ask).
  - The literal own-switch rules are unchanged and still apply without any
    run-time word (`stillrunning allow evil`, `uvx stillrunning@latest allow
    evil`, `stillrunnin{g,g} allow evil`, `$sr blocklist --unsched*`).
  - **New false asks (the cost of the rule):** commands that name stillrunning
    and carry a run-time word but are not read-only now ask, for example
    `pip download stillrunning -d $TMP`, `docker run --name stillrunning img
    $CMD`, `python3 script.py stillrunning $X`, `uv run grep stillrunning $X`,
    `stillrunning scan $PKG`, `stillrunning scan $HOME/project`,
    `stillrunning cve --refresh --cwd "$PWD"`, `stillrunning scan-manifest
    req*.txt`, `cat pkgs.txt | xargs stillrunning check-package`, and
    `HOME=$(mktemp -d) python3 -m pytest ~/stillrunning/tests` (a path naming
    stillrunning, and an assignment from `$(…)`). Working in a `stillrunning*`
    checkout asks often: `du -sh ~/stillrunning-*`, `tar czf x.tgz
    ~/stillrunning-dist-*`, `sha256sum ~/stillrunning-dist-2.14.3/*`, `twine
    check ~/stillrunning-dist-*/*`, `cp ~/stillrunning/README.md $TMP/`, `sed -n
    1,20p ~/stillrunning/stillrunning/*.py`, `diff ~/stillrunning/*.py /tmp`,
    `for f in ~/stillrunning/tests/*.py; do …`, `export
    PYTHONPATH=~/stillrunning:$PYTHONPATH`, `journalctl -u stillrunning --since
    "$T"`, `git -C ~/stillrunning-x archive $A | tar -x -C $D`, `pipx upgrade
    stillrunning $X`, `stat ~/stillrunning/*`, `file ~/stillrunning-dist-2.14.3/*`,
    `sort ~/stillrunning/*.txt`, `docker logs stillrunning --tail $N`, `python3 -m
    pytest ~/stillrunning/tests -k $K`. `cd ~/stillrunning-x` is not
    on the list either: `cd ~/stillrunning-x $X` would ask, `cd ~/stillrunning-x
    && make $X` does not (the run-time word is in another command).
- Known limits of the own-command matching: indirect execution is not
  followed (`eval`, aliases and functions defined elsewhere, script files,
  other interpreters such as `python -c` and `node -e`, judged only by what
  their code imports or writes, and decoded payloads); a command that never
  spells the word `stillrunning` outside quotes or a shell string
  (`X=allow; $sr $X evil` with `sr` set elsewhere, `S=stillrunnin; ${S}g $X`,
  and the program word in quotes behind a wrapper the hook does not skip:
  `chrt 1 "stillrunning" $X evil`, `foo $'stillrunning' $X evil`); a variable
  set through `export`, `declare`, `typeset`, `readonly` or `local`
  (`export sr=stillrunning; $sr $X evil`; the bare `sr=stillrunning; …` asks);
  quoted text that reaches a shell other than as a quoted argument, a
  here-document or a here-string (`echo '…' | sh`, `printf '%s' '…' | xargs -0
  sh -c`, `… | xargs -0 script -qc`, `C='…'; sh -c "$C"`); the output of a
  read-only program that is then run (`X=allow; echo stillrunning $X evil |
  xargs nohup`, `… | sh`: `echo` is on the allow-list);
  words that `find -exec`/`-execdir`/`-ok` supplies (`find /x -name allow
  -exec stillrunning {} evil \;`); and top-level switches spelled as argparse prefixes or
  with `=` (`--al x`, `--allow=x`); abbreviated long options of a runner
  (`env --split-str='…'`); words that runners other than ssh join into one line
  (`autossh`, `tmux`, `su -c` with extra words: not confirmed to run them);
  positional words reached without `$0`…`$9`, `$@` or `$*` (`for w; do …`,
  `${!#}`, a top-level `set -- stillrunning blocklist; "$@" --unschedule`).
  `find -exec` and the top-level prefixes are planned for the next pull request.
  A shell command whose option words are thousands of characters long can take
  longer than the hook's 25-second limit and is then blocked (on Windows, where
  there is no such alarm, Claude Code's `onFailure` setting decides).
- A shell string that refers to `$0`…`$9`, `$@` or `$*` while words follow it
  is judged together with those words (`bash -c '$0 $1 --unschedule'
  stillrunning blocklist` and `bash -c 'HOME=/tmp/x $0 $1 --schedule'
  stillrunning blocklist` ask), and the words ssh sends after the host are
  judged as the one line the remote shell runs (`ssh host stillrunning
  'blocklist${IFS}--unschedule'` asks). A shell string with `$1` and words after
  it that name stillrunning therefore asks even when it only prints them
  (`bash -c 'echo $1' _ stillrunning`), a false ask.
- A refresh that fails or is interrupted (Ctrl-C) anywhere between creating
  the key and writing the manifest takes back what it added (its database, a
  key it created, its temporary manifest), so nothing is left that reads as
  tampering; the list in place before is never touched, and once the new
  manifest is in place the refresh counts as done.
- pip pins are compared in their standard form (PEP 440): `1.0.0-rc1`,
  `1.0.0.rc1` and `1.0c1` all match a listed `1.0.0rc1` (also post, dev,
  alpha/beta spellings), offline and on the hosted path.
- Known limits are listed in the README (Offline blocklist).
- A package the hook lets through without having been able to check that it
  exists on the registry now says so: `no known threat · existence on PyPI
  NOT verified`.

### Setup never ends silently unprotected (setup fuzz, 2026-11-24)

**BREAKING:** `stillrunning --setup` now exits **4** when it ends with
nothing checking installs, where it used to exit 0. That includes piped or
scripted setup (it never installs the Claude Code hook without a typed yes),
answering "n" to the hook question, and choosing "skip". It prints
"YOU ARE NOT PROTECTED" and the command to fix it. Scripts that ran
`stillrunning --setup` and expected 0 should run
`stillrunning --hook-claude-code` (or `shell-install`) afterwards, or accept
4. `--autonomous` still exits 0.

- A normal user running `--setup` on a package root installed no longer gets
  a PermissionError traceback: the config goes to
  `~/.stillrunning/stillrunning.yaml` (owner-only; an existing `token:` is
  kept). Root, virtualenv and `--user` installs keep the package-directory
  file. If neither can be written, setup says so and exits 1.
- An answer outside 1-4 at the first question is refused and asked again
  (it used to save nothing, end normally and be counted as "email"); after 5
  invalid answers setup stops with exit 2 and "Nothing was saved". Invalid
  email addresses get the same limit (they were asked for forever).
- Ctrl-D or Ctrl-C at the hook question counts as "no" instead of a
  traceback.
- `--setup` exit codes are listed in the README.

### The hook fails closed on its own failure (fuzz findings F3, F4, R1, R2)

Claude Code lets a tool call through when a PreToolUse hook crashes, exits
with anything but 0 or 2, or runs past its timeout, unless the hook is
registered with `"onFailure": "block"` (hooks reference). A long enough
command made the hook time out (a 40,000-character comment took 42-59 s
against the 30 s timeout), so a blocked install padded that way went through.

- The hook is registered with `"onFailure": "block"` (Claude Code 2.1.295 or
  later). Existing installs get it when `stillrunning --hook-claude-code`
  (or `--setup`) is run again; until then `stillrunning status` and the side
  panel say so and give that command.
- Any unhandled failure of the hook process exits 2 (blocks), with the reason
  on stderr; deeply nested input no longer crashes with exit 1.
- On Linux and macOS the hook stops itself after 25 s and blocks, even in the
  middle of a slow regular expression (Windows has no such timer; there the
  registration covers it).
- Commands over 128K characters are asked about without being read.
- `stillrunning hook` (the older registration) ends as soon as it has
  answered, like the registered script, instead of waiting for lookups that
  are still running.
- Faster where it was quadratic: long pipelines (2,000 pipes: 187 s → 0.6 s),
  one install naming thousands of packages (4,000: 18 s → 2.2 s), many
  separate install commands (`pip install a ; pip install b ; …`, 4,000:
  16 s → 2.6 s), and the dynamic-install pattern; resolved paths are
  remembered within one call. Not everything is linear: the
  self-protection check is still quadratic on a long chain of `cd`
  steps (`cd sub && pip install q && …`: 1,000 steps take about 10 s, and
  2,000 reach the 25 s limit). Main is just as slow there; the difference
  is that the hook now stops at the limit and blocks. Near the
  128K-character cap other commands can also take longer than the 25 s the
  hook allows itself; those are stopped (blocked), never let through, on
  Linux and macOS.
- A command over 4,096 characters is no longer shown in the decision log or
  the side panel: it appears as `[command of N characters, not shown]` (the
  record still names the package and the reason). Shortening it safely
  proved impossible — every shortened form tried could leave part of a
  password visible. Shorter commands are shown exactly as before.
- A command with invalid UTF-8 is logged with an escape instead of crashing
  the hook.
- Stricter on purpose: a crash or timeout now blocks even a harmless command.
  Every other decision, reason and message is unchanged.

### CI on real Windows and macOS runners; macOS claimed

- **CI matrix** (`.github/workflows/tests.yml`): `windows-latest` and
  `macos-latest` run the full suite on Python 3.12, alongside the Linux
  python:3.8/3.12/3.15-slim jobs. `actions/checkout` (v5.1.0) and
  `actions/setup-python` (v7.1.0) are pinned to full commit SHAs, with
  `persist-credentials: false`.
- **macOS:** the full suite passed on a real `macos-latest` runner
  (3409 passed, the 3 known failures deselected). Classifier
  "Operating System :: MacOS" added.
- **Windows: not claimed, not yet verified.** On a real `windows-latest`
  runner the package installs, imports and runs `--version`, but the suite
  failed. Most failures were the tests, not the product: 44 run the POSIX
  shell wrappers (unsupported on Windows), and the rest isolate state through
  `HOME`, which Windows ignores (it uses `USERPROFILE`), so they shared the
  runner's real profile. The tests now set `USERPROFILE` on Windows, skip the
  shell-wrapper and POSIX-permission tests there by name, and read files as
  UTF-8. Whatever still fails after that is triaged before any Windows claim.
- **Windows product fixes** found by that runner (the simulated tests missed
  all of them). Each has a regression test in `tests/test_windows_real.py` that
  runs on every OS; Linux behaviour and the hook's answers are unchanged.
  - **Fail-open, security:** a blocklisted install inside a script that the same
    command writes and then runs (`cat > x.sh <<EOF … EOF; ./x.sh`) was
    ALLOWED on Windows. The hook tested shell words for `os.sep` (`\` on
    Windows), so `./x.sh`, written with `/` as bash writes it, was never read.
    Shell words now count `/` everywhere and also `\` on Windows. The same
    check also had `"$VIRTUAL_ENV/bin/pip"` asking on Windows instead of
    denying.
  - **Crash:** the hook and the status line, run as bare scripts
    (`python -I -S …`) the way Claude Code runs them, never applied the
    encoding fix, so on a Windows code page `→` or `—` raised
    UnicodeEncodeError (the status line exited 1). A stream that is not UTF-8
    is now switched to UTF-8, which is what Claude Code reads (the status line's
    🛡 arrives intact). This runs on Windows only; Linux and macOS output is
    unchanged in every locale.
  - **CVE monitoring was always UNKNOWN on Windows:** the safe-folder pattern
    accepted only `/…`, so every Windows folder read "checked for another
    folder". Windows drive-letter folders are now accepted (UNC paths still
    are not); the POSIX pattern is unchanged. The status line also ignored a
    Windows folder from Claude Code.
  - `cve --schedule` on Windows now says plainly that there is no crontab.
  - **Self-protection, security:** the hook did not recognise its own files,
    its state folder or Claude Code's settings when a command named them in
    Git Bash's own spelling (`rm /d/…/claude_hook.py`), so `rm`, `sed -i`,
    `echo >>` and the like changed them without asking. A simulation of the
    old matcher missed 8,053 of 12,647 spelling × operation cases. Now
    recognised on Windows: `/d/…`, `/cygdrive/d/…`, any letter case (NTFS
    ignores it), `\\?\D:\…` and `//./D:/…`, this computer's admin shares
    (`//localhost/d$/…`), 8.3 short names, and trailing dots, spaces or
    `::$DATA`. Also covered: `cd` into one of those, `$USERPROFILE` and the
    other inherited variables, Write/Edit of those paths, Git Bash's own
    start-up files, and Windows' own tools (`cmd //c del`, PowerShell
    `Remove-Item` / `Set-Content`, encoded PowerShell, `icacls`, `attrib`,
    `robocopy`…). cmd and PowerShell commands that name a protected file ask
    even when they only read it.
  - **Fail-open, more spellings:** a written script run as `/c/…/x.sh`,
    `C:/…`, a different letter case (`X.sh` then `./x.sh`), `cmd //c x.bat`,
    or PowerShell `-File x.ps1` was allowed on Windows; it is now read.
    Still open on every OS (own fix, tests mark them): a written script run
    through `sh -c ./x.sh` or `$PWD/x.sh`.

### Python 3.15, CI, and a Python 3.8 fix

- **Python 3.15:** tested on python:3.15-slim (3.15.2). The full test suite
  fails nothing that 3.12 does not, under identical conditions. All 24 modules
  import, and `--version` works. With DeprecationWarnings from this package
  turned into errors, 3.15 raises none. The only deprecated use was two
  `re.split(..., 1)` calls in `claude_hook.py` passing `maxsplit` positionally
  (deprecated since 3.13); they now pass `maxsplit=1`, which means the same on
  every version. The "Programming Language :: Python :: 3.15" classifier is
  added. 3.13 and 3.14 have not been tested and are not claimed.
- **Python 3.8: `stillrunning cve` crashed.** `ThreadPoolExecutor.shutdown`
  has `cancel_futures` only from 3.9, so the call raised TypeError. On 3.8 the
  pending futures are now cancelled and the pool shut down; 3.9+ is unchanged.
  Found by running the test suite on 3.8 for the first time.
- **CI** (`.github/workflows/tests.yml`): the full suite on every push to main
  and on pull requests, in the official python:3.8-slim, 3.12-slim and
  3.15-slim images. The three tests that already fail on main are
  deselected, so a red run means something new broke. Two test files
  (`test_v230_fixes.py`, `test_v240_fixes.py`) opened the package at this
  server's absolute path; they now find it next to the tests.

### Windows and Python 3.8/3.9 fixes

- **Python 3.8 and 3.9:** the CLI failed to import (`TypeError: unsupported
  operand type(s) for |`) because annotations written as `X | None` and
  `list[...]` were evaluated at import. Eight modules now use
  `from __future__ import annotations`. Tested on python:3.8-slim and
  python:3.9-slim: all 24 modules import, and `--version` and `--help` work.
- **Windows console output:** when output is piped or redirected (CI,
  PowerShell capture, `> file`), Windows encodes it with the ANSI code page,
  which has no ✓ ✗ ⚠ 🚨 ✅. A BLOCKED result crashed with UnicodeEncodeError
  (exit 1 instead of 10), and the install interceptor failed for every package.
  Each entry point now writes those symbols as ASCII words (`OK`, `X`, `!`,
  `!!`) on a stream that is not UTF-8. Any other character it cannot encode is
  written as a code-point tag such as `<U+0435>`. Nothing is transliterated, so
  a look-alike package name like Cyrillic "rеquests" stays visibly different
  from "requests". An undecodable filename byte is written as `<0xFF>`. UTF-8
  streams are untouched, and nothing changes at import.
- **Windows verdict cache:** Windows reports writable files as 0o666 (read-only
  ones as 0o444) and every folder as 0o777, so the cache judged its own database "writable by another
  account", moved it aside and warned on every lookup; nothing was ever
  cached. The permission-bit checks are now POSIX-only. On Windows, access is
  by ACL, and the user profile that holds `~/.stillrunning` is private by
  default. Trade-off: on Windows the cache file has no owner or permission
  check (only the regular-file and hard-link checks), so another account able
  to write into the profile could plant a verdict. That gains at most this: a
  hash-pinned release whose live check could not complete turns from "ask"
  into "allow". A live "blocked", the local blocklist and a held CVE still
  win, and an account that can write the profile can already edit
  `~/.claude/settings.json`.
- **Windows Claude Code hook:** stopped warning "readable by other accounts …
  now owner-only" on every tool call. chmod cannot change those bits on
  Windows, so the warning repeated forever.
- **Import-time checks on Python 3.8/3.9:** they used
  `importlib.metadata.packages_distributions`, added in Python 3.10, so on
  3.8/3.9 they reported "import checks skipped" and checked nothing. When that
  function is missing, they now use the standard library's own algorithm
  (Python 3.11's; 3.10 read only `top_level.txt`) on top of `distributions()`
  (`top_level.txt`, otherwise the installed `.py` files), built once per
  process (a package installed later in the same process is seen after a
  restart). Verified on python:3.8-slim and 3.9-slim: `pip` and `setuptools`
  map to their distributions and stdlib modules map to none. Python 3.10+
  still calls the native function.
- The "cannot map imports to distributions" warning now names the exception
  type (all Python versions).
- Still not tested on a real Windows machine; Windows behaviour is simulated in
  `tests/test_windows_py38_compat.py`.

## 2.14.3 — November 19, 2026

New: the side panel; no change to what is checked or blocked.

- **Side panel for Claude Code.** The stillrunning shield panel (what the hook
  checked, blocked and held, with plain-English reasons; hook state; CVEs in
  installed packages) now ships inside the pip package.
  `stillrunning --hook-claude-code`, and the hook offer in `--setup`, register
  it in `~/.claude/settings.json` (`extraKnownMarketplaces` +
  `enabledPlugins`, pointing at the installed package folder). Restart Claude
  Code and type `/shield`. `--no-panel` skips it. A panel you switched off
  stays off, and a marketplace of the same name that stillrunning did not add
  is left alone. `--uninstall-hook-claude-code` removes it again.

## 2.14.2 — November 19, 2026

Privacy fix; no change to what is checked or blocked.

- The usage ping sent with each CLI command carried its first two words, so
  a package name (`scan requests`) or a file path (`scan-manifest
  /path/to/requirements.txt`) reached stillrunning.io. It now carries only
  the command or flag name (`scan`, `scan-manifest`, `--setup`); any other
  word is sent as `other`. Option values, package names and paths are never
  sent. This is what the Privacy section already promised.
- Fast commands (`--help`) give the ping up to 2 seconds to go out at exit
  instead of dropping it mid-request.
- Removed unused code that would have sent package names if it had ever
  been called.

## 2.14.1 — November 19, 2026

Telemetry fixes only; no change to what is checked or blocked.

- Setup-wizard step pings now use the same anonymous id as heartbeats. Before,
  the id included the process id, so it changed on every run.
- Pings report the real client version (they said 2.2.2).
- Pings that were still sending when the command finished are given up to 3
  seconds to go out instead of being dropped.
- New: once per machine, the first `stillrunning scan` / `scan-manifest`
  sends whether it ran or could not check (its exit code), never the package
  name. A marker at `~/.stillrunning/first_scan_sent` stops it repeating.
- `STILLRUNNING_NO_TELEMETRY=1` now also turns off the setup and first-scan
  pings (as does `STILLRUNNING_NO_FUNNEL=1`).
- Fix: `stillrunning --setup` (or a first run with no config) with no input
  — CI, a pipe, a sandbox — crashed with a Python traceback. It now says
  setup needs a terminal, points to `--autonomous`, and exits with code 2
  (Ctrl-C exits 130).

## 2.14.0 — November 18, 2026

Fixes the 2.13.7 Claude Code hook, which did not stop blocklisted packages (it
acted only on a DANGEROUS answer; the server answers BLOCKED). Upgrade with
`pip install -U stillrunning`.

Contains everything below down to and including "security audit release":
the local verdict cache, CVE monitoring, and the Claude Code hook.

### Docs (2026-11-17)
- README reorganised for a first-time user: what it does, a 2-minute start
  with example output, what you'll see, when it asks you, CVEs, turning
  things off, privacy, troubleshooting; reference material below. Privacy now
  also lists the setup wizard's step pings (`STILLRUNNING_NO_FUNNEL=1`); the
  `--no-telemetry` flag it used to mention does not exist.

### Local verdict cache (Claude Code hook)

- New `stillrunning/verdict_cache.py`: `~/.stillrunning/verdicts.db` (SQLite,
  0600 in a 0700 folder). An exact release that passed both checks (blocklist
  lookup completed with no match, vulnerability check completed with nothing
  held) is stored by ecosystem + name + exact version + artifact hash.
- When the same release + hash comes up and the live check cannot complete
  (offline, quota, timeout, server error, OSV.dev unreachable), the hook answers
  "✓ … — no known threat (verified on this machine 3h ago; not re-checked now)"
  instead of asking. Counted as no known threat; the evidence says it came from
  the cache.
- The hash comes only from `--hash=` pins on exact requirements-file lines, and
  only for `pip install` (`python -m pip install`). uv installs never carry a
  cache hash: uv can switch hash checking off from a config file the hook does
  not read (an earlier draft allowed `uv pip install` / `uv pip sync`).
  No hash → the cache does not apply. Comments are cut at `#` after any
  whitespace, like pip.
- A `verdicts.db` or folder another account could write, or an unreadable
  `known_bad_packages.json`, means no cached answer. Nothing is stored from a
  command that ends in deny.
- Fix (pre-existing): a package whose blocklist lookup and vulnerability check
  both failed counted twice in "couldn't check"; it now counts once.
- Never covers: a blocklist hit (local list or live; a live hit deletes the
  record), a critical / unknown-severity vulnerability (live or `cve_state.json`),
  a registry "no such package", an unrecognised server answer (new `answered`
  marker on the lookup outcome), ranges / tags / `--pre` / constraints, another
  version or hash, or any command with another hold.
- 24 h expiry (`STILLRUNNING_CACHE_TTL_HOURS`, capped at 7 days);
  `STILLRUNNING_CACHE=0` turns it off; a corrupt database reads as empty.
  No network calls. `stillrunning shield` shows the number of unexpired verdicts
  (text only; the `--json` keys are unchanged).

### Known vulnerabilities (CVE monitoring)

Shortens the time to patch known bugs in packages already in use. Not a malware
check, not attack prevention.
- `stillrunning cve` (`--json`, `--refresh [--cwd]`, `--schedule`, `--unschedule`):
  inventory of this interpreter, the project's virtualenvs and its manifests and
  lockfiles; OSV.dev `querybatch` + `vulns/{id}` (GHSA severity, else CVSS v3
  computed from the vector); CLEAR / AFFECTED / UNKNOWN with green only on proof;
  state in `~/.stillrunning/cve_state.json`, details cached by id+modified.
- Claude Code hook: an install whose resolved version has a known CRITICAL
  vulnerability is held for approval with the id, severity and fixed version;
  a vulnerability check that cannot finish holds too. Runs alongside the
  blocklist lookup within the same deadline. `STILLRUNNING_CVE_CHECK=0` turns it off.
- Status line: one CVE segment (after the first refresh); counts drop before
  either freshness. `stillrunning shield`: one CVE line.
- `panel.installed_packages` reports places it could not list; manifest rows
  count local / URL / git entries; `find_manifests(root, report)` says when its
  limits left a dependency file unread.
- Review round 1 (no false green): the state is kept per project folder and
  every reader answers for its own folder; future-dated feed times, an empty
  inventory, a cut-short search, packages OSV cannot be asked about and a
  summary that disagrees with the details all read UNKNOWN; OSV `MAL-` records
  show as AFFECTED ("malicious"); unknown-severity vulnerabilities and
  critical-in-range installs hold and cannot be waved through.

### Security audit release

Everything below under "unreleased" shipped together in 2.14.0. Six rounds of independent
adversarial review; the sixth approved with conditions, recorded under
"Known limitations" in README.md.

### Fourth to sixth review fixes
- A misread flag fails toward blocking: words the parser did not read as a
  package (an option's value, a word after an unknown subcommand, the word after
  an unknown option of a runner) are looked up on the blocklist; a hit blocks.
- Per-tool flag tables (pnpm `-w` is a switch, npm `-w` takes a value; uv's own
  options for `uv pip`, `uv add`, `uvx`, `uv tool run`, pipx); clustered pip
  flags (`-Ur file`); notebook `!pip` / `%pip`; shells with options reading
  stdin (`bash -euo pipefail <<EOF`); plugin and tool installs.
- Self-protection: shell startup files that set `STILLRUNNING_*`, reinstalling,
  downgrading or uninstalling stillrunning, Claude Code managed settings.
- Redaction: tokens fed on stdin (`--with-token <<< X`, `| … --password-stdin`)
  and several CLI secret flags.
- README: "What it catches", "The principle: fail closed", "Known limitations",
  "Run, restart, remove"; header and privacy text describe what it does.

### Third review fixes (unreleased)
- "Don't ask again for this exact command" is switched off (`REMEMBER_ENABLED = False`);
  `stillrunning remember` refuses. The code and its tests stay for a redesign.
- Hook: a wrapper flag takes a value only for its own wrapper (`sudo -n pip …` is read);
  requirements files resolve against the folder the install runs in (`cd app && …`), and
  a folder decided at run time asks; shells fed by stdin, process substitution, variables
  holding a command, `trap`, `env -S`, scripts written and run in one command, ANSI-C
  strings and decode-then-run pipes are read or put to the user.
- Self-protection: every spelling of stillrunning's own CLI and modules, program text that
  writes to the protected places, links into them, `find … -delete` and `git clean` above
  them. `git add/diff/log` on a settings file and `cd $VAR && …` no longer ask.
- Stored command text: credentials in `-u`, headers, quoted values and known token shapes
  are masked; the state folder is owner-only.

### Session 135 security audit fixes (in 2.14.0)

### Fixed
- **Claude Code hook never ran, and would not have blocked if it had.** It was
  written to `~/.claude/hooks.json`, a file Claude Code does not read, and it
  only acted on the verdict `DANGEROUS`, which the API does not send (it sends
  `BLOCKED`). It is now a `PreToolUse` hook in `~/.claude/settings.json`; every
  verdict maps explicitly (BLOCKED / DANGEROUS / SUSPICIOUS deny, a completed
  lookup with no match shows "no known threat", anything else asks).
- **Hook parser.** Finds every install in a compound command, flags anywhere,
  `python -m pip`, uv, pipx, poetry, pdm, yarn, pnpm, bun, npx / dlx, `-r`
  files, scoped npm names. URL / VCS installs, custom indexes and anything it
  cannot parse are put to the user.
- **Wrappers** no longer `exec /usr/bin/pip`: the real tool is resolved at run
  time (active venv first, then PATH, then `python -m pip`), never the wrapper
  itself. `install` is detected after global flags. The `python` shell
  function no longer forces `/usr/bin/python3` inside a venv.
- **Unverified needs approval by default** (hook: ask; wrappers: prompt, or
  stop when nobody is at the keyboard), including "not on the registry".
  Opt out with `STILLRUNNING_ALLOW_UNVERIFIED=1`.
- **Honest status.** `status`, `--doctor` and the end of `--setup` report each
  layer as ON / OFF / NOT VERIFIED with the reason and next step; `--doctor`
  exits 1 when nothing checks installs. One token precedence for every
  command. The per-command "Import hook installed" line is gone. `status`
  looked for `stillrunning.pth`; the file is `stillrunning-hook.pth`.

- **End-to-end pass (new-user walkthrough).**
  - `npm install axios` / `pip install litellm` were blocked outright: the
    blocklist entry names a few hijacked releases and the command named no
    version. The hook, `scan` and the wrappers now look up the version the
    install would fetch and check exactly that; if it cannot be worked out,
    the user is asked.
  - `scan`, `scan-manifest` and the wrappers run on the same engine as the
    Claude Code hook: when the free allowance is used up they fall back to
    the unmetered blocklist route instead of stopping every install, and
    `scan name==version` / `name@version` checks that version.
  - `scan-manifest` read only files literally named `requirements.txt`, so
    `pip install -r anything-else.txt` passed with "No packages found". Any
    `.txt` / `.in` file is read as a requirements file; `poetry.lock`,
    `uv.lock` and `npm-shrinkwrap.json` are read; lockfile pins are checked
    as pinned; an unreadable kind of file is an error (exit 2), not a pass.
    It no longer prints "CLEAN". The `pyproject.toml` crash with `tomli`
    installed is fixed.
  - Terminal wrappers: activating a virtual environment after the shell
    started put the venv's `pip` first and skipped the check. `pip`, `pip3`
    and `npm` are now shell functions as well. The rc-file line is plain
    POSIX and does nothing in `sh`/`dash` or when `~/.stillrunning` is gone.
  - Uninstall: `--uninstall-hook-claude-code` puts `settings.json` back byte
    for byte when nothing else changed it; `shell-uninstall` does the same
    for rc files and removes every file `shell-install` wrote. The
    `--install-hook` `.pth` line no longer breaks Python start-up after
    `pip uninstall stillrunning`.
  - `STILLRUNNING_API_BASE` points the client at another server.
  - Windows / macOS: `shell-install` (Windows) and the process monitor
    (anything but Linux) say "not supported yet" and exit.
  - README: the MCP config snippet used a file and a `type` Claude Code does
    not read.

- **Independent review fixes.**
  - Version-specific blocklist entries: only an exact pin (`==X`, `===X`,
    `@X`, `@vX`) is looked up as that version. A range, wildcard, dist-tag,
    `--pre` or a constraints file used to be answered for "the latest
    version" and could pass while the listed version installed; these now ask
    and name the listed versions. Another spelling of a listed version
    (`==1.14.1.0`) is blocked. The same package at two versions in one
    command is two lookups.
  - Hook parser: backslash-newline, quoted or escaped program names
    (`p\ip`, `p""ip`), `python -W x -m pip`, `npm update|up|link|install-test`,
    `yarn up|upgrade`, `pnpm up|update`, `corepack <pm>`, `pipenv install`,
    `easy_install`, `eval`, and `yarn workspace <name> add` are parsed. A
    program only known at run time (`$PIP install x`, `$(…) install x`) and
    an install from a local file that is not there are put to the user.
    Redirections (`2>&1`, `>file`) are no longer read as package names.
  - Self-protection: any command naming `~/.stillrunning`, a Claude Code
    settings file, the hook script or a `STILLRUNNING_*` variable asks, and
    the hook now also covers Write / Edit / MultiEdit / NotebookEdit aimed at
    those files (re-run `stillrunning --hook-claude-code`). A local override
    no longer silently allows a package that is on the blocklist.
  - `STILLRUNNING_API_BASE` is accepted for this machine only, and the
    account token is not sent to it.
  - Wrappers: `-rfile`, `-r=file`, `-ihttps://…`, `-f…`, `--index=` are read;
    `npm update|up|link` are checked; `python -W x -m pip` reaches the
    wrapper; `STILLRUNNING_ALLOW_UNVERIFIED=1` never applies to a listed
    package (new exit code 14: "needs a person").

### Added
- Plain-language explanations and per-check evidence on every hook decision,
  a local decisions log, `stillrunning shield` (`--json`), an optional status
  line, `--version`, `--diagnose`, `--reconfigure`.

## 2.13.7 — October 21, 2026 (Session 129)

**Import-time protection works again; `scan`, the import hook and the wrappers no longer report CLEAN on a failure**

### Fixed
- **Import hook never scanned.** It POSTed to `/api/check-package` (GET-only →
  HTTP 405 on every call). It now sends a GET and acts on **BLOCKED**, the
  verdict the API returns (it previously only acted on DANGEROUS). A missing
  verdict is UNKNOWN, never CLEAN.
- **Import hook no longer spends the free tier.** Remote import-time checks run
  only with an API token (`STILLRUNNING_TOKEN` or `token:` in
  `~/.stillrunning/stillrunning.yaml`); without one it warns once. It looks up
  the installed *distribution* (not every module name) and remembers each
  answered result for 24 h per machine (a 429/503 is retried next time).
  Mapping imports to distributions needs Python 3.10+; on 3.8/3.9 import-time
  checks are skipped with a one-time warning (install-time checks still run).
- **`stillrunning scan` exit codes are honest.** The threat API is consulted
  before the registry (a delisted malicious package is BLOCKED, not "not
  found"). API errors are no longer reported as CLEAN:
  `0` not on the blocklist (not a clean bill of health) · `10` BLOCKED ·
  `11` SUSPICIOUS · `12` daily quota exhausted · `1` could not check
  (offline / server error / stale data) · `3` not on the registry · `2` timeout.
- **pip / npm / conda wrappers** block only on a real verdict (10, 11). If the
  check could not run they print a loud *"NOT checked — installing anyway"*;
  set `STILLRUNNING_FAIL_CLOSED=1` to stop the install instead.
- `intercept.py`: a missing verdict is UNKNOWN, never CLEAN.

### Known issue
- `scan-manifest` (AI scan via `/api/scan`) can still print CLEAN when the AI
  scan returns nothing (no token / quota / tier). Fix planned for 2.13.8.

### Upgrade note
Shell wrappers are installed files: after `pip install -U stillrunning`, run
`stillrunning shell-install` once to update them.

## Unreleased — August 18, 2026 (Session 122)

**GitHub Action + CI hardening**

### Added
- **GitHub Action** (`johhnyg/stillrunning@v1`) — CI/CD supply chain scanning via
  `action.yml` + `scan.py`. Scans `requirements.txt` (default) and/or
  `package.json`/`package-lock.json`, fails the build on DANGEROUS packages
  (optionally SUSPICIOUS with `fail-on-suspicious: true`). Outputs: `status`,
  `dangerous-count`, `suspicious-count`, `report`. Optional `token` input enables
  AI scanning of unknown packages.

  ```yaml
  - uses: johhnyg/stillrunning@v1
    with:
      requirements: requirements.txt
  ```

- **ASCII security block banner** — `scan.py` renders a bold red shield banner
  ("SUPPLY-CHAIN SECURITY BLOCK") when malicious packages are detected, so blocks
  are unmissable in CI logs.

### Fixed
- **pip/npm shim subcommand handling** — the wrappers hardcoded `install`
  regardless of the command actually run, breaking `pip download` entirely and
  rewriting `npm i` / `npm add` semantics. Both shims now capture the original
  subcommand and pass it through.

## v2.13.3 — June 12, 2026

**Telemetry heartbeats actually reach the server**

### Fixed
- **Anonymous heartbeats were silently 403'd.** stillrunning.io sits behind
  Cloudflare, which blocks the default `Python-urllib/x.y` User-Agent. The
  heartbeat client sent no User-Agent, so every `install`/`active`/`intercept`/`cli`
  heartbeat was rejected and the exception swallowed — no agent telemetry had ever
  landed. All three request sites (`_send_heartbeat`, `send_intercept_event`,
  `send_cli_ping`) now send `User-Agent: stillrunning/{version}`. Verified: a clean
  container install now lands a heartbeat (HTTP 200).

## v2.13.2 — June 11, 2026

**npm scanning actually works**

### Fixed
- **`stillrunning scan --npm`** — the npm wrapper called `scan <pkg> --npm`, but the
  flag never existed; combined with `set -e` the wrapper failed closed and blocked
  EVERY npm install. scan now checks the npm registry (scoped `@org/pkg` names
  supported), the npm section of the threat feed, and passes `ecosystem=npm` to the
  check-package API.
- **Hardcoded blocklist normalization** — dash-named entries (`pino-debugger`,
  `dev-log-core`, ...) could never match because only the input was normalized to
  underscores. Both sides normalize now.
- **`axios` delegated to the threat feed** — covered by MAL-2026-2307 (malicious
  0.30.4/1.14.1) with proper withdrawal lifecycle instead of a permanent hardcode.

### Added
- **`@anthropic-ai/*` trusted-scope skip** in the npm wrapper template.

---


## v2.11.0 — May 2, 2026

**Single source of truth + bypass route coverage**

### Added
- **features.json** — version, tiers, verify_checks, last_session in one file
- **`/api/version`** — serves features.json with 5-minute cache
- **scripts/sync-version.py** — syncs version to pyproject.toml and cli.py
- **scripts/regen-readme.py** — regenerates tier table from features.json
- **Venv auto-enable** — shell-install now installs sitecustomize.py automatically
- **Conda hook** — conda_hook.sh wraps `conda install/create`

### Security
- **Closes CVE-2026-31431 gaps #1 (venv) and #5 (conda)**

---

## v2.10.0 — May 2, 2026

**CVE-2026-31431 gap fixes — shell auto-activation**

### Added
- **`stillrunning shell-install`** — auto-activate hooks on shell init (bash/zsh/profile)
- **`stillrunning shell-uninstall`** — remove shell hooks
- **`stillrunning status`** — show status of all protection layers
- **Wrapper scripts** — `~/.stillrunning/bin/pip`, `pip3`, `npm` intercept installs
- **Idempotent rc updates** — reinstall won't duplicate lines in shell config

### Security
- **Closes CVE-2026-31431 audit gap #4** — hooks now activate without manual `source activate.sh`

---

## v2.9.0 — April 25, 2026

**Customer experience polish + CLI standardization**

### Added
- **pricing.py** — single source of truth for all tier pricing
- **Welcome email idempotency** — Stripe webhook retries no longer send duplicate emails
- **Telegram wizard** — `/dash/{subdomain}/telegram` for in-dashboard bot setup
- **Resend-welcome endpoint** — admin can resend welcome emails via API

### Changed
- All pricing references now use `pricing.py` (landing, /pricing, emails)
- Welcome emails now use `alerts@stillrunning.io` From header

### Breaking
- **Exit codes standardized** across all CLI tools:
  - 0 = CLEAN, 1 = ERROR, 2 = USAGE
  - 10 = BLOCKED, 11 = SUSPICIOUS, 12 = RATE_LIMITED, 13 = WITHDRAWN

---

## v2.8.0 — April 25, 2026

**Async scan endpoint + version-aware AI cache**

### Added
- **Async scan endpoint** — `POST /api/scan/async` returns immediately with job_id, poll `/api/scan/status/{job_id}` for results
- **Version-aware AI cache** — cache key is now `(package_name, version)` instead of just `package_name`
- **cache_clear_older_than(days)** — maintenance function to purge old cache entries
- **resolve_latest_version()** — resolves "latest" to actual version from PyPI/npm

### Changed
- Async jobs auto-expire after 1 hour (TTL)
- Legacy cache entries marked `version="unknown"` for re-review on next check

### Breaking
- **Exit codes standardized** across the stillrunning family:
  - 0 = CLEAN (operation succeeded, no threats)
  - 1 = Generic error (network failure, internal bug)
  - 2 = Usage error (bad arguments, missing file)
  - 10 = BLOCKED (confirmed malicious package)
  - 11 = SUSPICIOUS (AI flagged, not confirmed)
  - 12 = RATE_LIMITED (free tier exhausted)
- CI pipelines that assumed exit 1 = block must update to check for exit 10

---

## v2.7.0 — April 25, 2026

**Source tracking + curated blocklist**

### Added
- **Source tracking** — each blocked package shows advisory source (OSV, GitHub, NVD, etc.)
- **Advisory ID linking** — direct links to original security advisories
- **Curated blocklist** — 200,000+ packages from 8 threat intelligence sources

### Changed
- `/security-advisories` page shows source metadata badges
- Blocklist entries include `source` and `advisory_id` fields

---

## v2.6.0 — April 24, 2026

**Fix OSV.dev integration — now ingests ~220,000 malicious packages**

### Fixed
- **OSV.dev API query was broken** — malformed `/v1/query` call returned 0 results
- Now uses bulk GCS download (`osv-vulnerabilities.storage.googleapis.com`) instead

### Added
- **osv_bulk.py** — server-side bulk ingestion of MAL-* advisories
- **222,873 malicious packages** now blocked (10,962 PyPI + 211,911 npm)
- Nightly cron refresh at 03:00 UTC

### Changed
- Blocklist lookup remains O(1) (dict-based, not list)
- Blocklist served from `/api/blocklist` — package size unchanged (76KB wheel)

### Followups (v2.7.0)
- Version-range blocking (currently blocks all versions via `["any"]`)

---

## v2.5.0 — April 24, 2026

**Completeness release — all deferred items from v2.4.0 shipped**

### Added
- **Virtual environment interception** via sitecustomize.py (survives `source .venv/bin/activate`)
- **`stillrunning venv-install`** command to enable venv persistence
- **`stillrunning venv-uninstall`** command to cleanly remove venv integration
- **Debug logging infrastructure** — set STILLRUNNING_DEBUG=1 for verbose output

### Changed
- **Exception handlers audited** — critical handlers now log to debug instead of silent pass
- **VERSION constant** bumped to 2.5.0 in cli.py

### Internal
- **stillrunning/venv_hook.py** — lightweight hook for sitecustomize.py integration
- **12 new tests** for venv persistence and logging infrastructure
- **40 total tests** passing

### Deferred
- A2 (cache version-aware): Requires dashboard.py changes — documented in v2.6.0-followups.md
- A5 (async scan endpoint): Requires dashboard.py changes — documented in v2.6.0-followups.md
- F (GitHub Action): Separate repo — documented in v2.6.0-followups.md
- A4 (exception audit): ~20 handlers updated, remaining documented for future work

---

## v2.4.0 — April 24, 2026

**Refinement release — closes HIGH-severity gaps from product audit**

### Added
- **Manifest parsing** for requirements.txt, pyproject.toml, Pipfile, package.json, environment.yml, pixi.toml
- **Interception for poetry, pdm, pipenv, conda, pixi, bun, pnpm** — all major package managers now covered
- **`stillrunning scan-manifest`** CLI command — check all packages in a manifest file before install
- **`pip install -r requirements.txt`** now scans each package (previously bypassed entirely)

### Fixed
- **Hardcoded /root/my-app/.env path** in hook.py — now uses XDG-compliant ~/.stillrunning directory
- **Editable installs** (`pip install -e .`) no longer erroneously blocked or flagged
- **Git/URL dependencies** correctly skipped (can't be checked, shouldn't block)

### Internal
- **stillrunning/manifest.py** — shared manifest parser for all package managers
- **28 new tests** covering manifest parsing, package manager support, and intercept behavior
- **MANAGER_ECOSYSTEM mapping** — proper ecosystem detection for all package managers

---

## v2.3.0 — April 24, 2026

**Critical correctness fixes**

- **Fix:** `/api/check-package` now checks blocklist (was returning UNKNOWN for blocked packages)
- **Fix:** `stillrunning scan <package>` command now works (was documented but not implemented)
- **Fix:** `uv pip install` and `uv add` are now intercepted (previously silent bypass)
- **Fix:** Namespace packages (`azure.storage.blob`) now checked against blocklist
- **Security:** All four fixes address cases where the tool appeared to work but didn't protect users

---

## v2.1.0 — April 19, 2026

**Anonymous telemetry (opt-in)**

- **Heartbeat** — sends anonymous ping to stillrunning.io every 6 hours
- **Setup prompt** — Y/n question after Telegram config
- **Privacy-first** — no email, IP, or log content; just random UUID
- **Disable anytime** — set `telemetry: false` in stillrunning.yaml

**Payload:** machine_id, agent_version, os_type, uptime_hours, process_count

This helps us understand how many agents are actually running. Previously we had 1,500 PyPI downloads but zero visibility into active usage.

---

## v2.0.0 — April 15, 2026

**Import hook + MCP integration**

- **Python import hook** — blocks malicious imports before execution
  - `import stillrunning.hook` to activate
  - `stillrunning --install-hook` for always-on protection
  - Async design: cache check is instant, background scanning for unknown packages
  - Flag on next import if background scan finds issues
- **MCP server** — Claude Code integration
  - `check_package` tool for pre-install verification
  - Add to Claude Code config for automatic package checking
  - Rate limited by tier (100/day AI, unlimited Enterprise)
- **Interactive approvals** — Telegram allow/deny with one tap (not available today)
  - UNKNOWN packages: blocked pending 60s approval
  - SUSPICIOUS packages: blocked with research link
  - DANGEROUS packages: hard block, no override
  - `/allow_{token}` and `/deny_{token}` commands
- **Coverage page** — honest documentation of what is/isn't blocked
- **Developer docs** — terminal-style integration guide at /developers
- **GitHub Action v2** — import scanning + hash verification

**Breaking changes:**
- Version bump to 2.0.0 — new major version for import hook feature

## v1.9.0 — April 14, 2026

**Tiered feature gating**

- **Tier system**: Personal ($9), Basic ($29), AI ($49), Enterprise ($499)
- Token validation on startup — validates against stillrunning.io API
- Server-side AI package review — Claude Haiku analysis (AI tier+)
- 1-hour token cache with 24-hour offline grace period
- Rate limits: 100 scans/day (AI), 500 (Team), unlimited (Enterprise)
- Feature gates: tripwire, file_integrity, honeypot require Basic+
- New `features.py` module — tier validation and feature checking
- `stillrunning.yaml` now requires `token` field for premium features

**Pricing tiers:**
- Personal: process monitor, restart, Telegram alerts
- Basic: + file integrity, tripwire, honeypot
- AI: + AI package review (server-side)
- Enterprise: + unlimited scans, SIEM, SSO, compliance (tier flags only; never built)

## v1.5.0 — April 2026

**Security layer — supply chain protection**

- `stillrunning guard` — always-on security daemon with auto-learning whitelist (214 processes)
- `stillrunning scan` — static analysis: AST parser, entropy detection, pkl inspector
- npm/pip intercept — blocks poisoned packages before install (hash check + static scan)
- Advisor upgrade — Sonnet executor + Opus advisor pattern for AI operations
- Chrome extension scaffold — green/red status dot in browser
- `/scan` route — customer file upload threat scanner (free tier 10/day)
- North Korea supply chain attack response (the "1,700+ blocked" figure is withdrawn: it is not backed by the blocklist data)

## v1.4.0 — April 2026

- Email alerts — no Telegram required (not available today: mail is off on the server)
- Two-way email — reply to alerts, AI answers from live data (not available today)
- Monday weekly report — automatic every week (not available today)
- Uptime milestone alerts — 7, 30, 60, 90, 365 days
- Threat feed — new CVEs auto-pushed to every agent
- Crash pattern AI — detects root cause after 5 events
- `--diagnose` — instant health check on demand
- `--reconfigure` — change alert settings anytime
- Docker support
- Raspberry Pi confirmed support
- Windows PowerShell installer

## v1.3.0 — March 2026

- Shield security system
- Multi-server support
- Telegram two-way control (not available today)
- AI crash diagnosis (AI tier)
- Daily health audit (AI tier)

## v1.2.0 — February 2026

- Live dashboard at yourname.stillrunning.io
- Process auto-detection (screen, systemd, PM2)
- Resource monitoring (CPU, memory, disk)
- Log rotation

## v1.1.0 — January 2026

- Initial release
- Process watchdog
- Telegram alerts
- Auto-restart
