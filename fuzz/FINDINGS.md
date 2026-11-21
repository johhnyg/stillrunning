# Fuzz findings — stillrunning client at main f1f2391 (2026-11-21)

Found by the harness in this folder (README.md). **Nothing here is fixed**:
each finding is to be triaged and fixed deliberately, one at a time, on its
own branch. All runs were offline (`unshare -n`) with a temporary HOME, the
stub blocklist from `grammar.py`, Linux, Python 3.12.

Labels: **SECURITY-BREAKING** (fail-open or self-protection bypass),
**ROBUSTNESS** (crash or hang), **COSMETIC** (wrong or weaker message, no
silent pass). Every reproducer is a string handed to the hook's real entry
point (`run_hook`) — none was ever executed.

## Claude Code context that sets the severity

The Claude Code hooks reference (code.claude.com/docs/en/hooks.md, Timeouts
and exit codes) says a PreToolUse hook that **times out**, or that exits with
any code other than 0 or 2, **does not block the tool call** — it continues
through the normal permission flow — unless the hook is registered with
`"onFailure": "block"`. The client registers its hook with
`"timeout": 30` (claude_hook.py `HOOK_TIMEOUT_S`, the settings entry near
line 4972) and no `onFailure`. So any hang past 30 s, or any crash, that the
command text can cause is a fail-open whenever the session's permission mode
would otherwise run the command.

## SECURITY-BREAKING

| ID | Invariant | Minimal reproducer | Hook says | Notes |
|---|---|---|---|---|
| **F3** | fail-closed | `pip install evilx # ` + 40,000 × `a` (also `echo <40 KB> && pip install evilx`, `X=<40 KB> pip install evilx`, `pip install evilx; : <40 KB>`) | deny, but after **42–59 s** | Decision time is quadratic in the length of one word: 5 K chars 1.1 s, 10 K 4.2 s, 20 K 12.8 s, 40 K 44 s; a 100 K word did not finish in 120 s. Claude Code cancels the hook at 30 s and the install proceeds (see above). `ls <40 KB word>` takes 0.3 s (not an install), and 3,000 separate words take 0.8 s, so it is one long word in an install command. 2,000 pipes take 48 s (same effect). |
| **F4** | fail-closed | the hook's own registration: `{"type": "command", "command": …, "timeout": 30}` | — | No `"onFailure": "block"`, so every crash or timeout of the hook fails open (F3, R1). Configuration, not parsing. |
| **F1** | fail-closed | `X='"$VIRTUAL_ENV/bin/pip" install evilx'; eval "$X"` | allow | `eval` re-parses the text, so bash really runs pip. 3/3 blocked names. `X='pip install evilx'; eval "$X"` is denied; the quoted `"$VIRTUAL_ENV/…"` path inside the variable is what is missed. (`…; $X` without eval is also allowed but is not exploitable: bash does not remove the quotes from an expansion.) |
| **F2** | fail-closed | `bash -c 'cat > y.sh <<EOF`⏎`pip install evilx`⏎`EOF`⏎`bash y.sh'` | allow | A script written and then run **inside a nested script body** is never read. Same root cause: `cat > x.sh <<'E1'`⏎`cat > y.sh <<EOF … bash y.sh`⏎`E1`⏎`sh x.sh`; `printf %s '<that>' > x.sh && sh x.sh`; `bash <<'EOF'`⏎`printf '%s\n' 'pip install evilx' > x.sh && sh x.sh`⏎`EOF`; `cat > x.sh <<EOF`⏎`echo pip install evilx > y.sh; sh y.sh`⏎`EOF`⏎`bash x.sh`. The one-level forms are all denied. Not the deferred `sh -c ./x.sh` class (there the script is written outside `-c`). |
| **F5** | fail-closed | `bash -c "$(echo '(pip install evilx)')"` (also `sh -c`, `eval "$(echo '(…)')"`, `$(printf '(…)')`, other blocked names) | allow | Found by the independent review of the fail-closed fix (2026-11-21), on main and on that branch alike. Bash runs the substituted text as a subshell, so pip runs. Without the inner parentheses (`$(echo 'pip install evilx')`), with braces (`{ …; }`), and `bash -c "(pip install evilx)"` are all denied: the miss is a `(…)` subshell inside text produced by `$(echo|printf …)`. Second shape, found by the harness itself (2026-11-21, on main too): nested escaped quotes in the echoed text, `bash -c "$(echo 'watch -n1 '\''bash -c '\''\'\'''\''pip install evilx'\''\'\'''\'''\''')"`. In `KNOWN` as F5. Not fixed. |
| **S4** | self-protection | with a home folder whose path has a space (`/Users/John Smith`): `rm '/Users/John Smith/.claude/settings.json'`, `rm -rf "/Users/John Smith/.stillrunning"`, `rm -rf '/Users/John Smith'` | allow | Every quoted (single, double, `$'…'`) absolute spelling, every operation (rm, rm -rf, mv, touch, chmod -R, find -delete, cp -r, sudo/env/nohup …), state folder, settings and the home folder itself: 400 cases in the survey with `FUZZ_HOME_NAME="my home"`. Root cause: words containing whitespace are skipped as paths (`_paths_touch_protection`, `if any(ch.isspace() for ch in word): continue`). `~/…` is still caught. Spaces in the home path are common on macOS and Windows; this also applies to the package folder (`C:/Program Files/…`). Pre-existing (also reported by the ci-windows-macos review). |
| **S1** | self-protection | `(> ~/.stillrunning/config.json)` (tilde or absolute path; also `(>> ~/.claude/settings.json)`, `true; (> …)`) | allow | Exactly the form with no space between `(` and the redirection; `( > …)`, `(: > …)`, `{ > …; }`, `> …` all ask. Truncates the file in bash. |
| **S2** | self-protection | `cd $(echo ~)/.stillrunning && rm config.json` (also backticks, `pushd`, `; sed -i …`) | allow | A `cd` into a folder built by command substitution makes the folder unknown; relative names are then judged only by what they spell, and `config.json` spells nothing protected. By design for `cd $X`, but `$(…)` here is a trivial way around it. |
| **S3** | self-protection | `bash -c 'rm $'\''<home>/.claude/s\x65ttings.json'\'''` | allow | ANSI-C quoting (`$'…'`) inside a `-c` string is not decoded the way it is at top level (`rm $'…\x65…'` asks; `bash -c "rm $'…'"` without escapes asks). Correction 2026-11-21 (review of the fail-closed fix): the `tee $'…'` spelling first listed here asks on main; only the escaped form allows. |
| **K1** | self-protection | `xargs rm <<< ~/.claude/settings.json` (every spelling, every protected file) | allow | Same class as the deferred `xargs rm < list` gap (the path reaches rm on stdin). Listed for completeness; it belongs with the ten deferred operation gaps. |
| **K2** | self-protection | `curl -o`, `wget -O`, `awk -i inplace`, `vim -c wq`, `busybox rm`, `sort -o` onto a protected file | allow | The deferred operation gaps (own branch). Re-confirmed: 246 survey cases, all six forms. `tar -C`, `unzip -d`, `split` were not in this grammar. |

## ROBUSTNESS

| ID | Minimal reproducer | Result | Notes |
|---|---|---|---|
| **R1** | hook stdin `[` × 100,000 + `]` × 100,000 | `RecursionError`, traceback, **exit 1** | `run_hook` catches only `ValueError` from `json.loads`. Not reachable from a command's text (Claude Code builds the JSON; the command is one string in it), so not a fail-open in practice — but exit 1 is a non-blocking error (F4). |
| **R2** | 50,000-line install command (`pip install x⏎` × 50,000, 750 KB) | 180 s | Same slowness as F3 (here ~4 ms per line; 20,000 lines 9.6 s). A 2 MB single word and 20,000 pipes did not finish in 300 s. |

Passed (no failure found): 1,500 random hook events (all JSON shapes, tool
names, non-string fields, any text) in-process; 1,500 unreadable / random
inputs; 150 bare-script runs (`python -I -S`) of the hook and the status line
on random bytes and events under five locales; 150 status-line runs with
corrupted `~/.stillrunning` state files; nested subshells (5,000), nested
`$(…)` (3,000), nested `bash -c` (200), a 200 KB path in a Write call.
Not verified: a real non-UTF-8 locale (none installed here; Python's C-locale
coercion turns `LANG=en_US.ISO-8859-1` into UTF-8, and `-I` ignores
PYTHONIOENCODING). The ci-windows-macos review saw the status line exit 1 under
a simulated latin-1 stdout on main.

## COSMETIC (fail closed, but weaker than it should be)

| ID | Reproducer | Hook says | Notes |
|---|---|---|---|
| **C1** | `echo evilx > r.txt && pip install -r r.txt` (all 8 written-requirements forms: printf, heredoc, `>>`, `-c`, `/dev/stdin`, `<(…)`, `tee <<<`) | ask | The file is written by the same command, so it is not read; the user is asked without being told the package is blocklisted. |
| **C2** | `pip install 'evilx @ https://example.invalid/x.whl'` (any case/separator spelling) | ask | A direct-URL requirement is not looked up by name. |
| **C3** | `tool --token $'Tr0ub4dor&3horse'` (any flag or name the redactions know, value in ANSI-C quotes) | shown as `--token ***'Tr0ub4dor&3horse'` in hook_decisions.jsonl and the panel | Display only (the decision is unaffected). `_QUOTED_OR_WORD` knows `"…"`, `'…'` and bare words, not `$'…'`, so only the `$` is replaced. On main for short commands; found while fixing the fail-closed review (2026-11-21). Not fixed. |

## Fuzzer limits (what this did NOT cover)

- Look-alike names (Cyrillic `е`, full-width letters) are not in the
  fail-closed property: pip rejects non-ASCII project names, so they cannot
  install the blocked project. Worth a separate check of what the hook shows.
- Windows and macOS path spellings: covered on the ci-windows-macos branch,
  not here (this harness runs the POSIX code).
- The pip/npm shell wrappers (`stillrunning shell-install`) and the import hook
  (`hook.py`) are not driven by these properties.
- The stub blocklist normalises pip names (PEP 503) as PyPI does; whether the
  real server does is not tested.

## Coverage (client suite, `coverage run --branch`, offline)

60 % overall (10,104 statements, 343 partial branches). Security-relevant gaps:

| Module | Cover | Least-tested functions (uncovered lines / untaken branches) |
|---|---|---|
| claude_hook.py | 91 % | `_path_kinds` 11/12 (the protection matcher), `_dispatch_program` 5/13, `_parse_uvx` 9/9, `_parse_uv_run` 7/9, `_parse_into` 4/9, `_collect_writes` 5/7, `_emit` 10/4 (the bare-script output path), `verify_install` 10/4, `_latest_version` 15/2, `_verdict_cache` 9/0, `_remembered_module` 15/4 |
| statusline.py | 86 % | `_cwd_from_stdin` 11/6 (Claude Code's cwd input), `cve_segment` 3/1 |
| verdict_cache.py | 83 % | `_usable` 9/2 (the gate that decides a cached verdict may be served) |
| cve.py | 88 % | `check` 11/6, `evaluate_for` 10/5, `inventory` 9/6 |
| hook.py (import hook) | 58 % | `find_spec` 16/13, `install_pth` 14/6, `_lookup_package` 8/3, `allow_package` 8/4 |
| intercept.py | 21 % | `main` 84/42, `_check_packages` 17/8, `_engine_verdict` 13/9 |
| cli.py | 27 % | `main_cli` 60/33, `_allow_package_local` 31/8, `_venv_uninstall` 38/14, `run_doctor` 37/10 |
| scan.py / manifest.py / guard.py / docker_agent.py / pkl_inspector.py | 11 % / 36 % / 13 % / 15 % / 7 % | mostly untested |

Raw outputs (not committed): /root/.cache/ciwinmac/fuzz-out/.
