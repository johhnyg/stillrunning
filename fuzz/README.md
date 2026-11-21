# Invariant fuzzers for the Claude Code hook

These find bugs; they are **not** part of the client's CI suite (`tests/`),
and they never execute a generated command — every input is a string handed
to the hook's real entry point, `claude_hook.run_hook`, through
`harness.py`. Findings: FINDINGS.md.

Invariants:

1. **Fail-closed** — a blocklisted package, under any spelling pip/npm treat
   as the same project, any installer, wrapper, chain, or written-then-run
   script, is never allowed (`test_blocklisted_install_is_never_allowed`).
2. **Self-protection** — any command or Write call that changes the hook's
   code, its state folder or Claude Code's settings asks
   (`test_changing_a_protected_file_always_asks`,
   `test_write_tool_to_a_protected_file_always_asks`).
3. **Never crash** — the hook and the status line never raise or exit with an
   unexpected code on any input (`test_hook_never_crashes_*`,
   `test_bare_scripts_never_crash`, `test_status_line_survives_corrupt_state_files`,
   `test_hook_survives_huge_and_deep_inputs`).

## Run

Needs `hypothesis` (`coverage` for the coverage pass), best in a throwaway
virtual environment. Always offline:

    unshare -n python -m pytest -q -p no:cacheprovider fuzz/          # property tests
    FUZZ_EXAMPLES=5000 unshare -n python -m pytest -q fuzz/ -k blocklisted
    unshare -n python -m fuzz.survey --out /tmp/fuzz-out              # exhaustive survey, every failing class
    FUZZ_HOME_NAME="my home" unshare -n python -m fuzz.survey --only 2 # with a space in HOME

The harness gives each run a fresh temporary HOME (never the real
`~/.stillrunning` or `~/.claude`), clears every `STILLRUNNING_*` switch, makes
urllib unable to reach the network, and replaces the blocklist lookup with
`grammar.stub_lookup`.

`KNOWN` in test_invariants.py lists the confirmed findings by shape, so a
property moves on to the next distinct bug instead of re-finding one; each is
in FINDINGS.md. Remove an entry once its fix lands, and the property guards it.
The huge-input cases take minutes each until F3 is fixed.
