# Plan: a Rust port of the Claude Code hook's decision path

Status: plan only, for review. No Rust has been written.
Reference implementation: `stillrunning/claude_hook.py` at PR #7's head (`b338336`, which adds the
offline blocklist). Python stays the reference; nothing else in stillrunning changes.

## 1. Goal and non-goals

**Goal.** A single static binary that reads a Claude Code PreToolUse event on stdin and answers
allow / ask / deny exactly as the Python hook does. The output must be byte-identical: exit code,
stdout JSON, stderr, and the decision record. It must be faster.

**Non-goals.** The CLI, setup, installer, side panel, status line, CVE scheduler, the offline-list
*builder*, and the MCP server stay in Python. The binary never writes settings, never installs
anything, and never builds or fetches the offline list.

## 2. Baseline: the current Python hook

Measured 2026-11-25 on this box: 1 vCPU, Python 3.12.3, niced, with no network (`unshare -n`). The
code is PR #7's head and the HOME is fresh. All times are wall clock.

| What | p50 | p90 | max |
|---|---|---|---|
| Python interpreter alone (`python -I -S -c pass`) | 17 ms | 34 ms | 64 ms |
| Compiling `claude_hook.py` (done on **every** call today, see below) | 104 ms | | |
| Running the module body once compiled | 1 ms | | |
| Bare hook as Claude Code runs it, `ls -la` | 195–269 ms | 339 ms | 440 ms |
| Bare hook, a Read tool call | 273 ms | 387 ms | 634 ms |
| Bare hook, `pip install requests`, no network | 433 ms | 480 ms | 480 ms |
| Bare hook, 150 random corpus events, no network | 345 ms | 539 ms | 872 ms |
| `run_hook()` in process, all 12,309 corpus events, lookups stubbed | **8.9 ms** | 15 ms (p99 41 ms) | 166 ms |

Notes:
- The two bare-hook `ls` figures are separate runs under different load. A 1-vCPU box that is also
  running the trading bot varies run to run.
- In real use a network lookup comes on top. The hosted API answered in a median 0.12 s (max
  0.41 s) in the contract test, and a cold registry probe takes 0.2–0.4 s. For any install
  command, the network, not the hook's own work, dominates the latency.
- The slowest in-process events (140–166 ms) are short inputs (29–44 characters), not long ones.
  They are worth profiling before porting, because they may come from a few hot regexes.

**Where the time goes, and a cheaper fix.** Claude Code runs the hook as `python -I -S
claude_hook.py`. Python never caches bytecode for a script run directly, so the 6,033-line
module is recompiled on every tool call: about 104 ms of roughly 200 ms.

I tried a 3-line launcher that loads the same file through `importlib`, so its bytecode is cached.
It cut the bare `ls` call from **195 ms to 88 ms** (p50), with byte-identical output. That is a
change to how the hook is launched, not to what it decides.

**I recommend doing that first, whatever is decided about Rust.** It halves latency with no
semantic risk. Rust would then take the remaining ~85 ms (interpreter start plus ~9 ms of decision
work) down to an estimated 2–10 ms.

## 3. What the decision path contains (what must be ported)

From `claude_hook.py` (6,033 lines; 221 functions; 68 compiled regexes), plus `verdict_cache.py`
(371 lines) and small parts of `apibase.py` and `_stdio.py`:

1. **Event handling.** JSON on stdin, the tool dispatch (Bash, Write, Edit, MultiEdit, NotebookEdit,
   Read…), and the 128K-character cap.
2. **Shell command parser** (about 3,600 lines from `parse_install_commands`). This is the largest
   and riskiest part:
   - tokenising with shlex semantics, and quoting, including ANSI-C `$'…'`;
   - substitutions, heredocs, subshells, `-c` strings and pipelines;
   - wrappers (`sudo`, `env`, `nice`, `timeout`, `script`, `xargs`, `parallel`, `npx`, `uvx`…);
   - every installer's grammar (pip, uv, poetry, pipx, npm, yarn, pnpm, bun) and requirement and
     constraints files read from disk;
   - written-then-run scripts and shadow words.
3. **Self-protection.**
   - Path rules, including the Windows canonicalisation (`_path_comps`, `_win_canon`, Git Bash /
     cygdrive / 8.3 / `::$DATA`).
   - The own-command rules (`allow`, `remember`, uninstall, whitelist, `blocklist --force` and
     `--unschedule`, run-time words).
   - The text fallback.
4. **Lookups.** The metered hosted API, the unmetered blocklist fallback, the registry existence
   probe, latest-version resolution, the odd-pin probe and OSV CVE checks. There are threads, an
   8-way pool and a 12 s check deadline.
5. **Offline blocklist (read side only).**
   - Manifest HMAC, database SHA-256 and the verified note.
   - A read-only SQLite lookup.
   - PEP 440 comparison and the numeric range check.
   - The stale-list note.
6. **Local state.**
   - Overrides (read, and consume one-time ones).
   - The verdict cache (SQLite read and write).
   - The decision log (`hook_decisions.jsonl`) and `hook_stats.json`.
7. **Output.**
   - The exact JSON shape and escaping: Python's `json.dumps` defaults with `ensure_ascii`, so
     non-ASCII is written as `\uXXXX`.
   - Status lines (colour, the 🛡 emoji, ms timings) and the fixed explanation templates.
8. **Fail-closed wrapper.**
   - Any failure exits 2, on a 25 s deadline (SIGALRM on POSIX).
   - The process exits as soon as it has answered.
   - The `onFailure: block` registration.

## 4. Design

**Crate layout** (one workspace, one binary `stillrunning-hook`). Each module maps 1:1 to a region
of `claude_hook.py`, so a Python change has an obvious place to be mirrored:
- `event`
- `parse`, `parse::shell`, `parse::installers`
- `protect`
- `lookup`
- `offline`
- `cache`
- `state`
- `output`
- `explain`
- `main`

**Dependencies** (all able to be built statically):
- `serde_json` (ordered maps, to match key order);
- `rusqlite` with `bundled` (no system SQLite);
- `ureq` with `rustls` (no OpenSSL);
- `hmac` and `sha2`;
- `regex`, with `fancy-regex` only where a pattern needs lookaround or backreferences.

**Regexes are the first inventory task.** Python `re` and Rust `regex` differ on lookarounds,
backreferences, `\b` and `\s` with Unicode, `re.I` case folding and `$` before a trailing newline.
Each of the 68 patterns gets a classification (direct, rewrite, or fancy-regex) and its own
differential test.

**Static binary per platform:**
- **Linux:** `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, fully static.
- **Windows:** `x86_64-pc-windows-msvc` with a static CRT, one self-contained `.exe`.
- **macOS:** Apple does not support fully static binaries, because libSystem is always linked
  dynamically. The realistic target is a single universal (x86_64 + arm64) binary with no
  third-party dynamic libraries. **This is the one place the requirement cannot be met exactly;
  please confirm "self-contained" is acceptable there.**

**Fail closed, in the binary:**
- `main` runs the decision under `std::panic::catch_unwind`, and a panic hook writes
  "stillrunning: the hook failed (panic) — the command was stopped" to stderr and exits 2. Release
  builds use `panic = "unwind"`, so the hook can catch panics.
- A deadline watchdog thread exits 2 at 25 s on every OS. That is stricter than Python on Windows,
  which has no SIGALRM, so this behaviour differs on purpose. It applies only on Windows, where
  Python relies on `onFailure`. Recorded as an intended difference: Python wins ties on POSIX.
- Any JSON, UTF-8, parse, I/O or SQLite error that Python turns into "ask" or "deny" maps to the
  same answer. Anything Python would crash on (exit 2) must also exit 2.
- The binary never exits 1, and never exits 0 without an answer it computed.

## 5. Proving identical verdicts (any mismatch is a blocker)

**Differential harness** (`tools/hook_diff/`, Python). Every input runs through both the Python
reference and the Rust binary, each as the subprocess Claude Code would start. Both use the same
fresh HOME fixture, the same files on disk and the same stub network. The harness compares:
- the exit code;
- stdout, byte for byte after masking only the `· N ms` timing;
- stderr as a multiset of lines (the order of parallel lookup warnings already varies in Python
  run to run);
- the decision-log record;
- the state-file effects: verdict cache rows, consumed overrides and stats counters.

**Corpora, all required to be at zero mismatches:**
1. the 12,309-event comparison corpus (fuzz-survey grammar plus test-suite literals);
2. the fuzz survey (11,035 cases) and the 15 Hypothesis properties, run against both;
3. the 194 + 681 cases in `test_offline_blocklist.py`, each replayed as events;
4. the Windows path corpus (`tests/test_windows_real.py` spellings), on a real Windows runner;
5. a new generative differential fuzzer: Hypothesis on the Python side builds commands from the
   grammar, both implementations answer, and a mismatch is shrunk and saved as a regression case.
   It runs in CI and nightly.

**Stub network.** Today only the hosted API base is overridable (`STILLRUNNING_API_BASE`, local
hosts only); the registry (pypi.org / npm) and OSV URLs are fixed. For a byte-for-byte comparison,
both implementations must talk to the same local stub. **This needs one small, test-only change to
the Python reference:** registry and OSV base overrides, honoured only when
`STILLRUNNING_API_BASE` already points at localhost. Everything else in Python stays as it is.
**Please approve or reject this.** The alternative is a DNS-redirected network namespace with
local TLS certificates, which works on Linux CI only.

**CI gate.** A new job builds the binary on Linux, macOS and Windows and runs corpora 1–4 on each.
Corpus 5 runs time-boxed per PR and long nightly. Any mismatch fails the job.

## 6. Rollout (after the port passes the gate)

1. **Ship the binary alongside**, not instead: platform wheels or GitHub release assets. The
   installer keeps registering the Python hook.
2. **Shadow mode** (opt-in): the Python hook decides as now, and runs the Rust binary on the same
   event in the background, recording any mismatch to `~/.stillrunning/hook_diff.jsonl` without
   changing the answer. Run it on this box and on volunteer machines for a set period.
3. **Opt-in primary:** the installer registers the Rust binary when it is present and its hash
   verifies. Python remains the fallback only through `onFailure: block` (a failing binary
   blocks; it never falls back to allowing).
4. **Every Python hook change after that must be mirrored**, enforced by the differential CI job.
   That ongoing cost is the main argument against the port. See §8.

Steps 1, 3 and 4 touch the installer, so each is a separate change for your approval. This plan
changes nothing there yet.

## 7. Milestones (each ends at a review gate)

| # | Work | Gate |
|---|---|---|
| M0 | Optional: cached-bytecode launcher for the Python hook (about 2× faster now) | Equivalence corpus plus fuzz survey identical |
| M1 | Differential harness, stub endpoints (needs §5 approval), regex inventory | Harness runs Python against itself at zero mismatches |
| M2 | Rust: event, output, JSON escaping, explanations, fail-closed wrapper, non-install tools | Zero mismatches on non-install events |
| M3 | Rust: shell parser and installer grammars | Zero mismatches on corpus 1 parse decisions |
| M4 | Rust: self-protection (POSIX), then Windows canonicalisation | Corpora 1, 2 and 4 |
| M5 | Rust: lookups, verdict cache, overrides, offline list, state writes | All corpora, all three OSes |
| M6 | Release builds (musl / universal macOS / static-CRT Windows), size and latency report | Benchmark against §2 |
| M7 | Shadow mode | No mismatch over the agreed period |

Rough size: 8–12k lines of Rust. The parser (M3) and the Windows path rules (M4) are about two
thirds of the effort and of the risk.

## 8. Risks

- **Semantic drift in the details that decide verdicts:**
  - regex dialect;
  - Python string methods (`str.isdigit` on Unicode digits, `casefold`, `splitlines`);
  - `shlex` corner cases;
  - `os.path.normpath` / `realpath` / `normcase`, especially on Windows, where Python's results
    are the specification;
  - JSON float and escape formatting.

  Mitigation: the differential corpora and the generative fuzzer, with a mismatch treated as a
  blocker.
- **Two implementations to keep in step.** Every rule change (seven review rounds on PR #7 alone)
  must land twice, or CI goes red. Without that discipline the port becomes a second, diverging
  hook.
- **Benefit relative to the cheap fix.** After M0 the Python hook answers a no-network call in
  ~85–90 ms. Install commands are dominated by 100–400 ms of network, so Rust's gain shows mainly
  on non-install tool calls (Read/Write/ls…), which are the most frequent.
- **macOS static linking** (§4) cannot be fully met.
- **Concurrency and timing.** Python's lookup pool and deadline produce some run-to-run variation,
  such as stderr ordering. The harness masks only what Python itself varies on; anything else is
  a mismatch.

## 9. Decisions needed before any Rust is written

1. Do M0, the cached-bytecode launcher, first? (Recommended.)
2. Approve the test-only registry/OSV base overrides in the Python hook (§5), or choose the
   namespace and TLS alternative.
3. Accept "self-contained universal binary" for macOS in place of "fully static".
4. Accept the Windows deadline difference: the Rust binary enforces 25 s itself.
5. Distribution channel (platform wheels or release assets) and the shadow-mode period.
