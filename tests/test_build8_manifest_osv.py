"""BUILD-8: `scan-manifest` runs its vulnerability checks side by side, under one
deadline for the whole manifest, and stops asking OSV.dev when it is down.

Before: each package's check waited inside a pool of 6, with its own timeout,
so 50 lines with api.osv.dev black-holed took about 45 s. Now:
- every check starts at once (8 at a time, as in the hook), before the
  blocklist lookups;
- one deadline (MANIFEST_CVE_DEADLINE_S) for all of them: a check not done by
  then is "not checked — the time allowed for the check ran out", never a pass;
- when the first 8 answers are all "could not be reached" / "took too long",
  no more are sent: the rest are "not checked — could not be reached".
Verdicts and exit codes are those of `stillrunning scan`.
"""
import threading
import time

import pytest

from stillrunning import claude_hook as ch, cli

NOT_LISTED = {"status": "ok", "registry": True}
CVE_NONE = {"status": "none"}
CVE_CRITICAL = {"status": "critical", "top": {"id": "GHSA-9wx4-h78v-vm56", "fixed": "2.32.0",
                                              "severity": "CRITICAL"}}
CVE_NONCRITICAL = {"status": "noncritical", "top": {"id": "GHSA-9wx4-h78v-vm56", "fixed": "2.32.0",
                                                    "severity": "MODERATE"}}
CVE_SOME_CRITICAL = {"status": "failed", "why": "range",
                     "some": {"id": "GHSA-9wx4-h78v-vm56", "severity": "CRITICAL"}}


@pytest.fixture
def osv(monkeypatch, tmp_path):
    """The blocklist answers at once; the vulnerability check is scripted:
    state["answer"] (a dict) after state["delay"] seconds. Counts calls and
    how many are running."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for name in ("STILLRUNNING_ALLOW_UNVERIFIED", "STILLRUNNING_FAIL_CLOSED", "STILLRUNNING_CVE_CHECK"):
        monkeypatch.delenv(name, raising=False)
    state = {"lookup": NOT_LISTED, "answer": CVE_NONE, "delay": 0.0, "calls": 0, "running": 0}
    lock = threading.Lock()
    monkeypatch.setattr(ch, "lookup", lambda pkg, token=None, **k: dict(state["lookup"]))

    def cve(pkg, *a, **k):
        with lock:
            state["calls"] += 1
            state["running"] += 1
        try:
            if state["delay"]:
                time.sleep(state["delay"])
            return dict(state["answer"])
        finally:
            with lock:
                state["running"] -= 1
    monkeypatch.setattr(ch, "cve_lookup", cve)
    return state


def _manifest(tmp_path, lines):
    path = tmp_path / "requirements.txt"
    path.write_text("".join(f"pkg{i}=={i}.0.0\n" for i in range(lines)), encoding="utf-8")
    return str(path)


def _run(path):
    started = time.monotonic()
    rc = cli._scan_manifest(path)
    return rc, time.monotonic() - started


def test_osv_timing_out_on_every_line_costs_one_timeout_not_one_per_line(osv, tmp_path, capsys):
    osv["answer"], osv["delay"] = {"status": "failed", "why": "timeout"}, 1.0
    rc, took = _run(_manifest(tmp_path, 50))
    out = capsys.readouterr().out
    assert rc == cli.EXIT_ERROR, out
    assert took < 3.0, f"50 lines took {took:.1f} s with every check timing out after 1 s"
    assert "50 not checked" in out, out


def test_a_check_past_the_deadline_is_not_checked_never_a_pass(osv, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "MANIFEST_CVE_DEADLINE_S", 1.0, raising=False)
    monkeypatch.setattr(cli, "MANIFEST_CVE_PER_LINE_S", 0.0, raising=False)    # a fixed 1 s limit
    osv["answer"], osv["delay"] = CVE_NONE, 0.3
    rc, took = _run(_manifest(tmp_path, 60))       # 60 x 0.3 s / 8 at a time = 2.3 s > 1 s
    out = capsys.readouterr().out
    assert rc == cli.EXIT_ERROR, out
    assert "the time allowed for the check ran out" in out, out
    assert took < 2.5, f"took {took:.1f} s with a 1 s deadline and 0.3 s checks"
    summary = [line for line in out.splitlines() if line.startswith("Summary:")][0]
    checked = int(summary.split("Summary: ")[1].split(" no known threat")[0])
    unchecked = int(summary.split(" not checked")[0].split(", ")[-1])
    assert 0 < unchecked and checked + unchecked == 60, summary


def test_the_deadline_grows_with_the_manifest_so_a_slow_osv_still_checks_every_line(
        osv, tmp_path, monkeypatch, capsys):
    # scaled down: 1 s + 0.05 s per line = 3 s for 40 lines; 40 x 0.4 s / 8 at a time = 2 s
    monkeypatch.setattr(cli, "MANIFEST_CVE_DEADLINE_S", 1.0, raising=False)
    monkeypatch.setattr(cli, "MANIFEST_CVE_PER_LINE_S", 0.05, raising=False)
    monkeypatch.setattr(cli, "MANIFEST_CVE_DEADLINE_CAP_S", 60.0, raising=False)
    osv["answer"], osv["delay"] = CVE_NONE, 0.4
    rc, _ = _run(_manifest(tmp_path, 40))
    out = capsys.readouterr().out
    assert rc == cli.EXIT_CLEAN and "40 no known threat" in out, out


def test_the_deadline_never_grows_past_its_cap(osv, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "MANIFEST_CVE_DEADLINE_S", 1.0, raising=False)
    monkeypatch.setattr(cli, "MANIFEST_CVE_PER_LINE_S", 0.05, raising=False)
    monkeypatch.setattr(cli, "MANIFEST_CVE_DEADLINE_CAP_S", 1.0, raising=False)
    osv["answer"], osv["delay"] = CVE_NONE, 0.4
    rc, took = _run(_manifest(tmp_path, 40))
    out = capsys.readouterr().out
    assert rc == cli.EXIT_ERROR and "the time allowed for the check ran out" in out, out
    assert took < 2.0, f"took {took:.1f} s with a 1 s cap"


def test_osv_down_stops_after_the_first_eight_checks(osv, tmp_path, capsys):
    osv["answer"] = {"status": "failed", "why": "offline"}
    rc, _ = _run(_manifest(tmp_path, 50))
    out = capsys.readouterr().out
    assert rc == cli.EXIT_ERROR and "50 not checked" in out, out
    assert osv["calls"] <= 8, f"{osv['calls']} vulnerability checks sent with OSV.dev down"
    assert "api.osv.dev could not be reached" in out, out


# ── guards: these hold before and after ──
def test_osv_answering_checks_every_line(osv, tmp_path, capsys):
    rc, _ = _run(_manifest(tmp_path, 50))
    out = capsys.readouterr().out
    assert rc == cli.EXIT_CLEAN and osv["calls"] == 50, out
    assert "50 no known threat" in out, out


def test_one_answer_from_osv_keeps_the_rest_going(osv, tmp_path, capsys):
    answers = iter([CVE_NONE] + [{"status": "failed", "why": "offline"}] * 100)
    osv["answer"] = CVE_NONE
    real = ch.cve_lookup

    def mixed(pkg, *a, **k):
        real(pkg)
        return next(answers)
    ch.cve_lookup = mixed       # undone by the fixture's monkeypatch
    try:
        rc, _ = _run(_manifest(tmp_path, 20))
    finally:
        ch.cve_lookup = real
    assert rc == cli.EXIT_ERROR
    assert osv["calls"] == 20, "OSV answered once, so every line is still asked"


def test_no_check_is_left_running_after_the_manifest(osv, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "MANIFEST_CVE_DEADLINE_S", 0.5, raising=False)
    osv["delay"] = 0.4
    _run(_manifest(tmp_path, 30))
    assert osv["running"] == 0


@pytest.mark.parametrize("cve", [CVE_NONE, CVE_CRITICAL, CVE_NONCRITICAL, CVE_SOME_CRITICAL,
                                 {"status": "failed", "why": "offline"}, {"status": "none_any"}])
@pytest.mark.parametrize("lookup", [NOT_LISTED, {"status": "override"},
                                    {"status": "blocked", "advisory": None}])
@pytest.mark.parametrize("spec", ["requests==2.31.0", "requests>=2"])
def test_manifest_and_scan_give_the_same_exit_code(osv, tmp_path, capsys, cve, lookup, spec):
    osv["answer"], osv["lookup"] = cve, lookup
    path = tmp_path / "requirements.txt"
    path.write_text(spec + "\n", encoding="utf-8")
    alone = cli._scan_package(spec)
    capsys.readouterr()
    assert cli._scan_manifest(str(path)) == alone
