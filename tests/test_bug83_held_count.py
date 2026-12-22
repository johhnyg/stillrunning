"""The polish round after BUG-14 and BUG-58, part 1: what the hook counts and says.

BUG-83  An install held for a known vulnerability showed as "1 no known threat"
        in the status line while it was waiting for approval.
BUG-84  With OSV unreachable one held package was counted twice
        ("1 no known threat · 1 couldn't check").
BUG-85  /shield listed ✓ and ⚠ for the same held install (two decision records).
BUG-55  The question said "could not verify this command" when every check ran.
BUG-90  Showing any notice also marked the old-registration notice as shown.

One package counts once, with its worst state. The three tests in
test_s135_claude_hook.py that cover the same counters need api.osv.dev; these
stand-ins for both lookups run offline.
"""
import json
import os

import pytest

from stillrunning import claude_hook as ch, shield, statusline
from test_bug51_bug3_lookalike import CVE_CRITICAL, NOT_FOUND, OK, engine, hook  # noqa: F401  (fixture)

NOW = 1_790_000_000.0
CVE_UNKNOWN = {"status": "unknown_severity", "top": {"id": "GHSA-9wx4-h78v-vm56", "fixed": None}}
CVE_SOME = {"status": "failed", "why": "range",
            "some": {"id": "GHSA-9wx4-h78v-vm56", "severity": "CRITICAL"}}
CVE_FAILED = {"status": "failed", "why": "offline"}
HELD_CVES = {"critical": CVE_CRITICAL, "unknown severity": CVE_UNKNOWN, "some versions": CVE_SOME}
HOLDING = "stillrunning is holding this install for your approval. "
COULD_NOT = "stillrunning could not verify this command. "


def _line(stats):
    ch.record_stats(stats, now=NOW)
    return statusline.render(now=NOW + 60, color=False)


def _packages(out):
    return [r for r in out["records"] if r["name"]]


# ── BUG-83, BUG-84: the counters ──

@pytest.mark.parametrize("cve", list(HELD_CVES.values()), ids=list(HELD_CVES))
def test_a_vulnerability_hold_is_counted_once_and_never_as_no_known_threat(engine, cve):
    engine["cve"] = cve
    out = hook(engine, "pip install requests==2.31.0")
    assert out["action"] == "ask"
    stats = out["stats"]
    assert (stats["checked"], stats["ok"], stats["unverified"], stats["blocked"]) == (1, 0, 1, 0)
    line = _line(stats)
    assert "today: 1 held for approval" in line, line
    assert "no known threat" not in line and "couldn't check" not in line
    assert shield.collect(now=NOW)["today"] == {"checked": 1, "blocked": 0, "needs_approval": 1}


def test_a_failed_vulnerability_check_is_counted_once(engine):
    engine["cve"] = CVE_FAILED
    out = hook(engine, "pip install requests==2.31.0")
    assert (out["stats"]["ok"], out["stats"]["unverified"]) == (0, 1)
    line = _line(out["stats"])
    assert "today: 1 couldn't check" in line, line
    assert "no known threat" not in line and "held" not in line


@pytest.mark.parametrize("cve", [CVE_CRITICAL, CVE_FAILED], ids=["critical", "check-failed"])
@pytest.mark.parametrize("lookup", [OK, {"status": "unverified", "why": "offline"}, NOT_FOUND],
                         ids=["listed-ok", "lookup-failed", "not-found"])
def test_a_lookalike_with_a_vulnerability_hold_counts_once(engine, lookup, cve):
    engine["lookup"], engine["cve"] = lookup, cve
    out = hook(engine, "pip install reqeusts==1.0.0")
    assert out["action"] == "ask"
    assert (out["stats"]["checked"], out["stats"]["ok"], out["stats"]["unverified"]) == (1, 0, 1)
    assert "today: 1 held for approval" in _line(out["stats"])


def test_one_held_and_one_clean_package(engine):
    engine["by_name"] = {("cve", "requests"): CVE_CRITICAL}
    out = hook(engine, "pip install requests==2.31.0 flask==3.0.0")
    stats = out["stats"]
    assert (stats["checked"], stats["ok"], stats["unverified"], stats["blocked"]) == (2, 1, 1, 0)
    assert "today: 1 no known threat · 1 held for approval" in _line(stats)


def test_a_clean_install_counts_as_before(engine):
    out = hook(engine, "pip install requests==2.31.0")
    assert out["stats"] == {"checked": 1, "blocked": 0, "unverified": 0, "ok": 1}


def test_a_held_protection_change_is_not_couldnt_check(engine):
    out = hook(engine, "rm -f ~/.claude/settings.json")
    assert out["action"] == "ask"
    assert "today: 1 held for approval" in _line(out["stats"])


def test_the_counter_file_of_an_older_version_still_reads(engine):
    path = ch.stats_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    import time
    today = time.strftime("%Y-%m-%d", time.localtime(NOW))
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"date": today, "checked": 3, "ok": 1, "unverified": 2, "blocked": 0,
                   "days": {today: {"checked": 3, "ok": 1, "unverified": 2, "blocked": 0}}}, handle)
    assert "1 no known threat · 2 couldn't check" in statusline.render(now=NOW, color=False)
    line = _line({"checked": 1, "unverified": 1, "held": 1})
    assert "1 no known threat · 2 couldn't check · 1 held for approval" in line, line


# ── BUG-85: the decision log ──

@pytest.mark.parametrize("cve", list(HELD_CVES.values()) + [CVE_FAILED],
                         ids=list(HELD_CVES) + ["check-failed"])
def test_a_held_install_is_one_decision_with_both_checks_as_evidence(engine, cve):
    engine["cve"] = cve
    out = hook(engine, "pip install requests==2.31.0")
    records = _packages(out)
    assert [r["verdict"] for r in records] == ["needs_approval"]
    checks = [e["check"] for e in records[0]["evidence"]]
    assert "blocklist" in checks and checks.count("vulnerability") == 1
    assert "2.31.0" in records[0]["subject"] and records[0]["version"] == "2.31.0"
    assert records[0]["explanation"] and records[0]["explanation"] in out["reason"]


@pytest.mark.parametrize("lookup", [OK, {"status": "unverified", "why": "offline"}],
                         ids=["listed-ok", "lookup-failed"])
def test_a_lookalike_with_a_vulnerability_is_one_decision_with_both_reasons(engine, lookup):
    engine["lookup"], engine["cve"] = lookup, CVE_CRITICAL
    out = hook(engine, "pip install reqeusts==1.0.0")
    records = _packages(out)
    assert [r["verdict"] for r in records] == ["needs_approval"]
    text = records[0]["explanation"]
    assert "`requests`" in text and "GHSA-9wx4-h78v-vm56" in text
    # what the person is asked still gives every reason
    assert "`requests`" in out["reason"] and "GHSA-9wx4-h78v-vm56" in out["reason"]


def test_shield_lists_a_held_install_once(engine):
    engine["cve"] = CVE_CRITICAL
    ch.log_decisions(hook(engine, "pip install requests==2.31.0")["records"])
    ch.record_stats({"checked": 1, "unverified": 1})
    text = shield.render(shield.collect())
    rows = [line for line in text.splitlines() if "requests 2.31.0 (pip)" in line]
    assert len(rows) == 1 and "needs approval" in rows[0], rows


def test_the_decision_record_keeps_its_fields(engine):
    engine["cve"] = CVE_CRITICAL
    held = _packages(hook(engine, "pip install requests==2.31.0"))[0]
    engine["cve"] = {"status": "none"}
    clean = _packages(hook(engine, "pip install requests==2.31.0"))[0]
    assert set(held) == set(clean)


# ── BUG-55: the opening words ──

@pytest.mark.parametrize("state", [
    {"lookup": OK, "command": "pip install reqeusts"},
    {"lookup": NOT_FOUND, "command": "pip install some-name-nobody-has"},
    {"lookup": OK, "cve": CVE_CRITICAL, "command": "pip install reqeusts==1.0.0"},
    {"lookup": {"status": "override_blocked"}, "command": "pip install requests==2.31.0"},
], ids=["look-alike", "not-found", "look-alike-and-vulnerability", "override-on-a-listed-name"])
def test_a_finding_is_held_for_approval_not_unverified(engine, state):
    engine["lookup"] = state["lookup"]
    engine["cve"] = state.get("cve", {"status": "none"})
    out = hook(engine, state["command"])
    assert out["action"] == "ask"
    assert out["reason"].startswith(HOLDING), out["reason"]


def test_a_protection_change_is_held_for_approval_not_unverified(engine):
    out = hook(engine, "rm -f ~/.claude/settings.json")
    assert out["reason"].startswith("stillrunning is holding this command for your approval. ")


@pytest.mark.parametrize("state", [
    {"cve": CVE_FAILED, "command": "pip install requests==2.31.0"},
    {"lookup": {"status": "unverified", "why": "offline"}, "command": "pip install requests==2.31.0"},
    {"cve": CVE_FAILED, "command": "pip install reqeusts==1.0.0"},
    {"command": "pip install https://example.invalid/x.tar.gz"},
], ids=["cve-check-failed", "lookup-failed", "look-alike-and-check-failed", "web-address"])
def test_a_check_that_did_not_run_still_says_could_not_verify(engine, state):
    engine["lookup"] = state.get("lookup", OK)
    engine["cve"] = state.get("cve", {"status": "none"})
    out = hook(engine, state["command"])
    assert out["action"] == "ask"
    assert out["reason"].startswith(COULD_NOT), out["reason"]


# ── BUG-90: one notice never marks another as shown ──

def _stamp():
    return os.path.join(ch._state_dir(), ch._NOTICE_STAMP)


@pytest.fixture
def notices():
    del ch._NOTICE[:]
    yield ch._NOTICE
    del ch._NOTICE[:]


def test_another_notice_does_not_mark_the_registration_notice_as_shown(engine, notices, capsys):
    notices.append("stillrunning: made /x/stillrunning.yaml private")
    ch._emit({"action": "allow", "lines": [], "reason": ""})
    assert "made /x/stillrunning.yaml private" in capsys.readouterr().out
    assert not os.path.exists(_stamp())


def test_the_registration_notice_is_marked_once_it_is_shown(engine, notices, capsys, monkeypatch):
    monkeypatch.setattr(ch, "registered_old_format", lambda: True)
    ch._old_registration_notice_due()
    assert len(notices) == 1
    ch._emit({"action": "allow", "lines": [], "reason": ""})
    assert ch.OLD_REGISTRATION_ADVICE in capsys.readouterr().out
    assert os.path.exists(_stamp())
