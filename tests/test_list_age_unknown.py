"""The threat list's age is shown only while the hook heard it recently.

The hook learns the server's list age (`threat_data_age_hours`) only on a package
lookup and stores it with the time it heard it (`feed_age_h`, `feed_seen_ts`).
Without a lookup for 10 days the panel said "updated about 10 days ago" although
the server's list was hours old. Past 24 h since the hook last heard, the age is
unknown and every front end says when this machine last asked, in amber.
"""
import json
import os
import re
import time

import pytest

from stillrunning import claude_hook as ch
from stillrunning import shield, statusline

NOW = time.mktime((2026, 12, 13, 4, 5, 0, 0, 0, -1))
HOUR = 3600


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("NO_COLOR", raising=False)
    return tmp_path


def heard(age_h, at):
    ch.record_stats({"checked": 1, "ok": 1, "blocked": 0, "unverified": 0,
                     "feed_age_h": age_h, "feed_size": 12413}, now=at)


# ── status line ──────────────────────────────────────────────────────────
def test_status_line_says_age_unknown_after_a_day_without_a_lookup():
    heard(2.0, NOW - 9.5 * 24 * HOUR)
    line = statusline.render(now=NOW, color=False)
    assert "list age unknown, checked 9d ago" in line, line
    assert "list updated" not in line, line
    amber = statusline.render(now=NOW, color=True)
    assert "\033[33mlist age unknown, checked 9d ago" in amber, amber


def test_status_line_keeps_the_age_within_a_day():
    heard(1.1, NOW - 2 * 60)  # the 2026-12-13 04:09 case: 1.1 h + 2 min
    assert "list updated 68m ago" in statusline.render(now=NOW, color=False)
    heard(2.0, NOW - 24 * HOUR)  # exactly one day: still known (26h, amber as before)
    line = statusline.render(now=NOW, color=False)
    assert "list updated 26h ago" in line, line
    heard(2.0, NOW - 24 * HOUR - 1)
    assert "list age unknown, checked 24h ago" in statusline.render(now=NOW, color=False)


def test_status_line_unknown_age_is_never_dropped_when_narrow():
    heard(2.0, NOW - 3 * 24 * HOUR)
    for width in (100, 60, 40, 20):
        assert "list age unknown" in statusline.render(now=NOW, color=False, width=width)


# ── shield report (--json and text) ──────────────────────────────────────
def test_shield_json_reports_checked_hours_and_no_age_after_a_day():
    heard(2.0, NOW - 9.5 * 24 * HOUR)
    data = shield.collect(now=NOW)
    assert data["blocklist"]["checked_hours"] == pytest.approx(228.0)
    assert data["blocklist"]["age_hours"] is None
    assert data["blocklist"]["size"] == 12413


def test_shield_json_keeps_the_age_within_a_day():
    heard(1.1, NOW - 2 * 60)
    data = shield.collect(now=NOW)
    assert data["blocklist"]["age_hours"] == pytest.approx(1.1, abs=0.05)
    assert data["blocklist"]["checked_hours"] == pytest.approx(0.0, abs=0.05)


def test_shield_text_says_when_this_machine_last_checked():
    heard(2.0, NOW - 9.5 * 24 * HOUR)
    text = shield.render(shield.collect(now=NOW), color=False, width=120)
    assert "age unknown, last checked 9 days ago" in text, text
    assert "updated about" not in text, text
    heard(1.1, NOW - 2 * 60)
    text = shield.render(shield.collect(now=NOW), color=False, width=120)
    assert "updated about 1h ago" in text, text


# ── side panel ───────────────────────────────────────────────────────────
PANEL = os.path.join(os.path.dirname(shield.__file__), "claude_plugin", "hooks", "register.tsx")
TYPES = os.path.join(os.path.dirname(shield.__file__), "claude_plugin", "types", "index.d.ts")


def test_panel_uses_the_same_24h_rule_and_reads_checked_hours():
    src = open(PANEL, encoding="utf-8").read()
    match = re.search(r"const AGE_KNOWN_HOURS = (\d+)", src)
    assert match and int(match.group(1)) * 3600 == statusline.LIST_AGE_KNOWN_S
    assert shield.LIST_AGE_KNOWN_HOURS * 3600 == statusline.LIST_AGE_KNOWN_S
    assert "blocklistCheckedHours: num(blocklist.checked_hours)" in src
    assert "age unknown, last checked" in src
    assert "blocklistCheckedHours: number | null" in open(TYPES, encoding="utf-8").read()


def test_shield_json_keeps_every_old_field():
    # schema 1 only ever adds fields; an older panel reading this report still finds
    # size and age_hours, and a newer panel reading an older report gets
    # num(undefined) -> null for checked_hours.
    heard(1.1, NOW - 2 * 60)
    data = json.loads(json.dumps(shield.collect(now=NOW)))
    assert set(data["blocklist"]) == {"size", "age_hours", "checked_hours"}
    assert re.search(r"const num = \(v: unknown\): number \| null =>",
                     open(PANEL, encoding="utf-8").read())
