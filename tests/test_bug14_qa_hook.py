"""BUG-14, QA explore round (2026-12-21), commit (iii): the hook's wording.

X2-4  One install got two verdicts: "✓ no known threat" and then
      "⚠ … approval needed" for the same package. Now one line per package,
      the worst state, with the blocklist result as a detail.
X2-2  The look-alike question said `stillrunning allow reqeusts` "stops this
      question for good": it handed over the command that silences the
      typosquat warning. It now asks "did you mean `requests`?" and never
      suggests allowing the look-alike.
"""
import pytest

from test_bug51_bug3_lookalike import CVE_CRITICAL, engine, hook  # noqa: F401  (fixture)

CVE_FAILED = {"status": "failed", "why": "offline"}


def _lines_for(out, name):
    """The verdict lines (✓ / ⚠ / ✗) for one package; explanations are not verdicts."""
    marks = ("stillrunning ✓ ", "stillrunning ⚠ ", "stillrunning ✗ ")
    return [line for line in out["lines"]
            if any(mark + name + " " in line for mark in marks)]


@pytest.mark.parametrize("cve", [CVE_FAILED, CVE_CRITICAL], ids=["check-failed", "critical"])
def test_one_install_gets_one_verdict(engine, cve):
    engine["cve"] = cve
    out = hook(engine, "pip install requests==2.31.0")
    assert out["action"] == "ask"
    lines = _lines_for(out, "requests")
    assert len(lines) == 1, lines
    assert "⚠" in lines[0] and "✓" not in lines[0]
    assert "approval needed" in lines[0] and "blocklist: no known threat" in lines[0]


def test_the_one_line_keeps_what_the_blocklist_line_said(engine):
    """The ✓ line it replaces can carry more than "no known threat"."""
    engine["lookup"] = {"status": "ok"}                 # the registry did not answer
    engine["cve"] = CVE_FAILED
    out = hook(engine, "pip install requests==2.31.0")
    lines = _lines_for(out, "requests")
    assert len(lines) == 1, lines
    assert "existence on PyPI NOT verified" in lines[0]
    assert "— approval needed" in lines[0] and "✓" not in lines[0]


def test_a_clean_install_still_gets_its_tick(engine):
    out = hook(engine, "pip install requests==2.31.0")
    lines = _lines_for(out, "requests")
    assert len(lines) == 1 and "✓" in lines[0] and "no known threat" in lines[0]


def test_the_lookalike_question_suggests_the_real_name_never_allowing_the_typo(engine):
    out = hook(engine, "pip install reqeusts")
    assert out["action"] == "ask"
    text = out["reason"] + " ".join(out["lines"])
    assert "did you mean `requests`?" in text.lower()
    assert "allow reqeusts" not in text
    assert "stops this question" not in text
