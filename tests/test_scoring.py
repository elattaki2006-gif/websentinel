import pytest

from app.scanner.models import Finding, Severity, passed
from app.scanner.scoring import compute_score, summarize


def problem(severity):
    return Finding(check_id=f"x.{severity}", title="t", category="headers", severity=severity)


def test_aucun_probleme():
    score = compute_score([passed("a", "ok", "headers")])
    assert (score["value"], score["grade"]) == (100, "A+")


@pytest.mark.parametrize(
    "severities, value, grade",
    [
        ([Severity.LOW], 97, "A+"),
        ([Severity.MEDIUM], 92, "A"),             # A+ interdit avec un probleme moyen
        ([Severity.HIGH], 85, "B"),               # plafond B
        ([Severity.CRITICAL], 75, "D"),           # plafond D
        ([Severity.MEDIUM] * 4, 68, "C"),
        ([Severity.INFO] * 10, 100, "A+"),        # les informations ne penalisent pas
        ([Severity.CRITICAL] * 5, 0, "F"),
    ],
)
def test_bareme(severities, value, grade):
    score = compute_score([problem(s) for s in severities])
    assert (score["value"], score["grade"]) == (value, grade)


def test_resume():
    counts = summarize([problem(Severity.HIGH), problem(Severity.LOW), passed("a", "ok", "tls")])
    assert counts["high"] == 1 and counts["low"] == 1 and counts["passed"] == 1 and counts["problems"] == 2
