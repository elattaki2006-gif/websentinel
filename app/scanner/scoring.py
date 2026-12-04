"""Score /100 et note de A+ a F (bareme detaille sur la page Documentation)."""

from __future__ import annotations

from .models import Finding, Severity

PENALTIES = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

GRADES = [
    (95, "A+", "Excellent"),
    (85, "A", "Très bon"),
    (70, "B", "Bon"),
    (55, "C", "Moyen"),
    (40, "D", "Insuffisant"),
    (25, "E", "Mauvais"),
    (0, "F", "Critique"),
]
GRADE_ORDER = [g[1] for g in GRADES]
CAPS = {Severity.CRITICAL: "D", Severity.HIGH: "B", Severity.MEDIUM: "A"}


def _label(grade: str) -> str:
    return next(label for _, g, label in GRADES if g == grade)


def compute_score(findings: list[Finding]) -> dict:
    problems = [f for f in findings if not f.passed]
    penalty = sum(PENALTIES[f.severity] for f in problems)
    value = max(0, 100 - penalty)

    grade = next(g for threshold, g, _ in GRADES if value >= threshold)
    capped_by = None
    for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM):
        if any(f.severity == severity for f in problems):
            cap = CAPS[severity]
            if GRADE_ORDER.index(grade) < GRADE_ORDER.index(cap):
                grade, capped_by = cap, severity
            break

    return {
        "value": value,
        "grade": grade,
        "label": _label(grade),
        "penalty": penalty,
        "capped_by": capped_by,
    }


def summarize(findings: list[Finding]) -> dict:
    counts = {s: 0 for s in Severity.ALL}
    counts["passed"] = 0
    for f in findings:
        if f.passed:
            counts["passed"] += 1
        else:
            counts[f.severity] += 1
    counts["problems"] = sum(counts[s] for s in Severity.ALL)
    return counts
