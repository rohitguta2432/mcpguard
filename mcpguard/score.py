"""MCPGuard scoring — map findings to overall risk grade A–F."""
from __future__ import annotations

from typing import Any

from .rules import Finding, SEVERITIES

# Weight per severity for overall numeric score (higher = worse)
_WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1}

# Grade thresholds (score 0 = clean A)
_GRADE_THRESHOLDS = [
    (0,   "A"),
    (5,   "B"),
    (15,  "C"),
    (30,  "D"),
    (50,  "E"),
]


def grade(findings: list[Finding]) -> str:
    score = sum(_WEIGHTS.get(f.severity, 0) for f in findings)
    letter = "F"
    for threshold, g in _GRADE_THRESHOLDS:
        if score <= threshold:
            letter = g
            break
    return letter


def summary(findings: list[Finding]) -> dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return {
        "total": len(findings),
        "by_severity": counts,
        "grade": grade(findings),
        "has_critical_or_high": any(f.severity in ("critical", "high") for f in findings),
    }
