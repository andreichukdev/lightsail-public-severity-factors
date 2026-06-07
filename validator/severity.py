from __future__ import annotations

ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SCORE = {label: i for i, label in enumerate(ORDER)}

BASE_SEVERITY = "HIGH"
FLOOR = "LOW"        # never hide a confirmed public exposure
CAP = "CRITICAL"


def to_score(label: str) -> int:
    return SCORE[label]


def to_label(score: int) -> str:
    score = max(SCORE[FLOOR], min(SCORE[CAP], score))
    return ORDER[score]


def final_severity(deltas: list[int], base: str = BASE_SEVERITY) -> tuple[str, int]:
    """Return (final_label, total_delta)."""
    total = sum(deltas)
    return to_label(to_score(base) + total), total