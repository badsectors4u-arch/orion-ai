"""Security score and severity helpers. The score is a fixed formula over real findings,
never an AI opinion, so the same findings always give the same score."""
SEVERITIES = ("critical", "high", "medium", "low", "info")
WEIGHTS = {"critical": 15, "high": 8, "medium": 3, "low": 1, "info": 0}


def bump(severity: str) -> str:
    """One level more severe (used for services exposed on public addresses)."""
    i = SEVERITIES.index(severity)
    return SEVERITIES[max(0, i - 1)] if severity != "info" else "low"


def score_from_counts(counts: dict) -> int:
    penalty = sum(WEIGHTS[s] * int(counts.get(s, 0) or 0) for s in SEVERITIES)
    return max(0, 100 - penalty)


def empty_counts() -> dict:
    return {s: 0 for s in SEVERITIES}
