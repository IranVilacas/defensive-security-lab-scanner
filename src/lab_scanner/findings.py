"""Shared finding model used by every checker."""

from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITIES = ("info", "low", "medium", "high")
_SEVERITY_WEIGHT = {"info": 0, "low": 2, "medium": 6, "high": 15}


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str  # info | low | medium | high
    title_pt: str
    title_en: str
    recommendation_pt: str
    recommendation_en: str
    owasp: str = ""
    evidence: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {self.severity}")

    def to_dict(self) -> dict:
        return asdict(self)


def score(findings: list[Finding]) -> int:
    """Simple 0-100 posture score: 100 minus weighted findings."""
    return max(0, 100 - sum(_SEVERITY_WEIGHT[f.severity] for f in findings))
