"""Harvest-now-decrypt-later exposure scoring.

Score = severity weight, scaled by data sensitivity (1–5) and the
retention horizon of the protected data. Deliberately simple and
explainable for v0.1; calibrate with real inventories in v0.2.
"""

from __future__ import annotations

from dataclasses import dataclass

from .scanner import Finding

SEVERITY_WEIGHTS = {"critical": 40, "high": 30, "medium": 15, "low": 5}


@dataclass(frozen=True)
class ScoredFinding:
    finding: Finding
    score: int  # 0-100
    band: str  # critical | high | medium | low
    rationale: str


def _band(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def score_finding(finding: Finding, sensitivity: int = 3, retention_years: float = 5.0) -> ScoredFinding:
    """Score one finding. Sensitivity is 1 (public) to 5 (highly sensitive)."""
    if not 1 <= sensitivity <= 5:
        raise ValueError("sensitivity must be between 1 and 5")
    if retention_years < 0:
        raise ValueError("retention_years must be >= 0")
    base = SEVERITY_WEIGHTS.get(finding.severity, 5)
    if not finding.quantum_vulnerable:
        # Classical weaknesses still matter, but they are not HNDL exposure.
        score = min(49, base + sensitivity * 2)
        rationale = "Classical weakness; fix on normal hygiene timeline."
        return ScoredFinding(finding, score, _band(score), rationale)
    sensitivity_points = sensitivity * 6  # 6..30
    retention_points = min(30, int(retention_years * 3))  # caps at 10 years
    score = min(100, base + sensitivity_points + retention_points)
    rationale = (
        f"{finding.algorithm} is quantum-vulnerable; sensitivity {sensitivity}/5 "
        f"and {retention_years:g}-year retention drive harvest-now-decrypt-later exposure."
    )
    return ScoredFinding(finding, score, _band(score), rationale)


def score_findings(
    findings: list[Finding], sensitivity: int = 3, retention_years: float = 5.0
) -> list[ScoredFinding]:
    scored = [score_finding(f, sensitivity, retention_years) for f in findings]
    return sorted(scored, key=lambda s: s.score, reverse=True)
