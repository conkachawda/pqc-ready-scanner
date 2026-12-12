import unittest

from pqc_ready_scanner.scanner import Finding
from pqc_ready_scanner.scoring import score_finding, score_findings


def _finding(severity="critical", quantum=True, algorithm="RSA"):
    return Finding(
        file="x.py",
        line=1,
        rule_id="TEST",
        algorithm=algorithm,
        severity=severity,
        quantum_vulnerable=quantum,
        context="test",
        recommendation="test",
    )


class TestScoring(unittest.TestCase):
    def test_critical_high_sensitivity_long_retention(self):
        scored = score_finding(_finding(), sensitivity=5, retention_years=10)
        self.assertEqual(scored.score, 100)
        self.assertEqual(scored.band, "critical")

    def test_score_increases_with_sensitivity_and_retention(self):
        low = score_finding(_finding(), sensitivity=1, retention_years=0)
        high = score_finding(_finding(), sensitivity=5, retention_years=10)
        self.assertLess(low.score, high.score)

    def test_classical_weakness_capped_below_hndl(self):
        scored = score_finding(
            _finding(severity="medium", quantum=False, algorithm="MD5"),
            sensitivity=5,
            retention_years=20,
        )
        self.assertLessEqual(scored.score, 49)

    def test_invalid_sensitivity_raises(self):
        with self.assertRaises(ValueError):
            score_finding(_finding(), sensitivity=9)

    def test_score_findings_sorted_descending(self):
        findings = [
            _finding(severity="low"),
            _finding(severity="critical"),
            _finding(severity="medium"),
        ]
        scores = [s.score for s in score_findings(findings)]
        self.assertEqual(scores, sorted(scores, reverse=True))


if __name__ == "__main__":
    unittest.main()
