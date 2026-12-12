import unittest
from pathlib import Path

from pqc_ready_scanner.scanner import scan_path, scan_text

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


class TestScanner(unittest.TestCase):
    def test_vulnerable_python_fixture(self):
        findings = scan_path(FIXTURES / "vulnerable_app.py")
        rules = {f.rule_id for f in findings}
        self.assertIn("PQC-RSA-001", rules)
        self.assertIn("PQC-ECC-001", rules)
        self.assertIn("PQC-DSA-001", rules)
        self.assertIn("PQC-DH-001", rules)
        self.assertIn("PQC-WEAK-001", rules)
        self.assertIn("PQC-WEAK-002", rules)
        self.assertTrue(all(f.line >= 1 for f in findings))

    def test_vulnerable_js_fixture(self):
        findings = scan_path(FIXTURES / "vulnerable_app.js")
        rules = {f.rule_id for f in findings}
        self.assertIn("PQC-RSA-001", rules)
        self.assertIn("PQC-ECC-002", rules)
        self.assertIn("PQC-WEAK-001", rules)

    def test_clean_fixtures_have_no_findings(self):
        for name in ("clean_app.py", "clean_app.js"):
            findings = scan_path(FIXTURES / name)
            self.assertEqual(findings, [], f"{name} should be clean, got {findings}")

    def test_scan_text_reports_line_numbers(self):
        findings = scan_text("x = 1\nimport hashlib\nhashlib.md5(b'x')\n", "inline.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 3)
        self.assertEqual(findings[0].algorithm, "MD5")
        self.assertFalse(findings[0].quantum_vulnerable)

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_path(FIXTURES / "does_not_exist")


if __name__ == "__main__":
    unittest.main()
