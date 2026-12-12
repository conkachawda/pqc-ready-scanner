import unittest

from pqc_ready_scanner.tls_check import TLSObservation, classify_tls, inspect_tls


class TestTLSClassification(unittest.TestCase):
    def test_legacy_protocol_is_critical(self):
        obs = TLSObservation(host="x", port=443, protocol="TLSv1.1", cipher="X")
        self.assertEqual(classify_tls(obs).band, "critical")

    def test_tls13_without_pqc_group_is_medium(self):
        obs = TLSObservation(host="x", port=443, protocol="TLSv1.3", cipher="X")
        assessment = classify_tls(obs)
        self.assertEqual(assessment.band, "medium")
        self.assertTrue(any("no post-quantum" in f for f in assessment.findings))

    def test_tls13_with_pqc_group_is_low(self):
        obs = TLSObservation(
            host="x",
            port=443,
            protocol="TLSv1.3",
            cipher="X",
            pqc_groups_observed=["X25519MLKEM768"],
        )
        self.assertEqual(classify_tls(obs).band, "low")

    def test_rsa_certificate_flagged(self):
        obs = TLSObservation(
            host="x", port=443, protocol="TLSv1.3", cipher="X", cert_key_algorithm="RSA"
        )
        assessment = classify_tls(obs)
        self.assertEqual(assessment.band, "high")
        self.assertTrue(any("ML-DSA" in f for f in assessment.findings))

    def test_connection_error_is_unknown_not_exception(self):
        obs = inspect_tls("nonexistent.invalid", 443, timeout=2.0)
        self.assertIsNotNone(obs.error)
        self.assertEqual(classify_tls(obs).band, "unknown")


if __name__ == "__main__":
    unittest.main()
