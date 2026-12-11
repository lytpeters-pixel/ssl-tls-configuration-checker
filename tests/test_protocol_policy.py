from datetime import datetime, timezone
import unittest

from tls_checker.checks import renewal_check, review_configuration


class ProtocolPolicyTests(unittest.TestCase):
    def test_modern_and_compatibility_ceilings(self):
        policy = {"minimum_version": "TLSv1.2", "tls12_ciphers": ["ECDHE-RSA-AES128-GCM-SHA256"]}
        modern = review_configuration(dict(policy, maximum_version="TLSv1.3"))
        compatibility = review_configuration(dict(policy, maximum_version="TLSv1.2"))
        self.assertEqual(modern["checks"]["protocol_ceiling"]["status"], "pass")
        self.assertEqual(compatibility["checks"]["protocol_ceiling"]["status"], "review")

    def test_reversed_and_invalid_protocol_bounds(self):
        for bound in ["TLSv1.1", "unsupported", None]:
            with self.subTest(maximum=bound), self.assertRaises(ValueError):
                review_configuration({"minimum_version": "TLSv1.2",
                                      "maximum_version": bound, "tls12_ciphers": []})

    def test_expiry_status_is_distinct_from_renewal_warning(self):
        now = datetime(2026, 12, 31, tzinfo=timezone.utc)
        self.assertEqual(renewal_check("Dec 31 00:00:00 2026 GMT", now, 0)["status"], "expired")
        self.assertEqual(renewal_check("Jan  5 00:00:00 2027 GMT", now, 30)["status"], "review")
