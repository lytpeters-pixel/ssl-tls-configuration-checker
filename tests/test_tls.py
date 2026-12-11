from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import io
from pathlib import Path
import shutil
import ssl
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab.demo import local_certificate, one_connection
from tls_checker.__main__ import main
from tls_checker.checks import observe_loopback, renewal_check, review_configuration


class ConfigTests(unittest.TestCase):
    def test_declared_legacy_configuration(self):
        report = review_configuration({"minimum_version": "TLSv1.1", "tls12_ciphers": ["AES128-SHA"]})
        self.assertEqual(report["checks"]["protocol_floor"]["status"], "review")
        self.assertEqual(report["checks"]["tls12_cipher_baseline"]["outside_baseline"], ["AES128-SHA"])

    def test_tls13_excludes_tls12_baseline(self):
        report = review_configuration({"minimum_version": "TLSv1.3", "tls12_ciphers": []})
        self.assertEqual(report["checks"]["protocol_floor"]["status"], "pass")
        self.assertEqual(report["checks"]["tls12_cipher_baseline"]["status"], "not_applicable")

    def test_malformed_configuration_is_rejected(self):
        with self.assertRaises(ValueError):
            review_configuration({"minimum_version": "TLSv1.2", "tls12_ciphers": "HIGH"})

    def test_certificate_renewal_boundary(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        end = "Dec 31 00:00:00 2026 GMT"
        self.assertEqual(renewal_check(end, now, 30)["status"], "pass")
        self.assertEqual(renewal_check(end, now, 31)["status"], "review")

    def test_cli_errors_and_out_of_range_ports(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["config", "lab/baseline.json"]), 0)
            with self.assertRaises(SystemExit) as caught:
                main(["config", "lab/absent.json"])
        self.assertEqual(caught.exception.code, 2)
        with TemporaryDirectory() as directory:
            config = Path(directory) / "duplicate.json"
            config.write_text('{"minimum_version":"TLSv1.2","minimum_version":"TLSv1.3","tls12_ciphers":[]}')
            errors = io.StringIO()
            with redirect_stderr(errors), self.assertRaises(SystemExit):
                main(["config", str(config)])
            self.assertIn("duplicate configuration field", errors.getvalue())
        with patch("tls_checker.checks.socket.create_connection") as connect:
            with self.assertRaises(ValueError):
                observe_loopback(0, Path("unused"))
            connect.assert_not_called()


@unittest.skipUnless(shutil.which("openssl"), "requires the openssl CLI for a lab certificate")
class LoopbackTests(unittest.TestCase):
    def check_fixture(self, name):
        with local_certificate(name) as (cert, key):
            try:
                with one_connection(cert, key) as (port, failures):
                    result = observe_loopback(port, cert)
            except PermissionError:
                self.skipTest("execution environment blocks loopback sockets")
        self.assertEqual(failures, [])
        return result

    def test_verified_localhost_handshake(self):
        result = self.check_fixture("localhost")
        self.assertTrue(result["verified"])
        self.assertEqual(result["identity"], "localhost")
        self.assertIn(result["negotiated_protocol"], {"TLSv1.2", "TLSv1.3"})
        self.assertGreaterEqual(result["certificate_renewal"]["whole_days_remaining"], 1)

    def test_mismatched_identity_fails(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.check_fixture("other.invalid")


    def test_untrusted_certificate_fails_even_with_matching_san(self):
        with local_certificate() as (server_cert, server_key), local_certificate() as (unrelated_ca, _):
            try:
                with one_connection(server_cert, server_key) as (port, _):
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        observe_loopback(port, unrelated_ca)
            except PermissionError:
                self.skipTest("execution environment blocks loopback sockets")
