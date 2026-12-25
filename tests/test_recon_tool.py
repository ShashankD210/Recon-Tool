import unittest
from unittest.mock import patch

import recon_tool


class TargetValidationTests(unittest.TestCase):
    def test_normalizes_domain(self):
        result = recon_tool.normalize_target("HTTPS://ExAmPle.COM:8443/path")
        self.assertEqual(result["host"], "example.com")
        self.assertEqual(result["scheme"], "https")
        self.assertEqual(result["port"], 8443)
        self.assertFalse(result["is_ip"])

    def test_accepts_ipv4_and_ipv6(self):
        self.assertTrue(recon_tool.normalize_target("192.0.2.10")["is_ip"])
        self.assertEqual(
            recon_tool.normalize_target("2001:db8::1")["host"], "2001:db8::1"
        )

    def test_rejects_unsupported_scheme_and_credentials(self):
        for target in ("ftp://example.com", "https://user:pass@example.com"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                recon_tool.normalize_target(target)

    def test_rejects_invalid_hostname_and_port(self):
        for target in ("bad host", "https://example.com:99999"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                recon_tool.normalize_target(target)

    def test_subdomain_matching_respects_dns_label_boundary(self):
        self.assertTrue(recon_tool.is_domain_or_subdomain("www.example.com", "example.com"))
        self.assertTrue(recon_tool.is_domain_or_subdomain("example.com", "example.com"))
        self.assertFalse(recon_tool.is_domain_or_subdomain("notexample.com", "example.com"))
        self.assertFalse(recon_tool.is_domain_or_subdomain("example.com.attacker.test", "example.com"))

    def test_active_scan_requires_authorization_even_when_called_as_library(self):
        with self.assertRaisesRegex(ValueError, "explicit authorization"):
            recon_tool.run_recon("127.0.0.1", do_port_scan=True)


if __name__ == "__main__":
    unittest.main()
