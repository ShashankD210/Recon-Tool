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


class HistoryAndAssessmentTests(unittest.TestCase):
    def test_history_detects_added_and_removed_subdomains(self):
        import tempfile
        from pathlib import Path
        from recon_history import record_scan
        with tempfile.TemporaryDirectory() as directory:
            db = str(Path(directory) / "history.sqlite3")
            first = record_scan({"host": "example.com", "subdomains_found": ["a.example.com", "b.example.com"]}, db)
            second = record_scan({"host": "example.com", "subdomains_found": ["b.example.com", "c.example.com"]}, db)
            self.assertIsNone(first["previous_scan"])
            self.assertEqual(second["added_subdomains"], ["c.example.com"])
            self.assertEqual(second["removed_subdomains"], ["a.example.com"])
            self.assertEqual(second["current_subdomain_count"], 2)

    def test_assessment_is_bounded_and_explains_indicators(self):
        from recon_history import assess_report
        result = assess_report({
            "http": {"https": {"headers": {}}},
            "port_scan": {str(port): "service" for port in (21, 23, 445, 3306, 5432, 6379, 27017)},
        })
        self.assertLessEqual(result["score"], 100)
        self.assertEqual(result["band"], "high")
        self.assertIn("not a vulnerability scan", result["method"])

    def test_assessment_handles_missing_data(self):
        from recon_history import assess_report
        result = assess_report({})
        self.assertEqual(result["band"], "low")
        self.assertGreater(result["score"], 0)


class BoundedNetworkInputTests(unittest.TestCase):
    class FakeResponse:
        status_code = 200
        headers = {}
        encoding = "utf-8"

        def __init__(self, chunks):
            self.chunks = chunks
            self.closed = False

        def raise_for_status(self):
            return None

        def iter_content(self, chunk_size=1):
            return iter(self.chunks)

        def close(self):
            self.closed = True

    @patch("recon_tool.requests.get")
    def test_ct_lookup_caps_response_and_disables_redirects(self, mocked_get):
        import json
        payload = json.dumps([
            {"name_value": "www.example.com\n*.example.com"},
            {"name_value": "notexample.com"},
        ]).encode()
        response = self.FakeResponse([payload])
        mocked_get.return_value = response

        self.assertEqual(
            recon_tool.get_subdomains_crtsh("example.com"),
            ["example.com", "www.example.com"],
        )
        self.assertTrue(response.closed)
        self.assertFalse(mocked_get.call_args.kwargs["allow_redirects"])
        self.assertTrue(mocked_get.call_args.kwargs["stream"])

    @patch("recon_tool.requests.get")
    def test_ct_lookup_rejects_oversized_response(self, mocked_get):
        response = self.FakeResponse([b"x" * (recon_tool.MAX_CT_RESPONSE_BYTES + 1)])
        mocked_get.return_value = response

        result = recon_tool.get_subdomains_crtsh("example.com")
        self.assertIn("exceeded size limit", result["error"])
        self.assertTrue(response.closed)

    @patch("recon_tool.requests.Session.get")
    def test_well_known_requests_bracket_ipv6_literals(self, mocked_get):
        response = self.FakeResponse([])
        response.status_code = 404
        mocked_get.return_value = response

        recon_tool.get_well_known_files(
            "2606:4700:4700::1111", schemes=["https"]
        )
        self.assertEqual(
            mocked_get.call_args_list[0].args[0],
            "https://[2606:4700:4700::1111]/robots.txt",
        )
        self.assertEqual(
            mocked_get.call_args_list[0].kwargs["headers"]["Host"],
            "[2606:4700:4700::1111]",
        )


class ShodanResponseHardeningTests(unittest.TestCase):
    class FakeResponse:
        status_code = 200

        def __init__(self, chunks):
            self.chunks = chunks
            self.closed = False

        def raise_for_status(self):
            return None

        def iter_content(self, chunk_size=1):
            return iter(self.chunks)

        def close(self):
            self.closed = True

    @patch("recon_tool.requests.get")
    def test_shodan_lookup_is_bounded_and_validates_response(self, mocked_get):
        import json
        payload = json.dumps({
            "org": "Example", "ports": [80, "443", 22],
            "hostnames": ["example.com", 123], "vulns": ["CVE-2024-0001"],
            "data": [{"port": 443, "product": "https"}, "invalid"],
        }).encode()
        response = self.FakeResponse([payload])
        mocked_get.return_value = response

        result = recon_tool.get_shodan_info("192.0.2.1", "secret-key")

        self.assertEqual(result["ports"], [80, 22])
        self.assertEqual(result["hostnames"], ["example.com"])
        self.assertEqual(len(result["services"]), 1)
        self.assertTrue(response.closed)
        kwargs = mocked_get.call_args.kwargs
        self.assertEqual(kwargs["params"], {"key": "secret-key"})
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["stream"])

    @patch("recon_tool.requests.get")
    def test_shodan_lookup_rejects_oversized_response(self, mocked_get):
        response = self.FakeResponse([
            b"x" * (recon_tool.MAX_SHODAN_RESPONSE_BYTES + 1)
        ])
        mocked_get.return_value = response

        result = recon_tool.get_shodan_info("192.0.2.1", "secret-key")

        self.assertIn("exceeded size limit", result["error"])
        self.assertTrue(response.closed)

    @patch("recon_tool.requests.get")
    def test_shodan_request_errors_do_not_expose_api_key(self, mocked_get):
        import requests
        mocked_get.side_effect = requests.ConnectionError(
            "failed https://api.shodan.io/?key=secret-key"
        )

        result = recon_tool.get_shodan_info("192.0.2.1", "secret-key")

        self.assertNotIn("secret-key", result["error"])
        self.assertIn("ConnectionError", result["error"])

    @patch("recon_tool.requests.get")
    def test_shodan_rejects_non_object_json(self, mocked_get):
        response = self.FakeResponse([b'["unexpected"]'])
        mocked_get.return_value = response

        result = recon_tool.get_shodan_info("192.0.2.1", "secret-key")

        self.assertIn("JSON object", result["error"])
        self.assertTrue(response.closed)



class ActivePortScannerValidationTests(unittest.TestCase):
    @patch("recon_tool.socket.socket")
    def test_scanner_uses_ipv6_socket_and_endpoint(self, mocked_socket):
        fake_socket = mocked_socket.return_value.__enter__.return_value
        fake_socket.connect_ex.return_value = 0

        result = recon_tool.scan_ports("2001:db8::1", ports={443: "HTTPS"}, allow_private=True)

        self.assertEqual(result, {443: "HTTPS"})
        mocked_socket.assert_called_once_with(recon_tool.socket.AF_INET6, recon_tool.socket.SOCK_STREAM)
        self.assertEqual(fake_socket.connect_ex.call_args.args[0], ("2001:db8::1", 443, 0, 0))

    def test_scanner_rejects_non_ip_and_invalid_limits(self):
        cases = [
            ("example.com", {}, 1.5, 10),
            ("192.0.2.1", {0: "invalid"}, 1.5, 10),
            ("192.0.2.1", {70000: "invalid"}, 1.5, 10),
            ("192.0.2.1", {80: "HTTP"}, 0, 10),
            ("192.0.2.1", {80: "HTTP"}, 31, 10),
            ("192.0.2.1", {80: "HTTP"}, 1.5, 101),
            ("192.0.2.1", {}, 1.5, 10),
        ]
        for ip, ports, timeout, workers in cases:
            with self.subTest(ip=ip, ports=ports, timeout=timeout, workers=workers):
                with self.assertRaises(ValueError):
                    recon_tool.scan_ports(ip, ports=ports, timeout=timeout, max_workers=workers)

    @patch("recon_tool.socket.socket")
    def test_scanner_keeps_ipv4_socket_behavior(self, mocked_socket):
        fake_socket = mocked_socket.return_value.__enter__.return_value
        fake_socket.connect_ex.return_value = 0

        self.assertEqual(
            recon_tool.scan_ports("192.0.2.10", ports={80: "HTTP"}, allow_private=True),
            {80: "HTTP"},
        )
        mocked_socket.assert_called_once_with(recon_tool.socket.AF_INET, recon_tool.socket.SOCK_STREAM)
        self.assertEqual(fake_socket.connect_ex.call_args.args[0], ("192.0.2.10", 80))



class ActiveScanAddressPolicyTests(unittest.TestCase):
    def test_blocks_loopback_link_local_unspecified_multicast_and_reserved(self):
        blocked = (
            "127.0.0.1", "::1", "169.254.10.20", "fe80::1",
            "0.0.0.0", "::", "224.0.0.1", "ff02::1",
            "240.0.0.1",
        )
        for address in blocked:
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    recon_tool.validate_scan_address(address, allow_private=True)

    def test_private_ipv4_and_ipv6_require_explicit_opt_in(self):
        for address in ("10.1.2.3", "172.16.1.2", "192.168.1.2", "fd12::1"):
            with self.subTest(address=address):
                with self.assertRaisesRegex(ValueError, "Private-network"):
                    recon_tool.validate_scan_address(address)
                self.assertEqual(
                    recon_tool.validate_scan_address(address, allow_private=True).compressed,
                    recon_tool.ipaddress.ip_address(address).compressed,
                )

    def test_ipv4_mapped_ipv6_cannot_bypass_private_or_loopback_policy(self):
        with self.assertRaisesRegex(ValueError, "Private-network"):
            recon_tool.validate_scan_address("::ffff:192.168.1.10")
        with self.assertRaises(ValueError):
            recon_tool.validate_scan_address("::ffff:127.0.0.1", allow_private=True)

    def test_public_address_is_allowed_without_private_opt_in(self):
        self.assertEqual(
            recon_tool.validate_scan_address("8.8.8.8").compressed, "8.8.8.8"
        )

    @patch("recon_tool.scan_ports")
    @patch("recon_tool.get_well_known_files", return_value={})
    @patch("recon_tool.get_http_info", return_value={})
    @patch("recon_tool.get_subdomains_crtsh", return_value=[])
    @patch("recon_tool.get_dns_records", return_value={
        "A": ["8.8.8.8", "127.0.0.1"], "AAAA": []
    })
    @patch("recon_tool.get_whois", return_value={})
    def test_dns_mixed_public_and_loopback_answers_abort_scan(
        self, _whois, _dns, _ct, _http, _files, mocked_scan
    ):
        with self.assertRaisesRegex(ValueError, "loopback"):
            recon_tool.run_recon(
                "example.com", do_port_scan=True, authorized=True
            )
        mocked_scan.assert_not_called()

    @patch("recon_tool.scan_ports", return_value={})
    @patch("recon_tool.get_well_known_files", return_value={})
    @patch("recon_tool.get_http_info", return_value={})
    @patch("recon_tool.get_subdomains_crtsh", return_value=[])
    @patch("recon_tool.get_dns_records", return_value={"A": ["192.168.1.5"], "AAAA": []})
    @patch("recon_tool.get_whois", return_value={})
    def test_private_dns_target_requires_and_accepts_explicit_opt_in(
        self, _whois, _dns, _ct, _http, _files, mocked_scan
    ):
        with self.assertRaisesRegex(ValueError, "Private-network"):
            recon_tool.run_recon(
                "example.com", do_port_scan=True, authorized=True
            )
        mocked_scan.assert_not_called()
        recon_tool.run_recon(
            "example.com", do_port_scan=True, authorized=True,
            allow_private_targets=True,
        )
        mocked_scan.assert_called_once_with(
            "192.168.1.5", allow_private=True
        )



class PassiveHttpAddressPolicyTests(unittest.TestCase):
    @patch("recon_tool.socket.getaddrinfo")
    def test_public_dns_answers_are_allowed(self, mocked_resolve):
        mocked_resolve.return_value = [
            (recon_tool.socket.AF_INET, recon_tool.socket.SOCK_STREAM, 6, "",
             ("8.8.8.8", 0)),
            (recon_tool.socket.AF_INET6, recon_tool.socket.SOCK_STREAM, 6, "",
             ("2001:4860:4860::8888", 0, 0, 0)),
        ]
        self.assertEqual(
            recon_tool.validate_http_target("example.com"),
            ["2001:4860:4860::8888", "8.8.8.8"],
        )

    @patch("recon_tool.socket.getaddrinfo")
    def test_mixed_public_and_private_dns_answers_are_rejected(self, mocked_resolve):
        mocked_resolve.return_value = [
            (recon_tool.socket.AF_INET, recon_tool.socket.SOCK_STREAM, 6, "",
             ("8.8.8.8", 0)),
            (recon_tool.socket.AF_INET, recon_tool.socket.SOCK_STREAM, 6, "",
             ("192.168.1.20", 0)),
        ]
        with self.assertRaisesRegex(ValueError, "Private-network"):
            recon_tool.validate_http_target("example.com")

    @patch("recon_tool.socket.getaddrinfo")
    def test_loopback_and_link_local_are_rejected_even_with_private_opt_in(self, mocked_resolve):
        for address in ("127.0.0.1", "169.254.1.1", "::1", "fe80::1"):
            with self.subTest(address=address):
                mocked_resolve.return_value = [
                    (recon_tool.socket.AF_INET, recon_tool.socket.SOCK_STREAM, 6, "",
                     (address, 0)),
                ]
                with self.assertRaises(ValueError):
                    recon_tool.validate_http_target("example.com", allow_private=True)

    @patch("recon_tool.socket.getaddrinfo")
    def test_private_http_target_requires_explicit_opt_in(self, mocked_resolve):
        mocked_resolve.return_value = [
            (recon_tool.socket.AF_INET, recon_tool.socket.SOCK_STREAM, 6, "",
             ("10.20.30.40", 0)),
        ]
        with self.assertRaisesRegex(ValueError, "Private-network"):
            recon_tool.validate_http_target("internal.example")
        self.assertEqual(
            recon_tool.validate_http_target("internal.example", allow_private=True),
            ["10.20.30.40"],
        )

    def test_literal_private_target_requires_opt_in(self):
        with self.assertRaisesRegex(ValueError, "Private-network"):
            recon_tool.validate_http_target("192.168.1.10")
        self.assertEqual(
            recon_tool.validate_http_target("192.168.1.10", allow_private=True),
            ["192.168.1.10"],
        )

    @patch("recon_tool.get_well_known_files")
    @patch("recon_tool.get_http_info")
    @patch("recon_tool.socket.getaddrinfo")
    @patch("recon_tool.get_whois", return_value={})
    @patch("recon_tool.get_reverse_dns", return_value=None)
    def test_loopback_ip_skips_all_http_requests(
        self, _reverse, _whois, _resolve, mocked_http, mocked_files
    ):
        report = recon_tool.run_recon("127.0.0.1")
        mocked_http.assert_not_called()
        mocked_files.assert_not_called()
        self.assertIn("blocked", report["http"]["https"]["error"].lower())


class PrivateReportFilePermissionTests(unittest.TestCase):
    def test_existing_report_files_are_restricted_when_overwritten(self):
        import os
        import stat
        import tempfile

        if not hasattr(os, "fchmod"):
            self.skipTest("file-descriptor permission changes are unavailable")

        with tempfile.TemporaryDirectory() as directory:
            json_path = os.path.join(directory, "report.json")
            html_path = os.path.join(directory, "report.html")
            for path in (json_path, html_path):
                with open(path, "w", encoding="utf-8") as output:
                    output.write("previous contents")
                os.chmod(path, 0o644)

            recon_tool.write_reports(
                {"host": "example.com"},
                json_path=json_path,
                html_path=html_path,
            )

            for path in (json_path, html_path):
                with self.subTest(path=path):
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)



class PrivateHistoryDatabaseTests(unittest.TestCase):
    def test_database_is_private_before_sqlite_opens_it(self):
        import os
        import stat
        import tempfile
        from pathlib import Path
        import recon_history

        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "history.sqlite3"
            database.touch()
            os.chmod(database, 0o644)
            original_connect = recon_history.sqlite3.connect

            def verify_permissions_before_connect(path, *args, **kwargs):
                mode = stat.S_IMODE(os.stat(path).st_mode)
                self.assertEqual(mode, 0o600)
                return original_connect(path, *args, **kwargs)

            with patch("recon_history.sqlite3.connect", side_effect=verify_permissions_before_connect):
                recon_history.record_scan(
                    {"host": "example.com", "subdomains_found": ["www.example.com"]},
                    str(database),
                )

            self.assertEqual(stat.S_IMODE(os.stat(database).st_mode), 0o600)

    @unittest.skipUnless(hasattr(__import__("os"), "symlink"), "symlinks unavailable")
    def test_database_symlink_is_rejected(self):
        import os
        import tempfile
        from pathlib import Path
        import recon_history

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.sqlite3"
            link = Path(directory) / "history.sqlite3"
            target.touch()
            link.symlink_to(target)
            with self.assertRaises(OSError):
                recon_history.record_scan({"host": "example.com"}, str(link))



class PinnedHttpConnectionTests(unittest.TestCase):
    class FakeResponse:
        status_code = 200
        headers = {"Server": "test"}
        encoding = "utf-8"

        def close(self):
            self.closed = True

        def iter_content(self, chunk_size=1):
            return iter([])

    @patch("recon_tool.requests.Session.get")
    @patch("recon_tool.socket.getaddrinfo")
    def test_dns_is_resolved_once_and_connection_uses_validated_ip(
        self, mocked_resolve, mocked_get
    ):
        mocked_resolve.return_value = [
            (recon_tool.socket.AF_INET, recon_tool.socket.SOCK_STREAM, 6, "",
             ("8.8.8.8", 0)),
        ]
        response = self.FakeResponse()
        mocked_get.return_value = response

        addresses = recon_tool.validate_http_target("example.com")
        result = recon_tool.get_http_info(
            "example.com", schemes=["https"], addresses=addresses
        )

        self.assertEqual(mocked_resolve.call_count, 1)
        self.assertEqual(result["https"]["status_code"], 200)
        self.assertEqual(mocked_get.call_args.args[0], "https://8.8.8.8")
        self.assertEqual(
            mocked_get.call_args.kwargs["headers"]["Host"], "example.com"
        )
        self.assertFalse(mocked_get.call_args.kwargs["allow_redirects"])
        self.assertTrue(mocked_get.call_args.kwargs["stream"])

    def test_tls_adapter_preserves_original_sni_and_certificate_hostname(self):
        adapter = recon_tool._PinnedTLSAdapter("example.com")
        try:
            pool_kwargs = adapter.poolmanager.connection_pool_kw
            self.assertEqual(pool_kwargs["server_hostname"], "example.com")
            self.assertEqual(pool_kwargs["assert_hostname"], "example.com")
        finally:
            adapter.close()

    @patch("recon_tool.requests.Session.get")
    def test_pinned_request_falls_back_only_to_another_validated_ip(
        self, mocked_get
    ):
        import requests
        response = self.FakeResponse()
        mocked_get.side_effect = [requests.ConnectionError("first IP failed"), response]

        session, returned = recon_tool._pinned_get(
            "https://example.com/path", "example.com",
            ["8.8.8.8", "1.1.1.1"], headers={"User-Agent": "test"},
            allow_redirects=False, stream=True,
        )
        try:
            self.assertIs(returned, response)
            self.assertEqual(
                [call.args[0] for call in mocked_get.call_args_list],
                ["https://8.8.8.8/path", "https://1.1.1.1/path"],
            )
            self.assertEqual(
                mocked_get.call_args_list[1].kwargs["headers"]["Host"],
                "example.com",
            )
        finally:
            session.close()




class PinnedTlsIntegrationTests(unittest.TestCase):
    def test_https_uses_original_sni_and_verifies_original_hostname(self):
        import http.server
        import ipaddress
        import shutil
        import ssl
        import subprocess
        import tempfile
        import threading
        from pathlib import Path
        from unittest.mock import patch

        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("OpenSSL executable is unavailable")

        with tempfile.TemporaryDirectory() as directory:
            cert = Path(directory) / "server.crt"
            key = Path(directory) / "server.key"
            subprocess.run(
                [
                    openssl, "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-subj", "/CN=example.test",
                    "-addext", "subjectAltName=DNS:example.test",
                ],
                check=True, capture_output=True, text=True,
            )

            observed = {"sni": None, "host": None}

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    observed["host"] = self.headers.get("Host")
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

                def log_message(self, *_args):
                    pass

            server = http.server.ThreadingHTTPServer(
                ("127.0.0.1", 0), Handler
            )
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(str(cert), str(key))
            server_context.set_servername_callback(
                lambda _sock, name, _context: observed.update(sni=name)
            )
            server.socket = server_context.wrap_socket(
                server.socket, server_side=True
            )
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()

            session = None
            response = None
            try:
                port = server.server_address[1]
                # The production policy correctly rejects loopback. This test
                # substitutes only the address-policy function so it can run a
                # real local TLS server while exercising the actual pinned
                # Requests/urllib3 transport and certificate verification.
                with patch(
                    "recon_tool.validate_destination_address",
                    side_effect=lambda address, **_kwargs: ipaddress.ip_address(address),
                ):
                    session, response = recon_tool._pinned_get(
                        f"https://example.test:{port}/health",
                        "example.test",
                        ["127.0.0.1"],
                        verify=str(cert),
                        timeout=(2, 2),
                        allow_redirects=False,
                    )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.content, b"ok")
                self.assertEqual(observed["sni"], "example.test")
                self.assertEqual(observed["host"], f"example.test:{port}")
                self.assertFalse(session.trust_env)
            finally:
                if response is not None:
                    response.close()
                if session is not None:
                    session.close()
                server.shutdown()
                server.server_close()
                worker.join(timeout=2)
