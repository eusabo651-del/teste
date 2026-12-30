import plistlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import web_panel
from web_panel import build_ios_mobileconfig, validate_profile


class WebPanelProfileTests(unittest.TestCase):
    def test_accepts_valid_ipv4_profile(self):
        self.assertEqual(
            validate_profile({"name": "LAN", "host": "0.0.0.0", "port": 7777}),
            {"name": "LAN", "host": "0.0.0.0", "port": 7777},
        )

    def test_rejects_empty_or_long_name(self):
        for name in ("", " " * 41):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_profile({"name": name, "host": "127.0.0.1", "port": 7777})

    def test_rejects_non_ip_and_ipv6_hosts(self):
        for host in ("example.com", "::1"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                validate_profile({"name": "Local", "host": host, "port": 7777})

    def test_rejects_invalid_ports(self):
        for port in (0, 65536, True, "7777"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                validate_profile({"name": "Local", "host": "127.0.0.1", "port": port})

    def test_ios_profile_contains_ca_and_http_proxy_settings(self):
        profile = plistlib.loads(
            build_ios_mobileconfig("Home Wi-Fi", "192.168.1.10", 7777, b"\x30\x00")
        )
        ca, wifi = profile["PayloadContent"]
        self.assertEqual(ca["PayloadType"], "com.apple.security.root")
        self.assertEqual(ca["PayloadContent"], b"\x30\x00")
        self.assertEqual(wifi["PayloadType"], "com.apple.wifi.managed")
        self.assertEqual(wifi["SSID_STR"], "Home Wi-Fi")
        self.assertEqual(wifi["ProxyType"], "Manual")
        self.assertEqual(wifi["ProxyServer"], "192.168.1.10")
        self.assertEqual(wifi["ProxyServerPort"], 7777)

    def test_ios_profile_rejects_non_reachable_proxy_addresses(self):
        for address in ("0.0.0.0", "127.0.0.1", "::1", "proxy.example"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                build_ios_mobileconfig("Home Wi-Fi", address, 7777, b"\x30\x00")


class WebPanelCertificateDownloadTests(unittest.TestCase):
    def test_certificate_download_requires_token_and_returns_pem(self):
        with tempfile.TemporaryDirectory() as directory:
            certificate = Path(directory) / "mitmproxy-ca-cert.pem"
            certificate.write_bytes(b"public certificate")
            state = web_panel.PanelState()
            with patch.object(web_panel, "CERTIFICATE", certificate):
                server = ThreadingHTTPServer(("127.0.0.1", 0), web_panel.Handler)
                server.state = state
                server.token = "test-token"
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                url = f"http://127.0.0.1:{server.server_port}/api/certificate"
                try:
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(url)
                    self.assertEqual(error.exception.code, 401)
                    request = urllib.request.Request(
                        url, headers={"X-Panel-Token": "test-token"}
                    )
                    with urllib.request.urlopen(request) as response:
                        self.assertEqual(response.read(), b"public certificate")
                        self.assertIn(
                            "mitmproxy-ca-cert.pem",
                            response.headers["Content-Disposition"],
                        )
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=2)
                    state.close()


if __name__ == "__main__":
    unittest.main()
