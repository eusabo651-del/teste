import unittest

from web_panel import validate_profile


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


if __name__ == "__main__":
    unittest.main()
