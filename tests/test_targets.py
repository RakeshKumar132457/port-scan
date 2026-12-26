"""Unit tests for port specs, target/CIDR expansion, and service lookup."""

from __future__ import annotations

import unittest

from port_scanner.targets import PORT_PRESETS, expand_targets, parse_ports, resolve_service


class TestTargetsAndPorts(unittest.TestCase):
    def test_parse_ports_single_csv_ranges_and_presets(self) -> None:
        self.assertEqual(parse_ports("80"), [80])
        self.assertEqual(parse_ports("443, 22, 80, 22"), [22, 80, 443])
        self.assertEqual(parse_ports("8000-8003"), [8000, 8001, 8002, 8003])
        self.assertEqual(parse_ports("web,22"), sorted({*PORT_PRESETS["web"], 22}))
        self.assertEqual(parse_ports("top"), sorted(PORT_PRESETS["top"]))

    def test_parse_ports_rejects_invalid_specs(self) -> None:
        for bad in ("", "0", "65536", "-5", "abc", "100-50", "80-90-100", "80-"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_ports(bad)

    def test_expand_targets_hosts_ips_and_cidr(self) -> None:
        self.assertEqual(
            expand_targets(["127.0.0.1", "localhost", "127.0.0.1"]),
            ["127.0.0.1", "localhost"],
        )
        self.assertEqual(expand_targets(["127.0.0.1/32"]), ["127.0.0.1"])
        self.assertEqual(expand_targets(["192.0.2.0/31"]), ["192.0.2.0", "192.0.2.1"])
        self.assertEqual(expand_targets(["192.0.2.0/30"]), ["192.0.2.1", "192.0.2.2"])

    def test_expand_targets_validation_and_cidr_cap(self) -> None:
        with self.assertRaises(ValueError):
            expand_targets([])
        with self.assertRaises(ValueError):
            expand_targets(["192.0.2.0/99"])
        with self.assertRaises(ValueError):
            expand_targets(["10.0.0.0/8"], max_cidr_hosts=64)
        with self.assertRaises(ValueError):
            expand_targets(["2001:db8::/64"], max_cidr_hosts=64)

    def test_resolve_service(self) -> None:
        self.assertEqual(resolve_service(22), "ssh")
        self.assertEqual(resolve_service(5432), "postgresql")
        self.assertEqual(resolve_service(65432), "unknown")


if __name__ == "__main__":
    unittest.main()
