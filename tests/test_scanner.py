"""Async loopback integration and unit tests for the TCP scanner engine."""

from __future__ import annotations

import asyncio
import socket
import unittest

from port_scanner.models import PortResult, PortState
from port_scanner.scanner import ScanConfig, scan_targets


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestAsyncScanner(unittest.IsolatedAsyncioTestCase):
    async def test_detects_open_banner_http_probe_and_closed_ports(self) -> None:
        # 1. Server that immediately greets (SSH-style passive banner)
        async def greet_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(b"SSH-2.0-TestBanner\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        # 2. Server that responds to HTTP HEAD probe
        async def http_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await reader.read(128)
            writer.write(b"HTTP/1.0 200 OK\r\nServer: TestHTTP\r\n\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        srv_greet = await asyncio.start_server(greet_handler, "127.0.0.1", 0)
        srv_http = await asyncio.start_server(http_handler, "127.0.0.1", 0)
        p_greet = srv_greet.sockets[0].getsockname()[1]
        p_http = srv_http.sockets[0].getsockname()[1]
        p_closed = _unused_loopback_port()

        try:
            cfg = ScanConfig(timeout=1.0, concurrency=10, grab_banner=True, banner_timeout=0.3)
            report = await scan_targets(["127.0.0.1"], [p_closed, p_http, p_greet], cfg)

            self.assertEqual(report.total_open, 2)
            self.assertEqual(report.total_scanned, 3)
            host = report.hosts[0]
            self.assertEqual(host.resolved_ip, "127.0.0.1")
            # Results must be deterministically sorted by port number
            self.assertEqual([r.port for r in host.results], sorted([p_closed, p_http, p_greet]))

            by_port = {r.port: r for r in host.results}
            self.assertEqual(by_port[p_greet].state, PortState.OPEN)
            self.assertEqual(by_port[p_greet].banner, "SSH-2.0-TestBanner")
            self.assertIsNotNone(by_port[p_greet].latency_ms)

            self.assertEqual(by_port[p_http].state, PortState.OPEN)
            self.assertEqual(by_port[p_http].banner, "HTTP/1.0 200 OK")

            self.assertEqual(by_port[p_closed].state, PortState.CLOSED)
        finally:
            srv_greet.close()
            srv_http.close()
            await srv_greet.wait_closed()
            await srv_http.wait_closed()

    async def test_concurrency_bound_and_config_validation(self) -> None:
        active = 0
        peak = 0

        async def fake_probe(_host: str, _ip: str, port: int, _cfg: ScanConfig) -> PortResult:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            return PortResult(port=port, state=PortState.FILTERED, service="test")

        cfg = ScanConfig(timeout=0.5, concurrency=3)
        report = await scan_targets(["127.0.0.1"], list(range(1, 13)), cfg, probe=fake_probe)
        self.assertEqual(report.total_scanned, 12)
        self.assertLessEqual(peak, 3)

        with self.assertRaises(ValueError):
            await scan_targets(["127.0.0.1"], [80], ScanConfig(timeout=0))
        with self.assertRaises(ValueError):
            await scan_targets(["127.0.0.1"], [80], ScanConfig(concurrency=0))


if __name__ == "__main__":
    unittest.main()
