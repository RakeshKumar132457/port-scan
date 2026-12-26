"""End-to-end CLI and formatter tests against ephemeral local TCP servers."""

from __future__ import annotations

import csv
import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from port_scanner.cli import run_cli


class _LoopbackServer:
    """Minimal synchronous TCP server sending a fixed greeting banner on accept."""

    def __init__(self, banner: bytes) -> None:
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = int(self.sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        self.sock.settimeout(0.1)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.sendall(self.banner)
                except OSError:
                    pass

    def __enter__(self) -> _LoopbackServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=1.0)


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestCliEndToEnd(unittest.TestCase):
    def test_table_json_csv_and_file_export(self) -> None:
        closed_port = _unused_port()
        with _LoopbackServer(b"220 DemoService Ready\r\n") as srv:
            port_spec = f"{srv.port},{closed_port}"

            # 1. Table output with banner grabbing
            out, err = io.StringIO(), io.StringIO()
            rc = run_cli(["127.0.0.1", "-p", port_spec, "--banner"], stdout=out, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            table = out.getvalue()
            self.assertIn(f"{srv.port}/tcp", table)
            self.assertIn("220 DemoService Ready", table)
            self.assertNotIn(f"{closed_port}/tcp", table)

            # 2. JSON output including closed ports (--all)
            out, err = io.StringIO(), io.StringIO()
            rc = run_cli(
                ["127.0.0.1", "-p", port_spec, "--format", "json", "--all"],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["total_open"], 1)
            self.assertEqual(payload["total_scanned"], 2)

            # 3. CSV output written to file with --quiet
            with tempfile.TemporaryDirectory() as td:
                out_file = Path(td) / "scan.csv"
                out, err = io.StringIO(), io.StringIO()
                rc = run_cli(
                    [
                        "127.0.0.1",
                        "-p",
                        port_spec,
                        "-f",
                        "csv",
                        "-o",
                        str(out_file),
                        "--quiet",
                    ],
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(rc, 0, err.getvalue())
                self.assertEqual(out.getvalue(), "")
                rows = list(csv.DictReader(out_file.read_text(encoding="utf-8").splitlines()))
                self.assertEqual(len(rows), 1)
                self.assertEqual(int(rows[0]["port"]), srv.port)
                self.assertEqual(rows[0]["state"], "open")

    def test_invalid_inputs_and_unwritable_output_return_clean_exit_codes(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        rc = run_cli(["127.0.0.1", "-p", "99999"], stdout=out, stderr=err)
        self.assertEqual(rc, 2)
        self.assertIn("out of range", err.getvalue())

        # Unwritable -o path must return clean exit code 2 (not traceback)
        out, err = io.StringIO(), io.StringIO()
        rc = run_cli(
            ["127.0.0.1", "-p", "1", "-t", "0.05", "-o", "/nonexistent-dir-xyz/report.json"],
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 2)
        self.assertIn("Error:", err.getvalue())

        # Unresolvable host returns non-zero exit code 1 with error in report
        out, err = io.StringIO(), io.StringIO()
        rc = run_cli(["nonexistent.invalid.tld", "-p", "80"], stdout=out, stderr=err)
        self.assertEqual(rc, 1)
        self.assertIn("DNS resolution failed", out.getvalue())


if __name__ == "__main__":
    unittest.main()
