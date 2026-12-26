"""Command-line interface for port-scanner-python."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .formatters import FORMATTERS, render_report
from .scanner import ProbeFn, ScanConfig, probe_tcp_port, scan_targets
from .targets import PORT_PRESETS, expand_targets, parse_ports


def build_parser() -> argparse.ArgumentParser:
    presets = ", ".join(PORT_PRESETS.keys())
    parser = argparse.ArgumentParser(
        prog="pscan",
        description=(
            "Fast zero-dependency asyncio TCP port scanner with service detection, "
            "plaintext/TLS banner grabbing, CIDR expansion, and table/JSON/CSV output."
        ),
        epilog=(
            "Use only on networks and systems you own or have explicit authorization to test.\n"
            f"Port presets: {presets}"
        ),
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="Target hostnames, IPv4/IPv6 addresses, or CIDR subnets (e.g. 127.0.0.1 192.168.1.0/24)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="top",
        help="Ports to scan: single (80), CSV (22,80,443), range (1-1024), or preset (default: top)",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=0.5,
        help="Per-port connect timeout in seconds (default: 0.5)",
    )
    parser.add_argument(
        "-c",
        "--concurrency",
        type=int,
        default=200,
        help="Maximum concurrent TCP connections (default: 200)",
    )
    parser.add_argument(
        "-b",
        "--banner",
        action="store_true",
        help="Attempt safe banner grabbing on open ports",
    )
    parser.add_argument(
        "-a",
        "--all",
        dest="include_all",
        action="store_true",
        help="Include closed and filtered ports in output",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=tuple(FORMATTERS.keys()),
        default="table",
        help="Output format (default: table)",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write formatted report to a file in addition to stdout (or silently with --quiet)",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress stdout report (useful together with --output)",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"port-scan {__version__}",
    )
    return parser


def run_cli(
    argv: list[str],
    *,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
    probe: ProbeFn = probe_tcp_port,
) -> int:
    parser = build_parser()
    try:
        ns = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    try:
        targets = expand_targets(ns.targets)
        ports = parse_ports(ns.ports)
        cfg = ScanConfig(
            timeout=ns.timeout,
            concurrency=ns.concurrency,
            grab_banner=ns.banner,
        )
        report = asyncio.run(scan_targets(targets, ports, cfg, probe=probe))
        rendered = render_report(report, ns.format, include_all=ns.include_all)
        if ns.output:
            Path(ns.output).write_text(rendered, encoding="utf-8")
    except KeyboardInterrupt:
        print("Scan interrupted by user.", file=stderr)
        return 130
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=stderr)
        return 2

    if not ns.quiet:
        stdout.write(rendered)

    if report.hosts and all(h.error is not None for h in report.hosts):
        return 1
    return 0


def main() -> int:
    return run_cli(sys.argv[1:])
