"""Target expansion (IP/hostname/CIDR), port specification parsing, and service lookup."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable

MAX_CIDR_HOSTS = 4096

PORT_PRESETS: dict[str, tuple[int, ...]] = {
    "web": (80, 443, 3000, 5000, 8000, 8080, 8443, 8888),
    "db": (1433, 1521, 3306, 5432, 6379, 9200, 27017),
    "top": (
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
        993, 995, 1433, 1521, 2375, 3000, 3306, 3389, 5000, 5432, 5672,
        6379, 8000, 8080, 8443, 9090, 9200, 27017,
    ),
}

COMMON_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2375: "docker",
    3000: "http-dev",
    3306: "mysql",
    3389: "rdp",
    5000: "http-alt",
    5432: "postgresql",
    5672: "amqp",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    9090: "prometheus",
    9200: "elasticsearch",
    27017: "mongodb",
}


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec like '80', '22,80,443', '8000-8010', or preset ('top', 'web', 'db')."""
    raw = spec.strip().lower()
    if not raw:
        raise ValueError("Port specification cannot be empty.")

    ports: set[int] = set()
    for token in raw.split(","):
        tok = token.strip()
        if not tok:
            continue
        if tok in PORT_PRESETS:
            ports.update(PORT_PRESETS[tok])
        elif "-" in tok:
            start_s, end_s = _split_range(tok)
            start = _parse_single_port(start_s)
            end = _parse_single_port(end_s)
            if start > end:
                raise ValueError(f"Invalid port range '{tok}': start ({start}) > end ({end}).")
            ports.update(range(start, end + 1))
        else:
            ports.add(_parse_single_port(tok))

    if not ports:
        raise ValueError(f"No valid ports found in '{spec}'.")
    return sorted(ports)


def _split_range(token: str) -> tuple[str, str]:
    parts = token.split("-")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError(f"Invalid port range syntax: '{token}'.")
    return parts[0], parts[1]


def _parse_single_port(raw: str) -> int:
    try:
        port = int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid port number: '{raw}'.") from exc
    if port < 1 or port > 65535:
        raise ValueError(f"Port {port} out of range (expected 1..65535).")
    return port


def expand_targets(specs: Iterable[str], *, max_cidr_hosts: int = MAX_CIDR_HOSTS) -> list[str]:
    """Expand hostnames, IPv4/IPv6 addresses, and CIDR subnets into deduplicated targets."""
    targets: list[str] = []
    seen: set[str] = set()

    for raw in specs:
        token = raw.strip()
        if not token:
            continue
        if "/" in token:
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR target '{token}': {exc}") from exc

            host_count = (
                net.num_addresses
                if net.num_addresses <= 2
                else net.num_addresses - 2
            )
            if host_count > max_cidr_hosts:
                raise ValueError(
                    f"CIDR '{token}' expands to {host_count} hosts (max allowed: {max_cidr_hosts})."
                )
            host_iter = (
                [net.network_address]
                if net.num_addresses == 1
                else (list(net) if net.num_addresses == 2 else net.hosts())
            )
            for ip in host_iter:
                host = str(ip)
                if host not in seen:
                    seen.add(host)
                    targets.append(host)
        else:
            if token not in seen:
                seen.add(token)
                targets.append(token)

    if not targets:
        raise ValueError("At least one target host, IP, or CIDR is required.")
    return targets


def resolve_service(port: int) -> str:
    """Return a human-readable TCP service label for `port`."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"
