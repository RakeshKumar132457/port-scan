"""Bounded asyncio TCP connect scanner with optional safe banner grabbing."""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from .models import HostReport, PortResult, PortState, ScanReport
from .targets import resolve_service

BANNER_MAX_BYTES = 256


@dataclass(frozen=True)
class ScanConfig:
    timeout: float = 0.5
    concurrency: int = 200
    grab_banner: bool = False
    banner_timeout: float = 0.4


ProbeFn = Callable[[str, str, int, ScanConfig], Awaitable[PortResult]]


def _sanitize_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    first_line = text.splitlines()[0] if text.splitlines() else ""
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in first_line)
    return " ".join(cleaned.split())[:120]


async def _read_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    host: str,
    banner_timeout: float,
) -> str:
    try:
        data = await asyncio.wait_for(reader.read(BANNER_MAX_BYTES), timeout=banner_timeout)
        if data:
            return _sanitize_banner(data)
    except (asyncio.TimeoutError, OSError):
        pass

    # No passive greeting: send a minimal read-only HTTP HEAD probe
    try:
        probe = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", errors="ignore")
        writer.write(probe)
        await asyncio.wait_for(writer.drain(), timeout=banner_timeout)
        data = await asyncio.wait_for(reader.read(BANNER_MAX_BYTES), timeout=banner_timeout)
        if data:
            return _sanitize_banner(data)
    except (asyncio.TimeoutError, OSError):
        pass
    return ""


async def probe_tcp_port(target_host: str, resolved_ip: str, port: int, cfg: ScanConfig) -> PortResult:
    """Attempt a TCP handshake on (resolved_ip, port) and classify open/closed/filtered."""
    service = resolve_service(port)
    t0 = time.perf_counter()
    writer: asyncio.StreamWriter | None = None

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(resolved_ip, port),
            timeout=cfg.timeout,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0
        banner = ""
        if cfg.grab_banner:
            banner = await _read_banner(reader, writer, target_host, cfg.banner_timeout)
        return PortResult(
            port=port,
            state=PortState.OPEN,
            service=service,
            latency_ms=latency_ms,
            banner=banner,
        )
    except ConnectionRefusedError:
        return PortResult(port=port, state=PortState.CLOSED, service=service)
    except (asyncio.TimeoutError, TimeoutError):
        return PortResult(port=port, state=PortState.FILTERED, service=service)
    except OSError:
        return PortResult(port=port, state=PortState.CLOSED, service=service)
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def _resolve_host_ip(host: str) -> str:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return str(infos[0][4][0])


async def scan_host(
    target: str,
    ports: Sequence[int],
    cfg: ScanConfig,
    *,
    semaphore: asyncio.Semaphore,
    probe: ProbeFn = probe_tcp_port,
) -> HostReport:
    """Resolve `target` once and scan all `ports` under the shared concurrency semaphore."""
    try:
        resolved_ip = await _resolve_host_ip(target)
    except (socket.gaierror, OSError) as exc:
        return HostReport(target=target, resolved_ip=None, error=f"DNS resolution failed: {exc}")

    async def bounded_probe(port: int) -> PortResult:
        async with semaphore:
            return await probe(target, resolved_ip, port, cfg)

    results = await asyncio.gather(*(bounded_probe(p) for p in ports))
    sorted_results = tuple(sorted(results, key=lambda r: r.port))
    return HostReport(target=target, resolved_ip=resolved_ip, results=sorted_results)


async def scan_targets(
    targets: Sequence[str],
    ports: Sequence[int],
    cfg: ScanConfig | None = None,
    *,
    probe: ProbeFn = probe_tcp_port,
) -> ScanReport:
    """Scan all `targets` across `ports` concurrently with bounded file-descriptor usage."""
    active_cfg = cfg or ScanConfig()
    if active_cfg.timeout <= 0:
        raise ValueError("timeout must be positive.")
    if active_cfg.concurrency < 1:
        raise ValueError("concurrency must be at least 1.")

    t0 = time.perf_counter()
    semaphore = asyncio.Semaphore(active_cfg.concurrency)
    reports = await asyncio.gather(
        *(scan_host(t, ports, active_cfg, semaphore=semaphore, probe=probe) for t in targets)
    )
    elapsed = time.perf_counter() - t0
    return ScanReport(hosts=tuple(reports), elapsed_sec=elapsed)
