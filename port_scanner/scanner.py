"""Bounded asyncio TCP connect scanner with safe plaintext & TLS banner grabbing."""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from .models import HostReport, PortResult, PortState, ScanReport
from .targets import resolve_service

BANNER_MAX_BYTES = 256
TLS_PORTS = frozenset({443, 465, 636, 993, 995, 8443})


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


async def _read_http_head_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    host: str,
    banner_timeout: float,
) -> str:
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


async def _read_plaintext_banner(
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
    return await _read_http_head_banner(reader, writer, host, banner_timeout)


async def _probe_tls_banner(
    target_host: str,
    resolved_ip: str,
    port: int,
    banner_timeout: float,
) -> str:
    """Perform a lightweight non-verifying TLS handshake to read TLS version, cipher, and HTTP head."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    writer: asyncio.StreamWriter | None = None

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                resolved_ip,
                port,
                ssl=ctx,
                server_hostname=target_host,
            ),
            timeout=banner_timeout,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        parts: list[str] = []
        if ssl_obj is not None:
            proto = ssl_obj.version()
            cipher = ssl_obj.cipher()
            if proto and cipher:
                parts.append(f"{proto} ({cipher[0]})")
            elif proto:
                parts.append(proto)
        http_line = await _read_http_head_banner(reader, writer, target_host, banner_timeout)
        if http_line:
            parts.append(http_line)
        return " | ".join(parts)[:120]
    except (asyncio.TimeoutError, ssl.SSLError, OSError):
        return ""
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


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
        if cfg.grab_banner and port not in TLS_PORTS:
            banner = await _read_plaintext_banner(reader, writer, target_host, cfg.banner_timeout)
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

    if cfg.grab_banner and port in TLS_PORTS:
        banner = await _probe_tls_banner(target_host, resolved_ip, port, cfg.banner_timeout)

    return PortResult(
        port=port,
        state=PortState.OPEN,
        service=service,
        latency_ms=latency_ms,
        banner=banner,
    )


async def _resolve_host_ip(host: str) -> str:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return str(infos[0][4][0])


async def scan_host(
    target: str,
    ports: Sequence[int],
    cfg: ScanConfig,
    *,
    probe: ProbeFn = probe_tcp_port,
) -> HostReport:
    """Resolve `target` once and scan `ports` using a fixed O(concurrency) worker pool."""
    try:
        resolved_ip = await _resolve_host_ip(target)
    except (socket.gaierror, OSError) as exc:
        return HostReport(target=target, resolved_ip=None, error=f"DNS resolution failed: {exc}")

    port_iter = iter(ports)
    collected: list[PortResult] = []

    async def worker() -> None:
        while True:
            try:
                port = next(port_iter)
            except StopIteration:
                return
            collected.append(await probe(target, resolved_ip, port, cfg))

    worker_count = min(cfg.concurrency, len(ports))
    await asyncio.gather(*(worker() for _ in range(worker_count)))
    sorted_results = tuple(sorted(collected, key=lambda r: r.port))
    return HostReport(target=target, resolved_ip=resolved_ip, results=sorted_results)


async def scan_targets(
    targets: Sequence[str],
    ports: Sequence[int],
    cfg: ScanConfig | None = None,
    *,
    probe: ProbeFn = probe_tcp_port,
) -> ScanReport:
    """Scan all `(target, port)` pairs using a bounded O(concurrency) async worker pool."""
    active_cfg = cfg or ScanConfig()
    if active_cfg.timeout <= 0:
        raise ValueError("timeout must be positive.")
    if active_cfg.concurrency < 1:
        raise ValueError("concurrency must be at least 1.")

    t0 = time.perf_counter()

    # Resolve all target hosts once before scheduling port probes
    resolved_ips: list[str | None] = []
    errors: list[str | None] = []
    for target in targets:
        try:
            resolved_ips.append(await _resolve_host_ip(target))
            errors.append(None)
        except (socket.gaierror, OSError) as exc:
            resolved_ips.append(None)
            errors.append(f"DNS resolution failed: {exc}")

    per_host: list[list[PortResult]] = [[] for _ in targets]
    work_iter = (
        (idx, targets[idx], ip, port)
        for idx, ip in enumerate(resolved_ips)
        if ip is not None
        for port in ports
    )

    async def worker() -> None:
        while True:
            try:
                idx, host, ip, port = next(work_iter)
            except StopIteration:
                return
            per_host[idx].append(await probe(host, ip, port, active_cfg))

    resolvable_hosts = sum(1 for ip in resolved_ips if ip is not None)
    total_jobs = resolvable_hosts * len(ports)
    if total_jobs > 0:
        worker_count = min(active_cfg.concurrency, total_jobs)
        await asyncio.gather(*(worker() for _ in range(worker_count)))

    reports = tuple(
        HostReport(
            target=targets[i],
            resolved_ip=resolved_ips[i],
            results=tuple(sorted(per_host[i], key=lambda r: r.port)),
            error=errors[i],
        )
        for i in range(len(targets))
    )
    return ScanReport(hosts=reports, elapsed_sec=time.perf_counter() - t0)
