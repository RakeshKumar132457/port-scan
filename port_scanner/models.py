"""Immutable domain models for port scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class PortState(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass(frozen=True)
class PortResult:
    port: int
    state: PortState
    service: str
    latency_ms: float | None = None
    banner: str = ""

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "port": self.port,
            "state": self.state.value,
            "service": self.service,
        }
        if self.latency_ms is not None:
            data["latency_ms"] = round(self.latency_ms, 2)
        if self.banner:
            data["banner"] = self.banner
        return data


@dataclass(frozen=True)
class HostReport:
    target: str
    resolved_ip: str | None
    results: tuple[PortResult, ...] = ()
    error: str | None = None

    @property
    def open_ports(self) -> list[PortResult]:
        return [r for r in self.results if r.state == PortState.OPEN]

    def to_dict(self, *, include_all: bool = False) -> dict[str, object]:
        items = self.results if include_all else self.open_ports
        payload: dict[str, object] = {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "open_count": len(self.open_ports),
            "scanned_count": len(self.results),
            "ports": [r.to_dict() for r in items],
        }
        if self.error:
            payload["error"] = self.error
        return payload


@dataclass(frozen=True)
class ScanReport:
    hosts: tuple[HostReport, ...] = field(default_factory=tuple)
    elapsed_sec: float = 0.0

    @property
    def total_open(self) -> int:
        return sum(len(h.open_ports) for h in self.hosts)

    @property
    def total_scanned(self) -> int:
        return sum(len(h.results) for h in self.hosts)

    def to_dict(self, *, include_all: bool = False) -> dict[str, object]:
        return {
            "elapsed_sec": round(self.elapsed_sec, 3),
            "total_hosts": len(self.hosts),
            "total_scanned": self.total_scanned,
            "total_open": self.total_open,
            "hosts": [h.to_dict(include_all=include_all) for h in self.hosts],
        }
