"""Strategy registry for rendering ScanReport as aligned text tables, JSON, or CSV."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable

from .models import HostReport, ScanReport

FormatterFn = Callable[[ScanReport, bool], str]


def format_table(report: ScanReport, include_all: bool = False) -> str:
    lines: list[str] = []
    for host in report.hosts:
        lines.extend(_format_host_block(host, include_all=include_all))
        lines.append("")

    lines.append(
        f"Summary: {report.total_open} open / {report.total_scanned} scanned "
        f"across {len(report.hosts)} host(s) in {report.elapsed_sec:.2f}s"
    )
    return "\n".join(lines) + "\n"


def _format_host_block(host: HostReport, *, include_all: bool) -> list[str]:
    header = (
        f"Host: {host.target} ({host.resolved_ip})"
        if host.resolved_ip and host.resolved_ip != host.target
        else f"Host: {host.target}"
    )
    if host.error:
        return [header, f"  Error: {host.error}"]

    rows = host.results if include_all else host.open_ports
    if not rows:
        return [header, f"  No open ports found ({len(host.results)} scanned)."]

    out = [header, f"  {'PORT':<9} {'STATE':<10} {'SERVICE':<15} {'LATENCY':<10} BANNER"]
    for item in rows:
        port_col = f"{item.port}/tcp"
        lat_col = f"{item.latency_ms:.1f}ms" if item.latency_ms is not None else "—"
        out.append(
            f"  {port_col:<9} {item.state.value:<10} {item.service:<15} {lat_col:<10} {item.banner}".rstrip()
        )
    return out


def format_json(report: ScanReport, include_all: bool = False) -> str:
    return json.dumps(report.to_dict(include_all=include_all), indent=2) + "\n"


def format_csv(report: ScanReport, include_all: bool = False) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["target", "resolved_ip", "port", "state", "service", "latency_ms", "banner"])
    for host in report.hosts:
        rows = host.results if include_all else host.open_ports
        for item in rows:
            lat = f"{item.latency_ms:.2f}" if item.latency_ms is not None else ""
            writer.writerow(
                [host.target, host.resolved_ip or "", item.port, item.state.value, item.service, lat, item.banner]
            )
    return buf.getvalue()


FORMATTERS: dict[str, FormatterFn] = {
    "table": format_table,
    "json": format_json,
    "csv": format_csv,
}


def render_report(report: ScanReport, fmt: str, *, include_all: bool = False) -> str:
    fn = FORMATTERS.get(fmt)
    if fn is None:
        raise ValueError(f"Unsupported output format '{fmt}'. Choose from: {', '.join(FORMATTERS)}")
    return fn(report, include_all)
