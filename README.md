# port-scanner-python

A fast, **zero-dependency asynchronous TCP port scanner CLI** built purely on Python 3.10+ stdlib (`asyncio`, `ipaddress`, `socket`, `argparse`). Supports single IPs, hostnames, CIDR subnets, port ranges/presets, bounded concurrency, service detection, optional safe banner grabbing, and `table` / `json` / `csv` output.

> **Responsible Use:** Scan only networks and systems you own or have explicit authorization to test.

## Features

- **Zero External Dependencies:** Runs anywhere with Python 3.10+ — no `pyfiglet`, `nmap`, or third-party packages required.
- **Fast Bounded `asyncio` Engine (`port_scanner/scanner.py`):** Resolves DNS once per host, bounds simultaneous sockets with `asyncio.Semaphore` (no file-descriptor exhaustion or leaks), measures per-port latency, and distinguishes `open`, `closed`, and `filtered` (timeout) states.
- **Flexible Targets & Ports (`port_scanner/targets.py`):** Accepts hostnames, IPv4/IPv6 addresses, CIDR blocks (`192.168.1.0/24` with safety cap), port ranges (`1-1024`), comma lists (`22,80,443`), and presets (`top`, `web`, `db`).
- **Safe Banner Grabbing (`--banner`):** Reads passive service greetings (SSH, SMTP, etc.) or sends a minimal read-only `HEAD / HTTP/1.0` probe with strict byte and timeout caps.
- **Scriptable Outputs (`port_scanner/formatters.py`):** Aligned `table`, `json`, or `csv` output to stdout or `--output <file>`.

## Quick Start

```bash
# Run directly without installing anything
python3 -m port_scanner 127.0.0.1 -p top

# Or install the `port-scan` CLI command editable
pip install -e .
port-scan 127.0.0.1 -p 22,80,443,8000-8010 --banner
```

### Usage Examples

```bash
# Scan common web & DB ports on localhost with banner grabbing
python3 -m port_scanner 127.0.0.1 -p web,db --banner

# Scan a local /28 subnet and export structured JSON
python3 -m port_scanner 192.168.1.0/28 -p 22,80,443 --timeout 0.3 --format json -o scan.json

# Include closed/filtered ports in CSV output
python3 -m port_scanner 127.0.0.1 -p 8000-8010 --all --format csv
```

## Architecture

```
port_scanner/
├── targets.py     Port spec/preset parser, CIDR expansion, service name lookup
├── models.py      Immutable PortState, PortResult, HostReport, ScanReport dataclasses
├── scanner.py     Bounded asyncio TCP connect scanner & safe banner grabber
├── formatters.py  Strategy registry for table, JSON, and CSV output
├── cli.py         Argparse CLI & file export handling
└── __main__.py    `python3 -m port_scanner` entrypoint
tests/
├── test_targets.py  Unit tests for ports, presets, CIDR expansion & validation
├── test_scanner.py  Real asyncio loopback server & concurrency bound tests
└── test_cli.py      End-to-end CLI & table/JSON/CSV export tests
```

## Development & Testing

```bash
make check    # bytecode compile check + full unittest suite
```

## License

GPL-3.0 — see [LICENSE](LICENSE).
