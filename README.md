# port-scan (`pscan`)

A fast, **zero-dependency asynchronous TCP port scanner CLI** built purely on Python 3.10+ stdlib (`asyncio`, `ssl`, `ipaddress`, `socket`, `argparse`). Supports hostnames, IPv4/IPv6, CIDR subnets, port ranges/presets, $O(\text{concurrency})$ worker pools, service detection, plaintext & TLS banner grabbing, and `table` / `json` / `csv` output.

> **Responsible Use:** Scan only networks and systems you own or have explicit authorization to test.

## Features

- **Zero External Dependencies:** Runs anywhere with Python 3.10+ — no `pyfiglet`, `nmap`, or third-party packages required.
- **Bounded Async Worker Pool (`port_scanner/scanner.py`):** Resolves DNS once per host, scans with a fixed $O(\text{concurrency})$ worker pool (safe for 65,535-port ranges without FD exhaustion), measures latency (ms), and classifies `open`, `closed`, and `filtered` states.
- **Safe Targets & Ports (`port_scanner/targets.py`):** Accepts hostnames, IPv4/IPv6 addresses, CIDR blocks (`192.168.1.0/24`, with upfront host-count check before expansion to prevent OOM on `/8` or IPv6 `/64`), port ranges (`1-1024`), comma lists (`22,80,443`), and presets (`top`, `web`, `db`).
- **Plaintext & TLS Banner Grabbing (`--banner`):** Reads passive greetings (SSH, SMTP, etc.), sends a minimal read-only HTTP `HEAD` probe on plaintext ports, and inspects TLS protocol/cipher + HTTP `HEAD` on TLS ports (`443`, `8443`, etc.).
- **Scriptable Outputs (`port_scanner/formatters.py`):** Aligned `table`, `json`, or `csv` output to stdout or `--output <file>`.

## Quick Start

```bash
# Run directly without installing anything
python3 -m port_scanner 127.0.0.1 -p top

# Or install editable for the short `pscan` (and `port-scan`) CLI commands
pip install -e .
pscan 127.0.0.1 -p 22,80,443,8000-8010 --banner
```

### Usage Examples

```bash
# Scan common web & DB ports on localhost with banner grabbing
pscan 127.0.0.1 -p web,db --banner

# Scan a local /28 subnet and export structured JSON
pscan 192.168.1.0/28 -p 22,80,443 --timeout 0.3 --format json -o scan.json

# Include closed/filtered ports in CSV output
pscan 127.0.0.1 -p 8000-8010 --all --format csv
```

## Architecture

```
port_scanner/
├── targets.py     Port spec/preset parser, O(1)-checked CIDR expansion, service lookup
├── models.py      Immutable PortState, PortResult, HostReport, ScanReport dataclasses
├── scanner.py     Bounded asyncio worker-pool TCP scanner & plaintext/TLS banner grabber
├── formatters.py  Strategy registry for table, JSON, and CSV output
├── cli.py         Argparse CLI (`pscan` / `port-scan`) & file export handling
└── __main__.py    `python3 -m port_scanner` entrypoint
tests/
├── test_targets.py  Unit tests for ports, presets, CIDR caps & validation
├── test_scanner.py  Real asyncio loopback TCP & TLS server + concurrency bound tests
└── test_cli.py      End-to-end CLI, exit codes & table/JSON/CSV export tests
```

## Development & Testing

```bash
make check    # bytecode compile check + full unittest suite
```

## License

GPL-3.0 — see [LICENSE](LICENSE).
