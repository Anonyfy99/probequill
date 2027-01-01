# Testing

```bash
pytest -q                 # full suite
pytest -q tests/test_e2e.py   # the documented end-to-end workflow against the local lab
ruff check . && ruff format --check .
mypy                      # strict
```

## What is covered

| File | Covers |
|---|---|
| `test_scope.py` | Authorization, allowlists, `/0`, URL rejection, IPv6 normalization, DNS pinning vs. rebinding, per-connection scope enforcement |
| `test_net.py` | errno → state mapping, timeouts never "closed", rate limiter timing, cancellation, retries on a real SYN-dropping port, loopback self-connection |
| `test_scanner.py` | Port parsing, open/closed/timeout, deterministic order, concurrency ceiling (instrumented), bounded futures for 20k ports, multi-host, cancellation, IPv6 |
| `test_discovery.py` | ICMP, open/RST, ARP cache, unknown on silence, unreachable |
| `test_udp.py` | DNS/NTP parsing, generic response, silence, ICMP closed, all-probes |
| `test_fingerprint.py` | 19 realistic banners/responses, no port guessing, live servers: HTTP on random port, Redis auth/no-auth, PostgreSQL, slow SMTP greeting, bare 220, TLS-wrapped HTTP |
| `test_web.py` | URL validation, cookie value removal, redirect scope/loop/no-follow, body cap, self-signed HTTPS, proxies ignored |
| `test_tls.py` | Hostname rules, self-signed, trusted-chain hostname mismatch, expired, weak key, legacy protocols |
| `test_findings.py` | Context-aware rules, stable IDs, categories, loopback downgrade |
| `test_reporting.py` | HTML escaping, sections, CSV injection, XML, no-overwrite, legacy v1/v2 upgrade |
| `test_compare.py` | Opened / no longer open / not re-checked, service changes, finding changes |
| `test_interop.py` | Real Nmap 7.94 XML fixture, DTD/entity rejection |
| `test_cli.py` | Every command's help, exit codes, JSON mode, quiet, config files, aliases |
| `test_e2e.py` | assess → reports in all formats → second scan → compare → closed port → out-of-scope rejection |
| `test_packets.py` | pcap/pcapng reading, damaged files and packets, filters, stream reassembly, alerts and ordinary traffic that must not alert |
| `test_capture.py` | Argument validation, shell quoting, watchdog, time limit, AppleScript compilation (no password prompt) |
| `test_sandbox.py` | Isolation from the OS network, scan results against the lab definition, every exercise answer |
| `test_support.py` | Interface parsers, ICMP, DNS notes, storage, permissions, guide, audit regressions |
| `test_gui.py` | Real windows without a display: sizes, themes, lab and loopback scans, confirmation, capture |
| `test_install.py` | Every module imports, version consistency, console script |

## Principles

- Only loopback addresses are contacted. Servers are started by fixtures (`tests/conftest.py`) or
  the lab (`probequill.lab`).
- Real timeouts: `blackhole_port` fills a listener's accept backlog so Linux drops further SYNs.
  The fixture skips itself on platforms that don't behave this way.
- Mocks only where the condition cannot be produced locally (e.g., `EHOSTUNREACH`).

## Verified results (2026-11-24)

| Environment | Result |
|---|---|
| macOS 26 arm64, Python 3.12 (version 2.0.0, 2027-01-01) | 324 passed, 4 skipped (all 4 need Linux accept-backlog behaviour) |
| Linux x86_64 container, Python 3.13.18 | 195 passed, 1 skipped (IPv6 unavailable) |
| Same container, Python 3.11.18 and 3.12.16 (fresh clone, fresh venv) | all passed |
| Linux arm64 VM on macOS, Python 3.12 | see the final section of `CHANGELOG.md` |
