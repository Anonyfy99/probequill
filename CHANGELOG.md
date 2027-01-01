# Changelog

## 2.0.0 (2027-01-01)

### Added
- Desktop application (PySide6) with Recon, Traffic, Topology, Network, Sandbox and Sessions
  workspaces, and a standalone macOS build (`packaging/build.py`).
- Packet analysis: pcap/pcapng reader, dissector, display filters, conversations, stream reassembly
  and seven traffic alerts labelled verified or hypothesis. CLI: `probequill pcap`.
- Live capture through an elevated system tool; the application stays unprivileged.
- Isolated in-process lab with six hosts, eight fixes, snapshots, six captures and nine exercises.
- DNS record analysis (`probequill dns`), interface and neighbour listing, PDF reports.
- Host discovery with unprivileged ICMP echo and the ARP cache.

### Fixed
- `compare` reported findings as resolved when the host was missing (also by matching `10.0.0.1`
  inside `10.0.0.10`), when the newer scan timed out, and when it did not repeat the check. These
  are now `unverified`.
- A server sending one byte at a time could hold an HTTP request or TLS handshake open without
  limit. Both now have an overall deadline, and a cut-off reply is an error, never a short answer.
- Title extraction took quadratic time on crafted HTML.
- On macOS, a loopback self-connection was misreported (`EINVAL`).
- Discovery progress moved only at the end.
- On Windows, closed TCP ports timed out as `unknown`, and closed UDP ports were not recognized.
- Invalid port numbers in Nmap XML raised an unhandled error; compact port ranges were unbounded.
- Reports and the audit log were readable by other local users.
- `cryptography` updated to 50 or later (PYSEC-2026-3552, 3553, 3554).
- The test suite wrote to the real audit log.

### Changed
- CI runs on Linux, macOS and Windows with type, format and dependency checks, and builds packages.

## 1.0.0 — 2026-11-24

Rebuild of the v0.2 prototype. See [docs/engineering-audit.md](docs/engineering-audit.md) for the
defects that motivated each change.

### Added
- Central connection layer (`net.py`): scope check before every connection, shared token-bucket
  rate limiter (`--rate`), retries (`--retries`), cancellation, latency and statistics.
- Evidence-based fingerprinting for 14 protocols with active, read-only probes; SMTP EHLO
  disambiguation; Redis/Memcached authentication observations.
- HTTP inspection with GET, title, all headers, auth schemes, bounded body, and scope-checked
  redirect following.
- TLS chain-trust vs. hostname-match separation, self-signed detection, key/signature details,
  TLS 1.0/1.1 acceptance tests.
- Findings engine: 27 rules, categories, confidence, references, stable IDs.
- Unified report schema v3; CSV (ports + findings) and XML for all commands; searchable HTML.
- `compare` covering ports (with re-check awareness), services, and findings.
- `import-nmap` produces full ProbeQuill reports; `profiles`, `lab`, and an expanded `doctor`.
- `--json`, `--quiet`, `--verbose`, `--fail-on`, TOML config files and profiles, documented exit
  codes, graceful Ctrl+C with partial reports, JSONL audit log with run IDs.
- 195 tests, strict mypy, broader ruff rules, benchmark script, CI on Linux and macOS.

### Fixed
- Timeouts reported as `EAGAIN`; now explicit and retried.
- HTTP on non-standard ports was never identified; port-number guesses removed.
- `assess` ignored HTTP/TLS on non-standard ports.
- `diff` reported unscanned ports as removed.
- Real Nmap XML files were rejected because of `<!DOCTYPE nmaprun>`.
- Loopback TCP self-connections reported as open ports.
- Redirects to unresolvable hosts crashed the HTTP inspector.
- IP-address certificate mismatches were reported as untrusted chains.

### Changed
- Exit codes: scope/authorization errors are now 3 (were 2); DNS failures are 1.
- A single target without `--allow` is implicitly scoped to itself (CIDRs still require `--allow`).
- `map --version` renamed `--service-version`/`-sV` (old flag still accepted).
- Report filenames: `probequill_<command>_<target>_<timestamp>_<run id>.<ext>`.

### Compatibility
- v0.1/v0.2 reports load via `report`/`compare` and are upgraded to schema v3.
- v0.2 Python APIs (`scan_ports`, `inspect_service`, `map_network`, ...) remain as shims.

## 0.2.0
Nmap-inspired multi-host mapping, discovery, UDP, fingerprint, export/import, diff.

## 0.1.0
Initial single-host scanner with HTTP/TLS checks and HTML/JSON reports.
