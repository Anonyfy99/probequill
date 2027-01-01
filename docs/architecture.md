# Architecture

ProbeQuill is a layered Python package (`src/probequill/`, about 15,000 lines including docstrings). Each layer only
imports from layers below it; nothing below `cli.py` and `gui/` prints or reads user input.

```mermaid
flowchart TD
    CLI["cli.py<br/>Typer + Rich, exit codes, progress"] --> CFG["config.py<br/>options, profiles, TOML"]
    CLI --> ENG["engine.py<br/>phase orchestration"]
    CLI --> REP["reporting.py · compare.py · interop.py<br/>HTML/JSON/CSV/XML, diff, Nmap import"]
    CLI --> TGT["targets.py<br/>CIDR/file expansion"]
    TGT --> SCOPE["scope.py<br/>allowlist + DNS pinning"]
    ENG --> DISC["discovery.py"]
    ENG --> SCAN["scanner.py<br/>TCP connect pool"]
    ENG --> UDP["udp.py"]
    ENG --> FP["fingerprint.py<br/>signatures + probes"]
    ENG --> WEB["web.py<br/>HTTP + redirects"]
    ENG --> TLS["tls.py<br/>certificates, protocols"]
    ENG --> FIND["findings.py<br/>rules"]
    DISC & SCAN & UDP & FP & WEB & TLS --> NET["net.py<br/>THE connection layer:<br/>scope check · rate limit · cancel · classify"]
    NET --> SCOPE
    REP --> SCHEMA["schema.py<br/>load + upgrade v1/v2 → v3"]
    ALL["models.py · errors.py"] -.used by all.- ENG
```

## Module responsibilities

| Module | Responsibility | Key API |
|---|---|---|
| `models.py` | Frozen dataclasses for every result; `Assessment.to_dict()` is the JSON report | `Endpoint`, `PortResult`, `ServiceResult`, `HTTPResult`, `TLSResult`, `Finding`, `HostResult`, `Assessment` |
| `errors.py` | Exception hierarchy mapped 1:1 to exit codes | `UsageError`, `ScopeError`, `ResolutionError`, `ScanCancelled`, `ExitCode` |
| `scope.py` | Allowlist parsing, one-time resolution, pinning, per-address checks | `Scope.resolve()`, `Scope.check_address()` |
| `targets.py` | Expand CIDRs/files with hard caps; every host goes through `Scope.resolve` | `expand_targets()` |
| `net.py` | **Every socket is opened here.** Scope gate, token-bucket rate limiter, cancel event, error classification, retries, statistics | `ScanContext`, `open_tcp()`, `probe_tcp()`, `classify_error()` |
| `scanner.py` | Port parsing and a single bounded thread pool over (host, port) pairs | `parse_ports()`, `scan_targets()` |
| `discovery.py` | ICMP, TCP and ARP-cache host liveness | `discover_hosts()` |
| `udp.py` | Validated DNS/NTP payloads, empty datagrams | `scan_udp()` |
| `fingerprint.py` | Greeting/response signature registry and active probes | `fingerprint_service()`, `GREETING_SIGNATURES`, `PROBES` |
| `web.py` | HTTP over pinned sockets, bounded reads, scope-checked redirects | `inspect_http()` |
| `tls.py` | Handshakes, trust vs. hostname, certificate metadata, legacy protocols | `inspect_tls()` |
| `findings.py` | 27 evidence rules → `Finding` objects with stable IDs | `build_findings()`, `RULES` |
| `engine.py` | Runs phases in order, routes identified services to HTTP/TLS, handles interruption | `run_assessment()`, `run_web()`, `run_tls()` |
| `reporting.py` | Writers for HTML/JSON/CSV/XML; never overwrites | `write_formats()`, `render_html()` |
| `schema.py` | Load any report version, validate, upgrade to v3 | `load_report()` |
| `compare.py` | Diff two reports with re-check awareness | `compare_reports()` |
| `interop.py` | Nmap XML import (DTD-safe) and v0.2 export helpers | `import_nmap_xml()` |
| `audit.py` | Append-only JSONL audit log | `record()` |
| `lab.py` | Loopback emulator services for demos and tests | `Lab` |
| `services.py`, `mapping.py` | v0.2 API compatibility shims | |
| `icmp.py`, `interfaces.py`, `dnstool.py` | Unprivileged ping; interface, route and neighbour parsing; DNS records and notes | `ping()`, `local_network()`, `analyze_domain()` |
| `packets/` | `pcapio` reads files, `dissect` decodes, `filters` compiles display filters, `analysis` finds conversations and alerts, `capture` runs the elevated tool | `read_capture()`, `dissect()`, `compile_filter()`, `analyze()`, `LiveCapture` |
| `sandbox/` | Lab hosts, generated captures, exercises | `LabNetwork`, `assess_lab()`, `CAPTURES`, `EXERCISES` |
| `store.py`, `fsutil.py`, `pdf.py`, `assistant.py` | SQLite sessions and progress; private files; PDF reports; offline explanations | `Store`, `write_pdf()`, `explain_finding()` |
| `gui/` | Qt windows. Long work runs in `widgets.Job` threads and reports by signal | `main()` |

## Design decisions in 2.0

- **Qt for Python rather than Electron or Tauri.** The tested Python engine runs in process, so there
  is no local web server to secure and no second language. The cost is a 90 MB application.
- **A `Transport` seam in `net.py`.** The lab replaces socket creation at the single place where every
  connection is made, so lab scans exercise the real scanner and cannot reach a real network.
- **The guide is rules, not a language model.** It can only repeat collected evidence, works offline
  and sends nothing. A model could be added later behind the same `Answer` type.
- **Elevate the capture tool, not the application.** The unprivileged side does all parsing of
  untrusted bytes.

## Data flow of `probequill assess`

1. `cli._scan_flow` loads config, merges profile and flags into `ScanOptions`, validates ports.
2. The allowlist is resolved; authorization is confirmed; `Scope` is built.
3. `targets.expand_targets` → `Scope.resolve` → list of pinned `Endpoint`s.
4. A `ScanContext` (scope, timeout, retries, rate, cancel event, stats) is created; the audit
   log records `started`.
5. `engine.run_assessment` runs: discovery (optional) → `scan_targets` → UDP (optional) →
   `fingerprint_service` on open ports (parallel) → `inspect_http`/`inspect_tls` on ports that
   **were identified** as HTTP/HTTPS/TLS → `build_findings`.
6. The CLI writes the requested formats, records `completed`/`interrupted`, prints tables, and
   exits with the right code.

## Design decisions

- **Threads, not asyncio.** The work is blocking-socket I/O with a deliberate concurrency ceiling
  (default 16, max 64). Threads keep timeouts simple and code readable; the benchmark shows the
  ceiling, not the threading model, sets throughput. See [benchmarks.md](benchmarks.md).
- **One pool across all hosts** (v0.2 nested a per-host pool inside a host pool). The global pool
  enforces one concurrency limit and interleaves hosts, so a slow host cannot starve the others.
  Measured: about 7% faster and half the memory on 8 hosts.
- **Bounded futures.** At most `2 × workers` futures exist at once, so a 65,535-port scan of 16
  hosts never queues a million tasks.
- **Scope enforced twice**: at resolution (`Scope.resolve`) and at connection (`net.open_tcp`).
  The second check protects against programming errors anywhere above it.
- **Raw sockets for HTTP.** `http.client` is subclassed so `connect()` goes through `net.open_tcp`.
  No library-level DNS, proxies, or automatic redirects can bypass the scope.
- **Evidence before conclusions.** Every result carries the raw reason/evidence; findings copy
  that evidence. Nothing is concluded from port numbers.
- **Stable finding IDs** (`rule-hash(address, port, discriminator)`) so `compare` can track issues
  across runs.
- **No new dependencies.** Standard library plus Typer, Rich, and `cryptography` (certificate
  parsing).

## Extending

- **New service signature:** add a matcher function returning `Match` and register a
  `Signature` in `GREETING_SIGNATURES` (server-first) or `RESPONSE_SIGNATURES` (client-first);
  add a `Probe` if the protocol needs the client to speak first. Add realistic byte samples to
  `tests/test_fingerprint.py`.
- **New finding rule:** define a `RuleInfo`, write `def my_rule(host, assessment) -> list[Finding]`
  using `_make(...)`, append to `RULES`, add tests in `tests/test_findings.py`.
- **New report format:** add a renderer taking the v3 dict and register it in
  `reporting.write_formats`.
