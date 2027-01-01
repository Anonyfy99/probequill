# ProbeQuill v0.2 — Engineering Audit

Audit date: 2026-11-24. Audited revision: the v0.2.0 source tree as received (git baseline commit
"Baseline: ProbeQuill v0.2 as received").

Every defect below was found by reading the code **and** confirmed by running it, unless it is
marked *(code review)*. The experiments ran against loopback test servers only.

## 1. Baseline status

| Check | Result |
|---|---|
| `pip install -e '.[dev]'` (Python 3.13) | Installs |
| `pytest -q` | 56 passed |
| `ruff check .` | **1 error** (E731, `mapping.py:65`) |
| `ruff format --check .` | **21 files would be reformatted** |
| Type checker | None configured |
| CI | Runs ruff + pytest on 3.11–3.13; does not check formatting |

The tests pass, but they mostly check happy paths and input validation. None of them covers the
defects below.

## 2. What genuinely works

- **Scope allowlist and DNS pinning** (`scope.py`). A target resolves once. Every module dials
  `Endpoint.address` rather than the hostname, a `/0` allowlist is refused, and a CIDR target
  cannot widen the allowlist. This is the strongest part of the codebase and is kept.
- **TCP connect scanning** finds open ports and refused (closed) ports correctly on loopback.
- **Bounded futures**: `scan_ports` keeps at most `4 × workers` futures pending, so a full-range
  scan does not allocate 65,535 futures at once.
- **UDP classification** of ICMP port-unreachable as `closed` and silence as `open|filtered`.
- **SSH banner parsing** (`SSH-2.0-OpenSSH_9.6p1` gives product `OpenSSH`, version `9.6p1`).
- **HTML escaping** of every report value, CSV formula-injection protection, and refusal of
  XML DTDs/entities in the Nmap importer.
- **Exclusive report file creation** (`open("x")`), so reports never overwrite each other.

## 3. Defects (verified)

### 3.1 Scanning correctness

| # | Defect | Evidence |
|---|---|---|
| S1 | A TCP timeout is reported as `unknown` with reason **`EAGAIN`**. `connect_ex()` on a socket with a timeout returns `EAGAIN`, not `ETIMEDOUT`, so the reason is misleading. | Backlog-full loopback port → `PortResult(state='unknown', reason='EAGAIN')` after 0.5 s |
| S2 | **No retries.** One dropped SYN produces `unknown`. | *(code review)* `scan_one` |
| S3 | **No rate limiting.** The only throttle is the worker count. | *(code review)* |
| S4 | **No cancellation.** Ctrl+C during `ThreadPoolExecutor` waits for every queued task to finish; there is no stop event. | *(code review)* |
| S5 | **No timing or statistics.** Connect duration, attempts, and timeout counts are not recorded. | *(code review)* |
| S6 | Multi-host mapping nests a host pool inside per-host port pools, which caps total concurrency at `host_workers × workers` but schedules unevenly: a slow host keeps its workers busy while other hosts wait. | *(code review)* `mapping.py` |
| S7 | Discovery treats `EHOSTUNREACH`/`ENETUNREACH` the same as silence. Both become `unknown`, so the evidence is lost. | *(code review)* `discovery.py` |
| S8 | UDP sends a single `\x00` byte to every port without a known payload. A response to that is real evidence, but the DNS and NTP responses are never validated (any bytes count as "open"). | *(code review)* `udp.py` |

### 3.2 Service identification

| # | Defect | Evidence |
|---|---|---|
| F1 | **HTTP on a non-standard port is never identified.** `fingerprint_service` only sends HTTP to a hard-coded port set; otherwise it waits for a greeting, which HTTP servers never send. | `python -m http.server 18080` → `18080: unknown (unknown)` |
| F2 | **Port-number guessing.** `services.inspect_service` labels port 8080 "http" with `confidence=inferred` whenever no greeting arrives. The requirements forbid exactly this. | `PORT_GUESSES` in `services.py`; v0.1 sample report shows `8000 → http (inferred)` |
| F3 | **Greeting timeout equals connect timeout (0.8 s).** Services that greet after a delay (SMTP servers with greet-pause, slow FTP) are missed. | SMTP greeting sent after 0.9 s → `unknown` |
| F4 | **No active probes** for silent protocols: Redis, PostgreSQL, Memcached, DNS-over-TCP, and TLS-wrapped services are never identified. | Silent listener → `unknown` |
| F5 | HTTPS on a non-standard port, or with a self-signed certificate, fails verification and falls back to a port-number guess. | *(code review)* `fingerprint.py` |
| F6 | Two parallel, inconsistent identification paths (`services.py` and `fingerprint.py`) with different result types. | *(code review)* |

### 3.3 Web and TLS

| # | Defect | Evidence |
|---|---|---|
| W1 | **`assess` runs HTTP/TLS checks only on ports 80, 8000, 8080, 443, 8443**, regardless of what is actually listening. | Live: HTTP server on 18080 → `0 configuration findings`, no HTTP section |
| W2 | Only `HEAD` is sent. No page title, no body, no content type, and some servers handle HEAD differently from GET. | *(code review)* |
| W3 | Redirects are flagged (`redirect_present`) but the `Location` header is discarded, so HTTP→HTTPS redirection cannot be validated. | *(code review)* |
| W4 | Header findings ignore context. A missing CSP is reported on a 302 redirect or a JSON response, where CSP is irrelevant. | *(code review)* `findings.py` |
| W5 | `WWW-Authenticate` is never inspected; Basic authentication over plaintext HTTP goes unreported. | *(code review)* |
| T1 | A hostname mismatch is lumped together with untrusted, expired, and self-signed certificates ("validation failed"). | *(code review)* `tls.py` |
| T2 | Negotiated protocol and cipher are recorded but never evaluated. Deprecated TLS 1.0/1.1 support is never tested. | *(code review)* |
| T3 | Certificate key type/size and signature algorithm are not recorded. | *(code review)* |

### 3.4 Findings, reports, comparison

| # | Defect | Evidence |
|---|---|---|
| R1 | **Two incompatible report schemas.** `scan/web/tls/assess` write schema 1 (single host); `map/discover/udp/fingerprint` write schema 2 (multi-host). `report` and `diff` behave differently depending on which one they get. | *(code review)* |
| R2 | **`diff` only compares port states.** Services, findings, and severity changes are not compared. Ports missing from a narrower second scan are reported as "removed" rather than "not scanned". | Live: comparing a 2-port scan to a 1-port scan reports `18081` as "removed" |
| R3 | Finding IDs (`RF-001`) are positional, so the same issue gets a different ID in every run, and comparison by ID is meaningless. | *(code review)* |
| R4 | Findings have no category (verified misconfiguration / potential / informational), no references, and no affected service field. | *(code review)* |
| R5 | `Assessment.to_dict()` hard-codes `"ProbeQuill 0.2.0"`. | `models.py` |
| R6 | No CSV/XML export for single-host assessments' services or findings; XML export only includes ports. | *(code review)* `interop.py` |
| R7 | `examples/sample-report.*` is a v0.1 artifact that labels port 8000 as HTTP by port-number inference. | `examples/sample-report.json` |

### 3.5 CLI and usability

| # | Defect | Evidence |
|---|---|---|
| C1 | Every failure exits with code 2. Scope violations, network errors, and bad input cannot be told apart by scripts. | `cli.fail()` |
| C2 | No JSON output, quiet, or verbose mode; no progress display; no scan summary statistics. | *(code review)* |
| C3 | `map --version` means "fingerprint versions" and collides with the conventional meaning of `--version`. There is no way to print the tool version. | `cli.py` |
| C4 | `KeyboardInterrupt` is not handled, so the user gets a traceback. | *(code review)* |
| C5 | No configuration file or profiles beyond `map --profile`. | *(code review)* |
| C6 | `assess` and `services` fix workers at 8 or ignore `--workers`. | `cli.services` |

### 3.6 Scope and safety

| # | Defect | Evidence |
|---|---|---|
| X1 | Scope is checked once at resolution, never at connection time. The modules trust any `Endpoint` they are given, so a coding error elsewhere could dial an unchecked address. | *(code review)* |
| X2 | There is no mechanism for following redirects safely, so the redirect-scope requirement cannot be met yet. | *(code review)* |
| X3 | The audit log omits the outcome of failed runs (no "failed" or "interrupted" event). | *(code review)* `cli.py` |

Not defects (keep): HTTP requests never go through a proxy (raw sockets to the pinned IP), cookie
values are never stored, and URL credentials, queries, and fragments are refused.

## 4. Performance observations

- Thread-per-connection with blocking sockets is appropriate here. The work is I/O-bound, the
  connection count is capped at 32 for safety, and threads give simple timeout semantics. A switch
  to asyncio would not change the bottleneck, which is the deliberate concurrency ceiling. Measured
  numbers are in `docs/benchmarks.md`.
- `scan_ports` re-sorts its input and output (fine). `mapping` serializes dataclasses repeatedly
  (minor).
- DNS is resolved once per target (good). Duplicate targets are removed after resolution (good).

## 5. Differences from Nmap (summary)

ProbeQuill v0.2 does TCP connect scans only (Nmap's default as root is a raw SYN scan), has no
service probe database, no OS detection, no NSE, no timing templates, no ICMP/ARP host discovery,
and an XML format that is not Nmap-compatible. See `docs/nmap-validation.md` for the v1.0
comparison with measured results.

## 6. Test-environment note

The cloud container used for development intercepts outbound TCP: a connection to the
unroutable `10.255.255.1:80` returned success. Therefore **all automated network tests use
loopback servers or mocks.** Timeouts are reproduced honestly on loopback by filling a listener's
accept backlog, which makes Linux drop further SYNs.

## 7. Prioritized plan (as executed)

1. **Correctness:** a central connection layer with a scope guard, error classification, retries,
   timing, rate limiting, and cancellation (S1–S7, X1).
2. **Reconnaissance:** an evidence-only fingerprint engine with a signature registry and active,
   non-destructive probes; no port-number guessing (F1–F6); validated UDP payloads (S8).
3. **Assessment:** HTTP GET inspection with scope-checked redirects, context-aware header rules,
   and TLS hostname/protocol/key analysis (W1–W5, T1–T3); a rule-based findings engine with
   stable IDs and categories (R3, R4).
4. **UX:** one unified report schema with legacy import, full comparison, and a CLI with JSON,
   quiet, and verbose modes, progress, exit codes, and config profiles (R1, R2, R5, R6, C1–C6).
5. **Engineering:** tests for every defect above, ruff format, mypy, CI, and benchmarks.
6. **Documentation:** rewritten docs that match the code.

## 8. Defects found later, during the rebuild and validation

These v0.2 defects were not visible in the initial review. They surfaced when real data and Nmap
were used:

| # | Defect | How it was found |
|---|---|---|
| L1 | `import-nmap` rejected **every real Nmap XML file**, because Nmap always writes `<!DOCTYPE nmaprun>` and the DTD guard rejected any DOCTYPE. The v0.2 test used hand-written XML. | Importing a real Nmap 7.94 file (`tests/data/nmap-lab.xml`) |
| L2 | **Loopback TCP self-connections** were reported as open ports (random high ports, different on every full-range scan). | Comparing full-range results with Nmap (docs/nmap-validation.md) |
| L3 | Rich wrapped long report paths across lines when output was piped, breaking scripts that parse them. | CLI test with a long temporary path |

Fixed in 1.0 with regression tests: `test_import_real_nmap_xml`,
`test_loopback_self_connection_is_not_open`, `test_quiet_mode_prints_only_paths`.
