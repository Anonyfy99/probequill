# Learning guide: understanding ProbeQuill from the ground up

This guide teaches the networking and security concepts behind ProbeQuill **using its actual
code**. Read it next to the source. Each module section answers the same ten questions: purpose,
how it works, important functions, inputs/outputs, security implications, design decisions,
limitations, how to modify it, how to test it, and likely interview questions.

Suggested order: §1 concepts, then `models.py` → `scope.py` → `net.py` → `scanner.py` →
`fingerprint.py` → `web.py`/`tls.py` → `findings.py` → `engine.py` → `cli.py`.

---

## Part 1: Concepts

### 1.1 Sockets

A socket is the operating system's handle for one network conversation. In Python:

```python
import socket

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # IPv4 + TCP
s.settimeout(1.0)  # every blocking call may raise TimeoutError after 1 s
s.connect(("127.0.0.1", 8080))  # the OS performs the TCP handshake
s.sendall(b"GET / HTTP/1.0\r\n\r\n")
data = s.recv(4096)  # up to 4096 bytes; b"" means the peer closed
s.close()
```

`AF_INET6` selects IPv6; `SOCK_DGRAM` selects UDP. ProbeQuill never calls `socket.socket(...)`
outside `net.py` (`open_tcp`, `open_udp`). Search the codebase to confirm.

### 1.2 The TCP three-way handshake and what a connect scan sees

```
client                    server
  | ---- SYN -------------> |   "I want to talk, my sequence number is x"
  | <--- SYN-ACK ---------- |   port OPEN: "ok, mine is y, I acknowledge x+1"
  | ---- ACK -------------> |   connection established, connect() returns
  |                         |
  | <--- RST -------------- |   port CLOSED: the OS answers "nobody listens here"
  |        (nothing)        |   FILTERED: a firewall dropped the SYN, so connect() times out
```

`connect()` hides the packets but exposes the outcome, which `net.classify_error` maps to states:

| Outcome of `connect()` | Python exception | ProbeQuill state |
|---|---|---|
| returns normally | — | `open` |
| RST received | `ConnectionRefusedError` (`ECONNREFUSED`) | `closed` |
| nothing within timeout | `TimeoutError` | `unknown` (retried) |
| router says no route | `OSError(EHOSTUNREACH)` | `unknown`, reason "unreachable" |
| local firewall | `OSError(EACCES/EPERM)` | `unknown`, reason "local policy" |

**Why a timeout is not "closed":** a closed port answers immediately with RST. Silence means
something dropped the packet (a firewall, a packet-loss event, an overloaded host) and we cannot
know what is behind it. Nmap calls this `filtered`.

**Connect scan vs. SYN scan:** Nmap `-sS` sends a raw SYN and, on SYN-ACK, sends RST instead of
completing the handshake ("half-open"). It needs raw-socket privileges. A connect scan needs no
privileges but completes the handshake, so applications may log the connection.

**A surprising edge case, self-connection:** on loopback, if the kernel picks an ephemeral
*source* port equal to the destination port, the SYN meets itself ("simultaneous open") and
`connect()` succeeds with no listener. `net.is_self_connection` compares `getsockname()` with
`getpeername()` to discard it. This false positive was found by comparing results with Nmap.

### 1.3 UDP and why it is harder

UDP has no handshake. You send a datagram and maybe get one back:

- An application that understands your payload replies, which proves the port is `open`.
- A closed port *may* trigger an ICMP "port unreachable". On a **connected** UDP socket
  (`sock.connect(...)` in `net.open_udp`), the OS turns that ICMP into `ECONNREFUSED` on the
  next `recv`, which gives `closed`.
- Silence is ambiguous: the service ignored the payload, or a firewall dropped it, or ICMP was
  rate-limited. So the answer is `open|filtered`, never `open`.

That is why `udp.py` sends real protocol payloads (DNS query, NTP request): a service that
ignores an empty datagram will usually answer a valid request.

### 1.4 Threads and bounded concurrency

Scanning is I/O-bound: almost all time is spent waiting for the network. Threads let many waits
overlap. Python's GIL is released during blocking socket calls, so threads work well here.

```python
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
```

The naive version, `[pool.submit(scan, p) for p in range(1, 65536)]`, creates 65,535 Future
objects at once. `scanner.scan_targets` keeps at most `2 × workers` in flight and submits a new
one each time one finishes (a sliding window). The `wait(..., timeout=0.25)` keeps the main
thread responsive to Ctrl+C.

**asyncio** would use one thread and an event loop. ProbeQuill stays with threads because the
default rate limit (200 connections/s) and concurrency ceiling are far below what threads can
deliver; see [benchmarks.md](benchmarks.md).

### 1.5 Rate limiting: the token bucket

`net.RateLimiter` holds up to `capacity` tokens and refills `rate` tokens per second. Each new
connection takes one token; with none left, the thread sleeps `(1 - tokens) / rate` seconds.
The bucket is shared by every thread, so `--rate 50` means 50 new connections per second in
total. The sleep uses `cancel.wait(...)` so Ctrl+C interrupts it.

### 1.6 DNS resolution and pinning

`socket.getaddrinfo(host)` can return several addresses, and a hostile DNS server can return a
*different* address on the next query (**DNS rebinding**). If the scope check resolved
`app.example` to an allowed IP but the scanner later re-resolved it to `10.0.0.1`, the scope
would be bypassed. `Scope.resolve` therefore resolves **once**, chooses an in-scope address,
stores it in `self._pinned`, and every later lookup returns the same `Endpoint`. Nothing else in
the code passes a hostname to `connect()`.

### 1.7 Service fingerprinting

Two kinds of protocol:

- **Server speaks first** (SSH, FTP, SMTP, POP3, IMAP, MySQL, VNC, Telnet): read the greeting.
  `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3` gives protocol 2.0, software `OpenSSH_9.6p1`, product OpenSSH,
  version 9.6p1.
- **Client speaks first** (HTTP, TLS, Redis, PostgreSQL, Memcached, DNS): stay silent until you
  send a harmless request, then recognize the reply. `GET / HTTP/1.0` gives `HTTP/1.0 200 OK`;
  `PING` gives `+PONG`.

The **port number proves nothing**: anything can listen anywhere. v0.2 labelled 8080 as "http"
when it got no greeting; v1.0 only says http when an HTTP status line comes back.

### 1.8 HTTP security headers (what they defend against)

| Header | Purpose | Missing means |
|---|---|---|
| `Strict-Transport-Security` | Browser must use HTTPS for this site for `max-age` seconds | First visit / SSL-stripping can downgrade to HTTP |
| `Content-Security-Policy` | Allowlist of script/style sources, `frame-ancestors` | Less defence-in-depth against XSS (not an XSS itself) |
| `X-Content-Type-Options: nosniff` | Don't guess content types | Browser might execute a file as script |
| `X-Frame-Options` / CSP `frame-ancestors` | Forbid framing | Clickjacking |
| `Referrer-Policy` | Limit URL leakage in Referer | Browser default applies |
| Cookie `Secure` | Send only over HTTPS | Cookie exposed on any http:// request |
| Cookie `HttpOnly` | Hide from JavaScript | XSS can steal it |
| Cookie `SameSite` | Limit cross-site sending | CSRF exposure depends on browser default |

Context matters: CSP on a JSON API or a 301 redirect is irrelevant, which is why
`findings._is_html_ok` gates those rules.

### 1.9 TLS certificates

A certificate binds a public key to names (the Subject Alternative Name, or SAN, extension),
signed by an issuer. Validation answers two **separate** questions:

1. **Is the chain trusted?** Does it chain to a CA in the local trust store, unexpired, with
   valid signatures?
2. **Is it for this name?** Does a SAN entry match the hostname (wildcards cover exactly one
   left-most label: `*.example.com` matches `a.example.com`, not `a.b.example.com` or
   `example.com`)?

OpenSSL checks the chain first, so verify code 62 (hostname mismatch) or 64 (IP mismatch) implies
the chain itself was fine. `tls.inspect_tls` uses this to report `chain_trusted` and
`hostname_match` separately.

TLS 1.0 and 1.1 are deprecated (RFC 8996). To test whether a server still accepts them, the
client must offer *only* that version: `context.minimum_version = context.maximum_version = TLSv1`.

### 1.10 Scope validation as a security control

Scanning tools are dual-use. ProbeQuill's controls: an explicit authorization flag, allowlists,
DNS pinning, a check before every connection, refusing `/0`, caps on hosts/ports/workers, no
proxies, scope-checked redirects, URL credential and query refusal, and an audit log. The
**defence in depth** idea: `Scope.resolve` is the front door, and `ScanContext.before_connect`
is the inner door that catches bugs elsewhere.

---

## Part 2: Module walkthroughs

### `models.py`: the data model
1. **Purpose:** typed containers for every observation; the JSON report *is*
   `Assessment.to_dict()`.
2. **How:** `@dataclass(frozen=True)` for results (immutable once observed); mutable
   `HostResult`/`Assessment` aggregate them.
3. **Key items:** `Endpoint` (host + pinned address), `PortResult`, `UDPResult`, `ServiceResult`,
   `HTTPResult`, `TLSResult`, `Finding`, `HostResult`, `ScanStats`, `Assessment`.
4. **I/O:** none. Produced by scanners, consumed by findings and reporting.
5. **Security:** `HTTPResult` deliberately has no field for bodies or cookie values.
6. **Design:** evidence fields (`reason`, `evidence`, `banner`) sit next to conclusions.
   v0.2 compatibility via properties (`ServiceResult.name`, `Assessment.target`).
7. **Limitations:** no runtime validation; dicts loaded from JSON are validated in `schema.py`.
8. **Modify:** add a field with a default (keeps old reports loadable); bump
   `SCHEMA_VERSION` only for breaking changes.
9. **Test:** `tests/test_reporting.py` round-trips models through JSON.
10. **Interview:** *Why frozen dataclasses?* Results are facts observed at one time; immutability
    prevents accidental edits by later phases and makes them safe to share between threads.

### `scope.py`: authorization boundary
1. **Purpose:** decide which addresses may be contacted.
2. **How:** parse the allowlist into networks and hostnames; `resolve()` calls `getaddrinfo` once,
   keeps only in-scope answers (IPv4 preferred), pins the first; `check_address()` approves
   pinned addresses or ones inside an allowed network.
3. **Functions:** `normalize_host`, `Scope.resolve`, `Scope.check_address`,
   `Scope.is_host_allowed`.
4. **I/O:** in: allowlist strings, a target name. Out: `Endpoint`, or `ScopeError`/
   `ResolutionError`.
5. **Security:** rebinding-safe pinning; `/0` refused; URLs and paths refused; a lock makes
   pinning thread-safe (redirects may resolve concurrently).
6. **Design:** a hostname allowlist entry authorizes the *first* resolved address only.
7. **Limitations:** cannot verify the operator's legal authorization; IPv6 scope IDs are stripped.
8. **Modify:** e.g., add exclusion support inside the scope (today it lives in `targets.py`).
9. **Test:** `tests/test_scope.py` (rebinding test monkeypatches `getaddrinfo` to change answers).
10. **Interview:** *What is DNS rebinding and how do you prevent it in a scanner?*

### `net.py`: the connection layer
1. **Purpose:** the single place sockets are created.
2. **How:** `ScanContext.before_connect` runs cancel check, then scope check, then rate limit;
   `open_tcp` connects and discards self-connections; `probe_tcp` adds retries, timing, stats.
3. **Functions:** `RateLimiter`, `ScanContext`, `classify_error`, `open_tcp`, `probe_tcp`,
   `recv_bounded`, `open_udp`.
4. **I/O:** in: `Endpoint`, port, context. Out: socket, or `(ConnectOutcome, attempts)`.
5. **Security:** scope enforced per connection; bounded reads (`recv_bounded`) cap memory.
6. **Design:** retries only for transient outcomes (timeouts, EAGAIN), never after RST; linear
   backoff that cancellation can interrupt.
7. **Limitations:** blocking sockets; the token bucket allows a small burst (`rate/10`).
8. **Modify:** to add a SOCKS proxy (if ever), it would go here, behind the scope check.
9. **Test:** `tests/test_net.py`: errno mapping, rate timing, cancel, retries on a SYN-dropping
   port, self-connect reproduction.
10. **Interview:** *How does your scanner tell closed from filtered?* *What is a token bucket?*

### `scanner.py`: TCP scanning
1. **Purpose:** parse port specs; scan many (host, port) pairs.
2. **How:** `parse_ports` validates presets and ranges with a cap; `scan_targets` iterates
   port-major (all hosts for port 1, then port 2 …) through one pool with a sliding window of
   futures.
3. **Functions:** `parse_ports`, `compact_ports`/`expand_compact`, `scan_one`, `scan_targets`,
   `scan_ports` (v0.2 signature).
4. **I/O:** out: `{address: [PortResult sorted by port]}`.
5. **Security:** hard caps (1,024 ports unless `--full-ports`, 64 workers).
6. **Design:** port-major ordering spreads load across hosts; deterministic output order.
7. **Limitations:** connect scan only.
8. **Modify:** e.g., randomize port order (Nmap does) by shuffling inside `jobs()`.
9. **Test:** `tests/test_scanner.py`: concurrency ceiling measured with an instrumented fake
   probe; bounded futures measured by wrapping `submit`.
10. **Interview:** *Why not submit 65,535 tasks at once?* *How do you make results deterministic
    when threads finish in random order?*

### `fingerprint.py`: service identification
1. **Purpose:** turn bytes into `service/product/version` with a confidence.
2. **How:** greeting phase, then probe phase, then confirmation of medium matches (see
   methodology §5).
3. **Key items:** `Match`, `Signature`, `GREETING_SIGNATURES`, `RESPONSE_SIGNATURES`, `Probe`,
   `PROBES`, `fingerprint_service`, `parse_banner`.
4. **I/O:** in: endpoint and port. Out: `ServiceResult` with `evidence` and `banner`.
5. **Security:** probes are read-only (`PING`, `INFO server`, `version`, `SSLRequest`,
   `version.bind`); EHLO is followed by QUIT; no authentication attempts.
6. **Design:** a registry of small pure functions makes each signature unit-testable with
   captured bytes.
7. **Limitations:** 14 protocols; services needing a binary client hello (RDP, SMB) stay unknown.
8. **Modify, adding a fingerprint:**
   ```python
   def _mqtt(data: bytes) -> Match | None: ...  # parse CONNACK


   GREETING_SIGNATURES.append(Signature("mqtt", _mqtt))  # or RESPONSE_SIGNATURES + a Probe
   ```
   then add realistic bytes to `test_greeting_signatures`.
9. **Test:** `tests/test_fingerprint.py` (parametrized real banners; live fake servers).
10. **Interview:** *How do you avoid false service identification?* *Why is a bare `220`
    ambiguous?*

### `web.py`: HTTP inspection
1. **Purpose:** collect security-relevant HTTP facts safely.
2. **How:** `_PinnedHTTPConnection.connect()` uses `open_tcp`, so `http.client` handles the HTTP
   framing and ProbeQuill controls the socket. `_follow` walks redirects manually.
3. **Functions:** `parse_http_url`, `parse_cookie`, `extract_title`, `inspect_http`, `_follow`.
4. **I/O:** `HTTPResult` (no body, no cookie values).
5. **Security:** no proxies, no automatic redirects, per-hop scope check (and no DNS query for
   non-allowlisted names when the scope has no CIDRs), body cap, URL secrets refused.
6. **Design:** findings use the *first* response; the chain is recorded separately.
7. **Limitations:** one path; no JavaScript, crawling, or HTTP/2.
8. **Modify:** add a path list (e.g., `/robots.txt`) via a new option and engine loop.
9. **Test:** `tests/test_web.py`: redirect loop bound, out-of-scope redirect, body truncation,
   proxy variables ignored.
10. **Interview:** *How could an HTTP client escape a scanner's scope?* (redirects, proxies,
    re-resolution)

### `tls.py`: TLS inspection
1. **Purpose:** certificate and protocol facts.
2. **How:** verified handshake; on failure keep the verify code, re-handshake unverified to read
   the certificate; recompute the hostname match; probe TLS 1.0 and 1.1 separately.
3. **Functions:** `inspect_tls`, `hostname_matches`, `probe_legacy_protocol`, `_key_details`.
4. **I/O:** `TLSResult`.
5. **Security:** the unverified path is only used for reading the certificate, never for
   trusting it.
6. **Design:** `untested` vs. `rejected` prevents claiming a server is safe when the client simply
   could not try.
7. **Limitations:** no cipher-suite enumeration, OCSP, or certificate-transparency checks.
8. **Modify:** add cipher enumeration by looping `set_ciphers()` over suites (slow; opt-in).
9. **Test:** `tests/test_tls.py` uses throwaway certificates (expired, mismatched, 1024-bit) and
   a monkeypatched trust store for the trusted-chain-but-wrong-name case.
10. **Interview:** *Difference between an untrusted certificate and a hostname mismatch?*

### `findings.py`: rules
1. **Purpose:** turn evidence into prioritized, actionable findings.
2. **How:** three rule functions (`tls_rules`, `http_rules`, `service_rules`) build `Finding`s
   from `RuleInfo` templates via `_make`.
3. **Key items:** `RULES`, `build_findings`, `severity_counts`, `is_loopback`.
4. **I/O:** `Assessment`, giving a sorted, de-duplicated `list[Finding]`.
5. **Security:** never claims exploitability; versions are informational only.
6. **Design:** stable IDs via `blake2b(rule|address|port|discriminator)`; categories separate
   verified issues from possibilities.
7. **Limitations:** severities are generic, not business-context-aware.
8. **Modify:** define `RuleInfo`, write a rule function, append to `RULES`.
9. **Test:** `tests/test_findings.py` (context-awareness, stability, loopback downgrade).
10. **Interview:** *Is a missing CSP header a vulnerability?* (No: missing defence-in-depth.)

### `engine.py`, `cli.py`, `reporting.py`, `compare.py`
- `engine.run_assessment` runs phases and catches cancellation so partial results survive. It
  routes services to HTTP/TLS checks by *identified* service, not port.
- `cli._scan_flow` is the single path for scanning commands: config → options → port validation
  → scope → authorization → endpoints → audit → engine → reports → exit code.
- `reporting.render_html` escapes every value with `html.escape` (reports may contain
  attacker-controlled banners, a stored-XSS risk); CSV cells starting with `= + - @` get a `'`
  prefix (spreadsheet formula injection).
- `compare.compare_reports` checks `tcp_ports_scanned` before calling a port "no longer open".

---

## Part 3: Python package architecture

- **`src/` layout:** prevents tests from importing the working tree by accident; the installed
  package is what is tested.
- **`pyproject.toml`:** metadata, dependencies, the `probequill = "probequill.cli:run"` console
  script, and tool configuration (pytest, ruff, mypy).
- **Editable install** (`pip install -e .`): the console script points at your source tree.
- **Type checking:** `mypy --strict` passes; types document every module boundary.

## Part 4: Exercises

1. Add an `X-Powered-By` disclosure rule test case. Where does it already fire?
2. Add a Telnet negotiation test server and confirm `PQ-SVC-001` fires.
3. Make port order random but output order deterministic. Which test proves it?
4. Write a signature for `RFB` VNC that also extracts the security types list.
5. Add a `--max-redirects 0` test. What does `redirect_blocked` say?
