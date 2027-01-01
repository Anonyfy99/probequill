# Technical methodology

This document states exactly how each conclusion in a ProbeQuill report is reached, and what it
cannot tell you.

## 1. Scope and authorization

- Authorization is an explicit user assertion (`--authorized` or an interactive prompt). The tool
  cannot verify it; the operator is responsible. See [ethical-use.md](ethical-use.md).
- Allowlist entries: exact IP, CIDR (`/0` refused), or hostname. A hostname authorizes the address
  it resolves to on first lookup; that address is pinned for the run.
- `net.ScanContext.before_connect` calls `Scope.check_address` before every TCP and UDP socket
  connect, so redirects, fingerprint probes, and TLS tests are all covered.
- HTTP never uses environment proxies; redirect targets are resolved through `Scope.resolve`, or
  rejected without a DNS query when the allowlist contains only exact names and IPs.

## 2. TCP port states

| State | Evidence | Notes |
|---|---|---|
| `open` | The OS completed the three-way handshake (`connect()` returned) | The socket is closed immediately; no data is sent |
| `closed` | `ECONNREFUSED` (an RST arrived) | Not retried |
| `unknown` | Timeout, `EHOSTUNREACH`/`ENETUNREACH`, local `EACCES`/`EPERM`, other errors | The reason text says which. A timeout is retried `--retries` times and **never** reported as closed |

Nmap reports a dropped SYN as `filtered`; ProbeQuill calls the same evidence `unknown` with reason
"No response before timeout (possibly filtered)". A connect scan cannot distinguish a dropped
probe from a very slow host.

## 3. UDP

- Payloads: DNS root-zone NS query (port 53/5353), NTP v4 client request (123), empty datagram
  elsewhere; `--udp-all-probes` tries all three on every port.
- `open`: any datagram came back. "Valid protocol response" additionally means the reply parsed
  (DNS: matching ID and QR bit; NTP: server mode, at least 48 bytes).
- `closed`: ICMP port-unreachable surfaced as `ECONNREFUSED` on the connected socket.
- `open|filtered`: silence after `retries + 1` attempts. Many UDP services ignore unexpected
  payloads, firewalls drop silently, and ICMP replies are rate-limited (Linux by default allows
  about 1/s per destination), so silence proves nothing.
- No SNMP: probing it needs a community string, and guessing community strings is credential
  guessing.

## 4. Host discovery

1. An ICMP echo through the kernel's unprivileged datagram socket (always on macOS; on Linux if
   `net.ipv4.ping_group_range` allows it). Skipped where unavailable.
2. TCP connects to (default) 22, 80, 443, 445, 3389, stopping at the first conclusive answer. An RST
   proves the host exists.
3. The ARP cache. Probing a local address makes the kernel resolve it, so a device that drops every
   probe still appears. An entry can be a few minutes old, and the evidence says so.

`unknown` hosts are
still port-scanned unless `--only-responsive` is given.

## 5. Service identification

1. Connect and wait up to `max(timeout, 1.5 s)` for a greeting.
2. A greeting is matched against `GREETING_SIGNATURES`. A bare `220` is ambiguous
   (FTP or SMTP), so ProbeQuill sends `EHLO probequill.invalid`: `250` means SMTP (the extension
   list, including STARTTLS, is recorded), a `5xx` reply means FTP (medium confidence). Then it
   sends `QUIT`.
3. If silent, up to 6 probes are tried in an order that puts port-hinted probes first:
   HTTP `GET /`, TLS handshake (then HTTP or greeting inside the tunnel), Redis `PING` (and
   read-only `INFO server` if unauthenticated), PostgreSQL `SSLRequest`, Memcached `version`,
   DNS `version.bind CH TXT` over TCP.
4. A medium-confidence match triggers that service's own probe to confirm it, e.g. a Redis-style
   error to the HTTP probe triggers `PING`.
5. No match leaves `unknown` (low confidence), with any received bytes recorded as `banner`.

Confidence: **high** = protocol-specific structure matched (SSH banner, MySQL handshake,
`+PONG`, HTTP status line); **medium** = plausible but not unique (single-byte PostgreSQL reply,
bare 220 plus EHLO rejection); **low** = unidentified.

Product/version are regex-extracted only from server-supplied text. No version is ever inferred
from a product name, port, or behaviour.

## 6. HTTP

`GET` on the path given (or `/`), `Connection: close`, `Accept-Encoding: identity`, body capped at
64 KiB (`max_response_bytes`). Recorded: status, reason, version, all headers (up to 60, values
truncated to 300 characters), cookie names and attributes (values discarded), `WWW-Authenticate`
schemes, `<title>`, content type, body size. Self-signed HTTPS is retried without verification
*for header inspection only*; `tls_verified: false` is recorded and the TLS rules report the trust
problem.

## 7. TLS

1. Verified handshake (system trust store, SNI = target name; for IP targets Python sends no SNI
   but checks IP SANs).
2. On failure, OpenSSL's verify code is kept. Codes 62/64 (host/IP mismatch) imply the chain was
   trusted.
3. An unverified handshake retrieves the certificate for inspection.
4. Hostname matching is recomputed from the certificate (SAN first, single left-most wildcard,
   CN only without SAN).
5. Legacy checks: separate handshakes pinned to TLS 1.0 and to TLS 1.1 with `SECLEVEL=0`.
   `accepted` requires a completed handshake; if local OpenSSL cannot offer the version the
   result is `untested`.

## 8. Findings

Rules are listed in `findings.py` (27 rule definitions). Each finding records a category:

- **misconfiguration**: directly verified (expired certificate, Redis answered without auth,
  Basic auth over HTTP, cookie lacking `Secure` on HTTPS).
- **potential**: plausible risk needing human judgement (database reachable, FTP exposed,
  HttpOnly missing: some cookies are script-readable on purpose).
- **informational**: context (version disclosed, redirect left scope).

Context rules: header rules apply only to successful HTML responses (not redirects, JSON, or
errors); HSTS only to HTTPS; exposure rules are downgraded on loopback addresses.

Severity is ProbeQuill's judgement of typical impact, not a CVSS score. Confidence reflects how
directly the evidence supports the finding.

## 9. Vulnerability correlation

**Not implemented, deliberately.** Mapping banners to CVEs reliably needs (a) exact product
identification, (b) vendor backport awareness (e.g., Ubuntu's `OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`
contains fixes that upstream 9.6p1 lacks), and (c) a maintained advisory feed. Without all three,
version-to-CVE matching produces confident-looking false positives. ProbeQuill therefore reports
versions as informational evidence and tells the reader to check vendor advisories. A future
optional OSV-based module is on the roadmap; it would require exact package-ecosystem
identifiers, which network banners rarely provide.

## 10. Known sources of error

| Situation | Effect |
|---|---|
| Middleboxes that accept every SYN (some firewalls, the author's own sandbox) | Every port looks `open`; identification then shows `unknown` everywhere |
| ICMP rate limiting | Closed UDP ports appear `open|filtered` |
| Services needing a specific client hello (RDP, SMB, MQTT, MongoDB) | Reported as `unknown` |
| Load balancers | Different requests may reach different back ends |
| Clock skew on the scanning host | Expiry/not-yet-valid findings |
| A port that changes state between phases | Identification reports a connection error |
