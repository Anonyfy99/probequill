# Interview preparation

How to present ProbeQuill and answer the questions it invites. Answers point to real code so you
can open the file during a technical screen.

## 60-second pitch

> "ProbeQuill is a Python reconnaissance and configuration-assessment tool I rebuilt from a
> prototype. It does unprivileged TCP connect scanning, cautious UDP probing, and evidence-based
> service identification (it never labels a service from its port number), then checks HTTP
> headers, cookies, redirects, and TLS certificates, and turns what it saw into prioritized
> findings with evidence and remediation. Safety is built in: an authorization gate, allowlists,
> DNS pinning, and a scope check before every single socket connect. I validated it against Nmap
> on a local lab. Port states matched exactly, and the comparison found a real loopback
> self-connection false-positive bug, which I fixed and covered with a regression test. It has 195
> tests, strict mypy, and HTML/JSON/CSV/XML reports with run-to-run comparison."

## Questions and model answers

### Networking

**Q: How does a TCP connect scan decide a port is open, closed, or filtered?**
A handshake completing means open; an RST (`ECONNREFUSED`) means closed; silence until the timeout
means filtered or unknown. In ProbeQuill, `net.classify_error` maps exceptions to states, and a
timeout is retried but never called closed.

**Q: Connect scan vs. SYN scan?**
A SYN scan sends raw SYNs and never completes the handshake. It needs root, is faster, and is less
likely to be logged by applications. A connect scan uses the OS `connect()`: no privileges,
portable, but each open port sees a full connection.

**Q: Why is UDP scanning unreliable?**
There is no handshake. Open services often ignore unexpected payloads, and ICMP unreachable
messages are rate-limited or filtered. So silence is `open|filtered`. ProbeQuill sends real
DNS/NTP requests and validates the replies (matching DNS ID and QR bit) before calling a port
open with a service.

**Q: What surprising bug did you find?**
TCP self-connection. On loopback, when the kernel picks a source port equal to the destination
port, `connect()` succeeds via simultaneous open with no listener. Comparing full-range results
with Nmap showed 1–4 phantom open ports per run. Fix: compare `getsockname()` with
`getpeername()` in `net.open_tcp`. Test: bind the client to the target port to force it.

**Q: How do you discover hosts without ICMP?**
TCP connects to common ports; an RST proves the host is up. Silence is `unknown`, not down,
because firewalls drop probes (`discovery.py`).

### Security engineering

**Q: How do you stop the tool from scanning things it shouldn't?**
Defence in depth: explicit `--authorized`; allowlists; `/0` refused; CIDR targets can't widen
scope; hostnames resolved once and pinned (anti-rebinding); `Scope.check_address` before every
connect in `net.py`; HTTP proxies ignored; redirects followed one hop at a time with a scope check
each; caps on ports/hosts/workers/rate; an audit log.

**Q: What is DNS rebinding, and why does it matter here?**
A name resolves to an allowed IP at check time and a different IP at use time. If the scanner
re-resolved, scope would be bypassed. ProbeQuill pins the first answer; `test_dns_answer_is_
pinned_against_rebinding` proves a changed answer is ignored.

**Q: How could an HTTP library escape your scope?**
Automatic redirects, environment proxies, and its own DNS resolution. ProbeQuill subclasses
`http.client.HTTPConnection` so `connect()` goes through the scope-checked layer, and follows
redirects manually (`web._follow`).

**Q: Is a missing Content-Security-Policy a vulnerability?**
No. It is missing defence-in-depth. ProbeQuill reports it as *low, misconfiguration*, only on
successful HTML pages, and the impact text says it is not evidence of XSS.

**Q: Why don't you report CVEs for detected versions?**
Banners don't reveal vendor backports (`OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` includes fixes upstream
9.6p1 lacks), and products are ambiguous. Version-to-CVE matching without package-level identity
creates confident false positives, so versions are informational evidence only.

**Q: Untrusted certificate vs. hostname mismatch?**
Trust is about the chain to a CA; the name check is whether the SAN covers the hostname. OpenSSL
checks the chain first, so verify codes 62/64 imply a trusted chain. ProbeQuill reports both
separately (`chain_trusted`, `hostname_match`).

**Q: How are reports protected?**
Banners are attacker-controlled, so every HTML value is escaped (stored-XSS prevention), CSV
cells are protected from formula injection, Nmap XML with DTDs/entities is rejected (XXE), and
report files are created exclusively (no overwrite).

### Software engineering

**Q: Threads or asyncio, and why?**
Threads. The work is blocking I/O with a deliberate concurrency ceiling (default 16) and rate
limit (200/s). I measured it: thread overhead is not the bottleneck at those settings. Nmap's
event loop is about 18× faster at full speed; that is the trade-off for simpler code.

**Q: How do you scan 65,535 ports without exhausting memory?**
A sliding window: at most `2 × workers` futures exist; a new task is submitted when one finishes.
Measured peak RSS for a full-range scan: 33.7 MB. The test instruments `submit` to prove the
bound.

**Q: How do you handle Ctrl+C?**
A shared `threading.Event`. The main thread waits with a short timeout so it can catch
`KeyboardInterrupt`, sets the event, and workers stop at their next check. The engine saves a
partial report with `status: interrupted`, and the CLI exits 130. Verified with a real SIGINT:
849 partial results saved.

**Q: How did you test network code without the internet?**
Loopback servers started by fixtures; real protocol bytes; a SYN-dropping port made by filling a
listener's accept backlog (real timeouts); a lab of emulator services; mocks only for errno values
that can't be produced locally. A real Nmap XML file is a fixture for the importer.

**Q: What would you do next?**
More signatures (SMB, LDAP, MQTT), optional OSV correlation keyed on exact package identities, a
cipher-suite enumerator, SARIF output for CI, and real-network validation in a lab VLAN.

## Bugs you can talk about (all verified and fixed)

| Bug in v0.2 | How found | Fix |
|---|---|---|
| Timeouts reported as `EAGAIN` | Filled-backlog experiment | `connect()` with exception classification |
| HTTP on non-standard ports never identified | Live run vs `python -m http.server 18080` | Active HTTP probe for silent ports |
| Port-number service guesses | Code review + v0.1 sample report | Removed; `unknown` unless evidence |
| `assess` checked HTTP only on 5 hard-coded ports | Live run | Route by identified service |
| `diff` called unscanned ports "removed" | Live run | `tcp_ports_scanned` + `not_rechecked` |
| Every real Nmap XML rejected (`<!DOCTYPE nmaprun>`) | Real Nmap fixture | Accept only the bare doctype |
| Phantom open ports on loopback | Nmap comparison | Self-connect detection |
| Redirect to an unresolvable host crashed the inspector | New test | Catch resolution errors per hop |
| IP-address mismatch (verify code 64) misread as untrusted | New test | Treat 62 and 64 as name mismatches |

## Be ready to admit

- It is not Nmap: no SYN scans, OS detection, NSE, or large signature database.
- Raw speed is about 9k connection attempts/s on loopback, against Nmap's roughly 150k.
- Real-network validation is limited (development happened in a sandbox that fakes outbound TCP).
