# Validation against Nmap

Nmap is the reference for network reconnaissance. This document compares ProbeQuill 1.0 with
**Nmap 7.94SVN** on the same targets. It is a measured comparison on one machine, not a claim of
equivalence. **ProbeQuill is not a replacement for Nmap.**

## Environment

- Linux x86_64 container (2 vCPU), Python 3.13.18, OpenSSL 3.5.9, Nmap 7.94SVN, run as root.
- Targets: `127.0.0.1` only. The ProbeQuill lab (`probequill lab`) was on ports 18080–18085/tcp
  and 18086/udp; other listeners in the container appeared on a few high ports.
- Caveat: everything is loopback. Real-network behaviour (packet loss, firewalls, latency) is
  not represented; see [§7](#7-what-was-not-validated).

## 1. TCP port states: identical

| Ports 18080–18090 | Nmap `-sT` (connect) | Nmap `-sS` (SYN) | ProbeQuill `scan` |
|---|---|---|---|
| 18080–18085 | open ×6 | open ×6 | open ×6 |
| 18086–18090 | closed ×5 | closed ×5 | closed ×5 |
| Port with a full accept backlog (SYNs dropped) | **filtered** (2.04 s) | — | **unknown**: "No response before timeout (possibly filtered)" (2.05 s, 2 attempts) |

Full range `1-65535` on 127.0.0.1, three back-to-back runs each:

| | Open ports found | Wall time |
|---|---|---|
| Nmap `-sT -p-` | `2024 28471 33331 38665` (all 3 runs) | 0.38 s, 1.54 s, 0.43 s |
| Nmap `-sS -p-` | same | 0.35 s, 0.37 s, 0.41 s |
| ProbeQuill (`--workers 64 --rate 0 --retries 0`) | `2024 28471 33331 38665` (all 3 runs) | 7.10–7.46 s (8,800–9,300 attempts/s) |

**Bug found by this comparison.** Before the fix, ProbeQuill reported 1–4 *extra* random high ports
as open in every full-range run (e.g., `35384 50806`, then `41010 41196 49018 55914`). These were
**TCP self-connections**: on loopback, when the kernel picks an ephemeral source port equal to the
destination port, `connect()` succeeds via simultaneous open with no listener. Nmap filters these;
v0.2 did not either. ProbeQuill now detects `getsockname() == getpeername()` in
`net.open_tcp` and reports the port as `closed` ("No listener (loopback self-connection
discarded)"); `tests/test_net.py::test_loopback_self_connection_is_not_open` reproduces it
deterministically.

**Speed:** Nmap is about 18× faster on full-range loopback scans. Nmap multiplexes non-blocking
sockets in one event loop (and `-sS` never completes handshakes); ProbeQuill uses a bounded pool
of blocking Python threads, with per-connection scope checks and statistics. ProbeQuill's
defaults (16 workers, 200 connections/s) are deliberately much slower than its maximum.

## 2. UDP: identical verdicts

| Port | Nmap `-sU` | ProbeQuill `udp` | ProbeQuill `udp --all-probes` |
|---|---|---|---|
| 18086 (lab DNS emulator, non-standard port) | open\|filtered | open\|filtered | **open** (dns): "DNS response id matched, rcode=REFUSED" |
| 18087, 18088 (nothing listening) | closed | closed | closed |

Both tools send payloads chosen by port number, so neither sends DNS to port 18086 by default.
ProbeQuill's `--all-probes` mode tries every payload it knows. Nmap has far more UDP payloads
(`nmap-payloads`); ProbeQuill has DNS, NTP, and an empty datagram.

## 3. Service and version detection

| Port | Lab service | Nmap `-sV` (151.4 s total) | ProbeQuill `services` (2.5 s total) |
|---|---|---|---|
| 18080 | HTTP (`Server: ProbeQuill-Lab/1.0`) | unknown | http, ProbeQuill-Lab 1.0 (high) |
| 18081 | HTTP 301 | unknown | http, ProbeQuill-Lab 1.0 (high) |
| 18082 | HTTPS, self-signed | ssl/unknown | https, ProbeQuill-Lab 1.0 (high) |
| 18083 | HTTP 302 | unknown | http, ProbeQuill-Lab 1.0 (high) |
| 18084 | SSH banner emulator | ssh (protocol 2.0), no product | ssh, OpenSSH 9.6p1 (high) |
| 18085 | Redis emulator | unknown | redis, Redis 7.2.4 (high) |

**Read this table carefully: it is biased toward ProbeQuill.** The lab was written alongside
ProbeQuill. Nmap's `--version-trace` shows it *did* receive a 233-byte HTTP response to its
`GetRequest` probe on 18080, but its signature database has no rule for the invented server
string `ProbeQuill-Lab/1.0`. Against a stock `python3 -m http.server`, Nmap reports
`http SimpleHTTPServer 0.6 (Python 3.13.18)`, richer than ProbeQuill's `http SimpleHTTP 0.6`.
Nmap's SSH regexes reject the lab's non-standard trailing comment
(`ProbeQuill-Lab-Emulator`). Nmap's Redis signatures expect real Redis replies to its probes;
the emulator returns a generic error.

What the comparison does show:

- ProbeQuill's protocol-generic matchers (any `HTTP/x.y NNN` status line is HTTP; `+PONG` is Redis)
  identify *unfamiliar* implementations; Nmap's specific signatures identify *familiar* ones in
  more detail. Nmap knows thousands of services; ProbeQuill knows 14 protocols.
- Nmap's thoroughness costs time: a 6-second wait for a banner, then many probes per silent port.
  ProbeQuill waits 1.5 s and sends at most 6 probes.
- Nmap labels unmatched ports with a port-table name and `method="table"` (e.g., `18080` would show
  as `unknown` here, `8080` as `http-proxy`). ProbeQuill never does this; it says `unknown`.
  `import-nmap` imports Nmap's table guesses with `confidence: low`.

## 4. Host discovery

| | Nmap `-sn 127.0.0.1-4` | ProbeQuill `discover 127.0.0.0/29` |
|---|---|---|
| Result | 4/4 up | 6/6 up ("TCP 22 refused (RST): the host responded") |
| Time | 0.008 s | 0.003 s (internal), plus Python start-up |
| Method | Privileged: ARP/ICMP/TCP SYN 443/TCP ACK 80 (on loopback it reports `localhost-response`) | Unprivileged TCP connect to 22,80,443,445,3389 |

ProbeQuill never says "down": silence is `unknown`, and unknown hosts are still scanned unless
`--only-responsive`. Nmap skips hosts it believes are down unless `-Pn`.

## 5. Port-state vocabulary

| Nmap | ProbeQuill | Notes |
|---|---|---|
| open | open | |
| closed | closed | |
| filtered | unknown (+ reason) | ProbeQuill also uses `unknown` for unreachable/local errors and says which |
| unfiltered | — | Needs an ACK scan (raw packets) |
| open\|filtered (UDP) | open\|filtered | |
| closed\|filtered | — | Idle scan only |

## 6. Feature matrix

| Capability | Nmap 7.94 | ProbeQuill 1.0 |
|---|---|---|
| TCP connect scan | ✅ `-sT` | ✅ |
| SYN / FIN / NULL / Xmas / ACK / idle scans | ✅ (root) | ❌ |
| UDP scan | ✅ large payload set | ⚠️ DNS, NTP, empty datagram |
| IPv6 | ✅ | ✅ (tested on IPv6 loopback, see testing.md) |
| Host discovery | ✅ ARP/ICMP/TCP/UDP | ⚠️ TCP connect only |
| Service/version detection | ✅ thousands of signatures | ⚠️ 14 protocols, evidence-only |
| OS detection | ✅ | ❌ |
| Scripting (NSE) | ✅ 600+ scripts | ❌ |
| HTTP security-header analysis | ⚠️ via NSE scripts | ✅ built in, context-aware |
| TLS certificate/protocol checks | ✅ via NSE (`ssl-cert`, `ssl-enum-ciphers`) | ✅ trust vs. hostname, expiry, key, TLS 1.0/1.1 (no cipher enumeration) |
| Prioritized findings with remediation | ❌ | ✅ |
| Scope allowlist enforced per connection | ❌ (operator's responsibility) | ✅ |
| HTML report | ⚠️ via XSL | ✅ searchable, offline |
| Scan comparison | ✅ `ndiff` | ✅ ports, services, findings |
| Output formats | normal, XML, grepable | JSON, HTML, CSV, own XML; imports Nmap XML |
| Timing templates | ✅ `-T0`…`-T5` | ⚠️ profiles + `--rate`/`--workers` |
| Full-range speed (this machine) | about 0.4 s | about 7 s |

ProbeQuill XML is its **own** schema, not Nmap's `-oX` format. Tools expecting Nmap XML should
consume Nmap's output, or ProbeQuill's JSON.

## 7. What was not validated

- Real networks: packet loss, firewalls that drop vs. reject, rate-limited ICMP, NAT, latency.
  The development container intercepts non-loopback TCP (connections to unroutable addresses
  "succeed"), so it cannot be used for that. Unit tests cover the classification logic with
  mocked errno values, and a SYN-dropping loopback port provides real timeouts.
- Non-Linux kernels. The CI workflow includes macOS runners, but it has not run yet (nothing has
  been pushed). The test suite was also run in a Linux arm64 VM on a Mac; see testing.md.
- Large multi-host networks.

## Reproduce

```bash
probequill lab &                                            # loopback emulators
nmap -sT -Pn -n -p 18080-18090 127.0.0.1
probequill scan 127.0.0.1 -p 18080-18090 --authorized -v
nmap -sV -Pn -n -p 18080-18085 127.0.0.1
probequill services 127.0.0.1 -p 18080-18085 --authorized
nmap -sU -Pn -n -p 18086-18088 127.0.0.1
probequill udp 127.0.0.1 -p 18086-18088 --authorized
```
