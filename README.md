# ProbeQuill

**A desktop workstation for authorized network reconnaissance, packet analysis and hands-on security
practice.**

Scan hosts you are allowed to test, inspect captures, and read findings that always show their
evidence. Then practise the same workflow on a simulated network inside the application, with
graded exercises mapped to Security+ objectives.

> **Scan only systems you own or have explicit written permission to test.** ProbeQuill asks for
> confirmation and an allowed range before it contacts anything. See
> [docs/ethical-use.md](docs/ethical-use.md).

![Lab assessment in the desktop application](docs/images/desktop-lab-scan.png)

| Traffic | Topology |
|---|---|
| ![Packet list, protocol tree and bytes](docs/images/desktop-traffic.png) | ![Topology map](docs/images/desktop-topology.png) |

The screenshots show simulated lab data, as the amber banner states.

## Install

**macOS (Apple Silicon):** download `ProbeQuill-2.0.0-arm64.dmg` from
[Releases](https://github.com/Anonyfy99/probequill/releases/latest), open it and drag ProbeQuill to Applications.
The build is not notarized, so a downloaded copy needs one approval in System Settings. Details,
shortcuts and data locations: [docs/desktop.md](docs/desktop.md).

**From source** (Python 3.11+; macOS, Linux, Windows):

```bash
git clone https://github.com/Anonyfy99/probequill.git && cd probequill
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -e '.[desktop]'
probequill gui                       # or: probequill --help
```

The command line alone needs only `pip install -e .`.

**First five minutes:** open **Sandbox**, choose "Read your first capture", then run **Lab scanner**.
No network access or permission is needed.

## What it does

| Area | What ProbeQuill does |
|---|---|
| **Host discovery** | ICMP echo, TCP probes and the ARP cache, without root. A silent address is `unknown`, never "down". |
| **TCP scanning** | Connect scan over IPv4/IPv6 with rate, concurrency and retry limits. A port is `open`, `closed` or `unknown`: **a timeout is never reported as closed**. |
| **UDP** (command line) | DNS and NTP replies are parsed. Silence is `open\|filtered`. |
| **Service identification** | 14 protocols from greetings and harmless probes. **No port-number guessing.** |
| **Web and TLS** | Headers, cookie attributes, scope-checked redirects, chain trust, host name, expiry, keys, legacy protocol versions. |
| **Findings** | 27 rules with severity, confidence, evidence, impact and remediation. |
| **Packet analysis** | pcap and pcapng, 20 protocols, display filters, hex view, conversations, stream reassembly. |
| **Traffic alerts** | Cleartext credentials, scans, sweeps, ARP conflicts, DNS tunnelling, login failures, beaconing. Each is labelled *verified* or *hypothesis*. |
| **Live capture** | Through the system's `tcpdump`. The application is never elevated. |
| **DNS and interfaces** | Record lookup, SPF/DMARC/CAA notes, local interfaces, gateway and neighbours. |
| **Sandbox** | Six emulated hosts, eight fixes, snapshots, six captures, nine graded exercises. Isolated from the network. [Guide](docs/sandbox.md) |
| **Sessions and reports** | Saved investigations, notes, run comparison, PDF/HTML/JSON/CSV/XML, Nmap XML import. |

### What it does not do

No exploitation, brute force, credential guessing, fuzzing, evasion, SYN scans, OS fingerprinting,
traffic interception or CVE matching. Version strings are evidence, **never** proof of a
vulnerability. ProbeQuill does not replace Nmap, Wireshark, Burp Suite or Zeek: see the
[comparison](docs/assessment-2.0.md#5-comparison-with-established-tools).

## Command line quick start

The command line also ships with a practice lab of deliberately misconfigured **emulator** services bound to
`127.0.0.1` only:

```bash
# terminal 1
probequill lab                       # ports 18080-18085/tcp, 18086/udp; Ctrl+C to stop

# terminal 2
probequill assess 127.0.0.1 -p 18080-18085 --udp-ports 18086 --udp-all-probes --authorized
```

Real output from that command (trimmed; full text in
[examples/sample-reports/terminal-assess.txt](examples/sample-reports/terminal-assess.txt)):

```text
assess: 1 host(s) · TCP 18080-18085 · UDP 18086 · 16 workers · 200 conn/s · timeout 1.0s
│ 18080/tcp │ open  │ http    │ ProbeQuill-Lab 1.0 │ HTTP/1.0 200 OK; Server: ProbeQuill-Lab/1.0             │
│ 18082/tcp │ open  │ https   │ ProbeQuill-Lab 1.0 │ TLS (TLSv1.3) -> HTTP/1.0 200 OK; Server: ...           │
│ 18084/tcp │ open  │ ssh     │ OpenSSH 9.6p1      │ SSH-2.0-OpenSSH_9.6p1 ProbeQuill-Lab-Emulator           │
│ 18085/tcp │ open  │ redis   │ Redis 7.2.4        │ PING answered +PONG without authentication; INFO server │
│ 18086/udp │ open  │ dns     │                    │ DNS response id matched, rcode=REFUSED, answers=0       │
HTTP http://127.0.0.1:18081/ → 301 → https://127.0.0.1:18082/ (200)
HTTP http://127.0.0.1:18083/ → 302 → http://127.0.0.1:18083/ (302)
  redirect not followed: out-of-scope
TLS 127.0.0.1:18082 TLSv1.3 · trusted chain False · hostname match False · expires in 29 days · RSA 2048-bit
│ medium │ misconfiguration │ Cookie set without the Secure attribute over HTTPS (lab_session) │ 127.0.0.1:18082 │
│ medium │ misconfiguration │ TLS certificate does not match the host name                     │ 127.0.0.1:18082 │
│ medium │ misconfiguration │ Redis accepts commands without authentication                    │ 127.0.0.1:18085 │
│ low    │ misconfiguration │ Plaintext HTTP does not redirect to HTTPS                        │ 127.0.0.1:18080 │
...
Summary: 1 host(s); TCP 6 attempt(s): 6 open, 0 closed, 0 unknown (0 timeouts, 0 retries);
findings: medium 3, low 11, informational 10; 2.566s.
JSON: reports/probequill_assess_127.0.0.1_..._e4bdc59ce2b9.json
HTML: reports/probequill_assess_127.0.0.1_..._e4bdc59ce2b9.html
```

The lab's Redis is an *emulator*. The "medium" (not "high") severity is ProbeQuill's loopback
context rule: a service bound to 127.0.0.1 is not reachable from the network.

## Commands

| Command | Purpose |
|---|---|
| `probequill scan TARGET… [-p PORTS] [--services]` | TCP connect scan |
| `probequill discover TARGETS…` | Live-host discovery (ICMP, TCP, ARP cache) |
| `probequill map TARGETS… [-sV] [--udp-ports …]` | Discovery → ports → services (+ UDP) |
| `probequill services TARGET` | Ports + evidence-based service identification (`fingerprint` alias) |
| `probequill assess TARGET…` | Ports, services, HTTP, TLS, findings, reports |
| `probequill web URL` | One URL: headers, cookies, title, scope-checked redirects, TLS |
| `probequill tls HOST[:PORT]` | Certificate and protocol inspection |
| `probequill udp TARGET -p 53,123` | Cautious UDP probes |
| `probequill report FILE.json -f html,csv,xml` | Re-render any saved report (also v0.1/v0.2) |
| `probequill compare OLD.json NEW.json` | Differences between two runs (`diff` alias) |
| `probequill import-nmap scan.xml --out x.json` | Convert existing Nmap XML; sends no packets |
| `probequill pcap FILE [-Y FILTER] [-n COUNT]` | Analyze a saved capture; sends no packets |
| `probequill dns DOMAIN [--server IP]` | DNS records and mail-policy notes |
| `probequill gui` | Open the desktop application |
| `probequill profiles` / `doctor` / `lab` | Profiles, environment check, practice lab |

Common options: `--allow` (repeatable IP/CIDR/host), `--authorized`, `-p/--ports`,
`--full-ports`, `--profile quick|default|balanced|thorough|full|gentle`, `--config file.toml`,
`--timeout`, `--workers`, `--rate`, `--retries`, `-o/--output-dir`, `-f/--format`,
`--no-report`, `--json`, `-q`, `-v`, `--fail-on SEVERITY`.

Exit codes: `0` ok · `1` runtime/network error · `2` invalid input · `3` scope/authorization ·
`4` `--fail-on` threshold reached · `130` interrupted (partial report saved).

Full reference: [docs/usage.md](docs/usage.md).

## More examples

```bash
# Single host you own: scope defaults to exactly that host (you still must confirm authorization)
probequill scan 192.168.56.10 --authorized

# A lab subnet: CIDRs always need an explicit allowlist
probequill map 192.168.56.0/24 --allow 192.168.56.0/24 --authorized -sV --profile balanced

# Gentle settings for fragile devices
probequill assess 10.0.5.20 --allow 10.0.5.20 --authorized --profile gentle

# CI gate: fail the build on medium+ findings, JSON for tooling
probequill assess staging.internal.example --allow staging.internal.example --authorized \
  --json --fail-on medium > assessment.json

# Track change over time
probequill compare reports/monday.json reports/friday.json
```

## Sample reports

[`examples/sample-reports/`](examples/sample-reports/) contains a real assessment of the local
lab emulators: HTML, JSON, CSV, XML, a re-scan, the comparison, and an imported Nmap result. They
are genuine scan output, but of *emulated* services on 127.0.0.1, not of real servers.

## Testing

```bash
python -m pip install -e '.[desktop,dev]'
pytest -q                            # 328 tests
ruff check . && ruff format --check . && mypy && pip-audit --skip-editable
```

Tests contact only loopback servers and the in-process lab. CI is configured for Python 3.11 to
3.13 on Linux, macOS and Windows. See [docs/testing.md](docs/testing.md).

## Known limitations

- TCP connect scanning only: each open port completes a handshake (visible in target logs);
  no SYN, FIN, or idle scans and no OS detection.
- The fingerprint database is small (14 protocols) compared with Nmap's thousands of
  signatures; unidentified services are reported as `unknown`.
- UDP coverage is limited to DNS/NTP payloads plus an empty datagram.
- HTTP checks fetch one path per service; there is no crawling.
- Legacy TLS tests depend on the local OpenSSL build (reported as `untested` when it cannot
  offer TLS 1.0/1.1).
- No CVE/advisory correlation (deliberately; see methodology).
- The desktop application loads up to 200,000 packets per capture and needs about 1.2 GB of memory
  at that size. There is no IP fragment reassembly and no TLS decryption.
- Alerts are heuristics with fixed thresholds, tested on generated traffic only.
- Live capture with the real administrator prompt was confirmed by hand on one Mac. Automated tests
  use a stand-in capture tool.
- CI tests and packages the application on macOS, Linux and Windows. Only the macOS build has been
  used by hand; live capture is untested on Windows and Linux.
- Raw throughput is about 10k connection attempts/s on loopback (Python threads); see
  [docs/benchmarks.md](docs/benchmarks.md).

## Roadmap

Signed and notarized builds; compact packet storage for large captures; optional offline advisory correlation (OSV) with exact-version matching; more signatures (SMB
negotiation, LDAP rootDSE, MQTT, MongoDB); SARIF output; TLS cipher-suite enumeration; an
asyncio backend if profiling ever shows thread overhead dominating.

## Documentation

| Document | Contents |
|---|---|
| [desktop.md](docs/desktop.md) | Install, workspaces, shortcuts, live capture, data locations |
| [sandbox.md](docs/sandbox.md) | Lab network, exercises and isolation |
| [assessment-2.0.md](docs/assessment-2.0.md) | Audit of 1.0, what changed, limits, comparison, readiness score |
| [usage.md](docs/usage.md) | Every command, option, exit code, config file |
| [architecture.md](docs/architecture.md) | Module boundaries and data flow |
| [methodology.md](docs/methodology.md) | How each conclusion is reached; limitations |
| [learning-guide.md](docs/learning-guide.md) | TCP/UDP/TLS/HTTP concepts explained through this code |
| [interview-preparation.md](docs/interview-preparation.md) | Questions and model answers |
| [nmap-validation.md](docs/nmap-validation.md) | Measured comparison with Nmap 7.94 |
| [benchmarks.md](docs/benchmarks.md) | v0.2 vs v1.0 performance measurements |
| [engineering-audit.md](docs/engineering-audit.md) | What was wrong with v0.2 |
| [report-schema.md](docs/report-schema.md) | JSON schema v3 |
| [troubleshooting.md](docs/troubleshooting.md) | Common errors and fixes |
| [ethical-use.md](docs/ethical-use.md) | Authorization and safe use |

## License

MIT. See [LICENSE](LICENSE).
