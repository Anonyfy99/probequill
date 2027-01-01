# Assessment of ProbeQuill 2.0

Written on 2027-01-01 by the author of the changes, so it is a self-assessment, not an independent
review. Measurements come from one Apple Silicon Mac.

## 1. Weaknesses found in 1.0

The scanning engine was real, not simulated, and its design was sound. It was kept. The audit still
found defects that produced wrong or unsafe results:

| Severity | Defect | Evidence |
|---|---|---|
| High | `compare` declared findings fixed when the host was absent, the newer scan timed out, or the check was not repeated. `10.0.0.1` matched `10.0.0.10`. | Reproduced in all three cases |
| High | A hostile server could hold a request open by sending slowly | A 1 s timeout lasted 12.2 s, limited only by the test server |
| Medium | Title extraction was quadratic | 1.17 s for one crafted page |
| Medium | Host discovery used TCP only | Firewalled devices on the local subnet stayed invisible |
| Medium | Reports and audit log were readable by every local user | Mode 0644 |
| Medium | `cryptography` had three published advisories | `pip-audit` |
| Low | One test failed on macOS, and tests wrote to the real audit log | 1 failed, 191 passed, 4 skipped |
| Low | The README claimed macOS CI and type checks that the workflow did not run | `.github/workflows/ci.yml` |
| Scope | No desktop application, packet analysis, saved investigations, PDF export or guided practice | |

## 2. What changed

See the [changelog](../CHANGELOG.md). In short: the defects above were fixed with regression tests,
and a desktop application, packet analyzer, DNS and interface tools, session store, PDF reports and
an isolated sandbox with exercises were added around the existing engine.

Testing the new work also exposed mistakes in it, which were fixed: a reply cut off by the new
deadline was first parsed as a complete one, and a misspelled filter field silently matched nothing.

## 3. Remaining limitations

- **Live capture has one manual confirmation.** It worked with the real administrator prompt on one
  Mac. Automated tests use a stand-in tool, so a regression in the elevated step would not be caught.
- **Windows is not ready.** CI passes on macOS and Linux (Python 3.11 to 3.13). On Windows, 7 of 325
  tests fail because closed ports are reported as `unknown` at short timeouts. Packaged Windows and
  Linux desktop builds have not been run.
- **Not notarized.** Other people's Macs will warn before the first start.
- **Alerts were tuned and tested on generated traffic.** Their false-positive rate on real networks
  is unknown.
- **Memory:** 200,000 packets need about 1.2 GB. That is the limit per capture.
- No SYN scan, OS detection, IP fragment reassembly, TLS decryption, traffic interception or CVE
  matching. Fourteen service signatures; 27 finding rules.
- The sandbox emulates protocols. It has no real operating systems, containers or exploitable code.
- Topology shows subnets and the gateway. It does not measure routes between hosts.
- No independent security review and no testing with real users or a screen reader.

## 4. Security and performance

Controls and known gaps are listed in [SECURITY.md](../SECURITY.md).

| Check | Result |
|---|---|
| Scanner against the system's own list of listeners (loopback, 905 ports) | 5 of 5 found, 0 false |
| Dissector against `tcpdump` (730 generated packets) | 0 differences in the compared fields |
| Operating-system network calls during two full lab assessments | 0 |
| Randomly damaged input (6,000 packets, 600 files) | No crash |
| Known dependency advisories | 0 |
| Lab /24 full assessment | 13 s |
| Load and decode 200,000 packets, then analyze | 3.4 s and 0.9 s |
| Idle application with a small capture | About 210 MB memory, 0% CPU, no open network sockets |

## 5. Comparison with established tools

Nmap, Wireshark, Burp Suite and Zeek were not installed on the test machine, so this compares
documented capabilities, not measured results. A measured comparison of the 1.0 scanner with Nmap
7.94 is in [nmap-validation.md](nmap-validation.md).

| Tool | Where it is clearly better | Where ProbeQuill helps |
|---|---|---|
| Nmap / Zenmap | Speed, SYN and other scan types, OS detection, thousands of signatures, scripts | Evidence and remediation per finding, comparison that refuses to claim unproven fixes, explanations |
| Wireshark | Thousands of protocols, decryption, fragment reassembly, very large files | Alerts labelled verified or hypothesis, capture and scan results in one place |
| Burp Suite | Interception, crawling, active web testing. ProbeQuill has none of these | Quick header, cookie and TLS review |
| Zeek | Continuous monitoring, scripting, scale, structured logs | No setup, interactive single-capture triage |
| TryHackMe and similar labs | Real machines, breadth, exploitation practice | Offline, free of set-up, and the lab uses the same tool as real work |

ProbeQuill should not be presented as a replacement for any of them. Its distinct value is the
combination: one workflow from scan to evidence to fix to proof, first in a safe lab, then on
authorized systems.

## 6. Roadmap

1. Fix closed-port detection on Windows, then verify the packaged Windows and Linux builds.
2. Apple Developer signing and notarization, and signed Windows builds.
3. Measure alert accuracy on public labelled captures and publish the error rates.
4. Compact packet storage, IP fragment reassembly, and more dissectors (SMB, Kerberos, LDAP, mDNS).
5. Offline advisory matching for exact package versions, always labelled as unconfirmed.
6. Optional container labs for real operating systems, kept separate from the built-in lab.
7. Import of Zeek logs, and SARIF export.

## 7. Production readiness: 71 / 100

| Area | Score | Reason |
|---|---|---|
| Correctness and evidence | 17 / 20 | Cross-checked and regression-tested; alerts lack real-world validation |
| Security design | 16 / 20 | Strong boundaries; no independent review |
| Testing | 16 / 20 | Broad automated suite; Windows failures open; live capture checked by hand only |
| Features for the intended use | 11 / 15 | Complete workflow; narrow protocol and signature coverage |
| Usability | 7 / 10 | Checked at four window sizes and in both themes; no user testing |
| Distribution and operations | 4 / 15 | Installable on one platform; no notarization or updates, and CI is red on Windows |

It is ready as a portfolio project, for study, and for small authorized assessments by someone who
checks the results. It is not ready for broad public distribution or as the only tool in a paid
engagement.
