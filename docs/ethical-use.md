# Ethical and authorized use

ProbeQuill sends real network traffic. Scanning systems without permission can be illegal (e.g.,
the U.S. Computer Fraud and Abuse Act, the UK Computer Misuse Act, and equivalents elsewhere) and
can disrupt fragile devices, even when no exploitation is attempted.

## Before you scan

1. **Get written authorization** naming the systems (IPs/hostnames/ranges), the time window, and
   the allowed activities. Your own home lab counts; your employer's or university's network
   does **not** unless you were explicitly authorized.
2. **Encode the scope** with `--allow` (or `[scope] allow` in `probequill.toml`) to match the
   authorization exactly. ProbeQuill will refuse anything else.
3. **Choose gentle settings** for production or embedded devices: `--profile gentle`
   (4 workers, 20 connections/s).
4. **Coordinate:** tell the system owner and monitoring teams when you will scan.
5. **Keep the audit log** (`reports/audit.jsonl`) with your engagement records.

## What ProbeQuill will not do

No exploitation, brute force, credential guessing (including SNMP community strings),
authentication bypass, persistence, remote command execution, stealth/evasion, or denial of
service. Its active probes are read-only (`PING`, `INFO server`, `version`, `EHLO` + `QUIT`,
`SSLRequest`, DNS queries, `GET`). Contributions adding such capabilities will not be accepted.

## Handling results

Reports reveal weaknesses. Store them like any sensitive document, do not commit them
(`reports/` is gitignored), and do not post them in public issues. Cookie values and response
bodies are never stored, but banners, headers, and internal hostnames are.

## Responsible disclosure

If you find an issue in a system you were authorized to test, report it to its owner through the
agreed channel. For third-party software, follow the vendor's disclosure policy.
