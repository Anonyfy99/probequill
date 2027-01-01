# Sandbox

A practice network, captures and graded exercises that run inside the application. Nothing needs
to be installed, and nothing can leave the computer.

## How it is isolated

The lab is not a set of containers. Six emulated hosts run inside the ProbeQuill process, and the
scanner reaches them through connected socket pairs instead of the network stack:

- The lab opens **no listening port** (on Windows, its DNS service joins two loopback sockets).
- The lab scanner has no code path that creates a network connection. An address outside
  `192.0.2.0/24` is refused twice: before the scan, and by the lab transport.
- Lab names resolve in the lab only and never reach a DNS server.
- `192.0.2.0/24` is reserved for documentation (RFC 5737), so it is never a real host.

`tests/test_sandbox.py` records every connect, bind, send and name lookup made by Python during two
full assessments and requires the list to be empty.

Above the transport, the scanner, service identification, HTTP and TLS inspection and findings are
the **same code** used for real targets. The TLS handshakes are real.

## The network

| Address | Name | Role | Weaknesses to find |
|---|---|---|---|
| 192.0.2.1 | edge-rtr | Gateway | Telnet, administration page over plaintext HTTP |
| 192.0.2.10 | web01 | Public web server | Expired certificate, missing headers, insecure cookie |
| 192.0.2.20 | db01 | Database and cache | Redis and Memcached without authentication |
| 192.0.2.30 | files01 | Simulated Windows server | FTP, mail relay without STARTTLS |
| 192.0.2.40 | vault01 | Firewalled host | Drops unexpected probes |
| 192.0.2.53 | ns1 | DNS server | Zone with a permissive SPF record |

**Lab network** applies eight fixes one at a time. Scan, fix, scan again, then compare both runs in
Sessions. Snapshots store a set of fixes, and **Reset lab** restores the original weaknesses.

## Exercises

Nine exercises with 30 questions, from beginner to advanced. Each names the Security+ SY0-701
objective it practises. Questions have hints and explanations, and progress records whether a hint
was used.

| Level | Exercises |
|---|---|
| Beginner | Read your first capture; Why FTP had to go; Map the office network |
| Intermediate | Spot the scanner; Who is the gateway?; Assess and fix the database server; Harden the public web server |
| Advanced | Data leaving through DNS; Investigate the files01 incident |

Tests derive the answer keys from the captures and from real lab scans, so an exercise cannot drift
away from what the tool shows.

## Limits

These are protocol emulators, not operating systems. There is no shell, no exploitable code and no
real Windows or Linux. Practise exploitation or hardening of a full system in a virtual machine.
The older `probequill lab` command still starts emulators on `127.0.0.1` for use with other tools
such as Nmap.
