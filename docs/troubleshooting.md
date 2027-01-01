# Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Error: Authorization not confirmed` (exit 3) | No `--authorized` in a script or `--json` run | Add `--authorized` only if you have permission |
| `resolves outside the explicit --allow scope` (exit 3) | The target (or its DNS answer) is not allowlisted | Add the exact host/IP/CIDR to `--allow` if authorized |
| `Multiple targets or CIDR ranges require an explicit --allow` | CIDRs never get an implicit scope | `--allow 192.168.56.0/24` |
| `At most 1024 ports may be scanned at once` (exit 2) | Large selection without opt-in | Add `--full-ports` |
| `Cannot resolve target` (exit 1) | DNS failure | Check spelling/DNS, or use the IP |
| Every port shows `open` and every service `unknown` | A middlebox or sandbox accepts all TCP connections (transparent proxies, some firewalls, some cloud sandboxes) | Scan from a different vantage point; confirm with a port you know is closed |
| Many `unknown` ports | Firewall drops SYNs, or timeout too short for the link | `--timeout 3 --retries 2`, or `--profile gentle` |
| UDP ports all `open|filtered` | Normal for UDP; services ignore unexpected payloads | `--udp-all-probes`; read docs/methodology.md §3 |
| Closed UDP ports appear `open|filtered` | ICMP unreachable is rate-limited by the target OS | Slower runs (`--rate 5`) or accept the uncertainty |
| `Legacy protocols: untested` | Your OpenSSL build cannot offer TLS 1.0/1.1 | Expected on hardened systems; `probequill doctor` shows support |
| TLS `chain_trusted: False` for an internal CA | Your machine does not trust that CA | Add the CA to the OS trust store, or accept the finding as context |
| `IPv6 loopback TCP: WARN` in `doctor` | IPv6 disabled in the OS/container | IPv6 targets cannot be scanned from this host |
| Scan stops with `Interrupted` and exit 130 | Ctrl+C | The partial report is saved; `status: interrupted` |
| `FileExistsError` writing reports | Two runs in the same second with the same run id (practically impossible) or a manual name clash | Re-run; reports are never overwritten |
| `Address already in use` from `probequill lab` | Another lab or service uses 18080–18086 | `probequill lab --base-port 28080` |
| `probequill: command not found` | Virtual environment not active | `source .venv/bin/activate` |
| Rich tables wrap or show odd characters in CI logs | Non-TTY output | Use `--json` or `-q` for machine parsing; file paths never wrap |

Still stuck? Run with `-v` (shows pinned addresses, phases, closed ports) and `probequill doctor`,
then open an issue with sanitized output (no internal IPs or findings from real systems).
