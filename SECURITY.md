# Security policy

## Reporting a vulnerability in ProbeQuill

Please use GitHub's **private vulnerability reporting** (Security tab, then "Report a
vulnerability"). Do not open public issues for security problems, and never include scan output
from real third-party systems.

Particularly relevant: connecting to an address outside the allowed scope, redirect or
DNS-rebinding escapes, reaching a real network from the sandbox, injection into the elevated
capture command, injection through report content, and unsafe parsing of imported files.

## Security model

| Threat | Control |
|---|---|
| Scanning without permission | Authorization confirmation and allowlist before any traffic; CIDR limits; audit log |
| Name or redirect leads elsewhere | Names are resolved once and pinned; every connection is re-checked; redirects are checked per hop; proxies are ignored |
| Hostile target | Read and header limits, overall deadline per HTTP request and TLS handshake, linear-time parsing, no browser engine |
| Hostile capture or report file | Length checks before allocation, packet and block caps, DTDs and entities refused, mutation tests |
| Root code execution | The application is never elevated. Only the system capture tool is, with validated and quoted arguments, `-Z` privilege drop, a time limit and a watchdog |
| Results read by other users | Data files are created with mode 0600 and folders with 0700 (POSIX) |
| Report injection | HTML escaping, spreadsheet-formula neutralization, XML escaping |
| Secrets in reports | Cookie values are never stored. Alerts name the packet that carries a password but withhold the password |
| Mistaking practice for reality | Lab results are marked `synthetic` in data, banners and exports |

ProbeQuill stores no credentials and contacts no service of its own.

## Known gaps

- Saved results, and captures you save, are not encrypted. Use full-disk encryption.
- The audit log is a plain file that its owner can edit. It is a record, not tamper-proof evidence.
- macOS builds are signed ad hoc and not notarized.
- The elevated capture tool runs as root until it has opened the interface.

See [docs/ethical-use.md](docs/ethical-use.md) and [docs/methodology.md](docs/methodology.md).
