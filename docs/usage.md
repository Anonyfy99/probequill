# Usage reference

Every example below was run against the local lab (`probequill lab`) or loopback test servers.
Run `probequill COMMAND --help` for the authoritative option list.

## Authorization and scope (applies to every network command)

ProbeQuill will not send a packet until two things are true:

1. **Authorization is confirmed**, either with `--authorized` or by answering `y` to an interactive
   prompt (interactive terminals only; scripts and `--json` must pass the flag).
2. **Every target is inside an allowlist**, which comes from:
   - `--allow` (repeatable: IP, CIDR, or hostname), else
   - `[scope] allow = [...]` in the config file, else
   - **the single target itself**, when exactly one non-CIDR target is given.

CIDR targets and multiple targets always need an explicit `--allow`. A target CIDR can never
widen the allowlist: `map 10.0.0.0/24 --allow 10.0.0.5` fails with exit code 3.

Hostnames are resolved **once**; the address is pinned for the whole run, and the scope is
checked again immediately before every connection.

## Commands

### `scan`: TCP connect scan
```bash
probequill scan 127.0.0.1 -p 22,80,443 --authorized
probequill scan 192.168.56.0/28 --allow 192.168.56.0/28 --authorized -p top100
probequill scan 127.0.0.1 -p all --full-ports --authorized --rate 500      # 65,535 ports
probequill scan -iL targets.txt --allow 10.0.0.0/24 --exclude 10.0.0.1 --authorized
probequill scan 127.0.0.1 -p 8000-8100 --services --authorized             # + identification
```
Port presets: `top`/`common` (22 ports, default), `web` (80,443,8000,8080,8443), `top100`.
Selections above 1024 ports need `--full-ports`. For scans of more than 1024 ports, closed ports
are counted but not listed (`--show-closed` keeps them).

### `discover`: live hosts
```bash
probequill discover 192.168.56.0/24 --allow 192.168.56.0/24 --authorized
probequill discover 10.0.0.5 --discovery-ports 22,3389 --authorized
```
States: `up` (SYN-ACK or RST seen), `unreachable` (local stack reported no route),
`unknown` (silence). Never `down`.

### `map`: discovery, ports, services, UDP
```bash
probequill map 192.168.56.0/24 --allow 192.168.56.0/24 --authorized -sV --profile balanced
probequill map 10.0.0.0/29 --allow 10.0.0.0/29 --authorized --only-responsive
probequill map 10.0.0.5 --authorized -Pn --udp-ports 53,123,161
```
`-sV`/`--service-version` enables identification (`--version` is a deprecated v0.2 alias).
`-Pn`/`--no-discover` skips discovery. `--only-responsive` port-scans only hosts that answered.

### `services` (alias `fingerprint`)
```bash
probequill services 127.0.0.1 -p 18080-18086 --authorized
```

### `assess`: full assessment
```bash
probequill assess 127.0.0.1 -p 18080-18085 --udp-ports 18086 --udp-all-probes --authorized
probequill assess web01.lab.example --allow web01.lab.example --authorized -f all
probequill assess 10.0.0.5 --authorized --no-legacy-tls --no-follow --fail-on high
```
HTTP and TLS checks run on every port that was *identified* as HTTP/HTTPS/TLS, whatever its
number.

### `web`: one URL
```bash
probequill web http://127.0.0.1:18081/ --authorized          # follows the in-scope redirect
probequill web https://app.lab.example/login --allow app.lab.example --authorized
```
URLs with credentials, query strings, or fragments are refused (to avoid logging secrets).
Redirects: at most `--max-redirects` (default 5) hops; each new host is scope-checked; non-HTTP
schemes and out-of-scope hosts stop the chain and are recorded.

### `tls`
```bash
probequill tls 127.0.0.1:18082 --authorized
probequill tls mail.lab.example --port 993 --allow mail.lab.example --authorized
probequill tls '[::1]:8443' --authorized
```

### `udp`
```bash
probequill udp 127.0.0.1 -p 53,123 --authorized
probequill udp 127.0.0.1 -p 18086 --all-probes --authorized   # DNS on a non-standard port
```

### `report`: re-render a saved report
```bash
probequill report reports/run.json -f html,csv,xml     # writes run_rendered.* next to it
probequill report old-v0.2-report.json -f html --out upgraded.html
```
Reads schema v1/v2 (ProbeQuill 0.1/0.2) and v3. Old port-number service guesses are discarded
during the upgrade.

### `compare` (alias `diff`)
```bash
probequill compare reports/a.json reports/b.json
probequill compare a.json b.json --json --out diff.json
```
Reports: ports opened, ports no longer open (with their new state), ports **not re-checked**
(open before, but outside the newer scan's port list), service/product/version changes,
findings new / resolved / changed (severity or confidence) / unverified, and new or missing
hosts.

### `import-nmap`
```bash
nmap -sV -oX scan.xml 192.168.56.10            # run Nmap yourself
probequill import-nmap scan.xml --out scan.json
probequill compare scan.json reports/probequill-run.json
```
Nmap's `method="table"` services (port-number lookups) are imported with `confidence: low`.

### `profiles`, `doctor`, `lab`
```bash
probequill profiles                 # built-in and config-file profiles
probequill doctor                   # Python, deps, OpenSSL, IPv4/IPv6 loopback, write access
probequill lab --base-port 18080    # practice services on 127.0.0.1 (Ctrl+C to stop)
```

## Output options

| Option | Effect |
|---|---|
| `-o, --output-dir DIR` | Reports and `audit.jsonl` (default `reports/`) |
| `-f, --format json,html,csv,xml` or `all` | Report formats (default `json,html`) |
| `--no-report` | Write no report files (the audit log is still written) |
| `--json` | Print the full report as JSON on stdout; errors become `{"error": ...}` |
| `-q, --quiet` | Only file paths (and errors) |
| `-v, --verbose` | Show closed ports, pinned addresses, phase details |
| `--fail-on SEVERITY` | Exit 4 if any finding is at or above SEVERITY |

Report files are created with exclusive mode and never overwrite an existing file. Progress bars
and warnings go to stderr; tables and paths go to stdout.

## Performance and politeness options

| Option | Default | Meaning |
|---|---|---|
| `--timeout` | 1.0 s | Per connection attempt |
| `--retries` | 1 | Extra attempts after timeouts or transient errors (never after RST) |
| `--workers` | 16 (max 64) | Concurrent connections across **all** hosts |
| `--rate` | 200/s | New connections per second across all threads (0 = unlimited) |
| `--max-hosts` | 256 (max 1024) | Upper bound on expanded targets |

## Profiles

| Profile | Ports | Notes |
|---|---|---|
| `quick` | web | timeout 0.8 s, no retries (default for `map`) |
| `default` | top | 16 workers, 200/s |
| `balanced` | top100 | |
| `thorough` | 1-1024 | timeout 1.5 s, 2 retries |
| `full` | 1-65535 | 32 workers, 500/s; still requires `--full-ports` |
| `gentle` | top | 4 workers, 20/s, timeout 2 s, 2 retries |

Precedence: built-in defaults < profile < config-file profile < command-line flags.

## Configuration file

`./probequill.toml` is loaded automatically if present, or pass `--config PATH`. See
[`examples/probequill.toml.example`](../examples/probequill.toml.example):

```toml
[scope]
allow = ["192.168.56.0/24", "lab-web.internal.example"]

[profiles.lab]
ports = "top100"
timeout = 1.5
workers = 8
rate = 50
retries = 1
discover = true
services = true
```

## Exit codes

| Code | Meaning | Examples |
|---|---|---|
| 0 | Success | Scan completed (even with closed/unknown ports or findings) |
| 1 | Runtime error | DNS resolution failed; report directory not writable |
| 2 | Usage error | Bad port spec, bad URL, unknown profile, invalid report file |
| 3 | Scope / authorization | Missing `--authorized`; target outside `--allow`; CIDR without `--allow` |
| 4 | Findings threshold | `--fail-on` severity reached |
| 130 | Interrupted | Ctrl+C. Partial results are saved, and the report has `status: interrupted` |

## Files written

```
reports/
├── probequill_<command>_<target>_<UTC timestamp>_<run id>.json   (schema v3)
├── ….html  ….csv  ….findings.csv  ….xml                            (if requested)
└── audit.jsonl     one "started" + one "completed"/"interrupted" event per run
```
