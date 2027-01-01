# Resume and profile text

Each bullet is backed by code and measurements in this repository. Keep claims at this level.

- Rebuilt **ProbeQuill**, a Python 3.11+ network reconnaissance and security-assessment CLI (Typer,
  Rich, `cryptography`): TCP connect scanning, validated UDP probes, host discovery,
  evidence-based fingerprinting of 14 protocols, and HTTP/TLS configuration analysis.
- Designed scope enforcement with allowlists, DNS pinning against rebinding, and a scope check
  before every socket connection, including scope-checked HTTP redirects with no proxies.
- Built a 27-rule findings engine separating verified misconfigurations from possible issues,
  with stable finding IDs enabling run-to-run comparison, and HTML/JSON/CSV/XML reporting.
- Validated against Nmap 7.94 on a reproducible loopback lab: port states matched exactly; the
  comparison exposed a loopback TCP self-connection false positive, which I fixed and covered
  with a deterministic regression test.
- Wrote 195 automated tests (pytest, strict mypy, ruff) using loopback servers, real protocol
  bytes, and SYN-dropping sockets to reproduce genuine timeouts; halved multi-host scan memory
  (39.9 to 19.5 MB) by replacing nested thread pools with one bounded scheduler.

**One-liner:** Python network-recon and security-assessment tool with per-connection scope
enforcement, evidence-based service identification, and Nmap-validated port accuracy.

Avoid: "enterprise-grade", "Nmap alternative", "detects vulnerabilities/CVEs", or any accuracy
percentage. None of these is supported by the evidence here.
