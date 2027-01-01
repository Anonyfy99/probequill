# JSON report schema (version 3)

Produced by `Assessment.to_dict()` (`src/probequill/models.py`). Older reports (v1 from 0.1/0.2
`scan/assess`, v2 from 0.2 `map`) are upgraded on load by `schema.normalize()`.

```jsonc
{
  "schema_version": 3,
  "tool": "ProbeQuill",
  "tool_version": "1.0.0",
  "command": "assess",                  // scan | discover | map | services | assess | udp | web | tls | import-nmap
  "run_id": "e4bdc59ce2b9",             // also used in audit.jsonl
  "status": "completed",                // completed | interrupted
  "started_at": "2026-11-24T18:52:44+00:00",
  "finished_at": "2026-11-24T18:52:46+00:00",
  "duration_seconds": 2.566,
  "synthetic": false,                   // true only for demo fixtures; HTML shows a banner
  "scope": ["127.0.0.1"],               // the allowlist
  "targets": ["127.0.0.1"],             // as requested
  "config": { "ports": "18080-18085", "timeout": 1.0, "workers": 16, "rate": 200.0, ... },
  "hosts": [{
    "target": "127.0.0.1", "address": "127.0.0.1", "family": "ipv4",
    "discovery": null | {"state": "up|unknown|unreachable", "evidence": "...", "latency_ms": 0.5},
    "tcp_ports_scanned": "18080-18085",   // compact ranges; used by compare
    "closed_ports_omitted": 0,            // counted but not listed (scans > 1024 ports)
    "ports": [{"port": 18080, "state": "open|closed|unknown", "reason": "...",
               "protocol": "tcp", "latency_ms": 1.89, "attempts": 1}],
    "udp":   [{"port": 18086, "state": "open|closed|open|filtered|unknown", "reason": "...",
               "probe": "dns-root-ns", "service": "dns", "evidence": "...", "response_bytes": 17}],
    "services": [{"port": 18085, "service": "redis", "product": "Redis", "version": "7.2.4",
                  "confidence": "high|medium|low", "method": "greeting|probe:redis|...",
                  "evidence": "...", "tls": false, "banner": null,
                  "extra": {"auth_required": false}}],
    "http": [{"url": "...", "port": 18080, "scheme": "http", "status": 200, "title": "...",
              "headers": {"server": "..."}, "cookies": [{"name": "...", "secure": false,
              "httponly": false, "samesite": null}], "redirects": [{"url": "...",
              "status": 301, "location": "...", "in_scope": true, "note": null}],
              "redirect_blocked": null | "out-of-scope" | "cross-host" | "too-many-redirects",
              "final_url": "...", "final_status": 200, "tls_verified": null, "auth_schemes": [],
              "content_type": "...", "body_bytes": 160, "body_truncated": false, "error": null}],
    "tls": [{"port": 18082, "verified": false, "chain_trusted": false, "hostname_match": false,
             "self_signed": true, "subject": "...", "issuer": "...", "san_dns": [], "san_ip": [],
             "not_before": "...", "expires_at": "...", "days_remaining": 29,
             "protocol": "TLSv1.3", "cipher": "...", "cipher_bits": 256, "key_type": "RSA",
             "key_bits": 2048, "signature_algorithm": "sha256",
             "legacy_protocols": {"TLSv1.0": "rejected", "TLSv1.1": "rejected"},
             "verify_error": "...", "error": "..."}],
    "notes": []
  }],
  "findings": [{
    "finding_id": "PQ-SVC-003-1a2b3c4d",   // stable across runs
    "rule_id": "PQ-SVC-003", "title": "...", "category": "misconfiguration|potential|informational",
    "severity": "critical|high|medium|low|informational", "confidence": "high|medium|low",
    "asset": "127.0.0.1", "port": 18085, "protocol": "tcp", "service": "redis",
    "description": "...", "evidence": "...", "impact": "...", "remediation": "...",
    "references": ["https://..."], "detected_at": "...", "source": "probequill"
  }],
  "stats": {"tcp_attempts": 6, "tcp_open": 6, "tcp_closed": 0, "tcp_unknown": 0,
            "tcp_timeouts": 0, "tcp_retries": 0, "udp_probes": 1, "service_probes": 8,
            "http_requests": 7, "tls_handshakes": 4, "tcp_scan_seconds": 0.003,
            "duration_seconds": 2.566, "attempts_per_second": 2000.0},
  "limitations": ["..."]
}
```

Upgraded legacy reports add `"upgraded_from_schema": 1|2`; v0.2 services labelled
`confidence: "inferred"` (port-number guesses) become `service: "unknown"`.
