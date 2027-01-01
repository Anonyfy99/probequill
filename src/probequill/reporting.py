"""Report writers: HTML (offline, searchable, print-friendly), JSON, CSV and XML.

All writers take a schema-v3 *dict* (``Assessment.to_dict()`` or ``schema.load_report()``), so a
saved report can be re-rendered later in any format. Every value is treated as untrusted:
HTML output is escaped, CSV cells are protected against formula injection, and XML is built
with ElementTree (which escapes text and attributes).
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from probequill.errors import UsageError
from probequill.fsutil import open_private, private_dir
from probequill.models import SEVERITIES, Assessment
from probequill.schema import load_report

FORMATS = ("json", "html", "csv", "xml")


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def safe_stem(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", name)[:60].strip("._") or "target"


def _safe_cell(value: Any) -> str:
    """Prevent values becoming spreadsheet formulas (CSV injection)."""
    cell = "" if value is None else str(value)
    return "'" + cell if cell[:1] in ("=", "+", "-", "@", "\t", "\r") else cell


# --------------------------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------------------------

STYLE = """
:root{--bg:#0b1120;--panel:#111b2e;--line:#2a3a55;--text:#e5e7eb;--muted:#9aa8bf;--accent:#38bdf8;
--critical:#7f1d1d;--high:#9a3412;--medium:#854d0e;--low:#1e40af;--informational:#155e75}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:40px 24px}h1{font-size:30px;margin:4px 0}
h2{font-size:19px;margin:34px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:15px;margin:6px 0}p,li{color:var(--muted)}code,.mono{font-family:ui-monospace,
SFMono-Regular,Menlo,monospace;font-size:12.5px;color:#7dd3fc;word-break:break-word}
.eyebrow{letter-spacing:.14em;color:var(--accent);font-size:11px;font-weight:800}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0}
.metric,.panel{border:1px solid var(--line);border-radius:10px;background:var(--panel);padding:14px}
.metric b{display:block;font-size:26px}.metric span{font-size:12px;color:var(--muted)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 9px;
border-bottom:1px solid var(--line);vertical-align:top;font-size:13px}
th{color:#93c5fd;font-weight:700;white-space:nowrap}th.sortable{cursor:pointer}
th.sortable:after{content:" \\2195";color:var(--muted);font-size:11px}
.sev{display:inline-block;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:800;
text-transform:uppercase;color:#fff}.sev.critical{background:var(--critical)}
.sev.high{background:var(--high)}.sev.medium{background:var(--medium)}.sev.low{background:var(--low)}
.sev.informational{background:var(--informational)}.pill{display:inline-block;padding:1px 7px;
border:1px solid var(--line);border-radius:10px;font-size:11px;color:var(--muted)}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--line)}
.bar span{display:block}.warn{border:1px solid #b45309;background:#451a03;color:#fde68a;
padding:12px 14px;border-radius:8px;margin:14px 0}.filters{display:flex;gap:8px;flex-wrap:wrap;
margin:8px 0 12px}.filters input,.filters select{background:var(--panel);color:var(--text);
border:1px solid var(--line);border-radius:6px;padding:6px 8px;font-size:13px}
details{border:1px solid var(--line);border-radius:8px;margin:8px 0;background:var(--panel)}
summary{cursor:pointer;padding:10px 12px;list-style:none}summary::-webkit-details-marker{display:none}
details .body{padding:0 14px 12px}dl{display:grid;grid-template-columns:150px 1fr;gap:4px 12px;margin:0}
dt{color:var(--muted)}dd{margin:0}.state-open{color:#4ade80;font-weight:700}
.state-closed{color:#94a3b8}.state-unknown{color:#fbbf24}td code{white-space:nowrap}footer{margin-top:40px;color:var(--muted);
font-size:12px}
@media print{:root{--bg:#fff;--panel:#fff;--line:#ccc;--text:#111;--muted:#333}
.filters,th.sortable:after{display:none}details{break-inside:avoid}details:not([open]) .body{display:block}
main{padding:0}a{color:#000}}
"""

SCRIPT = """
(function(){
  var q=document.getElementById('f-q'),s=document.getElementById('f-sev'),
      c=document.getElementById('f-cat'),rows=document.querySelectorAll('#findings tbody tr');
  function apply(){var t=(q.value||'').toLowerCase(),sv=s.value,cv=c.value,n=0;
    rows.forEach(function(r){var ok=(!t||r.textContent.toLowerCase().indexOf(t)>=0)&&
      (!sv||r.dataset.sev===sv)&&(!cv||r.dataset.cat===cv);r.style.display=ok?'':'none';
      if(ok)n++;});document.getElementById('f-count').textContent=n+' shown';}
  [q,s,c].forEach(function(e){if(e)e.addEventListener('input',apply);});
  document.querySelectorAll('table.sortable').forEach(function(tbl){
    tbl.querySelectorAll('th.sortable').forEach(function(th,i){th.addEventListener('click',function(){
      var body=tbl.tBodies[0],list=Array.prototype.slice.call(body.rows),
          asc=th.dataset.asc!=='1';th.dataset.asc=asc?'1':'0';
      list.sort(function(a,b){var x=a.cells[i].dataset.v||a.cells[i].textContent,
        y=b.cells[i].dataset.v||b.cells[i].textContent,nx=parseFloat(x),ny=parseFloat(y);
        var r=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);return asc?r:-r;});
      list.forEach(function(r){body.appendChild(r);});});});});
  if(q)apply();
})();
"""


def _sev(severity: Any) -> str:
    name = str(severity)
    cls = name if name in SEVERITIES else "informational"
    return f'<span class="sev {esc(cls)}">{esc(name)}</span>'


def _table(headers: list[str], rows: list[str], sortable: bool = True, table_id: str = "") -> str:
    if not rows:
        return "<p>None observed.</p>"
    cls = ' class="sortable"' if sortable else ""
    th_attr = ' class="sortable"' if sortable else ""
    ths = "".join(f"<th{th_attr}>{esc(h)}</th>" for h in headers)
    ident = f' id="{esc(table_id)}"' if table_id else ""
    return (
        f'<div class="panel"><table{cls}{ident}><thead><tr>{ths}</tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _host_label(host: dict[str, Any]) -> str:
    target, address = host.get("target"), host.get("address")
    return str(address) if target == address else f"{target} ({address})"


def render_html(data: dict[str, Any]) -> str:
    """Render a schema-v3 dict as a self-contained HTML document (no external resources)."""
    hosts = [h for h in data.get("hosts", []) if isinstance(h, dict)]
    findings = [f for f in data.get("findings", []) if isinstance(f, dict)]
    counts = Counter(str(f.get("severity")) for f in findings)
    open_ports = sum(1 for h in hosts for p in h.get("ports", []) if p.get("state") == "open")
    identified = sum(
        1 for h in hosts for s in h.get("services", []) if s.get("service") not in (None, "unknown")
    )
    up = sum(1 for h in hosts if (h.get("discovery") or {}).get("state") == "up")
    stats = data.get("stats") or {}

    metrics = [
        ("Hosts", len(hosts)),
        ("Open TCP ports", open_ports),
        ("Identified services", identified),
        ("Findings", len(findings)),
        ("High / critical", counts.get("high", 0) + counts.get("critical", 0)),
        ("Duration (s)", data.get("duration_seconds", "—")),
    ]
    if any(h.get("discovery") for h in hosts):
        metrics.insert(1, ("Hosts up", up))
    cards = "".join(
        f'<div class="metric"><b>{esc(v)}</b><span>{esc(k)}</span></div>' for k, v in metrics
    )
    total = max(1, len(findings))
    bar = "".join(
        f'<span class="sev {s}" style="width:{counts.get(s, 0) * 100 / total:.2f}%"'
        f' title="{s}: {counts.get(s, 0)}"></span>'
        for s in SEVERITIES
    )
    sev_summary = " · ".join(f"{esc(s)}: <b>{counts.get(s, 0)}</b>" for s in SEVERITIES)

    banners = ""
    if data.get("synthetic"):
        banners += (
            '<div class="warn"><b>SYNTHETIC DEMONSTRATION DATA.</b> This report was '
            "generated from local test fixtures, not from a real assessment.</div>"
        )
    if data.get("status") == "interrupted":
        banners += '<div class="warn"><b>Interrupted scan:</b> results are partial.</div>'
    if data.get("upgraded_from_schema"):
        banners += (
            f'<div class="warn">Converted from a schema v'
            f"{esc(data.get('upgraded_from_schema'))} report. Port-number service "
            "guesses from older versions were discarded.</div>"
        )

    host_rows = []
    for h in hosts:
        disc = h.get("discovery") or {}
        opened = [str(p.get("port")) for p in h.get("ports", []) if p.get("state") == "open"]
        host_rows.append(
            f"<tr><td><code>{esc(_host_label(h))}</code></td><td>{esc(h.get('family'))}</td>"
            f"<td>{esc(disc.get('state', 'not run'))}</td><td>{esc(disc.get('evidence', ''))}</td>"
            f"<td class=mono>{esc(h.get('tcp_ports_scanned') or '—')}</td>"
            f"<td>{esc(', '.join(opened) or 'none')}</td></tr>"
        )

    port_rows = []
    for h in hosts:
        svc_by_port = {s.get("port"): s for s in h.get("services", [])}
        for p in h.get("ports", []):
            state = str(p.get("state"))
            if state == "closed":
                continue
            svc = svc_by_port.get(p.get("port")) or {}
            name = svc.get("service", "—")
            if svc.get("tls") and name not in ("https", "tls"):
                name = f"{name}/tls"
            port_rows.append(
                f"<tr><td><code>{esc(h.get('address'))}</code></td>"
                f'<td data-v="{esc(p.get("port"))}">{esc(p.get("port"))}/tcp</td>'
                f'<td class="state-{esc(state.split("|")[0])}">{esc(state)}</td>'
                f"<td>{esc(name)}</td><td>{esc(svc.get('product') or '—')}</td>"
                f"<td>{esc(svc.get('version') or '—')}</td><td>{esc(svc.get('confidence', ''))}</td>"
                f'<td>{esc(p.get("reason"))}</td><td data-v="{esc(p.get("latency_ms") or 0)}">'
                f"{esc(p.get('latency_ms') if p.get('latency_ms') is not None else '—')}</td></tr>"
            )
        for u in h.get("udp", []):
            port_rows.append(
                f"<tr><td><code>{esc(h.get('address'))}</code></td>"
                f'<td data-v="{esc(u.get("port"))}">{esc(u.get("port"))}/udp</td>'
                f'<td class="state-{esc(str(u.get("state")).split("|")[0])}">{esc(u.get("state"))}</td>'
                f"<td>{esc(u.get('service') or '—')}</td><td>—</td><td>—</td><td>—</td>"
                f"<td>{esc(u.get('reason'))}{(' — ' + esc(u.get('evidence'))) if u.get('evidence') else ''}</td>"
                f"<td>—</td></tr>"
            )
    closed_note = ""
    omitted = sum(int(h.get("closed_ports_omitted") or 0) for h in hosts)
    closed_shown = sum(1 for h in hosts for p in h.get("ports", []) if p.get("state") == "closed")
    if omitted or closed_shown:
        closed_note = (
            f"<p>{omitted + closed_shown} closed TCP ports are not listed (connection refused).</p>"
        )

    evidence_rows = []
    for h in hosts:
        for s in h.get("services", []):
            evidence_rows.append(
                f"<tr><td><code>{esc(h.get('address'))}:{esc(s.get('port'))}</code></td>"
                f"<td>{esc(s.get('service'))}</td><td>{esc(s.get('method'))}</td>"
                f"<td class=mono>{esc(s.get('evidence'))}</td>"
                f"<td class=mono>{esc(s.get('banner') or '')}</td></tr>"
            )

    http_blocks = []
    for h in hosts:
        for w in h.get("http", []):
            hdrs = w.get("headers") or {}
            hops = "".join(
                f"<li><code>{esc(r.get('url'))}</code> → {esc(r.get('status'))} "
                f"<code>{esc(r.get('location'))}</code>"
                f"{' — ' + esc(r.get('note')) if r.get('note') else ''}</li>"
                for r in w.get("redirects", [])
            )
            cookies = "".join(
                f"<li><code>{esc(c.get('name'))}</code> Secure={esc(c.get('secure'))} "
                f"HttpOnly={esc(c.get('httponly'))} SameSite={esc(c.get('samesite'))}</li>"
                for c in w.get("cookies", [])
            )
            header_rows = "".join(
                f"<tr><td class=mono>{esc(k)}</td><td class=mono>{esc(v)}</td></tr>"
                for k, v in sorted(hdrs.items())
            )
            http_blocks.append(
                f"<details><summary><b>{esc(w.get('url') or w.get('scheme'))}</b> — status "
                f"{esc(w.get('status') if w.get('status') is not None else 'error')}"
                f"{' · ' + esc(w.get('title')) if w.get('title') else ''}</summary><div class=body>"
                f"<dl><dt>Error</dt><dd>{esc(w.get('error') or '—')}</dd>"
                f"<dt>Content type</dt><dd>{esc(w.get('content_type') or '—')}</dd>"
                f"<dt>Body size</dt><dd>{esc(w.get('body_bytes'))} bytes"
                f"{' (truncated)' if w.get('body_truncated') else ''}</dd>"
                f"<dt>TLS verified</dt><dd>{esc(w.get('tls_verified'))}</dd>"
                f"<dt>Auth schemes</dt><dd>{esc(', '.join(w.get('auth_schemes') or []) or '—')}</dd>"
                f"<dt>Final URL</dt><dd><code>{esc(w.get('final_url') or '—')}</code> "
                f"({esc(w.get('final_status'))})</dd>"
                f"<dt>Redirect stop</dt><dd>{esc(w.get('redirect_blocked') or '—')}</dd></dl>"
                f"{'<h3>Redirect chain</h3><ul>' + hops + '</ul>' if hops else ''}"
                f"{'<h3>Cookies (values never stored)</h3><ul>' + cookies + '</ul>' if cookies else ''}"
                f"<h3>Response headers</h3><table>{header_rows}</table></div></details>"
            )

    tls_blocks = []
    for h in hosts:
        for t in h.get("tls", []):
            legacy = ", ".join(f"{k}: {v}" for k, v in (t.get("legacy_protocols") or {}).items())
            tls_blocks.append(
                f"<details><summary><b>{esc(h.get('address'))}:{esc(t.get('port'))}</b> — "
                f"{esc(t.get('protocol') or 'no handshake')} · trusted chain "
                f"{esc(t.get('chain_trusted'))} · hostname match {esc(t.get('hostname_match'))}"
                f"</summary><div class=body><dl>"
                f"<dt>Subject</dt><dd class=mono>{esc(t.get('subject'))}</dd>"
                f"<dt>Issuer</dt><dd class=mono>{esc(t.get('issuer'))}</dd>"
                f"<dt>SAN</dt><dd class=mono>{esc(', '.join((t.get('san_dns') or []) + (t.get('san_ip') or [])))}</dd>"
                f"<dt>Validity</dt><dd>{esc(t.get('not_before'))} → {esc(t.get('expires_at'))} "
                f"({esc(t.get('days_remaining'))} days left)</dd>"
                f"<dt>Key</dt><dd>{esc(t.get('key_type'))} {esc(t.get('key_bits'))}-bit, "
                f"signature {esc(t.get('signature_algorithm'))}</dd>"
                f"<dt>Cipher</dt><dd>{esc(t.get('cipher'))} ({esc(t.get('cipher_bits'))} bits)</dd>"
                f"<dt>Self-signed</dt><dd>{esc(t.get('self_signed'))}</dd>"
                f"<dt>Legacy protocols</dt><dd>{esc(legacy or 'not tested')}</dd>"
                f"<dt>Error</dt><dd>{esc(t.get('error') or '—')}</dd></dl></div></details>"
            )

    finding_rows = []
    for f in findings:
        refs = "".join(
            f'<li><a href="{esc(r)}" rel="noreferrer">{esc(r)}</a></li>'
            for r in f.get("references", [])
            if str(r).startswith("https://")
        )
        rank = SEVERITIES.index(f["severity"]) if f.get("severity") in SEVERITIES else 9
        finding_rows.append(
            f'<tr data-sev="{esc(f.get("severity"))}" data-cat="{esc(f.get("category"))}">'
            f'<td data-v="{rank}">{_sev(f.get("severity"))}</td>'
            f"<td><details><summary><b>{esc(f.get('title'))}</b><br><span class=pill>"
            f"{esc(f.get('rule_id'))}</span> <span class=pill>{esc(f.get('category'))}</span> "
            f"<span class=pill>confidence {esc(f.get('confidence'))}</span></summary>"
            f"<div class=body><dl><dt>Finding ID</dt><dd class=mono>{esc(f.get('finding_id'))}</dd>"
            f"<dt>Description</dt><dd>{esc(f.get('description'))}</dd>"
            f"<dt>Evidence</dt><dd class=mono>{esc(f.get('evidence'))}</dd>"
            f"<dt>Impact</dt><dd>{esc(f.get('impact'))}</dd>"
            f"<dt>Remediation</dt><dd>{esc(f.get('remediation'))}</dd>"
            f"<dt>Detected</dt><dd>{esc(f.get('detected_at'))}</dd></dl>"
            f"{'<ul>' + refs + '</ul>' if refs else ''}</div></details></td>"
            f"<td><code>{esc(f.get('asset'))}</code></td>"
            f'<td data-v="{esc(f.get("port") or 0)}">{esc(f.get("port") or "—")}</td>'
            f"<td>{esc(f.get('category'))}</td></tr>"
        )
    findings_html = (
        (
            '<div class="filters"><input id="f-q" type="search" placeholder="Search findings…">'
            '<select id="f-sev"><option value="">All severities</option>'
            + "".join(f'<option value="{s}">{s}</option>' for s in SEVERITIES)
            + '</select><select id="f-cat"><option value="">All categories</option>'
            "<option>misconfiguration</option><option>potential</option>"
            '<option>informational</option></select><span id="f-count" class="pill"></span></div>'
            + _table(
                ["Severity", "Finding", "Asset", "Port", "Category"],
                finding_rows,
                table_id="findings",
            )
        )
        if findings
        else (
            '<div class="panel">No findings were generated from the collected '
            "evidence. This does not prove the target is secure.</div>"
        )
    )

    remediation: dict[str, dict[str, Any]] = {}
    for f in findings:
        entry = remediation.setdefault(
            str(f.get("rule_id")),
            {
                "title": str(f.get("title", "")).split(" (")[0],
                "severity": f.get("severity"),
                "remediation": f.get("remediation"),
                "assets": set(),
            },
        )
        entry["assets"].add(f"{f.get('asset')}:{f.get('port') or ''}".rstrip(":"))
    remediation_rows = [
        f'<tr><td data-v="{SEVERITIES.index(v["severity"]) if v["severity"] in SEVERITIES else 9}">'
        f"{_sev(v['severity'])}</td><td><b>{esc(v['title'])}</b><br>{esc(v['remediation'])}</td>"
        f"<td>{esc(len(v['assets']))}</td></tr>"
        for v in sorted(
            remediation.values(),
            key=lambda v: SEVERITIES.index(v["severity"]) if v["severity"] in SEVERITIES else 9,
        )
    ]

    config = data.get("config") or {}
    config_rows = "".join(
        f"<tr><td class=mono>{esc(k)}</td><td class=mono>{esc(v)}</td></tr>"
        for k, v in sorted(config.items())
    )
    stats_rows = "".join(
        f"<tr><td class=mono>{esc(k)}</td><td class=mono>{esc(v)}</td></tr>"
        for k, v in stats.items()
    )
    limitations = "".join(f"<li>{esc(item)}</li>" for item in data.get("limitations", []))
    title_target = ", ".join(map(str, data.get("targets") or [])) or "assessment"

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="generator" content="ProbeQuill {esc(data.get("tool_version"))}">
<title>ProbeQuill report — {esc(title_target)}</title><style>{STYLE}</style></head><body><main>
<header><div class="eyebrow">PROBEQUILL · AUTHORIZED SECURITY ASSESSMENT</div>
<h1>Assessment report</h1>
<p>Command <code>{esc(data.get("command"))}</code> · Targets <code>{esc(title_target)}</code> ·
Run <code>{esc(data.get("run_id"))}</code> · Status <b>{
        esc(data.get("status", "completed"))
    }</b></p>
<p>Started {esc(data.get("started_at"))} · Finished {esc(data.get("finished_at"))} ·
Duration {esc(data.get("duration_seconds"))} s · ProbeQuill {esc(data.get("tool_version"))}</p>
</header>{banners}
<div class="grid">{cards}</div>
<h2>1. Overview</h2>
<p>Automated, bounded reconnaissance of explicitly authorized targets: TCP connect scanning,
evidence-based service identification, and HTTP/TLS configuration checks where selected.
Findings are observations supported by the technical evidence below; they are not proof of
exploitability and do not replace manual testing.</p>
<div class="panel"><div class="bar">{bar}</div><p>{sev_summary}</p></div>
<h2>2. Authorized scope and configuration</h2>
<div class="panel"><p><b>Allowlist:</b> <code>{
        esc(", ".join(map(str, data.get("scope", []))) or "—")
    }</code></p>
<details><summary>Scan configuration ({len(config)} settings)</summary><div class=body><table>{
        config_rows
    }</table></div></details></div>
<h2>3. Hosts</h2>
{_table(["Host", "Family", "Discovery", "Evidence", "TCP ports scanned", "Open"], host_rows)}
<h2>4. Open ports and services</h2>{closed_note}
{
        _table(
            [
                "Address",
                "Port",
                "State",
                "Service",
                "Product",
                "Version",
                "Confidence",
                "Reason",
                "RTT ms",
            ],
            port_rows,
        )
    }
<h2>5. Findings</h2>{findings_html}
<h2>6. Remediation summary</h2>
{_table(["Severity", "Issue and remediation", "Affected"], remediation_rows)}
<h2>7. HTTP observations</h2>{"".join(http_blocks) or "<p>No HTTP inspection was performed.</p>"}
<h2>8. TLS observations</h2>{"".join(tls_blocks) or "<p>No TLS inspection was performed.</p>"}
<h2>9. Technical evidence</h2>
<h3>Service identification evidence</h3>
{_table(["Endpoint", "Service", "Method", "Evidence", "Banner"], evidence_rows)}
<h3>Scan statistics (measured)</h3><div class="panel"><table>{stats_rows}</table></div>
<h2>10. Limitations and uncertainties</h2><div class="panel"><ul>{limitations}</ul></div>
<footer>Generated by ProbeQuill {esc(data.get("tool_version"))}. Interpret findings in context and
validate them manually. No exploitation was performed.</footer>
</main><script>{SCRIPT}</script></body></html>"""


# --------------------------------------------------------------------------------------------
# CSV / XML / JSON
# --------------------------------------------------------------------------------------------

PORT_COLUMNS = [
    "target",
    "address",
    "protocol",
    "port",
    "state",
    "reason",
    "service",
    "product",
    "version",
    "confidence",
    "tls",
    "latency_ms",
]
FINDING_COLUMNS = [
    "finding_id",
    "rule_id",
    "severity",
    "category",
    "confidence",
    "title",
    "asset",
    "port",
    "service",
    "evidence",
    "remediation",
    "detected_at",
]


def export_ports_csv(data: dict[str, Any]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(PORT_COLUMNS)
    for host in data.get("hosts", []):
        svc_by_port = {s.get("port"): s for s in host.get("services", [])}
        for port in host.get("ports", []):
            svc = svc_by_port.get(port.get("port"), {})
            writer.writerow(
                [
                    _safe_cell(v)
                    for v in (
                        host.get("target"),
                        host.get("address"),
                        "tcp",
                        port.get("port"),
                        port.get("state"),
                        port.get("reason"),
                        svc.get("service"),
                        svc.get("product"),
                        svc.get("version"),
                        svc.get("confidence"),
                        svc.get("tls"),
                        port.get("latency_ms"),
                    )
                ]
            )
        for port in host.get("udp", []):
            writer.writerow(
                [
                    _safe_cell(v)
                    for v in (
                        host.get("target"),
                        host.get("address"),
                        "udp",
                        port.get("port"),
                        port.get("state"),
                        port.get("reason"),
                        port.get("service"),
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                ]
            )
    return output.getvalue()


def export_findings_csv(data: dict[str, Any]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(FINDING_COLUMNS)
    for finding in data.get("findings", []):
        writer.writerow([_safe_cell(finding.get(col)) for col in FINDING_COLUMNS])
    return output.getvalue()


def export_xml(data: dict[str, Any]) -> str:
    """ProbeQuill's own XML (NOT Nmap's -oX schema)."""
    root = ET.Element(
        "probequill",
        {
            "schema_version": str(data.get("schema_version", "")),
            "tool_version": str(data.get("tool_version", "")),
            "command": str(data.get("command", "")),
            "run_id": str(data.get("run_id", "")),
            "started_at": str(data.get("started_at", "")),
            "finished_at": str(data.get("finished_at", "")),
            "status": str(data.get("status", "")),
            "synthetic": str(bool(data.get("synthetic"))).lower(),
        },
    )
    scope = ET.SubElement(root, "scope")
    for item in data.get("scope", []):
        ET.SubElement(scope, "allow").text = str(item)
    for host in data.get("hosts", []):
        node = ET.SubElement(
            root,
            "host",
            {
                "target": str(host.get("target")),
                "address": str(host.get("address")),
                "family": str(host.get("family")),
            },
        )
        if host.get("discovery"):
            ET.SubElement(
                node,
                "discovery",
                {k: str(v) for k, v in host["discovery"].items() if v is not None},
            )
        svc_by_port = {s.get("port"): s for s in host.get("services", [])}
        for port in host.get("ports", []):
            pnode = ET.SubElement(
                node,
                "port",
                {
                    "protocol": "tcp",
                    "number": str(port.get("port")),
                    "state": str(port.get("state")),
                    "reason": str(port.get("reason")),
                },
            )
            svc = svc_by_port.get(port.get("port"))
            if svc:
                ET.SubElement(
                    pnode,
                    "service",
                    {
                        k: str(svc.get(k))
                        for k in ("service", "product", "version", "confidence", "method", "tls")
                        if svc.get(k) is not None
                    },
                )
        for port in host.get("udp", []):
            ET.SubElement(
                node,
                "port",
                {
                    "protocol": "udp",
                    "number": str(port.get("port")),
                    "state": str(port.get("state")),
                    "reason": str(port.get("reason")),
                },
            )
    fnode = ET.SubElement(root, "findings")
    for finding in data.get("findings", []):
        item = ET.SubElement(
            fnode,
            "finding",
            {
                k: str(finding.get(k))
                for k in (
                    "finding_id",
                    "rule_id",
                    "severity",
                    "category",
                    "confidence",
                    "asset",
                    "port",
                )
            },
        )
        for key in ("title", "description", "evidence", "impact", "remediation"):
            ET.SubElement(item, key).text = str(finding.get(key, ""))
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")


def report_stem(data: dict[str, Any]) -> str:
    targets = data.get("targets") or ["assessment"]
    first = safe_stem(str(targets[0]).split("://")[-1])
    suffix = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run = safe_stem(str(data.get("run_id", "")))[:12]
    return f"probequill_{safe_stem(str(data.get('command', 'scan')))}_{first}_{suffix}_{run}"


def write_formats(
    data: dict[str, Any],
    output_dir: Path,
    formats: tuple[str, ...] | list[str],
    stem: str | None = None,
) -> dict[str, Path]:
    """Write each requested format with exclusive creation (never overwrites)."""
    unknown = set(formats) - set(FORMATS) - {"pdf"}
    if unknown:
        raise UsageError(
            f"Unknown report format(s): {', '.join(sorted(unknown))}",
            hint=f"Choose from: {', '.join(FORMATS)}, pdf",
        )
    private_dir(output_dir)
    base = stem or report_stem(data)
    written: dict[str, Path] = {}
    renderers = {
        "json": lambda: json.dumps(data, indent=2, ensure_ascii=False, default=str),
        "html": lambda: render_html(data),
        "xml": lambda: export_xml(data),
    }
    for fmt in formats:
        if fmt == "csv":
            for name, text in (
                ("csv", export_ports_csv(data)),
                ("findings.csv", export_findings_csv(data)),
            ):
                path = output_dir / f"{base}.{name}"
                with open_private(path, "x", newline="") as handle:
                    handle.write(text)
                written["csv" if name == "csv" else "findings_csv"] = path
            continue
        path = output_dir / f"{base}.{fmt}"
        if fmt == "pdf":
            from probequill.pdf import write_pdf

            written[fmt] = write_pdf(data, path)
            continue
        with open_private(path, "x") as handle:
            handle.write(renderers[fmt]())
        written[fmt] = path
    return written


def save_reports(
    assessment: Assessment, output_dir: Path, formats: tuple[str, ...] = ("json", "html")
) -> tuple[Path, Path]:
    """v0.2-compatible helper: write JSON + HTML and return their paths."""
    paths = write_formats(assessment.to_dict(), output_dir, formats)
    return paths["json"], paths["html"]


def regenerate(
    source: Path, formats: list[str], output_dir: Path | None = None, out: Path | None = None
) -> dict[str, Path]:
    """Re-render a saved JSON report (any schema version) to other formats."""
    data = load_report(source)
    if out is not None:
        if len(formats) != 1:
            raise UsageError("--out can only be used with a single --format")
        fmt = formats[0]
        out.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "csv":
            out.write_text(export_ports_csv(data), encoding="utf-8")
        elif fmt == "html":
            out.write_text(render_html(data), encoding="utf-8")
        elif fmt == "xml":
            out.write_text(export_xml(data), encoding="utf-8")
        elif fmt == "json":
            out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        else:
            raise UsageError(f"Unknown format {fmt!r}")
        return {fmt: out}
    return write_formats(data, output_dir or source.parent, formats, stem=source.stem + "_rendered")


def regenerate_html(json_path: Path, output_path: Path) -> Path:
    """v0.2-compatible helper."""
    return regenerate(json_path, ["html"], out=output_path)["html"]
