"""PDF assessment report. Needs the desktop extra (Qt does the layout); everything else does not."""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from typing import Any

from probequill.errors import UsageError
from probequill.fsutil import open_private
from probequill.models import SEVERITIES, SEVERITY_RANK
from probequill.reporting import esc

_COLORS = {
    "critical": "#8f1414",
    "high": "#a53f10",
    "medium": "#7a5600",
    "low": "#1f588a",
    "informational": "#555555",
}
_STYLE = """
body { font-family: 'Helvetica Neue', Arial, sans-serif; font-size: 9pt; color: #1a1a1a; }
h1 { font-size: 18pt; } h2 { font-size: 13pt; margin-top: 16px; } h3 { font-size: 10.5pt; margin-top: 12px; margin-bottom: 2px; }
p { margin-top: 2px; margin-bottom: 4px; } th { background-color: #e9ecee; text-align: left; }
.small { color: #555555; font-size: 8pt; } .warn { background-color: #fbf0d4; }
"""


def report_html(data: dict[str, Any]) -> str:
    """HTML restricted to the subset Qt's rich-text engine can lay out. All values are escaped."""
    hosts = [h for h in data.get("hosts", []) if isinstance(h, dict)]
    findings = sorted(
        (f for f in data.get("findings", []) if isinstance(f, dict)),
        key=lambda f: SEVERITY_RANK.get(str(f.get("severity")), 9),
    )
    counts = Counter(str(f.get("severity")) for f in findings)
    out = [
        f"<html><head><style>{_STYLE}</style></head><body>",
        "<h1>Security assessment report</h1>",
    ]
    if data.get("synthetic"):
        out.append(
            '<p class="warn"><b>SIMULATED LAB DATA.</b> These results describe emulated hosts, not real systems.</p>'
        )
    if data.get("status") != "completed":
        out.append('<p class="warn"><b>Incomplete scan.</b> Results are partial.</p>')
    opened = sum(1 for h in hosts for p in h.get("ports", []) if p.get("state") == "open")
    facts = (
        ("Targets", ", ".join(map(str, data.get("targets", [])))),
        ("Authorized scope", ", ".join(map(str, data.get("scope", []))) or "not recorded"),
        ("Started", data.get("started_at")),
        ("Duration", f"{data.get('duration_seconds')} s"),
        ("Coverage", f"{len(hosts)} hosts, {opened} open TCP ports"),
        ("Findings", ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s]) or "none"),
        ("Tool", f"ProbeQuill {data.get('tool_version')}, run {data.get('run_id')}"),
    )
    out.append('<table cellpadding="3" width="100%">')
    out += [f'<tr><td width="22%"><b>{esc(k)}</b></td><td>{esc(v)}</td></tr>' for k, v in facts]
    out.append("</table><h2>Findings</h2>")
    if not findings:
        out.append(
            "<p>The checks in this scan produced no findings. This covers only the ports and checks that were run.</p>"
        )
    for f in findings:
        severity = str(f.get("severity"))
        port = f", port {f.get('port')}" if f.get("port") else ""
        out.append(
            f'<h3><span style="color:{_COLORS.get(severity, "#555555")}">{esc(severity.upper())}</span>&nbsp; {esc(f.get("title"))}</h3>'
            f'<p class="small">{esc(f.get("asset"))}{esc(port)} | {esc(f.get("category"))} | {esc(f.get("confidence"))} confidence | {esc(f.get("finding_id"))}</p>'
            f"<p><b>Evidence:</b> {esc(f.get('evidence'))}</p><p><b>Impact:</b> {esc(f.get('impact'))}</p>"
            f"<p><b>Remediation:</b> {esc(f.get('remediation'))}</p>"
        )
    out.append("<h2>Open ports</h2>")
    rows = []
    for host in hosts:
        services = {s.get("port"): s for s in host.get("services", []) if isinstance(s, dict)}
        for port_row in host.get("ports", []):
            if port_row.get("state") == "open":
                service = services.get(port_row.get("port"), {})
                product = " ".join(filter(None, (service.get("product"), service.get("version"))))
                cells = (
                    host.get("address"),
                    f"{port_row.get('port')}/tcp",
                    service.get("service", ""),
                    product,
                )
                rows.append("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in cells) + "</tr>")
    if rows:
        out.append(
            '<table border="1" cellspacing="0" cellpadding="3" width="100%" style="border-collapse:collapse;border-color:#cccccc">'
        )
        out.append(
            "<tr><th>Host</th><th>Port</th><th>Service</th><th>Product</th></tr>"
            + "".join(rows)
            + "</table>"
        )
    else:
        out.append("<p>No open TCP ports were observed.</p>")
    out.append("<h2>Method and limitations</h2><ul>")
    out += [f"<li>{esc(item)}</li>" for item in data.get("limitations", [])]
    out.append("</ul></body></html>")
    return "".join(out)


def write_pdf(data: dict[str, Any], path: Path) -> Path:
    """Render a schema-v3 report to an A4 PDF. Overwrites ``path``."""
    try:
        from PySide6.QtCore import QMarginsF
        from PySide6.QtGui import QGuiApplication, QPageLayout, QPageSize, QPdfWriter, QTextDocument
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        raise UsageError(
            "PDF export needs the desktop extra", hint="pip install 'probequill[desktop]'"
        ) from exc
    if QGuiApplication.instance() is None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        write_pdf.app = QApplication([])  # type: ignore[attr-defined]  # must outlive this call
    open_private(path, "w").close()
    writer = QPdfWriter(str(path))
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(16, 16, 16, 16), QPageLayout.Unit.Millimeter)
    writer.setTitle("ProbeQuill security assessment")
    writer.setCreator("ProbeQuill")
    document = QTextDocument()
    document.setHtml(report_html(data))
    document.print_(writer)
    if path.stat().st_size == 0:
        raise OSError(f"Could not write {path}")
    return path
