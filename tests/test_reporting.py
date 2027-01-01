from __future__ import annotations

import csv
import io
import json
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from probequill.errors import ReportError, UsageError
from probequill.findings import build_findings
from probequill.models import Assessment, HostResult, HTTPResult, PortResult, ServiceResult
from probequill.reporting import (
    export_findings_csv,
    export_ports_csv,
    export_xml,
    regenerate,
    regenerate_html,
    render_html,
    save_reports,
    write_formats,
)
from probequill.schema import load_report, normalize

ROOT = Path(__file__).resolve().parents[1]


def sample(target: str = "localhost") -> Assessment:
    host = HostResult(target, "127.0.0.1")
    host.ports = [
        PortResult(80, "open", "TCP handshake completed"),
        PortResult(81, "closed", "refused"),
    ]
    host.services = [ServiceResult(80, "http", "nginx", "1.24.0", "high", "probe:http", "HTTP/1.1")]
    host.http = [
        HTTPResult(
            port=80,
            scheme="http",
            status=200,
            url="http://localhost/",
            headers={"content-type": "text/html"},
            content_type="text/html",
            title="Home",
        )
    ]
    a = Assessment(command="assess", targets=[target], scope=["127.0.0.1"])
    a.hosts = [host]
    a.findings = build_findings(a)
    return a


def test_html_escapes_untrusted_values():
    a = sample("<script>alert(1)</script>")
    a.hosts[0].http[0] = HTTPResult(
        port=80, scheme="http", status=200, title="<img src=x onerror=alert(2)>"
    )
    rendered = render_html(a.to_dict())
    assert "&lt;script&gt;" in rendered
    assert "<script>alert(1)</script>" not in rendered
    assert "<img src=x" not in rendered


def test_html_has_required_sections_and_no_external_resources():
    rendered = render_html(sample().to_dict())
    for heading in (
        "Overview",
        "Authorized scope",
        "Hosts",
        "Open ports and services",
        "Findings",
        "Remediation summary",
        "HTTP observations",
        "TLS observations",
        "Technical evidence",
        "Limitations",
    ):
        assert heading in rendered
    assert 'id="f-q"' in rendered  # findings search box
    assert "<link " not in rendered and 'src="http' not in rendered


def test_synthetic_data_is_labelled():
    a = sample()
    a.synthetic = True
    assert "SYNTHETIC DEMONSTRATION DATA" in render_html(a.to_dict())


def test_csv_exports_and_formula_injection():
    a = sample("=cmd|' /C calc'!A0")
    rows = list(csv.reader(io.StringIO(export_ports_csv(a.to_dict()))))
    assert rows[0][:4] == ["target", "address", "protocol", "port"]
    assert rows[1][0].startswith("'=")
    findings = list(csv.reader(io.StringIO(export_findings_csv(a.to_dict()))))
    assert findings[0][0] == "finding_id" and len(findings) > 1


def test_xml_is_well_formed_and_escaped():
    a = sample("<bad&name>")
    root = ET.fromstring(export_xml(a.to_dict()))
    assert root.tag == "probequill"
    assert root.find("host").get("target") == "<bad&name>"
    assert root.find("host/port/service").get("product") == "nginx"
    assert root.find("findings/finding") is not None


def test_write_all_formats_and_never_overwrite(tmp_path):
    data = sample().to_dict()
    paths = write_formats(data, tmp_path, ("json", "html", "csv", "xml"), stem="fixed")
    assert set(paths) == {"json", "html", "csv", "findings_csv", "xml"}
    assert json.loads(paths["json"].read_text())["schema_version"] == 3
    with pytest.raises(FileExistsError):
        write_formats(data, tmp_path, ("json",), stem="fixed")


def test_unknown_format_rejected(tmp_path):
    with pytest.raises(UsageError):
        write_formats(sample().to_dict(), tmp_path, ("docx",))


def test_report_roundtrip(tmp_path):
    json_path, html_path = save_reports(sample(), tmp_path)
    assert json.loads(json_path.read_text())["hosts"][0]["ports"][0]["port"] == 80
    html_path.unlink()
    regenerate_html(json_path, html_path)
    assert "Assessment report" in html_path.read_text()
    paths = regenerate(json_path, ["csv", "xml"])
    assert paths["csv"].exists() and paths["xml"].exists()


def test_legacy_v01_report_is_upgraded_without_port_guesses(tmp_path):
    legacy = tmp_path / "legacy.json"
    shutil.copy(ROOT / "examples" / "legacy" / "v0.1-sample-report.json", legacy)
    data = load_report(legacy)
    assert data["schema_version"] == 3 and data["upgraded_from_schema"] == 1
    service = data["hosts"][0]["services"][0]
    assert service["service"] == "unknown"  # v0.1 guessed "http" from port 8000
    assert "Converted from a schema v1" in render_html(data)


def test_legacy_v2_report_is_upgraded():
    data = normalize(
        {
            "schema_version": 2,
            "hosts": [
                {
                    "target": "h",
                    "resolved_address": "127.0.0.1",
                    "ports": [{"port": 22, "state": "open", "reason": "x"}],
                    "udp": [],
                    "fingerprints": [
                        {
                            "port": 22,
                            "service": "ssh",
                            "product": "OpenSSH",
                            "version": "9.6p1",
                            "confidence": "observed",
                            "method": "passive greeting",
                            "evidence": "SSH-2.0",
                        }
                    ],
                }
            ],
        }
    )
    service = data["hosts"][0]["services"][0]
    assert (service["service"], service["confidence"]) == ("ssh", "high")


@pytest.mark.parametrize("payload", ["[]", '{"schema_version": 99}', "not json"])
def test_invalid_reports_rejected(tmp_path, payload):
    path = tmp_path / "bad.json"
    path.write_text(payload)
    with pytest.raises(ReportError):
        load_report(path)
