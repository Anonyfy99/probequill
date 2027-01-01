from __future__ import annotations

from pathlib import Path

import pytest

from probequill.compare import compare_reports
from probequill.errors import ReportError
from probequill.interop import export_csv, import_nmap_xml
from probequill.reporting import render_html

DATA = Path(__file__).parent / "data"


def test_import_real_nmap_xml():
    """tests/data/nmap-lab.xml was produced by Nmap 7.94 against the ProbeQuill lab."""
    data = import_nmap_xml(DATA / "nmap-lab.xml")
    assert data["schema_version"] == 3 and data["host_count"] == 1
    host = data["hosts"][0]
    assert host["address"] == "127.0.0.1"
    assert {p["port"] for p in host["ports"] if p["state"] == "open"} == set(range(18080, 18086))
    ssh = next(s for s in host["services"] if s["port"] == 18084)
    assert ssh["service"] == "ssh" and ssh["confidence"] == "high"
    table_guess = next(s for s in host["services"] if s["port"] == 18080)
    assert table_guess["confidence"] == "low"  # nmap 'table' = port lookup, not evidence
    assert host["tcp_ports_scanned"] == "18080-18085"
    assert "Imported from an existing Nmap XML" in render_html(data)
    assert "127.0.0.1" in export_csv(data)


def test_imported_nmap_report_can_be_compared():
    data = import_nmap_xml(DATA / "nmap-lab.xml")
    diff = compare_reports(data, data)
    assert diff["summary"]["ports_opened"] == 0


def test_rejects_entities_and_non_nmap(tmp_path):
    xml = tmp_path / "nmap.xml"
    xml.write_text("<!DOCTYPE x [<!ENTITY x 'bad'>]><nmaprun/>", encoding="utf-8")
    with pytest.raises(ReportError, match="DTD"):
        import_nmap_xml(xml)
    xml.write_text("<other/>", encoding="utf-8")
    with pytest.raises(ReportError, match="not an Nmap"):
        import_nmap_xml(xml)
    xml.write_text("<nmaprun", encoding="utf-8")
    with pytest.raises(ReportError, match="Invalid"):
        import_nmap_xml(xml)


@pytest.mark.parametrize(
    "doctype",
    [
        '<!DOCTYPE nmaprun SYSTEM "http://203.0.113.1/x.dtd">',
        "<!DOCTYPE nmaprun [<!ENTITY a 'b'>]>",
    ],
)
def test_only_the_bare_nmap_doctype_is_tolerated(tmp_path, doctype):
    xml = tmp_path / "nmap.xml"
    xml.write_text(f'<?xml version="1.0"?>{doctype}<nmaprun></nmaprun>', encoding="utf-8")
    with pytest.raises(ReportError, match="DTD"):
        import_nmap_xml(xml)


@pytest.mark.parametrize("port", ["x", "-1", "0", "70000", "", "9" * 5000])
def test_rejects_invalid_port_numbers(tmp_path, port):
    xml = tmp_path / "nmap.xml"
    xml.write_text(
        '<nmaprun scanner="nmap" args="nmap"><host><address addr="10.0.0.1" addrtype="ipv4"/>'
        f'<ports><port protocol="tcp" portid="{port}"><state state="open"/></port></ports>'
        "</host></nmaprun>",
        encoding="utf-8",
    )
    with pytest.raises(ReportError, match="Invalid port"):
        import_nmap_xml(xml)
