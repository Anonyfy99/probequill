"""Interfaces, DNS hygiene, storage, guide, PDF, file permissions and hostile servers."""

from __future__ import annotations

import os
import stat
import sys
import time

import pytest
from typer.testing import CliRunner

from probequill import assistant
from probequill.cli import app
from probequill.compare import compare_reports
from probequill.dnstool import DNSReport, analyze_domain, hygiene
from probequill.errors import UsageError
from probequill.icmp import checksum, ping
from probequill.interfaces import (
    LocalNetwork,
    parse_ifconfig,
    parse_ip_addr,
    parse_ipconfig,
    parse_neighbors,
)
from probequill.net import default_context
from probequill.packets.dissect import Record, dissect
from probequill.packets.pcapio import encode_pcap
from probequill.reporting import write_formats
from probequill.sandbox.traffic import CAPTURES
from probequill.store import Store
from probequill.web import extract_title, inspect_http
from tests.conftest import LOCAL
from tests.test_compare import report

# -- interfaces --------------------------------------------------------------------------------

IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 00:00:5e:00:53:01
\tinet6 fe80::1c2b:1%en0 prefixlen 64 secured scopeid 0xb
\tinet 192.0.2.7 netmask 0xffffff00 broadcast 192.0.2.255
\tstatus: active
en5: flags=8863<UP,BROADCAST> mtu 1500
\tether 00:00:5e:00:53:02
\tstatus: inactive
"""
IP_ADDR = """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
2: eth0@if9: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue
    link/ether 00:00:5e:00:53:03 brd ff:ff:ff:ff:ff:ff
    inet 198.51.100.4/25 brd 198.51.100.127 scope global eth0
    inet6 2001:db8::4/64 scope global
"""
IPCONFIG = (
    "Windows IP Configuration\r\n\r\nEthernet adapter Ethernet 2:\r\n\r\n"
    "   Physical Address. . . . . . . . . : 00-00-5E-00-53-04\r\n"
    "   IPv4 Address. . . . . . . . . . . : 203.0.113.9(Preferred)\r\n"
    "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n"
)


def test_interface_parsers():
    mac = {i.name: i for i in parse_ifconfig(IFCONFIG)}
    assert mac["en0"].ipv4 == ("192.0.2.7/24",) and mac["en0"].ipv6 == ("fe80::1c2b:1/64",)
    assert mac["en0"].up and not mac["en5"].up and mac["lo0"].is_loopback
    linux = {i.name: i for i in parse_ip_addr(IP_ADDR)}
    assert linux["eth0"].ipv4 == ("198.51.100.4/25",) and linux["eth0"].mtu == 1500
    (windows,) = parse_ipconfig(IPCONFIG)
    assert windows.ipv4 == ("203.0.113.9/24",) and windows.mac == "00:00:5e:00:53:04"


def test_on_link():
    local = LocalNetwork(parse_ip_addr(IP_ADDR))
    assert local.on_link("198.51.100.100").name == "eth0"
    assert local.on_link("198.51.100.200") is None


@pytest.mark.parametrize(
    "line",
    [
        "? (192.0.2.9) at 0:0:5e:0:53:9 on en0",
        "192.0.2.9 dev eth0 lladdr 00:00:5e:00:53:09 REACHABLE",
        "  192.0.2.9   00-00-5e-00-53-09   dynamic",
    ],
)
def test_neighbor_parsers(line):
    noise = "\n? (192.0.2.8) at (incomplete) on en0\n? (224.0.0.251) at 1:0:5e:0:0:fb on en0\n"
    assert parse_neighbors(line + noise) == {"192.0.2.9": "00:00:5e:00:53:09"}


def test_icmp_checksum_and_loopback_ping():
    assert (
        checksum(bytes.fromhex("45000073000040004011 0000 c0a80001c0a800c7".replace(" ", "")))
        == 0xB861
    )
    reply = ping(LOCAL, default_context(1.0), 1.0)
    assert reply is not None if sys.platform == "darwin" else reply is None or reply >= 0


# -- DNS ---------------------------------------------------------------------------------------


def record(kind, data):
    return Record("x.example", kind, 300, data, 0, 0)


def test_hygiene_reports_only_what_was_looked_up():
    found = DNSReport("x.example", "192.0.2.53", {"MX": [record(15, "10 mail.x.example")]})
    assert hygiene(found, None) == []  # TXT and DMARC lookups failed: say nothing
    found.records["TXT"] = []
    assert {n.title.split(" ")[1] for n in hygiene(found, [])} == {"SPF", "DMARC"}
    null_mx = DNSReport("x.example", "192.0.2.53", {"MX": [record(15, "0 <root>")], "TXT": []})
    assert hygiene(null_mx, None) == []


@pytest.mark.parametrize("name", ["", "a b", "x;y", "-bad.example", "a" * 64 + ".example", "a..b"])
def test_invalid_domains_are_refused(name):
    with pytest.raises(UsageError):
        analyze_domain(name, "192.0.2.53")


# -- storage -----------------------------------------------------------------------------------


def test_store_survives_restart(tmp_path):
    store = Store(tmp_path / "data")
    session = store.create_session("Client A")
    store.update_session(session, notes="ticket 42")
    row = store.save_run(session, report([(22, "open")]))
    store.record_attempt("e", "q", False)
    store.record_hint("e", "q")
    store.record_attempt("e", "q", True)
    store.save_snapshot("half", {"redis-auth"})
    store.put("dark", False)
    store.close()
    store = Store(tmp_path / "data")
    assert next(s for s in store.sessions() if s.id == session).notes == "ticket 42"
    assert store.load_run(row)["hosts"][0]["address"] == "10.0.0.5"
    assert store.progress()["e", "q"].solved and store.progress()["e", "q"].hinted
    assert store.snapshots()[0][2] == {"redis-auth"} and store.get("dark", True) is False
    store.reset_progress("e")
    assert store.progress() == {}
    store.delete_session(session)
    with pytest.raises(Exception, match=r"(?i)no|not"):
        store.load_run(row)
    store.close()


def test_store_treats_text_as_data(tmp_path):
    store = Store(tmp_path)
    name = "'); DROP TABLE runs; --"
    session = store.create_session(name)
    assert any(s.name == name for s in store.sessions()) and store.runs(session) == []
    store.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_results_are_private(tmp_path):
    written = write_formats(report([(22, "open")]), tmp_path / "out", ("json", "html", "pdf"))
    Store(tmp_path / "data").close()
    files = [*written.values(), *(tmp_path / "data").iterdir()]
    assert files and all(stat.S_IMODE(f.stat().st_mode) & 0o077 == 0 for f in files)
    assert stat.S_IMODE((tmp_path / "data").stat().st_mode) == 0o700


# -- guide -------------------------------------------------------------------------------------


def test_guide_quotes_evidence_and_admits_gaps():
    finding = {
        "title": "T",
        "rule_id": "NOPE",
        "asset": "h (10.0.0.5)",
        "port": 1,
        "evidence": "seen exactly this",
        "severity": "low",
    }
    text = str(assistant.explain_finding(finding))
    assert "seen exactly this" in text
    assert "lab" in str(assistant.explain_finding(finding, synthetic=True)).lower()
    answer = str(assistant.ask("zzz qqq unknown thing"))
    assert "zzz" not in answer or "no" in answer.lower()


def test_guide_handles_every_packet():
    for _, make in CAPTURES.values():
        for packet in make():
            assert str(assistant.explain_packet(dissect(packet)))


# -- regressions -------------------------------------------------------------------------------


def finding_report(address, findings, **kwargs):
    data = report([(443, "open")], findings=findings, **kwargs)
    data["hosts"][0]["address"] = address
    for item in data["findings"]:
        item["asset"] = address
    return data


def test_absent_host_does_not_resolve_findings():
    """10.0.0.1 used to match 10.0.0.10, so its findings looked fixed."""
    before = finding_report("10.0.0.1", [("PQ-TLS-001-x", "high", 443)])
    after = finding_report("10.0.0.10", [], run="b")
    diff = compare_reports(before, after)["findings"]
    assert diff["resolved"] == [] and len(diff["unverified"]) == 1


def test_ports_only_rescan_does_not_resolve_tls_findings():
    before = finding_report("10.0.0.5", [("PQ-TLS-001-x", "high", 443)])
    after = finding_report("10.0.0.5", [], run="b")
    diff = compare_reports(before, after)["findings"]
    assert diff["resolved"] == [] and len(diff["unverified"]) == 1


def test_slow_drip_server_cannot_hold_a_request(tcp_server):
    def drip(conn):
        conn.recv(1024)
        conn.sendall(b"HTTP/1.1 200 OK\r\n")
        for _ in range(60):
            conn.sendall(b"X: y\r\n")
            time.sleep(0.4)

    port, started = tcp_server(drip), time.monotonic()
    result = inspect_http(LOCAL, "http", port, timeout=0.5)
    assert time.monotonic() - started < 6
    assert result.error


def test_title_extraction_is_linear():
    started = time.monotonic()
    assert extract_title(b"<title" * 80_000) is None
    assert time.monotonic() - started < 0.5
    assert extract_title(b"<title lang=en> A  &amp; B </title>") == "A & B"


# -- command line ------------------------------------------------------------------------------


def test_pcap_command(tmp_path):
    path = tmp_path / "a.pcap"
    path.write_bytes(encode_pcap(CAPTURES["ftp-login"][1]()))
    result = CliRunner().invoke(app, ["pcap", str(path), "-n", "3"])
    assert result.exit_code == 0 and "Credentials sent in cleartext" in result.output
    assert CliRunner().invoke(app, ["pcap", str(path), "-Y", "((", "--json"]).exit_code != 0
    assert CliRunner().invoke(app, ["pcap", str(tmp_path / "none")]).exit_code != 0
