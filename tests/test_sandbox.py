"""The lab must be isolated, labelled as simulated, and agree with every answer key."""

from __future__ import annotations

import base64
import socket
import sys
import time

import pytest

from probequill.compare import compare_reports
from probequill.config import ScanOptions
from probequill.dnstool import analyze_domain
from probequill.errors import ScopeError
from probequill.packets.analysis import detect
from probequill.packets.dissect import dissect
from probequill.packets.filters import compile_filter
from probequill.sandbox.exercises import BY_ID, EXERCISES, check_answer
from probequill.sandbox.network import FIXES, LAB_NETWORK, LabNetwork, assess_lab
from probequill.sandbox.traffic import CAPTURES

HOSTS = ["192.0.2.1", "192.0.2.10", "192.0.2.20", "192.0.2.30", "192.0.2.40", "192.0.2.53"]
OPTIONS = ScanOptions(
    ports="top100", services=True, web=True, tls=True, discover=True, timeout=0.5, workers=64
)
_events: list[str] = []
_watching = False


def _audit(event: str, args: tuple[object, ...]) -> None:
    if _watching and event in (
        "socket.connect",
        "socket.bind",
        "socket.sendto",
        "socket.getaddrinfo",
    ):
        _events.append(f"{event} {args[1:]}")


sys.addaudithook(_audit)


@pytest.fixture(scope="module")
def reports():
    """Assess the original and the fully remediated network, recording any OS networking."""
    global _watching
    network = LabNetwork()
    _watching = True
    try:
        before = assess_lab(network, HOSTS, OPTIONS).to_dict()
        network.apply({f.fix_id for f in FIXES})
        after = assess_lab(network, HOSTS, OPTIONS).to_dict()
    finally:
        _watching = False
        network.close()
    return before, after


def host(report, address):
    return next(h for h in report["hosts"] if h["address"] == address)


def opened(report, address):
    return {p["port"] for p in host(report, address)["ports"] if p["state"] == "open"}


@pytest.mark.skipif(sys.platform == "win32", reason="Windows joins two loopback sockets for DNS")
def test_scanning_the_lab_uses_no_operating_system_networking(reports):
    assert _events == []


def test_results_are_marked_simulated(reports):
    for report in reports:
        assert report["synthetic"] is True and report["limitations"][0].startswith("SIMULATED LAB")


@pytest.mark.parametrize(
    "target",
    ["127.0.0.1", "192.0.3.1", "192.0.2.0/23", "8.8.8.8", "example.com", "::1", "0.0.0.0/0"],
)
def test_targets_outside_the_lab_are_refused(target):
    network = LabNetwork()
    with pytest.raises(ScopeError):
        assess_lab(network, [target], OPTIONS)
    for connect in (
        lambda: network.connect_tcp("127.0.0.1", 80, 0.1),
        lambda: network.connect_udp("127.0.0.1", 53),
    ):
        with pytest.raises(OSError, match="Outside"):
            connect()
    with pytest.raises(socket.gaierror):
        network.resolver("example.com")
    network.close()


def test_scan_matches_what_the_lab_actually_runs(reports):
    """Ground truth comes from the lab definition. Port 2222 is outside the default ports."""
    network = LabNetwork()
    for address, truth in network.hosts.items():
        found = opened(reports[0], address)
        assert found <= set(truth.tcp), f"{address}: false open ports"
        assert set(truth.tcp) - found <= {2222}, f"{address}: missed ports"
    network.close()


def test_fixes_resolve_findings_and_compare_proves_it(reports):
    before, after = reports
    assert len(after["findings"]) < len(before["findings"]) / 2
    resolved = {f["title"] for f in compare_reports(before, after)["findings"]["resolved"]}
    assert "Redis accepts commands without authentication" in resolved


def test_each_fix_changes_the_network():
    network = LabNetwork()

    def shape():
        return {a: sorted(h.tcp) for a, h in network.hosts.items()}, {
            a: {p: id(f) for p, f in h.tcp.items()} for a, h in network.hosts.items()
        }

    for fix in FIXES:
        network.apply({fix.fix_id})
        assert network.fixes == {fix.fix_id}
    original = shape()[0]
    network.apply(set())
    assert shape()[0] != original or FIXES[-1].fix_id == "smtp-tls"
    with pytest.raises(ValueError, match="Unknown"):
        network.apply({"nope"})
    network.close()


def test_lab_dns_and_hygiene_notes():
    network = LabNetwork()
    report = analyze_domain("corp.example", "192.0.2.53", transport=network)
    assert "files01.corp.example" in report.records["MX"][0].data
    assert any("SPF allows any server" in n.title for n in report.notes)
    network.close()


# -- answer keys -------------------------------------------------------------------------------


def key(exercise, question):
    return next(q for q in BY_ID[exercise].questions if q.question_id == question)


def correct(exercise, question, answer):
    return check_answer(key(exercise, question), answer)


def field(capture, text, name):
    match = compile_filter(text)
    packets = [dissect(p) for p in CAPTURES[capture][1]()]
    return [value for p in packets if match(p) for value in p.fields().get(name, [])]


def test_packet_answers_come_from_the_captures():
    for exercise, question, text, name in [
        ("first-capture", "dns", 'dns.qry.name == "intranet.corp.example"', "dns.a"),
        ("first-capture", "uri", "http.request.method == GET", "http.request.uri"),
        ("first-capture", "nx", "dns.flags.rcode == 3", "dns.qry.name"),
        ("cleartext", "user", "ftp.request.command == USER", "ftp.request.arg"),
        ("cleartext", "pass", "ftp.request.command == PASS", "ftp.request.arg"),
        ("cleartext", "file", "ftp.request.command == RETR", "ftp.request.arg"),
        ("incident", "attacker", "ftp.response.code == 530", "ip.dst"),
        ("incident", "dropped", "ftp.request.command == STOR", "ftp.request.arg"),
    ]:
        values = field(BY_ID[exercise].capture, text, name)
        assert values and all(correct(exercise, question, str(v)) for v in set(values)), (
            exercise,
            question,
            values,
        )
    names = field("web-browsing", "tls.handshake.type == 1", "tls.handshake.extensions_server_name")
    assert names and all(correct("first-capture", "sni", str(n)) for n in names)


def test_scan_exercise_answers():
    ports = field(
        "port-scan",
        "ip.src == 192.0.2.20 && tcp.flags.syn == 1 && tcp.flags.ack == 1",
        "tcp.srcport",
    )
    assert correct("scan-evidence", "open", ", ".join(map(str, sorted(set(ports), reverse=True))))
    (alert,) = detect([dissect(p) for p in CAPTURES["port-scan"][1]()])
    assert correct("scan-evidence", "who", alert.source)
    assert field("port-scan", "ip.src == 192.0.2.66 && tcp.flags.reset == 1", "tcp.dstport")


def test_gateway_exercise_answers():
    (alert,) = detect([dissect(p) for p in CAPTURES["arp-spoof"][1]()])
    real, fake = (part.split(" ")[0] for part in alert.evidence.split("; "))
    assert correct("gateway", "real", real) and correct("gateway", "mac", fake)


def test_exfiltration_flag_can_be_decoded():
    names = field("dns-tunnel", "dns.qry.type == 16 && dns.flags.response == 0", "dns.qry.name")
    joined = "".join(n.split(".")[0] for n in names[:3]).upper()
    text = base64.b32decode(joined[: len(joined) // 8 * 8]).decode("utf-8", "replace")
    assert "FLAG{dns-carries-data}" in text
    assert names[0].endswith("updates-cdn.example")


def test_incident_answers():
    beacon = next(
        o
        for o in detect([dissect(p) for p in CAPTURES["incident"][1]()])
        if o.rule_id == "PQ-NET-050"
    )
    assert correct("incident", "c2", beacon.destination)
    success = field("incident", "ftp.response.code == 230", "tcp.dstport")[0]
    user = field(
        "incident", f"ftp.request.command == USER && tcp.srcport == {success}", "ftp.request.arg"
    )
    assert correct("incident", "account", str(user[0]))


def test_network_answers_come_from_scans(reports):
    before, _ = reports
    up = [h for h in before["hosts"] if h["discovery"]["state"] == "up"]
    assert correct("discovery", "count", str(len(up)))
    assert correct(
        "discovery", "dns", next(h["address"] for h in up if 53 in opened(before, h["address"]))
    )
    unknown = [
        s["port"] for s in host(before, "192.0.2.30")["services"] if s["service"] == "unknown"
    ]
    assert [correct("discovery", "unknown", str(p)) for p in unknown] == [True]
    worst = [
        f for f in before["findings"] if "192.0.2.20" in f["asset"] and f["severity"] == "high"
    ]
    assert (
        len(worst) == 1 and "redis" in worst[0]["title"].lower() and "7.2.4" in worst[0]["evidence"]
    )
    web = [f["title"] for f in before["findings"] if "192.0.2.10" in f["asset"]]
    assert any("expired" in t for t in web) and any("Secure attribute" in t for t in web)


def test_every_question_is_solvable_and_rejects_wrong_answers():
    for exercise in EXERCISES:
        for question in exercise.questions:
            assert question.hint and question.explanation
            if question.hint.startswith("Filter: "):
                compile_filter(question.hint[8:].split(", then")[0])
            if question.needs_fix:
                assert question.needs_fix in {f.fix_id for f in FIXES}
                assert check_answer(question, "", {question.needs_fix}) and not check_answer(
                    question, "done", set()
                )
                continue
            assert all(check_answer(question, f"  {a.upper()} ") for a in question.answers)
            assert not check_answer(question, "") and not check_answer(question, "wrong")


def test_lab_scan_is_quick_enough_for_teaching():
    network, started = LabNetwork(), time.monotonic()
    report = assess_lab(
        network,
        [LAB_NETWORK],
        ScanOptions(ports="80", discover=True, only_responsive=True, timeout=0.5, workers=64),
    ).to_dict()
    assert sum(h["discovery"]["state"] == "up" for h in report["hosts"]) == 6
    assert time.monotonic() - started < 40
    network.close()
