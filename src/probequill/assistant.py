"""Offline explanations grounded in collected evidence.

This is a curated, rule-based guide, not a language model. That is deliberate: it works without a
network connection or an account, never sends scan data anywhere, and cannot invent evidence.
Each answer separates three things:

* ``facts`` — copied from the results, with where they came from;
* ``inferences`` — what those facts may mean, labelled as unverified;
* ``next_steps`` — checks within the authorized scope.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from probequill.packets.analysis import Observation
from probequill.packets.dissect import Decoded

GLOSSARY: dict[str, str] = {
    "arp": "Address Resolution Protocol. Maps an IPv4 address to a MAC address on the local segment. It has no authentication, which makes spoofing possible.",
    "banner": "Text a service sends when a client connects, often naming its software and version. Administrators can change it, so treat it as a claim, not proof.",
    "beaconing": "Connections repeated at a steady interval. Malware checking in with its operator does this, and so do update clients.",
    "cidr": "Notation for an address range. 192.168.1.0/24 fixes the first 24 bits, leaving 256 addresses.",
    "closed port": "The host answered with RST: it is up, but nothing listens on that port.",
    "connect scan": "A scan that completes the full TCP handshake through the operating system. It needs no special rights, and targets can log it.",
    "csp": "Content-Security-Policy. A response header that limits where scripts and other content may load from, reducing the impact of injection flaws.",
    "cve": "Common Vulnerabilities and Exposures: a public identifier for a specific flaw. ProbeQuill does not match versions to CVEs, because vendors backport fixes without changing version strings.",
    "dmarc": "A DNS policy that tells mail receivers what to do with messages that fail SPF and DKIM checks for your domain.",
    "dns": "Domain Name System. Translates names to addresses and carries other records such as MX (mail) and TXT (policy).",
    "dns tunnelling": "Hiding data inside DNS queries and answers. Signs are long, random-looking, never-repeated subdomains.",
    "filtered port": "No answer came back, usually because a firewall dropped the probe. ProbeQuill reports this as 'unknown', because silence cannot be told apart from packet loss.",
    "ftp": "File Transfer Protocol. Sends user names, passwords and files without encryption. Use SFTP instead.",
    "handshake": "The SYN, SYN-ACK, ACK exchange that opens a TCP connection.",
    "hsts": "HTTP Strict Transport Security. Tells browsers to use only HTTPS for a site.",
    "http": "Hypertext Transfer Protocol. Without TLS, everything in it can be read and changed in transit.",
    "icmp": "Internet Control Message Protocol. Carries errors and ping messages.",
    "lateral movement": "An attacker moving from one compromised system to others inside the network.",
    "least privilege": "Giving each user or program only the access it needs.",
    "open port": "A service accepted the connection. An open port is not a vulnerability by itself; what listens there matters.",
    "pcap": "A file format holding captured packets. pcapng is its successor and supports several interfaces and comments.",
    "redis": "An in-memory data store. Without authentication, anyone who can reach it can read and change its data.",
    "rst": "A TCP flag that ends a connection immediately. A RST in reply to a SYN means the port is closed.",
    "scope": "The systems you have written permission to test. ProbeQuill refuses to connect to anything outside it.",
    "smtp": "Simple Mail Transfer Protocol. STARTTLS upgrades a plaintext SMTP connection to an encrypted one.",
    "sni": "Server Name Indication. The site name a client sends, unencrypted, at the start of a TLS connection.",
    "spf": "Sender Policy Framework. A DNS TXT record listing the servers allowed to send mail for a domain.",
    "ssh": "Secure Shell. Encrypted remote login and file transfer.",
    "syn": "The TCP flag that requests a new connection.",
    "tcp": "Transmission Control Protocol. Reliable, ordered delivery with a connection handshake.",
    "telnet": "Remote login without encryption. Replace it with SSH.",
    "tls": "Transport Layer Security. Encrypts a connection and proves the server's identity with a certificate. Use 1.2 or 1.3.",
    "udp": "User Datagram Protocol. Sends datagrams with no handshake, so a silent port may be open or filtered.",
    "xss": "Cross-site scripting: a flaw that lets an attacker run script in another user's browser.",
}  # fmt: skip

_ALIASES = {
    "port open": "open port", "port closed": "closed port", "filtered": "filtered port",
    "tunneling": "dns tunnelling", "tunnelling": "dns tunnelling", "dns tunneling": "dns tunnelling",
    "certificate": "tls", "ssl": "tls", "https": "tls", "ping": "icmp", "beacon": "beaconing",
    "three-way handshake": "handshake", "pcapng": "pcap", "content-security-policy": "csp",
}  # fmt: skip

_RULE_CHECKS = {
    "PQ-TLS": ["Compare the certificate with the one in the server's configuration.", "After the change, rescan the port and compare runs."],
    "PQ-HTTP": ["Check pages beyond the scanned path; header settings can differ by route.", "After the change, rescan the port and compare runs."],
    "PQ-SVC": ["Ask the owner whether this service must be reachable from your position on the network.", "Check firewall rules and the service's bind address.", "After the change, rescan the port and compare runs."],
}  # fmt: skip


@dataclass
class Answer:
    title: str
    facts: list[str] = field(default_factory=list)
    inferences: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    note: str = ""


def explain_finding(finding: dict[str, Any], synthetic: bool = False) -> Answer:
    """Explain one assessment finding using only fields recorded by the scan."""
    category = finding.get("category")
    where = f"{finding.get('asset')}" + (
        f", port {finding.get('port')}" if finding.get("port") else ""
    )
    answer = Answer(str(finding.get("title")))
    answer.facts = [f"Observed on {where}: {finding.get('evidence')}"]
    answer.inferences = [str(finding.get("impact"))]
    if category == "potential":
        answer.inferences.append(
            "The scan cannot confirm this risk. It depends on how the service is used."
        )
    elif category == "informational":
        answer.inferences.append("This is context, not a weakness by itself.")
    answer.next_steps = [str(finding.get("remediation"))]
    answer.next_steps += _RULE_CHECKS.get(str(finding.get("rule_id"))[:-4], [])
    if synthetic:
        answer.note = "Simulated lab result. No real system was tested."
    return answer


def explain_port(port: dict[str, Any], service: dict[str, Any] | None) -> Answer:
    """Explain a port state and what is known about the service behind it."""
    number, state = port.get("port"), port.get("state")
    answer = Answer(f"Port {number} is {state}", [f"{port.get('reason')}"])
    if state == "open":
        if service and service.get("service") not in (None, "unknown"):
            answer.facts.append(
                f"Identified as {service['service']} ({service.get('confidence')} confidence): {service.get('evidence')}"
            )
            if service.get("version"):
                answer.inferences.append(
                    f"The version {service['version']} is what the server claims. Distributions often backport fixes without changing it."
                )
        else:
            answer.facts.append("No protocol reply identified the service.")
            answer.inferences.append(
                "The port number suggests a common use, but ProbeQuill does not treat that as evidence."
            )
        answer.next_steps = [
            "Confirm with the system owner that this service is needed.",
            "Run a full assessment to check its configuration.",
        ]
    elif state == "closed":
        answer.inferences = ["The host is up and nothing listens here."]
    else:
        answer.inferences = [
            "A firewall may be dropping probes, or packets were lost. Silence does not prove either."
        ]
        answer.next_steps = [
            "Repeat with a longer timeout and more retries before drawing a conclusion."
        ]
    return answer


def explain_observation(item: Observation) -> Answer:
    """Explain a traffic alert, keeping proof and pattern-matching apart."""
    packets = ", ".join(map(str, item.packets[:8])) + ("…" if len(item.packets) > 8 else "")
    answer = Answer(
        item.title, [item.evidence, f"Packets: {packets}"], [item.explanation], [item.next_step]
    )
    answer.note = (
        "Verified: the packets prove this." if item.certainty == "verified"
        else "Hypothesis: the pattern fits, but it is not proof."
    )  # fmt: skip
    return answer


def explain_packet(packet: Decoded) -> Answer:
    """Describe the protocols in a packet."""
    answer = Answer(f"Packet {packet.packet.number}: {packet.protocol}")
    answer.facts = [
        f"{packet.source or 'unknown'} → {packet.destination or 'unknown'}",
        packet.info,
    ]
    for layer in packet.layers:
        meaning = GLOSSARY.get(layer.name)
        if meaning:
            answer.facts.append(f"{layer.name.upper()}: {meaning}")
    tcp = packet.layer("tcp")
    if tcp:
        syn, ack, rst = (tcp.get(f"tcp.flags.{f}") for f in ("syn", "ack", "rst"))
        if syn and not ack:
            answer.inferences.append("This asks to open a connection.")
        elif syn:
            answer.inferences.append("The server accepted the connection: the port is open.")
        elif rst:
            answer.inferences.append("The connection was refused or aborted.")
    if packet.malformed:
        answer.inferences.append(
            "Part of the packet could not be decoded. It may be truncated by the capture or deliberately malformed."
        )
    if packet.sport is not None:
        answer.next_steps.append("Follow the stream to read the whole conversation in order.")
    return answer


def ask(question: str) -> Answer:
    """Look up a term. Says so when it does not know."""
    text = re.sub(r"[^a-z0-9 \-]", " ", question.lower())
    text = re.sub(r"\s+", " ", text).strip()
    names = sorted([*GLOSSARY, *_ALIASES], key=len, reverse=True)
    for name in names:
        if re.search(rf"\b{re.escape(name)}s?\b", text):
            term = _ALIASES.get(name, name)
            title = term.upper() if len(term) <= 5 else term.capitalize()
            return Answer(title, [GLOSSARY[term]])
    return Answer(
        "No entry for that",
        note="This guide covers a fixed set of networking and security terms. Select a finding, port, alert or packet to have it explained from its evidence.",
    )
