"""Guided exercises with automatic grading.

Answer keys are tested against the tool itself (tests/test_sandbox.py), so every answer can be
found with ProbeQuill. ``objective`` names the CompTIA Security+ SY0-701 objective practised.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from probequill.sandbox.network import LAB_NETWORK

LEVELS = ("Beginner", "Intermediate", "Advanced")


@dataclass(frozen=True)
class Question:
    question_id: str
    prompt: str
    answers: tuple[str, ...]
    hint: str
    explanation: str
    needs_fix: str | None = None  # graded by lab state instead of text


@dataclass(frozen=True)
class Exercise:
    exercise_id: str
    title: str
    level: str
    kind: str  # network | packets
    objective: str
    minutes: int
    briefing: str
    steps: tuple[str, ...]
    questions: tuple[Question, ...]
    capture: str | None = None
    target: str | None = None


def _clean(text: str) -> str:
    text = re.sub(r"\s*(?:,|;|\band\b)\s*", ",", text.strip().lower())
    return re.sub(r"\s+", " ", text).strip(" .,\"'`")


def check_answer(question: Question, answer: str, fixes: set[str] | None = None) -> bool:
    """Grade an answer. Lists may be given in any order."""
    if question.needs_fix is not None:
        return question.needs_fix in (fixes or set())
    given = _clean(answer)
    return any(
        given == _clean(key)
        or ("," in key and sorted(given.split(",")) == sorted(_clean(key).split(",")))
        for key in question.answers
    )


Q = Question
EXERCISES: tuple[Exercise, ...] = (
    Exercise(
        "first-capture", "Read your first capture", "Beginner", "packets",
        "4.9 Use data sources to support an investigation", 10,
        "A colleague browsed the intranet and two public sites. Learn how ARP, DNS, HTTP and TLS look "
        "in a capture, and what an observer can and cannot read.",
        ("Open the capture and click a few packets. Selecting a field highlights its bytes.",
         "Type dns in the filter bar, then http, then tls.",
         "Right-click an HTTP packet and choose Follow stream."),
        (
            Q("dns", "What IP address did intranet.corp.example resolve to?", ("192.0.2.10",), "Filter: dns",
              "The client asks the resolver at 192.0.2.53 and the answer record (type A) carries the address."),
            Q("uri", "Which path did the browser request over plaintext HTTP?", ("/menu.html", "menu.html"), "Filter: http.request.method == GET",
              "HTTP is not encrypted, so the path, headers and page body are all readable on the wire."),
            Q("sni", "TLS hides the page, but one public site name is visible in a Client Hello. Name either site.",
              ("www.example.com", "mail.example.net"), "Filter: tls.handshake.type == 1, then look at Server name (SNI)",
              "The Server Name Indication is sent before encryption starts, so observers still learn which site was visited."),
            Q("nx", "Which host name does not exist (NXDOMAIN)?", ("printer.corp.example",), "Filter: dns.flags.rcode == 3",
              "Reply code 3 means the name does not exist. Bursts of NXDOMAIN can reveal misconfiguration or malware."),
        ),
        capture="web-browsing",
    ),
    Exercise(
        "cleartext", "Why FTP had to go", "Beginner", "packets",
        "2.4 Analyze indicators of malicious activity", 10,
        "An employee transferred a file with FTP. Show what anyone on the path could have collected.",
        ("Filter on ftp and read the conversation.", "Open the Alerts tab and compare its evidence with the packets."),
        (
            Q("user", "Which user name logged in?", ("j.rivera",), "Filter: ftp.request.command == USER", "FTP sends the USER command in cleartext."),
            Q("pass", "What password was exposed?", ("Autumn-Leaves-42",), "Filter: ftp.request.command == PASS",
              "The password is readable. ProbeQuill's alert deliberately withholds it, so reports do not spread the secret."),
            Q("file", "Which file was downloaded?", ("payroll-q4.xlsx",), "RETR means retrieve.",
              "The file name alone is sensitive. SFTP or FTPS would hide the login, the name and the content."),
        ),
        capture="ftp-login",
    ),
    Exercise(
        "discovery", "Map the office network", "Beginner", "network",
        "4.3 Activities associated with vulnerability management", 15,
        "You are authorized to inventory the corp.example lab. Find the live hosts before testing anything.",
        (f"Run a Discovery scan of {LAB_NETWORK}.", "Sort the host table by state and read the evidence column.",
         "Scan the live hosts with the Balanced profile to identify services."),
        (
            Q("count", "How many lab hosts are up?", ("6", "six"), "Silent addresses are 'unknown', not 'up'.",
              "A refused connection also proves that a host is up, because something had to send the RST."),
            Q("dns", "Which address runs the DNS service?", ("192.0.2.53",), "Look for port 53.", "Port 53 alone is a hint. ProbeQuill labels it dns only after a valid DNS reply."),
            Q("unknown", "On 192.0.2.30, which open port does ProbeQuill refuse to name?", ("3389",), "Look for service 'unknown'.",
              "3389 is usually RDP, but this service never identified itself. Reporting 'unknown' is more accurate than guessing."),
        ),
        target=LAB_NETWORK,
    ),
    Exercise(
        "scan-evidence", "Spot the scanner", "Intermediate", "packets",
        "2.4 Analyze indicators of malicious activity", 15,
        "The database team reports odd connections to db01. Work out who did what, and what they learned.",
        ("Open the Conversations tab and sort by packets.", "Filter for connection attempts: tcp.flags.syn == 1 && tcp.flags.ack == 0",
         "Open ports answer with SYN and ACK. Closed ports answer with RST."),
        (
            Q("who", "Which address performed the scan?", ("192.0.2.66",), "Who sends many SYN packets to one host?", "One source contacting many ports on one target within seconds is a port scan pattern."),
            Q("open", "Which ports did the scanner find open? (comma separated)", ("22,5432,6379",),
              "Filter: ip.src == 192.0.2.20 && tcp.flags.syn == 1 && tcp.flags.ack == 1", "Only open ports complete the second step of the handshake."),
            Q("style", "After an open port answers, does the scanner send ACK or RST?", ("rst", "reset"), "Look at the third packet on port 22.",
              "Sending RST instead of completing the handshake is a SYN (half-open) scan. ProbeQuill itself uses full connect scans."),
        ),
        capture="port-scan",
    ),
    Exercise(
        "gateway", "Who is the gateway?", "Intermediate", "packets",
        "2.4 Analyze indicators of malicious activity", 15,
        "Users complain that the network is slow. Check whether the gateway address can be trusted.",
        ("Filter on arp.", "Compare the MAC addresses that claim 192.0.2.1.", "Read the alert and note why it is labelled a hypothesis."),
        (
            Q("mac", "Which MAC address falsely claims to be the gateway?", ("02:00:5e:00:02:42",), "Which claim appears second and repeats?",
              "Unsolicited, repeated ARP replies overwrite the victim's cache, so its traffic flows through the attacker."),
            Q("real", "Which MAC address is the genuine gateway?", ("02:00:5e:00:02:01",), "Who answered the original ARP request?", "The first reply answered a real request."),
            Q("control", "Which switch feature validates ARP against DHCP records? (three words, or its abbreviation)",
              ("dynamic arp inspection", "dai"), "D… A… I…", "Dynamic ARP Inspection drops replies that do not match the DHCP snooping table."),
        ),
        capture="arp-spoof",
    ),
    Exercise(
        "assess-db", "Assess and fix the database server", "Intermediate", "network",
        "4.3 Activities associated with vulnerability management", 20,
        "Assess db01 (192.0.2.20), fix the worst problem, and prove that the fix works.",
        ("Run a full assessment of 192.0.2.20 with the Balanced profile.", "Read the evidence for the highest finding.",
         "Apply the matching fix under Lab network, scan again, and compare both runs in Sessions."),
        (
            Q("worst", "Which service accepts commands without any authentication and is rated high?", ("redis",), "Sort findings by severity.",
              "Redis answered PING and INFO without a password. Anyone who can reach it can read or change its data."),
            Q("version", "Which Redis version does the server report?", ("7.2.4",), "Look in the service evidence.",
              "A version string is informational. On its own it does not prove a vulnerability."),
            Q("fix", "Apply the Redis fix in the lab network, then check this step.", (), "Lab network > Require a password on Redis.",
              "Remediation is complete only after a rescan confirms it. Compare the two runs to see the finding move to resolved.", "redis-auth"),
        ),
        target="192.0.2.20",
    ),
    Exercise(
        "harden-web", "Harden the public web server", "Intermediate", "network",
        "4.1 Apply common security techniques to computing resources", 20,
        "web01 (192.0.2.10) faces customers. Find its transport and browser-security problems, and fix them.",
        ("Assess 192.0.2.10.", "Inspect the TLS and HTTP tabs.", "Apply both web fixes, rescan and compare."),
        (
            Q("expired", "What is wrong with the certificate dates? (one word)", ("expired",), "TLS tab: days remaining.", "An expired certificate trains users to click through warnings."),
            Q("cookie", "Which cookie attribute is missing on the HTTPS site?", ("secure",), "Read the medium cookie finding.", "Without Secure, the browser also sends the cookie over plaintext HTTP."),
            Q("fix", "Apply 'Redirect HTTP to HTTPS and harden responses', then check this step.", (), "Lab network panel.",
              "The server now redirects, sets HSTS and CSP, and marks the cookie Secure.", "web-headers"),
        ),
        target="192.0.2.10",
    ),
    Exercise(
        "dns-exfil", "Data leaving through DNS", "Advanced", "packets",
        "2.4 Analyze indicators of malicious activity", 30,
        "A workstation is unusually chatty. Decide whether the DNS traffic is benign and recover what left.",
        ("Filter on dns.qry.type == 16.", "Look at the length and randomness of the first label.",
         "The first labels are consecutive pieces of one base32 string. Join the first few and decode them."),
        (
            Q("domain", "Which registered domain receives the data?", ("updates-cdn.example",), "The last two labels.", "Whoever runs the authoritative server for the domain receives every query."),
            Q("type", "Which record type do the suspicious queries use?", ("txt", "16"), "dns.qry.type", "TXT answers can carry long strings back, which suits two-way tunnels."),
            Q("flag", "Decode the start of the message. What is the flag?", ("FLAG{dns-carries-data}",), "Join the first label of queries 00 to 02, add no padding, upper-case it, base32-decode.",
              "DNS is rarely blocked, which makes it attractive for exfiltration. Monitor query length, entropy and volume per domain."),
        ),
        capture="dns-tunnel",
    ),
    Exercise(
        "incident", "Investigate the files01 incident", "Advanced", "packets",
        "4.8 Explain appropriate incident response activities", 35,
        "files01 (192.0.2.30) was compromised. Reconstruct the timeline from the capture.",
        ("Start with the Alerts tab, then verify each alert in the packets.", "Follow the FTP stream that ends differently from the others.",
         "Look at what files01 does after the last FTP session."),
        (
            Q("attacker", "Which external address guessed passwords?", ("198.51.100.23",), "Filter: ftp.response.code == 530", "Several 530 replies to one client show repeated failed logins."),
            Q("account", "Which account was compromised?", ("backup",), "Filter: ftp.response.code == 230", "Service accounts often have weak, rarely changed passwords."),
            Q("dropped", "Which file did the attacker upload?", ("svchost-update.exe",), "STOR means store.", "The name imitates a Windows system process to avoid attention."),
            Q("c2", "Which address and port does files01 then contact regularly? (address:port)", ("203.0.113.66:8443",), "Filter: ip.src == 192.0.2.30 && tcp.flags.syn == 1 && tcp.flags.ack == 0",
              "A connection every 30 seconds after the upload is consistent with command-and-control beaconing."),
            Q("first", "What is the correct first containment step: 'reimage files01' or 'isolate files01'?", ("isolate files01", "isolate"), "Think of evidence and ongoing access.",
              "Isolation stops the attacker while preserving evidence. Eradication and recovery come later."),
        ),
        capture="incident",
    ),
)  # fmt: skip
BY_ID = {e.exercise_id: e for e in EXERCISES}
