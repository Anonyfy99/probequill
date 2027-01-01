"""A display-filter language using the familiar Wireshark field names (a documented subset).

Grammar::

    expr  := term (("or" | "||") term)*
    term  := item (("and" | "&&") item)*
    item  := ("not" | "!") item | "(" expr ")" | test
    test  := FIELD [OP VALUE]
    OP    := == eq != ne > gt < lt >= ge <= le contains

A bare field tests for presence. A field with several values (``ip.addr``) matches if any does;
``!=`` matches only if *no* value is equal. Addresses accept CIDR notation.
"""

from __future__ import annotations

import difflib
import ipaddress
import re
from collections.abc import Callable
from typing import Any

from probequill.errors import UsageError
from probequill.packets.dissect import Decoded

Fields = dict[str, list[Any]]
Test = Callable[[Fields], bool]
PROTOCOLS = frozenset(
    "eth arp ip ipv6 icmp icmpv6 tcp udp dns dhcp ntp quic http tls ssh ftp smtp pop imap telnet "
    "data malformed sll null".split()
)
FIELDS = frozenset(
    "arp.dst.hw arp.dst.ip arp.opcode arp.src.hw arp.src.ip data.data dhcp.hw.mac_addr dhcp.ip.your "
    "dhcp.type dns.a dns.aaaa dns.cname dns.count.answers dns.flags.rcode dns.flags.response dns.id "
    "dns.qry.name dns.qry.type dns.resp.data dns.txt eth.addr eth.dst eth.src eth.type frame.len "
    "frame.number ip.addr ip.checksum ip.dst ip.flags.df ip.frag_offset ip.hdr_len ip.id ip.len "
    "ip.proto ip.src ip.ttl ipv6.addr ipv6.dst ipv6.hlim ipv6.nxt ipv6.plen ipv6.src ntp.mode "
    "ntp.stratum null.family quic.version ssh.protocol tcp.ack tcp.checksum tcp.dstport tcp.flags "
    "tcp.flags.syn tcp.flags.ack tcp.flags.push tcp.flags.fin tcp.flags.reset tcp.flags.urg "
    "tcp.flags.ece tcp.flags.cwr tcp.hdr_len tcp.len tcp.port tcp.seq tcp.srcport tcp.window "
    "telnet.data tls.alert tls.handshake.ciphers tls.handshake.ciphersuite "
    "tls.handshake.extensions_server_name tls.handshake.type tls.handshake.version tls.incomplete "
    "tls.record.content_type tls.record.length tls.record.version udp.checksum udp.dstport "
    "udp.length udp.port udp.srcport vlan.id".split()
)
_FIELD_FAMILIES = re.compile(
    r"http\.[a-z0-9_]+(\.[a-z]+)?|dhcp\.option\.\w+|icmp(v6)?\.(type|code|checksum|ident|seq)"
    r"|(ftp|smtp|pop|imap)\.(response(\.code)?|request\.(command|arg))"
)
_TOKEN = re.compile(
    r"""\s*(?:(?P<string>"(?:[^"\\]|\\.)*")|(?P<op>==|!=|>=|<=|&&|\|\||[()<>!])|(?P<word>[\w.:/\-]+))"""
)
_WORD_OPS = {"eq": "==", "ne": "!=", "gt": ">", "lt": "<", "ge": ">=", "le": "<=", "and": "&&", "or": "||", "not": "!"}  # fmt: skip
_COMPARE = {"==", "!=", ">", "<", ">=", "<=", "contains"}


class FilterError(UsageError):
    """The display filter cannot be parsed."""


def _tokens(text: str) -> list[tuple[str, str]]:
    found, offset = [], 0
    text = text.rstrip()
    while offset < len(text):
        match = _TOKEN.match(text, offset)
        if not match:
            raise FilterError(f"Unexpected character {text[offset:].strip()[:1]!r} in filter")
        kind = str(match.lastgroup)
        value = match.group(kind)
        if kind == "word" and value.lower() in _WORD_OPS:
            kind, value = "op", _WORD_OPS[value.lower()]
        elif kind == "word" and value.lower() == "contains":
            kind, value = "op", "contains"
        found.append((kind, value))
        offset = match.end()
    return found


def _equal(actual: Any, wanted: str) -> bool:
    if isinstance(actual, bool):
        return actual == (wanted.lower() in ("1", "true"))
    if isinstance(actual, int):
        try:
            return actual == int(wanted, 0)
        except ValueError:
            return False
    text = str(actual)
    if "/" in wanted:
        try:
            return ipaddress.ip_address(text) in ipaddress.ip_network(wanted, strict=False)
        except ValueError:
            pass
    return text.lower() == wanted.lower()


def _comparison(name: str, op: str, wanted: str) -> Test:
    if op == "==":
        return lambda f: any(_equal(v, wanted) for v in f.get(name, ()))
    if op == "!=":
        return lambda f: name in f and not any(_equal(v, wanted) for v in f[name])
    if op == "contains":
        needle = wanted.lower()
        return lambda f: any(needle in str(v).lower() for v in f.get(name, ()))
    try:
        number = float(int(wanted, 0))
    except ValueError:
        raise FilterError(f"{name} {op} needs a number, got {wanted!r}") from None
    order: dict[str, Callable[[float], bool]] = {
        ">": lambda v: v > number,
        "<": lambda v: v < number,
        ">=": lambda v: v >= number,
        "<=": lambda v: v <= number,
    }
    check = order[op]
    return lambda f: any(isinstance(v, int) and check(v) for v in f.get(name, ()))


class _Parser:
    def __init__(self, text: str) -> None:
        self.tokens = _tokens(text)
        self.at = 0
        self.depth = 0

    def peek(self) -> tuple[str, str]:
        return self.tokens[self.at] if self.at < len(self.tokens) else ("end", "")

    def take(self) -> tuple[str, str]:
        token = self.peek()
        self.at += 1
        return token

    def expression(self) -> Test:
        tests = [self.term()]
        while self.peek() == ("op", "||"):
            self.take()
            tests.append(self.term())
        return tests[0] if len(tests) == 1 else lambda f: any(t(f) for t in tests)

    def term(self) -> Test:
        tests = [self.item()]
        while self.peek() == ("op", "&&"):
            self.take()
            tests.append(self.item())
        return tests[0] if len(tests) == 1 else lambda f: all(t(f) for t in tests)

    def item(self) -> Test:
        self.depth += 1
        if self.depth > 200:
            raise FilterError("Filter is nested too deeply")
        kind, value = self.take()
        if (kind, value) == ("op", "!"):
            inner = self.item()
            return lambda f: not inner(f)
        if (kind, value) == ("op", "("):
            inner = self.expression()
            if self.take() != ("op", ")"):
                raise FilterError("Missing closing parenthesis")
            return inner
        if kind != "word":
            raise FilterError(f"Expected a field name, got {value or 'end of filter'!r}")
        name = value.lower()
        if name not in PROTOCOLS and "." not in name:
            raise FilterError(
                f"Unknown protocol {value!r}",
                hint="Examples: dns, tcp.port == 443, ip.addr == 10.0.0.0/8",
            )
        if "." in name and name not in FIELDS and not _FIELD_FAMILIES.fullmatch(name):
            # A mistyped field would match nothing, which reads as "no such traffic".
            near = difflib.get_close_matches(name, FIELDS, 1)
            raise FilterError(
                f"Unknown field {value!r}", hint=f"Did you mean {near[0]}?" if near else None
            )
        following, op = self.peek()
        if following == "op" and op in _COMPARE:
            self.take()
            kind, wanted = self.take()
            if kind not in ("word", "string"):
                raise FilterError(f"Missing value after {name} {op}")
            if kind == "string":
                wanted = re.sub(r"\\(.)", r"\1", wanted[1:-1])
            return _comparison(name, op, wanted)
        return lambda f: any(v is not False for v in f.get(name, ()))


def compile_filter(text: str) -> Callable[[Decoded], bool]:
    """Compile a filter. An empty filter matches everything."""
    if not text.strip():
        return lambda _packet: True
    if len(text) > 2000:
        raise FilterError("Filter is too long")
    parser = _Parser(text)
    test = parser.expression()
    if parser.peek()[0] != "end":
        raise FilterError(f"Unexpected {parser.peek()[1]!r} after the filter expression")
    return lambda packet: test(packet.fields())
