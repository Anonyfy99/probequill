"""Loopback TLS integration tests with throwaway certificates."""

from __future__ import annotations

import ssl
from datetime import datetime
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import probequill.tls as tls_module
from probequill.findings import _tls_findings
from probequill.lab import make_self_signed
from probequill.models import HostResult
from probequill.tls import hostname_matches, inspect_tls
from tests.conftest import LOCAL


def _cert(san_dns=(), cn="example.test", san=True):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2024, 1, 1))
        .not_valid_after(datetime(2034, 1, 1))
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in san_dns]), critical=False
        )
    return builder.sign(key, hashes.SHA256())


@pytest.mark.parametrize(
    ("pattern", "name", "expected"),
    [
        ("example.test", "example.test", True),
        ("*.example.test", "www.example.test", True),
        ("*.example.test", "a.b.example.test", False),
        ("*.example.test", "example.test", False),
        ("example.test", "other.test", False),
    ],
)
def test_hostname_matching_rules(pattern, name, expected):
    assert hostname_matches(_cert([pattern]), name) is expected


def test_cn_used_only_without_san():
    assert hostname_matches(_cert(cn="legacy.test", san=False), "legacy.test")
    assert not hostname_matches(_cert(["other.test"], cn="legacy.test"), "legacy.test")


def _host(result):
    host = HostResult("127.0.0.1", "127.0.0.1")
    host.tls.append(result)
    return host


def test_self_signed_is_inspected_but_untrusted(tls_server, self_signed):
    cert, key = self_signed
    port = tls_server(cert, key, http=False)
    result = inspect_tls(LOCAL, port, timeout=3)
    assert result.verified is False and result.chain_trusted is False
    assert result.self_signed is True and result.hostname_match is True  # SAN has 127.0.0.1
    assert result.subject and "localhost" in result.subject
    assert result.days_remaining is not None and result.days_remaining >= 29
    assert result.protocol in ("TLSv1.2", "TLSv1.3")
    assert result.key_type == "RSA" and result.key_bits == 2048
    assert result.signature_algorithm == "sha256"
    rules = {f.rule_id for f in _tls_findings(_host(result), result)}
    assert "PQ-TLS-004" in rules and "PQ-TLS-003" not in rules


def test_hostname_mismatch_with_trusted_chain(tls_server, tmp_path: Path, monkeypatch):
    """Trust our test CA explicitly, so only the name check can fail (OpenSSL code 62)."""
    cert, key = make_self_signed(tmp_path, "wrong-name.test", san_dns=["wrong-name.test"])
    port = tls_server(cert, key, http=False)
    original = ssl.create_default_context

    def trusting_context(*args, **kwargs):
        context = original(*args, **kwargs)
        context.load_verify_locations(cafile=str(cert))
        return context

    monkeypatch.setattr(tls_module.ssl, "create_default_context", trusting_context)
    result = inspect_tls(LOCAL, port, timeout=3, check_legacy=False)
    assert result.chain_trusted is True and result.hostname_match is False
    rules = {f.rule_id for f in _tls_findings(_host(result), result)}
    assert "PQ-TLS-003" in rules and "PQ-TLS-004" not in rules


def test_expired_certificate_finding(tls_server, tmp_path: Path):
    cert, key = make_self_signed(tmp_path, "localhost", san_ips=["127.0.0.1"], expired=True)
    port = tls_server(cert, key, http=False)
    result = inspect_tls(LOCAL, port, timeout=3, check_legacy=False)
    assert result.days_remaining is not None and result.days_remaining < 0
    assert "PQ-TLS-001" in {f.rule_id for f in _tls_findings(_host(result), result)}


def test_weak_key_finding(tls_server, tmp_path: Path):
    cert, key = make_self_signed(tmp_path, "localhost", san_ips=["127.0.0.1"], key_size=1024)
    port = tls_server(cert, key, http=False, seclevel0=True)
    result = inspect_tls(LOCAL, port, timeout=3, check_legacy=False)
    if result.key_bits is None:
        pytest.skip(f"Local OpenSSL refused a 1024-bit handshake: {result.error}")
    assert result.key_bits == 1024
    assert "PQ-TLS-006" in {f.rule_id for f in _tls_findings(_host(result), result)}


def test_legacy_protocols_rejected_by_modern_server(tls_server, self_signed):
    cert, key = self_signed
    port = tls_server(cert, key, minimum=ssl.TLSVersion.TLSv1_2, http=False)
    result = inspect_tls(LOCAL, port, timeout=3)
    for version in ("TLSv1.0", "TLSv1.1"):
        assert result.legacy_protocols[version] == "rejected" or result.legacy_protocols[
            version
        ].startswith("untested")


def test_plaintext_port_is_handshake_failure(local_http):
    result = inspect_tls(LOCAL, local_http, timeout=2)
    assert result.verified is False and result.subject is None
    assert "TLS connection failed" in (result.error or "")
    assert _tls_findings(_host(result), result) == []
