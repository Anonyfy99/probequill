"""TLS handshake and certificate inspection against the pinned destination IP.

What is checked, and how each conclusion is reached:

* **Chain trust** and **hostname match** are tested separately. A first handshake uses normal
  verification. If it fails, OpenSSL's verify code tells us *why* (62 = hostname mismatch with a
  trusted chain; 10 = expired; 18/19 = self-signed; 20 = unknown issuer ...). Hostname matching
  is then also computed from the certificate itself (RFC 6125 rules: SAN first, single left-most
  wildcard), so a self-signed certificate still gets a meaningful hostname answer.
* The certificate is always read through an unverified, read-only retry so its details can be
  reported. Nothing is ever *trusted* on that path.
* **Legacy protocols**: separate handshakes pinned to TLS 1.0 and 1.1. A result is ``accepted``
  only if a handshake actually completed; if the local OpenSSL build cannot even offer the
  protocol, the result is ``untested`` (not "rejected").
"""

from __future__ import annotations

import ipaddress
import ssl
import warnings
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from probequill.errors import ScanCancelled
from probequill.models import Endpoint, TLSResult
from probequill.net import ScanContext, default_context, hard_deadline, open_tcp

# OpenSSL verifies the chain before the name, so these codes imply a trusted chain.
_NAME_MISMATCH_CODES = {62, 64}  # X509_V_ERR_HOSTNAME_MISMATCH, X509_V_ERR_IP_ADDRESS_MISMATCH


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def hostname_matches(cert: x509.Certificate, name: str) -> bool:
    """RFC 6125-style check: SAN DNS/IP first; CN only when no SAN extension exists."""
    name = name.rstrip(".").lower()
    try:
        san: x509.SubjectAlternativeName | None = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound:
        san = None
    if _is_ip(name):
        if san is None:
            return False
        target = ipaddress.ip_address(name)
        return any(ip == target for ip in san.get_values_for_type(x509.IPAddress))
    if san is not None:
        patterns = [str(v).lower() for v in san.get_values_for_type(x509.DNSName)]
    else:
        patterns = [
            str(attr.value).lower()
            for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ]
    for pattern in patterns:
        pattern = pattern.rstrip(".")
        if pattern == name:
            return True
        if pattern.startswith("*.") and "*" not in pattern[2:]:
            suffix = pattern[1:]  # ".example.com"
            head = name[: -len(suffix)] if name.endswith(suffix) else ""
            if head and "." not in head:
                return True
    return False


def _key_details(cert: x509.Certificate) -> tuple[str | None, int | None]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC ({key.curve.name})", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return type(key).__name__, None


def _handshake(
    endpoint: Endpoint, port: int, ctx: ScanContext, timeout: float, context: ssl.SSLContext
) -> tuple[bytes | None, str | None, tuple | None]:
    with open_tcp(endpoint, port, ctx, timeout) as raw, hard_deadline(raw, timeout * 3):
        ctx.count("tls_handshakes")
        # For IP literals Python omits SNI but verifies the IP against the certificate's SANs.
        with context.wrap_socket(raw, server_hostname=endpoint.host) as tls_socket:
            return (
                tls_socket.getpeercert(binary_form=True),
                tls_socket.version(),
                tls_socket.cipher(),
            )


def _unverified_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def probe_legacy_protocol(
    endpoint: Endpoint, port: int, version: ssl.TLSVersion, ctx: ScanContext, timeout: float
) -> str:
    """Return 'accepted', 'rejected', or 'untested: <why>' for one pinned protocol version."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            # Deliberate: we are testing whether the SERVER still accepts deprecated versions.
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
        context.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError) as exc:
        return f"untested: local TLS library cannot offer this version ({exc})"[:120]
    try:
        _handshake(endpoint, port, ctx, timeout, context)
    except ScanCancelled:
        raise
    except ssl.SSLError as exc:
        text = str(exc).lower()
        if "no protocols available" in text or "no_protocols_available" in text:
            return "untested: local TLS library has this version disabled"
        return "rejected"
    except (OSError, TimeoutError):
        return "untested: connection failed"
    return "accepted"


def inspect_tls(
    endpoint: Endpoint,
    port: int = 443,
    timeout: float = 3.0,
    *,
    ctx: ScanContext | None = None,
    check_legacy: bool = True,
) -> TLSResult:
    """Handshake, validate, and describe the certificate presented on ``port``."""
    context = ctx or default_context(timeout)
    verify_error: str | None = None
    verify_code: int | None = None
    der: bytes | None = None
    protocol: str | None = None
    cipher: tuple | None = None
    verified = False
    try:
        der, protocol, cipher = _handshake(
            endpoint, port, context, timeout, ssl.create_default_context()
        )
        verified = True
    except ScanCancelled:
        raise
    except ssl.SSLCertVerificationError as exc:
        verify_code = exc.verify_code
        verify_error = exc.verify_message or str(exc)
    except (OSError, TimeoutError, ssl.SSLError, ValueError) as exc:
        return TLSResult(
            port=port,
            verified=False,
            error=f"TLS connection failed: {type(exc).__name__}: {exc}"[:300],
        )
    if not verified:
        try:
            der, protocol, cipher = _handshake(
                endpoint, port, context, timeout, _unverified_context()
            )
        except ScanCancelled:
            raise
        except (OSError, TimeoutError, ssl.SSLError, ValueError) as exc:
            return TLSResult(
                port=port,
                verified=False,
                verify_error=verify_error,
                error=f"TLS connection failed: {type(exc).__name__}: {exc}"[:300],
            )

    legacy: dict[str, str] = {}
    if check_legacy:
        for label, version in (
            ("TLSv1.0", ssl.TLSVersion.TLSv1),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ):
            legacy[label] = probe_legacy_protocol(endpoint, port, version, context, timeout)

    error = f"Certificate verification failed: {verify_error}" if verify_error else None
    if der is None:
        return TLSResult(
            port=port,
            verified=verified,
            protocol=protocol,
            cipher=cipher[0] if cipher else None,
            error=error,
            verify_error=verify_error,
            legacy_protocols=legacy,
        )

    cert = x509.load_der_x509_certificate(der)
    hostname_ok = hostname_matches(cert, endpoint.host)
    if verified:
        chain_trusted: bool | None = True
    elif verify_code in _NAME_MISMATCH_CODES:
        chain_trusted = True  # OpenSSL checks the chain before the name
    else:
        chain_trusted = False
    now = datetime.now(UTC)
    expiry = cert.not_valid_after_utc
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = [str(v) for v in san_ext.get_values_for_type(x509.DNSName)][:30]
        ip_names = [str(v) for v in san_ext.get_values_for_type(x509.IPAddress)][:30]
    except x509.ExtensionNotFound:
        dns_names, ip_names = [], []
    key_type, key_bits = _key_details(cert)
    hash_algorithm = cert.signature_hash_algorithm
    return TLSResult(
        port=port,
        verified=verified,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        san_dns=dns_names,
        san_ip=ip_names,
        expires_at=expiry.isoformat(),
        days_remaining=(expiry - now).days,
        not_before=cert.not_valid_before_utc.isoformat(),
        protocol=protocol,
        cipher=cipher[0] if cipher else None,
        cipher_bits=cipher[2] if cipher else None,
        error=error,
        verify_error=verify_error,
        chain_trusted=chain_trusted,
        hostname_match=hostname_ok,
        self_signed=cert.issuer == cert.subject,
        key_type=key_type,
        key_bits=key_bits,
        signature_algorithm=hash_algorithm.name if hash_algorithm else None,
        legacy_protocols=legacy,
        server_name=endpoint.host,
    )
