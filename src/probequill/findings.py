"""Rule-based, evidence-backed security findings.

Each rule is a plain function ``(host, assessment) -> list[Finding]`` registered in
:data:`RULES`. Rules only read collected evidence; they never touch the network.

Principles enforced here:

* **Categories**: ``misconfiguration`` (verified from evidence), ``potential`` (needs manual
  validation), ``informational`` (context only).
* **Context**: header rules apply only to successful HTML responses; exposure rules are softened
  for loopback addresses, where the service is not reachable from the network.
* **No vulnerability guessing**: product/version strings produce at most an informational
  "version disclosed" note. ProbeQuill does not map versions to CVEs (see
  docs/methodology.md#vulnerability-correlation).
* **Stable IDs**: ``finding_id`` is a hash of rule, asset, port and discriminator, so the same
  issue has the same ID in every run and ``compare`` can track it.
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC
from typing import TypedDict

from probequill.models import (
    SEVERITY_RANK,
    Assessment,
    Finding,
    HostResult,
    HTTPResult,
    ServiceResult,
    TLSResult,
    timestamp,
)

REF = {
    "owasp-headers": "https://owasp.org/www-project-secure-headers/",
    "mdn-csp": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
    "rfc6797": "https://www.rfc-editor.org/rfc/rfc6797",
    "rfc6265": "https://www.rfc-editor.org/rfc/rfc6265",
    "rfc8996": "https://www.rfc-editor.org/rfc/rfc8996",
    "mozilla-tls": "https://wiki.mozilla.org/Security/Server_Side_TLS",
    "mdn-cookies": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies",
    "redis-security": "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
    "cwe200": "https://cwe.mitre.org/data/definitions/200.html",
    "cwe295": "https://cwe.mitre.org/data/definitions/295.html",
    "cwe297": "https://cwe.mitre.org/data/definitions/297.html",
    "cwe298": "https://cwe.mitre.org/data/definitions/298.html",
    "cwe306": "https://cwe.mitre.org/data/definitions/306.html",
    "cwe319": "https://cwe.mitre.org/data/definitions/319.html",
    "cwe326": "https://cwe.mitre.org/data/definitions/326.html",
    "cwe327": "https://cwe.mitre.org/data/definitions/327.html",
    "cwe523": "https://cwe.mitre.org/data/definitions/523.html",
    "cwe614": "https://cwe.mitre.org/data/definitions/614.html",
    "cwe693": "https://cwe.mitre.org/data/definitions/693.html",
    "cwe1004": "https://cwe.mitre.org/data/definitions/1004.html",
    "cwe1021": "https://cwe.mitre.org/data/definitions/1021.html",
}


@dataclass(frozen=True)
class RuleInfo:
    rule_id: str
    title: str
    category: str
    severity: str
    description: str
    impact: str
    remediation: str
    references: tuple[str, ...] = ()


class _Where(TypedDict):
    """Where a finding applies; passed as keyword arguments to :func:`_make`."""

    port: int | None
    protocol: str | None
    service: str | None


def is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def _make(
    info: RuleInfo,
    host: HostResult,
    *,
    port: int | None,
    protocol: str | None,
    service: str | None,
    evidence: str,
    confidence: str = "high",
    severity: str | None = None,
    discriminator: str = "",
    title_suffix: str = "",
) -> Finding:
    asset = host.target if host.target == host.address else f"{host.target} ({host.address})"
    # A short, stable identifier for the same issue across runs (not a security function).
    key = f"{info.rule_id}|{host.address}|{port}|{discriminator}".encode()
    digest = hashlib.blake2b(key, digest_size=4).hexdigest()
    return Finding(
        finding_id=f"{info.rule_id}-{digest}",
        rule_id=info.rule_id,
        title=info.title + title_suffix,
        category=info.category,
        severity=severity or info.severity,
        confidence=confidence,
        asset=asset,
        port=port,
        protocol=protocol,
        service=service,
        description=info.description,
        evidence=evidence[:500],
        impact=info.impact,
        remediation=info.remediation,
        references=[REF[r] for r in info.references],
        detected_at=timestamp(),
    )


# --------------------------------------------------------------------------------------------
# TLS rules
# --------------------------------------------------------------------------------------------

TLS_EXPIRED = RuleInfo(
    "PQ-TLS-001",
    "TLS certificate has expired",
    "misconfiguration",
    "medium",
    "The certificate presented by the server is past its notAfter date.",
    "Clients reject the connection or users learn to click through warnings, which defeats "
    "server authentication.",
    "Renew the certificate, deploy it, and confirm automated renewal.",
    ("cwe298",),
)
TLS_NEAR_EXPIRY = RuleInfo(
    "PQ-TLS-002",
    "TLS certificate expires soon",
    "informational",
    "low",
    "The certificate expires within 30 days.",
    "If renewal fails, clients will reject the service.",
    "Renew ahead of expiry and monitor certificate lifetimes.",
    (),
)
TLS_HOSTNAME = RuleInfo(
    "PQ-TLS-003",
    "TLS certificate does not match the host name",
    "misconfiguration",
    "medium",
    "No subjectAltName (or CN, when SAN is absent) on the certificate matches the name used to "
    "connect.",
    "Clients cannot authenticate the server; users may be trained to ignore warnings.",
    "Issue a certificate whose SAN covers every name clients use.",
    ("cwe297",),
)
TLS_UNTRUSTED = RuleInfo(
    "PQ-TLS-004",
    "TLS certificate is not trusted",
    "misconfiguration",
    "medium",
    "The certificate chain did not validate against the local trust store.",
    "Clients cannot authenticate the server, enabling man-in-the-middle attacks if users "
    "accept the warning.",
    "Use a certificate from a trusted CA (public or your internal PKI distributed to clients) "
    "and serve the full chain.",
    ("cwe295",),
)
TLS_LEGACY = RuleInfo(
    "PQ-TLS-005",
    "Deprecated TLS protocol version accepted",
    "misconfiguration",
    "medium",
    "The server completed a handshake using a TLS version deprecated by RFC 8996.",
    "TLS 1.0/1.1 lack modern cipher suites and are disabled by current browsers.",
    "Disable TLS 1.0 and 1.1; offer TLS 1.2 and 1.3 only.",
    ("rfc8996", "mozilla-tls", "cwe327"),
)
TLS_WEAK_KEY = RuleInfo(
    "PQ-TLS-006",
    "Weak certificate public key",
    "misconfiguration",
    "medium",
    "The certificate key is smaller than current minimums (RSA/DSA < 2048 bits, EC < 256 bits).",
    "Small keys reduce the cost of factoring or discrete-log attacks.",
    "Reissue the certificate with RSA >= 2048 bits or ECDSA P-256 or stronger.",
    ("cwe326",),
)
TLS_WEAK_SIGNATURE = RuleInfo(
    "PQ-TLS-007",
    "Certificate signed with a weak hash algorithm",
    "misconfiguration",
    "medium",
    "The certificate signature uses MD5 or SHA-1.",
    "Collision attacks against these hashes can enable forged certificates.",
    "Reissue the certificate with a SHA-256 (or stronger) signature.",
    ("cwe327",),
)
TLS_NOT_YET_VALID = RuleInfo(
    "PQ-TLS-008",
    "TLS certificate is not yet valid",
    "misconfiguration",
    "medium",
    "The certificate's notBefore date is in the future (or the scanning host's clock is wrong).",
    "Clients reject the connection.",
    "Check the certificate dates and the server/scanner clocks.",
    ("cwe298",),
)


def tls_rules(host: HostResult, assessment: Assessment) -> list[Finding]:
    out: list[Finding] = []
    for tls in host.tls:
        out.extend(_tls_findings(host, tls))
    return out


def _tls_findings(host: HostResult, tls: TLSResult) -> list[Finding]:
    out: list[Finding] = []
    common: _Where = {"port": tls.port, "protocol": "tcp", "service": "tls"}
    if tls.subject is None:
        return out  # no certificate observed -> nothing evidence-based to say
    if tls.days_remaining is not None and tls.days_remaining < 0:
        out.append(
            _make(
                TLS_EXPIRED,
                host,
                evidence=f"notAfter {tls.expires_at} ({abs(tls.days_remaining)} days ago)",
                **common,
            )
        )
    elif tls.days_remaining is not None and tls.days_remaining < 30:
        out.append(
            _make(
                TLS_NEAR_EXPIRY,
                host,
                evidence=f"notAfter {tls.expires_at} ({tls.days_remaining} days remaining)",
                **common,
            )
        )
    if tls.not_before:
        from datetime import datetime

        if datetime.fromisoformat(tls.not_before) > datetime.now(UTC):
            out.append(
                _make(TLS_NOT_YET_VALID, host, evidence=f"notBefore {tls.not_before}", **common)
            )
    if tls.hostname_match is False:
        names = ", ".join((tls.san_dns + tls.san_ip)[:6]) or tls.subject
        out.append(
            _make(
                TLS_HOSTNAME,
                host,
                evidence=f"Connected as {tls.server_name!r}; certificate names: {names}",
                **common,
            )
        )
    if tls.chain_trusted is False:
        detail = "self-signed certificate" if tls.self_signed else (tls.verify_error or "untrusted")
        severity = "low" if is_loopback(host.address) else None
        out.append(
            _make(
                TLS_UNTRUSTED,
                host,
                severity=severity,
                evidence=f"Verification error: {tls.verify_error}; issuer {tls.issuer} ({detail})",
                **common,
            )
        )
    for version, result in tls.legacy_protocols.items():
        if result == "accepted":
            out.append(
                _make(
                    TLS_LEGACY,
                    host,
                    discriminator=version,
                    title_suffix=f" ({version})",
                    evidence=f"A {version}-only handshake completed",
                    **common,
                )
            )
    if tls.key_type and tls.key_bits:
        weak = (tls.key_type in ("RSA", "DSA") and tls.key_bits < 2048) or (
            tls.key_type.startswith("EC") and tls.key_bits < 256
        )
        if weak:
            out.append(
                _make(
                    TLS_WEAK_KEY, host, evidence=f"{tls.key_type} {tls.key_bits}-bit key", **common
                )
            )
    if tls.signature_algorithm and tls.signature_algorithm.lower() in ("md5", "sha1"):
        out.append(
            _make(
                TLS_WEAK_SIGNATURE,
                host,
                evidence=f"Signature hash algorithm: {tls.signature_algorithm}",
                **common,
            )
        )
    return out


# --------------------------------------------------------------------------------------------
# HTTP rules
# --------------------------------------------------------------------------------------------

HTTP_NO_HSTS = RuleInfo(
    "PQ-HTTP-001",
    "HSTS header not set on HTTPS response",
    "misconfiguration",
    "low",
    "The HTTPS response did not include Strict-Transport-Security.",
    "Browsers may be downgraded to HTTP on first visit or via SSL-stripping on hostile networks.",
    "Send Strict-Transport-Security: max-age=31536000 (and includeSubDomains when every "
    "subdomain supports HTTPS).",
    ("rfc6797", "owasp-headers"),
)
HTTP_NO_CSP = RuleInfo(
    "PQ-HTTP-002",
    "Content-Security-Policy not set on HTML page",
    "misconfiguration",
    "low",
    "A successful HTML response did not include a Content-Security-Policy header.",
    "No defence-in-depth against injected scripts. This is not, by itself, evidence of an XSS "
    "vulnerability.",
    "Deploy a Content-Security-Policy appropriate for the application (start with "
    "Content-Security-Policy-Report-Only).",
    ("mdn-csp", "owasp-headers", "cwe693"),
)
HTTP_NO_NOSNIFF = RuleInfo(
    "PQ-HTTP-003",
    "X-Content-Type-Options: nosniff not set",
    "misconfiguration",
    "low",
    "The response did not include X-Content-Type-Options: nosniff.",
    "Browsers may MIME-sniff responses into executable content types.",
    "Send X-Content-Type-Options: nosniff on all responses.",
    ("owasp-headers", "cwe693"),
)
HTTP_NO_REFERRER = RuleInfo(
    "PQ-HTTP-004",
    "Referrer-Policy not set",
    "informational",
    "informational",
    "The HTML response did not set Referrer-Policy.",
    "Browser defaults apply (modern browsers default to strict-origin-when-cross-origin).",
    "Set an explicit Referrer-Policy such as strict-origin-when-cross-origin.",
    ("owasp-headers",),
)
HTTP_NO_FRAME = RuleInfo(
    "PQ-HTTP-005",
    "No clickjacking protection on HTML page",
    "misconfiguration",
    "low",
    "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
    "The page can be framed by other sites, enabling clickjacking if it has sensitive actions.",
    "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY).",
    ("owasp-headers", "cwe1021"),
)
COOKIE_SECURE = RuleInfo(
    "PQ-HTTP-010",
    "Cookie set without the Secure attribute over HTTPS",
    "misconfiguration",
    "medium",
    "A cookie set over HTTPS lacks the Secure attribute.",
    "The browser will also send the cookie over plaintext HTTP, where it can be intercepted.",
    "Add the Secure attribute to every cookie set over HTTPS.",
    ("rfc6265", "cwe614"),
)
COOKIE_HTTPONLY = RuleInfo(
    "PQ-HTTP-011",
    "Cookie set without the HttpOnly attribute",
    "potential",
    "low",
    "A cookie lacks HttpOnly, so JavaScript can read it.",
    "If the cookie carries a session token, an XSS flaw could steal it. Some cookies are "
    "intentionally script-readable (e.g., CSRF tokens) — validate its purpose.",
    "Set HttpOnly on session and authentication cookies.",
    ("mdn-cookies", "cwe1004"),
)
COOKIE_SAMESITE = RuleInfo(
    "PQ-HTTP-012",
    "Cookie without an explicit SameSite attribute",
    "informational",
    "informational",
    "No SameSite attribute was set; browser defaults (usually Lax) apply.",
    "Cross-site request behaviour depends on the browser.",
    "Set SameSite=Lax or Strict explicitly (None requires Secure).",
    ("mdn-cookies",),
)
HTTP_NO_REDIRECT = RuleInfo(
    "PQ-HTTP-020",
    "Plaintext HTTP does not redirect to HTTPS",
    "misconfiguration",
    "low",
    "The HTTP endpoint served content directly although HTTPS is available on the same host.",
    "Users and links that start on http:// stay on an unencrypted connection.",
    "Redirect all plaintext HTTP requests to the HTTPS site with a 301/308.",
    ("cwe319", "rfc6797"),
)
HTTP_PLAINTEXT_ONLY = RuleInfo(
    "PQ-HTTP-021",
    "Web service available over plaintext HTTP only",
    "potential",
    "low",
    "An HTTP service answered and no HTTPS service was identified on the scanned ports.",
    "Traffic, including any credentials or session cookies, is unencrypted. Acceptable only "
    "for non-sensitive content or local development.",
    "Serve the application over HTTPS and redirect HTTP to it.",
    ("cwe319",),
)
HTTP_BASIC_PLAINTEXT = RuleInfo(
    "PQ-HTTP-022",
    "HTTP authentication offered over plaintext HTTP",
    "misconfiguration",
    "medium",
    "The server requested Basic/Digest/NTLM authentication over unencrypted HTTP.",
    "Credentials (Basic auth is only base64) can be captured by anyone on the network path.",
    "Require HTTPS for any authenticated area.",
    ("cwe319", "cwe523"),
)
HTTP_REDIRECT_OUT = RuleInfo(
    "PQ-HTTP-023",
    "Redirect leads outside the authorized scope",
    "informational",
    "informational",
    "A redirect pointed to a host outside the allowlist; it was not followed.",
    "Part of the application lives on hosts that were not assessed.",
    "Add the destination to the scope if you are authorized to test it.",
    (),
)
HTTP_SERVER_DISCLOSURE = RuleInfo(
    "PQ-HTTP-030",
    "Web server discloses software version",
    "informational",
    "informational",
    "The Server or X-Powered-By header includes a version number.",
    "Version strings help attackers choose exploits. Disclosure alone is not a vulnerability.",
    "Suppress or genericise version tokens (e.g., nginx server_tokens off).",
    ("cwe200",),
)


def _is_html_ok(http: HTTPResult) -> bool:
    if http.status is None or not 200 <= http.status < 300:
        return False
    content_type = (http.content_type or "").lower()
    return "html" in content_type or (not content_type and http.title is not None)


def http_rules(host: HostResult, assessment: Assessment) -> list[Finding]:
    out: list[Finding] = []
    https_ports = {h.port for h in host.http if h.scheme == "https" and h.status is not None}
    for http in host.http:
        if http.error or http.status is None:
            continue
        headers = {k.lower(): v for k, v in http.headers.items()}
        common: _Where = {"port": http.port, "protocol": "tcp", "service": http.scheme}
        url = http.url or f"{http.scheme}:{http.port}"
        if (
            http.scheme == "https"
            and "strict-transport-security" not in headers
            and http.status < 400
        ):
            out.append(
                _make(
                    HTTP_NO_HSTS,
                    host,
                    evidence=f"{url} -> {http.status}; no Strict-Transport-Security header",
                    **common,
                )
            )
        if _is_html_ok(http):
            csp = headers.get("content-security-policy", "")
            if not csp:
                out.append(
                    _make(
                        HTTP_NO_CSP,
                        host,
                        evidence=f"{url} -> {http.status} "
                        f"{http.content_type}; no Content-Security-Policy",
                        **common,
                    )
                )
            if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
                out.append(
                    _make(
                        HTTP_NO_FRAME,
                        host,
                        evidence=f"{url}: no X-Frame-Options and no CSP frame-ancestors",
                        **common,
                    )
                )
            if "referrer-policy" not in headers:
                out.append(
                    _make(HTTP_NO_REFERRER, host, evidence=f"{url}: no Referrer-Policy", **common)
                )
        if (
            200 <= http.status < 300
            and headers.get("x-content-type-options", "").lower().strip() != "nosniff"
        ):
            out.append(
                _make(
                    HTTP_NO_NOSNIFF,
                    host,
                    evidence=f"{url} -> {http.status}; "
                    f"X-Content-Type-Options: "
                    f"{headers.get('x-content-type-options', 'absent')}",
                    **common,
                )
            )
        for cookie in http.cookies:
            name = cookie.get("name", "?")
            if http.scheme == "https" and not cookie.get("secure"):
                out.append(
                    _make(
                        COOKIE_SECURE,
                        host,
                        discriminator=name,
                        title_suffix=f" ({name})",
                        evidence=f"Set-Cookie {name!r} on {url} lacks Secure",
                        **common,
                    )
                )
            if not cookie.get("httponly"):
                out.append(
                    _make(
                        COOKIE_HTTPONLY,
                        host,
                        discriminator=name,
                        confidence="medium",
                        title_suffix=f" ({name})",
                        evidence=f"Set-Cookie {name!r} on {url} lacks HttpOnly",
                        **common,
                    )
                )
            if not cookie.get("samesite"):
                out.append(
                    _make(
                        COOKIE_SAMESITE,
                        host,
                        discriminator=name,
                        title_suffix=f" ({name})",
                        evidence=f"Set-Cookie {name!r} on {url} has no SameSite",
                        **common,
                    )
                )
        if http.scheme == "http":
            redirects_to_https = any(
                (hop.location or "").lower().startswith("https://") for hop in http.redirects
            ) or (http.final_url or "").startswith("https://")
            if http.auth_schemes and set(http.auth_schemes) & {
                "basic",
                "digest",
                "ntlm",
                "negotiate",
            }:
                out.append(
                    _make(
                        HTTP_BASIC_PLAINTEXT,
                        host,
                        evidence=f"{url} -> {http.status}; WWW-Authenticate: "
                        f"{', '.join(http.auth_schemes)}",
                        **common,
                    )
                )
            if not redirects_to_https and 200 <= http.status < 300:
                if https_ports:
                    out.append(
                        _make(
                            HTTP_NO_REDIRECT,
                            host,
                            evidence=f"{url} -> {http.status} without redirect; HTTPS "
                            f"seen on port(s) {sorted(https_ports)}",
                            **common,
                        )
                    )
                else:
                    severity = "informational" if is_loopback(host.address) else None
                    out.append(
                        _make(
                            HTTP_PLAINTEXT_ONLY,
                            host,
                            severity=severity,
                            evidence=f"{url} -> {http.status}; no HTTPS service identified",
                            **common,
                        )
                    )
        if http.redirect_blocked == "out-of-scope":
            last = http.redirects[-1] if http.redirects else None
            out.append(
                _make(
                    HTTP_REDIRECT_OUT,
                    host,
                    evidence=f"{url} redirects to {last.location if last else '?'}",
                    **common,
                )
            )
        disclosed = [
            f"{name}: {headers[name]}"
            for name in ("server", "x-powered-by")
            if name in headers and any(ch.isdigit() for ch in headers[name])
        ]
        if disclosed:
            out.append(_make(HTTP_SERVER_DISCLOSURE, host, evidence="; ".join(disclosed), **common))
    return out


# --------------------------------------------------------------------------------------------
# Service exposure rules
# --------------------------------------------------------------------------------------------

SVC_PLAINTEXT = RuleInfo(
    "PQ-SVC-001",
    "Plaintext remote-access or file-transfer service exposed",
    "potential",
    "medium",
    "A legacy protocol that sends credentials in cleartext (Telnet, FTP) is reachable.",
    "Credentials and data can be captured on the network path.",
    "Replace with SSH/SFTP or require TLS (FTPS); restrict access by firewall if it must stay.",
    ("cwe319",),
)
SVC_SENSITIVE = RuleInfo(
    "PQ-SVC-002",
    "Database or cache service reachable",
    "potential",
    "medium",
    "A data-store service answered on the network. Whether this is intended cannot be "
    "determined from the outside.",
    "Directly exposed data stores are frequent targets for brute force and data theft.",
    "Confirm the exposure is intended; restrict with firewall rules / bind to private "
    "interfaces, and require authentication and TLS.",
    (),
)
SVC_REDIS_NOAUTH = RuleInfo(
    "PQ-SVC-003",
    "Redis accepts commands without authentication",
    "misconfiguration",
    "high",
    "Redis answered PING with +PONG and returned INFO without credentials.",
    "Anyone who can reach the port can read and modify all data and, on many versions, "
    "abuse CONFIG to write files.",
    "Enable authentication (requirepass / ACL users), enable protected mode, and bind Redis "
    "to private interfaces only.",
    ("redis-security", "cwe306"),
)
SVC_MEMCACHED_OPEN = RuleInfo(
    "PQ-SVC-004",
    "Memcached accepts commands without authentication",
    "misconfiguration",
    "medium",
    "Memcached answered the 'version' command without authentication.",
    "Cached data can be read or poisoned; exposed UDP memcached has been abused for DDoS "
    "amplification.",
    "Bind memcached to localhost/private interfaces, disable UDP (-U 0), enable SASL if needed.",
    ("cwe306",),
)
SVC_VERSION = RuleInfo(
    "PQ-SVC-005",
    "Service discloses software version",
    "informational",
    "informational",
    "The service banner or protocol response includes a product version.",
    "Version strings speed up attacker reconnaissance. ProbeQuill does not claim the version is "
    "vulnerable; check vendor advisories manually.",
    "Reduce banner detail where the software allows it, and keep the software patched.",
    ("cwe200",),
)
SVC_SMTP_NO_STARTTLS = RuleInfo(
    "PQ-SVC-006",
    "SMTP server does not advertise STARTTLS",
    "potential",
    "low",
    "The EHLO response did not list STARTTLS.",
    "Mail to or through this server may be transmitted unencrypted.",
    "Enable STARTTLS with a valid certificate.",
    ("cwe319",),
)

_SENSITIVE = {"redis", "mysql", "postgresql", "memcached", "mongodb", "elasticsearch"}


def service_rules(host: HostResult, assessment: Assessment) -> list[Finding]:
    out: list[Finding] = []
    loopback = is_loopback(host.address)
    for svc in host.services:
        common: _Where = {"port": svc.port, "protocol": "tcp", "service": svc.service}
        if svc.service == "unknown":
            continue
        if svc.service in ("telnet", "ftp") and not svc.tls:
            out.append(
                _make(
                    SVC_PLAINTEXT,
                    host,
                    severity="low" if loopback else None,
                    evidence=f"{svc.service} identified ({svc.method}): {svc.evidence}",
                    confidence=svc.confidence,
                    **common,
                )
            )
        if svc.service == "redis" and svc.extra.get("auth_required") is False:
            out.append(
                _make(
                    SVC_REDIS_NOAUTH,
                    host,
                    severity="medium" if loopback else None,
                    evidence=svc.evidence,
                    **common,
                )
            )
        elif svc.service == "memcached":
            out.append(
                _make(
                    SVC_MEMCACHED_OPEN,
                    host,
                    severity="low" if loopback else None,
                    evidence=svc.evidence,
                    **common,
                )
            )
        elif svc.service in _SENSITIVE:
            out.append(
                _make(
                    SVC_SENSITIVE,
                    host,
                    title_suffix=f" ({svc.service})",
                    severity="informational" if loopback else None,
                    evidence=f"{svc.service} identified ({svc.method}): {svc.evidence}",
                    confidence=svc.confidence,
                    **common,
                )
            )
        if svc.service == "smtp" and svc.extra.get("starttls_advertised") is False:
            out.append(_make(SVC_SMTP_NO_STARTTLS, host, evidence=svc.evidence, **common))
        if svc.version and svc.service not in ("http", "https"):
            out.append(
                _make(
                    SVC_VERSION,
                    host,
                    title_suffix=f" ({svc.product or svc.service} {svc.version})",
                    evidence=_version_evidence(svc),
                    **common,
                )
            )
    return out


def _version_evidence(svc: ServiceResult) -> str:
    return f"{svc.product or svc.service} {svc.version} — from {svc.method}: {svc.evidence}"


Rule = Callable[[HostResult, Assessment], list[Finding]]
RULES: list[Rule] = [tls_rules, http_rules, service_rules]


def build_findings(assessment: Assessment, rules: list[Rule] | None = None) -> list[Finding]:
    """Run every rule against every host; deduplicate by finding_id; sort by severity."""
    seen: dict[str, Finding] = {}
    for host in assessment.hosts:
        for rule in rules or RULES:
            for finding in rule(host, assessment):
                seen.setdefault(finding.finding_id, finding)
    return sorted(
        seen.values(),
        key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.asset, f.port or 0, f.rule_id),
    )


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITY_RANK, 0)
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts
