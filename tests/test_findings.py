from __future__ import annotations

from probequill.findings import build_findings, severity_counts
from probequill.models import (
    FINDING_CATEGORIES,
    SEVERITIES,
    Assessment,
    HostResult,
    HTTPResult,
    RedirectHop,
    ServiceResult,
    TLSResult,
)


def assessment(*, http=(), tls=(), services=(), address="192.0.2.10") -> Assessment:
    host = HostResult("app.example.test", address)
    host.http.extend(http)
    host.tls.extend(tls)
    host.services.extend(services)
    result = Assessment(command="test")
    result.hosts = [host]
    return result


def rules(a: Assessment) -> set[str]:
    return {f.rule_id for f in build_findings(a)}


HTML = {"content-type": "text/html"}


def test_cookie_and_header_findings_on_https_html():
    a = assessment(
        http=[
            HTTPResult(
                port=443,
                scheme="https",
                status=200,
                headers=HTML,
                content_type="text/html",
                cookies=[{"name": "sid", "secure": False, "httponly": False, "samesite": None}],
            )
        ]
    )
    found = rules(a)
    assert {
        "PQ-HTTP-001",
        "PQ-HTTP-002",
        "PQ-HTTP-003",
        "PQ-HTTP-005",
        "PQ-HTTP-010",
        "PQ-HTTP-011",
        "PQ-HTTP-012",
    } <= found
    first = build_findings(a)[0]
    assert first.severity == "medium" and first.rule_id == "PQ-HTTP-010"


def test_header_rules_are_context_aware():
    redirect = HTTPResult(port=80, scheme="http", status=301, headers={"location": "/x"})
    json_api = HTTPResult(
        port=8080,
        scheme="http",
        status=200,
        headers={"content-type": "application/json", "x-content-type-options": "nosniff"},
        content_type="application/json",
    )
    found = rules(assessment(http=[redirect, json_api]))
    assert "PQ-HTTP-002" not in found  # CSP irrelevant on redirects and JSON
    assert "PQ-HTTP-005" not in found
    assert "PQ-HTTP-001" not in found  # HSTS only applies to HTTPS


def test_failed_http_inspection_creates_no_findings():
    assert build_findings(assessment(http=[HTTPResult(80, "http", error="timeout")])) == []


def test_http_without_https_redirect_when_https_exists():
    plain = HTTPResult(port=80, scheme="http", status=200, headers=HTML, content_type="text/html")
    secure = HTTPResult(
        port=443,
        scheme="https",
        status=200,
        headers={**HTML, "strict-transport-security": "max-age=1"},
    )
    assert "PQ-HTTP-020" in rules(assessment(http=[plain, secure]))
    redirected = HTTPResult(
        port=80,
        scheme="http",
        status=301,
        final_url="https://x/",
        redirects=[RedirectHop("http://x/", 301, "https://x/")],
    )
    assert "PQ-HTTP-020" not in rules(assessment(http=[redirected, secure]))


def test_basic_auth_over_plaintext():
    auth = HTTPResult(port=80, scheme="http", status=401, auth_schemes=["basic"])
    assert "PQ-HTTP-022" in rules(assessment(http=[auth]))


def test_tls_findings():
    expired = TLSResult(
        port=443,
        verified=False,
        subject="CN=x",
        days_remaining=-3,
        chain_trusted=False,
        hostname_match=False,
        self_signed=True,
        key_type="RSA",
        key_bits=1024,
        signature_algorithm="sha1",
        legacy_protocols={"TLSv1.0": "accepted", "TLSv1.1": "rejected"},
        server_name="app.example.test",
        verify_error="self-signed",
    )
    found = rules(assessment(tls=[expired]))
    assert {
        "PQ-TLS-001",
        "PQ-TLS-003",
        "PQ-TLS-004",
        "PQ-TLS-005",
        "PQ-TLS-006",
        "PQ-TLS-007",
    } <= found
    legacy = [f for f in build_findings(assessment(tls=[expired])) if f.rule_id == "PQ-TLS-005"]
    assert len(legacy) == 1 and "TLSv1.0" in legacy[0].title


def test_no_tls_findings_without_certificate():
    failed = TLSResult(port=443, verified=False, error="TLS connection failed")
    assert build_findings(assessment(tls=[failed])) == []


def test_redis_without_auth_is_verified_misconfiguration():
    redis = ServiceResult(
        6379,
        "redis",
        "Redis",
        "7.2.4",
        "high",
        "probe:redis",
        "PING answered +PONG",
        extra={"auth_required": False},
    )
    findings = build_findings(assessment(services=[redis]))
    noauth = next(f for f in findings if f.rule_id == "PQ-SVC-003")
    assert noauth.category == "misconfiguration" and noauth.severity == "high"
    version = next(f for f in findings if f.rule_id == "PQ-SVC-005")
    assert version.category == "informational"
    assert "does not claim" in version.impact  # no vulnerability claims from versions


def test_loopback_exposure_is_downgraded():
    redis = ServiceResult(6379, "redis", extra={"auth_required": False}, evidence="+PONG")
    remote = build_findings(assessment(services=[redis]))
    local = build_findings(assessment(services=[redis], address="127.0.0.1"))
    sev = {f.rule_id: f.severity for f in remote}
    sev_local = {f.rule_id: f.severity for f in local}
    assert sev["PQ-SVC-003"] == "high" and sev_local["PQ-SVC-003"] == "medium"


def test_unknown_services_produce_no_findings():
    unknown = ServiceResult(8080, "unknown", evidence="no match")
    assert build_findings(assessment(services=[unknown])) == []


def test_finding_ids_are_stable_and_fields_complete():
    def run():
        return build_findings(
            assessment(
                http=[
                    HTTPResult(
                        port=80, scheme="http", status=200, headers=HTML, content_type="text/html"
                    )
                ]
            )
        )

    first, second = run(), run()
    assert [f.finding_id for f in first] == [f.finding_id for f in second]
    for finding in first:
        assert finding.category in FINDING_CATEGORIES and finding.severity in SEVERITIES
        assert finding.evidence and finding.remediation and finding.impact
        assert finding.asset == "app.example.test (192.0.2.10)"
        assert all(ref.startswith("https://") for ref in finding.references)
    assert len({f.finding_id for f in first}) == len(first)


def test_severity_counts():
    counts = severity_counts(
        build_findings(
            assessment(
                http=[HTTPResult(port=80, scheme="http", status=401, auth_schemes=["basic"])]
            )
        )
    )
    assert counts["medium"] == 1
