from app.scanner.checks import headers
from app.scanner.models import Severity

from .conftest import ids

GOOD = {
    "Content-Type": "text/html",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


def by_id(findings):
    return {f.check_id: f for f in findings}


def test_entetes_absents(make_ctx):
    result = by_id(headers.run(make_ctx({"Content-Type": "text/html"})))
    assert result["headers.hsts"].severity == Severity.MEDIUM
    assert result["headers.csp"].severity == Severity.MEDIUM
    assert result["headers.clickjacking"].severity == Severity.MEDIUM
    assert result["headers.nosniff"].severity == Severity.LOW
    assert not any(f.passed for f in result.values())


def test_entetes_corrects(make_ctx):
    findings = headers.run(make_ctx(GOOD))
    assert all(f.passed for f in findings), ids(findings)


def test_pas_de_hsts_exige_en_http(make_ctx):
    findings = headers.run(make_ctx({"Content-Type": "text/html"}, url="http://exemple.ma/"))
    assert "headers.hsts" not in ids(findings, include_passed=True)


def test_hsts_trop_court(make_ctx):
    h = dict(GOOD, **{"Strict-Transport-Security": "max-age=3600"})
    assert by_id(headers.run(make_ctx(h)))["headers.hsts"].severity == Severity.LOW


def test_csp_unsafe_inline(make_ctx):
    h = dict(GOOD, **{"Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"})
    finding = by_id(headers.run(make_ctx(h)))["headers.csp"]
    assert not finding.passed and "unsafe-inline" in finding.description


def test_csp_avec_nonce_acceptee(make_ctx):
    h = dict(GOOD, **{"Content-Security-Policy": "script-src 'nonce-abc123' 'unsafe-inline' 'strict-dynamic'; frame-ancestors 'none'"})
    assert by_id(headers.run(make_ctx(h)))["headers.csp"].passed


def test_frame_ancestors_remplace_xfo(make_ctx):
    h = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'"}
    assert by_id(headers.run(make_ctx(h)))["headers.clickjacking"].passed


def test_parse_csp():
    parsed = headers.parse_csp("default-src 'self'; Script-Src 'self' https://cdn.exemple.ma ;")
    assert parsed["script-src"] == ["'self'", "https://cdn.exemple.ma"]
