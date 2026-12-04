from app.scanner.checks import cookies
from app.scanner.models import Severity


def by_id(findings):
    return {f.check_id: f for f in findings}


def test_parse_set_cookie():
    c = cookies.parse_set_cookie("PHPSESSID=abc; Path=/; Secure; HttpOnly; SameSite=strict")
    assert (c.name, c.secure, c.httponly, c.samesite) == ("PHPSESSID", True, True, "Strict")
    assert c.looks_like_session


def test_cookie_de_session_non_protege(make_ctx):
    result = by_id(cookies.run(make_ctx(cookies=["PHPSESSID=abc; Path=/"])))
    assert result["cookies.secure"].severity == Severity.HIGH
    assert result["cookies.httponly"].severity == Severity.MEDIUM
    assert result["cookies.samesite"].severity == Severity.LOW
    assert "abc" not in result["cookies.secure"].evidence  # la valeur n'est jamais affichee


def test_cookie_correct(make_ctx):
    findings = cookies.run(make_ctx(cookies=["session=xyz; Secure; HttpOnly; SameSite=Lax"]))
    assert all(f.passed for f in findings)


def test_samesite_none_sans_secure(make_ctx):
    result = by_id(cookies.run(make_ctx(cookies=["pref=1; SameSite=None"], url="http://exemple.ma/")))
    assert result["cookies.samesite_none"].severity == Severity.MEDIUM
    assert "cookies.secure" not in result  # attribut Secure non exige sur un site HTTP


def test_aucun_cookie(make_ctx):
    findings = cookies.run(make_ctx())
    assert len(findings) == 1 and findings[0].passed
