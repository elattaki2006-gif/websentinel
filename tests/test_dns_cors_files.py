from requests.structures import CaseInsensitiveDict

from app.scanner.checks import cors, dns_email, sensitive_files
from app.scanner.http_client import HttpResult
from app.scanner.models import Severity


# --------------------------------------------------------------- DNS

def test_spf():
    assert dns_email.evaluate_spf([]).severity == Severity.LOW
    assert dns_email.evaluate_spf(["v=spf1 include:_spf.google.com -all"]).passed
    assert dns_email.evaluate_spf(["v=spf1 +all"]).severity == Severity.HIGH
    assert dns_email.evaluate_spf(["v=spf1 a ?all"]).severity == Severity.LOW
    assert dns_email.evaluate_spf(["v=spf1 -all", "v=spf1 mx -all"]).severity == Severity.MEDIUM


def test_dmarc():
    assert not dns_email.evaluate_dmarc([]).passed
    assert dns_email.evaluate_dmarc(["v=DMARC1; p=reject; rua=mailto:x@exemple.ma"]).passed
    assert not dns_email.evaluate_dmarc(["v=DMARC1; p=none"]).passed


def test_caa():
    assert dns_email.evaluate_caa(['0 issue "letsencrypt.org"']).passed
    assert dns_email.evaluate_caa([]).severity == Severity.INFO


# --------------------------------------------------------------- CORS

def test_cors_origine_refletee_avec_cookies():
    severity, _ = cors.evaluate(cors.TEST_ORIGIN, "true", cors.TEST_ORIGIN)
    assert severity == Severity.CRITICAL


def test_cors_null():
    severity, _ = cors.evaluate("null", "true", "null")
    assert severity == Severity.HIGH


def test_cors_sans_entete_ou_restreint():
    assert cors.evaluate(None, None, cors.TEST_ORIGIN) is None
    assert cors.evaluate("https://app.exemple.ma", "true", cors.TEST_ORIGIN) is None


# --------------------------------------------------------------- fichiers

def response(body: str | bytes, status=200, content_type="text/plain"):
    data = body.encode() if isinstance(body, str) else body
    return HttpResult(url="https://exemple.ma/x", status=status, headers=CaseInsensitiveDict({"Content-Type": content_type}), body=data)


def probe(path):
    return next(p for p in sensitive_files.PROBES if p.path == path)


def test_signature_env():
    env = probe("/.env")
    assert env.match(response("APP_KEY=base64:abc\nDB_PASSWORD=secret\n"))
    # une page HTML renvoyee pour toute URL (soft 404) ne doit pas declencher d'alerte
    assert not env.match(response("<!DOCTYPE html><html><body>Page introuvable</body></html>", content_type="text/html"))
    assert not env.match(response("APP_KEY=abc", status=404))


def test_signature_git():
    assert probe("/.git/HEAD").match(response("ref: refs/heads/main\n"))
    assert not probe("/.git/HEAD").match(response("<html>Accueil</html>"))


def test_signature_binaire():
    assert probe("/backup.zip").match(response(b"PK\x03\x04\x14\x00rest"))
    assert probe("/.DS_Store").match(response(b"\x00\x00\x00\x01Bud1\x00\x00"))


def test_masquage_des_secrets():
    masked = sensitive_files.mask_secrets("DB_PASSWORD=Atlas2024!\nAPP_ENV=production")
    assert "Atlas2024!" not in masked and "DB_PASSWORD=" in masked
