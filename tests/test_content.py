from app.scanner.checks import content
from app.scanner.models import Severity


def by_id(findings):
    return {f.check_id: f for f in findings}


def test_contenu_mixte_actif(make_ctx):
    html = '<html><body><script src="http://cdn.exemple.com/a.js"></script><img src="http://exemple.com/a.png"></body></html>'
    result = by_id(content.run(make_ctx(body=html)))
    assert result["content.mixed"].severity == Severity.MEDIUM


def test_contenu_mixte_passif(make_ctx):
    html = '<html><body><img src="http://exemple.com/a.png"></body></html>'
    assert by_id(content.run(make_ctx(body=html)))["content.mixed"].severity == Severity.LOW


def test_formulaire_mot_de_passe_en_get_et_http(make_ctx):
    html = '<html><body><form method="get" action="/login"><input type="password" name="p"></form></body></html>'
    result = by_id(content.run(make_ctx(body=html, url="http://exemple.ma/")))
    assert result["content.form_plain"].severity == Severity.HIGH
    assert result["content.form_get"].severity == Severity.MEDIUM


def test_jeton_csrf_detecte(make_ctx):
    with_token = '<html><form method="post"><input type="hidden" name="csrf_token" value="x"></form></html>'
    without = '<html><form method="post"><input name="email"></form></html>'
    assert by_id(content.run(make_ctx(body=with_token)))["content.csrf"].passed
    assert by_id(content.run(make_ctx(body=without)))["content.csrf"].severity == Severity.LOW


def test_sri_manquant(make_ctx):
    html = '<html><script src="https://cdn.tiers.com/lib.js"></script><script src="/local.js"></script></html>'
    finding = by_id(content.run(make_ctx(body=html)))["content.sri"]
    assert not finding.passed and "cdn.tiers.com" in finding.evidence


def test_detection_bibliotheques():
    found = content.detect_libraries([
        "https://code.jquery.com/jquery-1.12.4.min.js",
        "https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js",
        "https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.min.js",
    ])
    assert found["jQuery"][0] == "1.12.4"
    assert found["Bootstrap"][0] == "4.3.1"
    assert found["Lodash"][0] == "4.17.15"


def test_detection_par_banniere():
    found = content.detect_libraries([], {"/js/app.js": "/*! jQuery v3.7.1 | (c) OpenJS Foundation */"})
    assert found["jQuery"][0] == "3.7.1"


def test_versions_vulnerables(make_ctx):
    html = '<html><script src="/js/jquery-1.12.4.min.js"></script><script src="/js/jquery-ui.js"></script></html>'
    result = by_id(content.run(make_ctx(body=html)))
    assert result["content.lib.jquery"].severity == Severity.MEDIUM
    html_ok = '<html><script src="/js/jquery-3.7.1.min.js"></script></html>'
    assert by_id(content.run(make_ctx(body=html_ok)))["content.libs"].passed


def test_secrets_masques():
    private_key = "-----BEGIN " + "RSA PRIVATE KEY-----"
    text = f'var k = "AKIAIOSFODNN7EXAMPLE"; var password = "SuperSecret42"; {private_key}'
    hits = content.find_secrets(text)
    labels = {h[0] for h in hits}
    assert {"Identifiant de clé AWS", "Valeur sensible codée en dur", "Clé privée"} <= labels
    shown = " ".join(h[1] for h in hits)
    assert "AKIAIOSFODNN7EXAMPLE" not in shown
    assert "SuperSecret42" not in shown


def test_commentaires_sensibles(make_ctx):
    html = "<html><!-- TODO: retirer le compte (mdp: admin123) --><!-- simple commentaire --></html>"
    finding = by_id(content.run(make_ctx(body=html)))["content.comments"]
    assert "admin123" not in finding.evidence and "TODO" in finding.evidence
