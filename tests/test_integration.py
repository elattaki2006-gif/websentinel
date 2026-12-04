"""Tests de bout en bout : analyse du site de demonstration et parcours
complet dans l'application web."""

import re
import time

import pytest

from app import create_app
from app.scanner import ScanEngine, ScanError
from config import TestConfig


def test_analyse_du_site_vulnerable(demo_server):
    report = ScanEngine(allow_private=True, timeout=5).run(demo_server, "full")
    found = {f["check_id"]: f for f in report["findings"]}

    expected = {
        "tls.no_https",
        "headers.csp",
        "cookies.httponly",
        "disclosure.tech_headers",
        "disclosure.debug",
        "content.form_get",
        "content.lib.jquery",
        "content.secrets",
        "content.comments",
        "cors.policy",
        "methods.trace",
        "files.git.HEAD",
        "files.env",
        "files.backup.sql",
        "files.listing",
    }
    missing = expected - set(found)
    assert not missing, f"constats manquants : {missing}"
    assert found["cors.policy"]["severity"] == "critical"
    assert report["score"]["grade"] == "F"
    # les secrets du fichier .env de demonstration sont masques
    assert "Atlas2024!" not in found["files.env"]["evidence"]


def test_adresse_privee_refusee_par_defaut(demo_server):
    with pytest.raises(ScanError, match="SSRF"):
        ScanEngine(allow_private=False).run(demo_server)


@pytest.fixture
def client(tmp_path):
    class Config(TestConfig):
        DATABASE = str(tmp_path / "test.db")

    app = create_app(Config)
    return app.test_client()


def csrf(client):
    html = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def test_entetes_de_securite_de_l_application(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_csrf_obligatoire(client):
    response = client.post("/analyse", data={"url": "https://exemple.ma", "consent": "on"})
    assert response.status_code == 400


def test_consentement_obligatoire(client):
    response = client.post("/analyse", data={"url": "https://exemple.ma", "csrf_token": csrf(client)})
    assert response.status_code == 400
    assert "autorisation" in response.get_data(as_text=True)


def test_parcours_complet(client, demo_server):
    token = csrf(client)
    response = client.post("/analyse", data={"url": demo_server, "profile": "quick", "consent": "on", "csrf_token": token})
    assert response.status_code == 302
    scan_id = response.headers["Location"].rstrip("/").split("/")[-1]

    for _ in range(100):
        state = client.get(f"/api/analyses/{scan_id}").get_json()
        if state["status"] != "running":
            break
        time.sleep(0.1)
    assert state["status"] == "done", state

    page = client.get(f"/rapport/{scan_id}")
    assert page.status_code == 200
    assert "Résultat du scan" in page.get_data(as_text=True)

    export = client.get(f"/rapport/{scan_id}/export.json")
    assert export.status_code == 200 and export.get_json()["score"]["grade"]

    assert client.get("/historique").status_code == 200
    assert client.get("/rapport/" + "0" * 32).status_code == 404
    assert client.get("/rapport/pas-un-identifiant").status_code == 404
