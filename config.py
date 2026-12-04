"""Configuration de l'application, lue depuis les variables d'environnement."""

import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _flag(name: str, default: str = "0") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


class Config:
    # a changer en prod (sinon nouvelle cle a chaque demarrage)
    SECRET_KEY = os.environ.get("WEBSENTINEL_SECRET_KEY") or secrets.token_hex(32)

    DATABASE = os.environ.get("WEBSENTINEL_DB", os.path.join(BASE_DIR, "instance", "websentinel.db"))

    # autoriser 127.0.0.1 / 192.168.x.x (seulement pour tester en local, sinon SSRF)
    ALLOW_PRIVATE_TARGETS = _flag("WEBSENTINEL_ALLOW_PRIVATE")

    SCAN_TIMEOUT = float(os.environ.get("WEBSENTINEL_TIMEOUT", "8"))
    MAX_CONCURRENT_SCANS = int(os.environ.get("WEBSENTINEL_MAX_SCANS", "3"))

    # nombre max de scans par IP par minute
    RATE_LIMIT_SCANS = int(os.environ.get("WEBSENTINEL_RATE_LIMIT", "5"))
    RATE_LIMIT_WINDOW = 60

    # a mettre a 1 si l'appli tourne en HTTPS (active HSTS + cookie Secure)
    BEHIND_HTTPS = _flag("WEBSENTINEL_HTTPS")

    # contact affiche dans /.well-known/security.txt
    SECURITY_CONTACT = os.environ.get("WEBSENTINEL_CONTACT", "mailto:securite@exemple.ma")

    # utilise seulement par scripts/build_demo.py (demo statique GitHub Pages)
    STATIC_DEMO = False
    DEMO_REPO_URL = ""
    DEMO_SCAN_URL = ""

    SESSION_COOKIE_NAME = "ws_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = BEHIND_HTTPS
    MAX_CONTENT_LENGTH = 16 * 1024
    JSON_AS_ASCII = False


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "cle-de-test"
    ALLOW_PRIVATE_TARGETS = True
    RATE_LIMIT_SCANS = 1000
