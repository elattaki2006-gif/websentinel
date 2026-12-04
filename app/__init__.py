"""Application web WebSentinel."""

from __future__ import annotations

from flask import Flask, render_template
from werkzeug.exceptions import HTTPException

from .database import Database
from .routes import bp
from .scan_manager import ScanManager
from .security import init_security

ERROR_TITLES = {
    400: "Requête refusée",
    404: "Page introuvable",
    405: "Méthode non autorisée",
    413: "Requête trop volumineuse",
    429: "Trop de requêtes",
    500: "Erreur interne",
}


def create_app(config_object: str | type = "config.Config") -> Flask:
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(config_object)

    db = Database(app.config["DATABASE"])
    db.mark_interrupted()
    app.extensions["websentinel.db"] = db
    app.extensions["websentinel.manager"] = ScanManager(
        db,
        allow_private=app.config["ALLOW_PRIVATE_TARGETS"],
        timeout=app.config["SCAN_TIMEOUT"],
        max_workers=app.config["MAX_CONCURRENT_SCANS"],
    )

    init_security(app)
    app.register_blueprint(bp)

    @app.context_processor
    def globals_for_templates():
        return {
            "allow_private": app.config["ALLOW_PRIVATE_TARGETS"],
            "static_demo": app.config.get("STATIC_DEMO", False),
            "demo_repo_url": app.config.get("DEMO_REPO_URL", ""),
            "demo_scan_url": app.config.get("DEMO_SCAN_URL", ""),
        }

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException):
        code = exc.code or 500
        message = exc.description if code in (400, 429) else None
        return render_template("error.html", code=code, title=ERROR_TITLES.get(code, "Erreur"), message=message), code

    @app.errorhandler(Exception)
    def unexpected_error(exc: Exception):
        app.logger.exception("Erreur non gérée")
        return render_template("error.html", code=500, title=ERROR_TITLES[500], message=None), 500

    return app
