"""Securite de l'appli : en-tetes, CSP, jeton CSRF, limite de scans par IP."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import defaultdict, deque

from flask import Flask, Response, abort, current_app, request, session

CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)


def init_security(app: Flask) -> None:
    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if app.config.get("BEHIND_HTTPS"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith(("/report/", "/api/")):
            # pas de cache pour les rapports (ils contiennent les failles du site)
            response.headers["Cache-Control"] = "no-store"
        return response

    app.jinja_env.globals["csrf_token"] = csrf_token


# CSRF

def csrf_token() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


def verify_csrf() -> None:
    expected = session.get("_csrf")
    received = request.form.get("csrf_token", "")
    if not expected or not hmac.compare_digest(expected, received):
        abort(400, description="Jeton de sécurité invalide ou expiré. Rechargez la page puis réessayez.")


# limitation

class RateLimiter:
    """Limite simple en memoire (fenetre glissante par IP)."""

    def __init__(self) -> None:
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: int) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                return False, int(window - (now - hits[0])) + 1
            hits.append(now)
            return True, 0


rate_limiter = RateLimiter()


def check_rate_limit() -> int:
    """Retourne 0 si la requete est autorisee, sinon le delai d'attente en secondes."""
    allowed, retry = rate_limiter.allow(
        request.remote_addr or "inconnu",
        current_app.config["RATE_LIMIT_SCANS"],
        current_app.config["RATE_LIMIT_WINDOW"],
    )
    return 0 if allowed else retry
