"""Methodes HTTP. On envoie seulement OPTIONS et TRACE (rien qui modifie le serveur)."""

from __future__ import annotations

import secrets

import requests

from ..context import ScanContext
from ..models import Category, Finding, Owasp, Severity, SkipCheck, passed

CAT = Category.METHODS
RISKY = ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE")


def run(ctx: ScanContext) -> list[Finding]:
    if ctx.client is None:
        raise SkipCheck("client HTTP indisponible")
    findings = [_options(ctx), _trace(ctx)]
    return [f for f in findings if f is not None]


def _options(ctx: ScanContext) -> Finding | None:
    try:
        r = ctx.client.request("OPTIONS", ctx.final_url, follow_redirects=False, max_bytes=2048)
    except (requests.RequestException, ValueError):
        return None
    allow = r.headers.get("Allow", "")
    methods = sorted({m.strip().upper() for m in allow.split(",") if m.strip()})
    ctx.info["allowed_methods"] = methods
    risky = [m for m in methods if m in RISKY and m != "TRACE"]
    if not risky:
        return passed(
            "methods.allow",
            "Aucune méthode HTTP risquée annoncée",
            CAT,
            "Méthodes annoncées : " + (", ".join(methods) if methods else "aucune (en-tête Allow absent)") + ".",
        )
    return Finding(
        check_id="methods.allow",
        title="Méthodes HTTP sensibles annoncées",
        category=CAT,
        severity=Severity.LOW,
        description="Le serveur déclare accepter des méthodes qui modifient des ressources : " + ", ".join(risky) + ".",
        impact=(
            "Si elles ne sont pas protégées par une authentification, ces méthodes peuvent permettre "
            "de déposer ou supprimer des fichiers (WebDAV mal configuré)."
        ),
        recommendation="Limiter les méthodes à GET, POST et HEAD sur les pages publiques ; vérifier manuellement leur protection.",
        evidence=f"OPTIONS {ctx.final_url}\nAllow: {allow}",
        fix="# Nginx\nif ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }\n\n# Apache\n<LimitExcept GET POST HEAD>\n    Require all denied\n</LimitExcept>",
        owasp=Owasp.A05,
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"],
    )


def _trace(ctx: ScanContext) -> Finding | None:
    marker = "ws-" + secrets.token_hex(6)
    try:
        r = ctx.client.request(
            "TRACE", ctx.final_url, headers={"X-WebSentinel-Trace": marker}, follow_redirects=False, max_bytes=8192
        )
    except (requests.RequestException, ValueError):
        return None
    if r.status == 200 and marker in r.text:
        return Finding(
            check_id="methods.trace",
            title="Méthode TRACE activée",
            category=CAT,
            severity=Severity.MEDIUM,
            description="Le serveur renvoie la requête reçue, en-têtes compris.",
            impact=(
                "Combinée à une autre faille, TRACE peut exposer des en-têtes sensibles "
                "(cookies HttpOnly, en-têtes d'authentification) : attaque Cross-Site Tracing."
            ),
            recommendation="Désactiver TRACE sur le serveur web.",
            evidence=f"TRACE {ctx.final_url} -> HTTP 200, l'en-tête de test est renvoyé dans le corps.",
            fix="# Apache\nTraceEnable off\n\n# Nginx : TRACE est refusé par défaut",
            owasp=Owasp.A05,
            references=["https://owasp.org/www-community/attacks/Cross_Site_Tracing"],
        )
    return passed("methods.trace", "Méthode TRACE désactivée", CAT, f"TRACE renvoie HTTP {r.status}.")
