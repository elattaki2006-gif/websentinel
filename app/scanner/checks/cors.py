"""Test CORS : on envoie une fausse origine et on regarde si le serveur l'accepte."""

from __future__ import annotations

import requests

from ..context import ScanContext
from ..models import Category, Finding, Owasp, Severity, SkipCheck, passed

CAT = Category.CORS
TEST_ORIGIN = "https://origine-test.websentinel.invalid"
REFS = [
    "https://portswigger.net/web-security/cors",
    "https://developer.mozilla.org/fr/docs/Web/HTTP/CORS",
]
FIX = """# N'autoriser qu'une liste fixe d'origines connues (exemple Nginx)
map $http_origin $cors_origin {
    default "";
    "https://app.exemple.fr" $http_origin;
}
add_header Access-Control-Allow-Origin $cors_origin always;
add_header Vary Origin always;"""


def evaluate(acao: str | None, acac: str | None, sent_origin: str) -> tuple[str, str] | None:
    """Retourne (severite, explication) si la configuration est dangereuse."""
    credentials = (acac or "").strip().lower() == "true"
    if not acao:
        return None
    acao = acao.strip()
    if acao == sent_origin and sent_origin != "null":
        if credentials:
            return Severity.CRITICAL, "le serveur renvoie l'origine reçue et autorise les cookies (Access-Control-Allow-Credentials: true)"
        return Severity.LOW, "le serveur renvoie n'importe quelle origine reçue (sans cookies)"
    if acao == "null":
        return (Severity.HIGH if credentials else Severity.MEDIUM), "l'origine « null » est acceptée (exploitable depuis une iframe sandbox)"
    if acao == "*" and credentials:
        return Severity.LOW, "le joker * est combiné à Allow-Credentials (rejeté par les navigateurs, signe d'une configuration incohérente)"
    return None


def run(ctx: ScanContext) -> list[Finding]:
    if ctx.client is None:
        raise SkipCheck("client HTTP indisponible")
    url = ctx.final_url
    observed = []
    for origin in (TEST_ORIGIN, "null"):
        try:
            r = ctx.client.get(url, headers={"Origin": origin}, follow_redirects=False, max_bytes=4096)
        except (requests.RequestException, ValueError):
            continue
        acao = r.headers.get("Access-Control-Allow-Origin")
        acac = r.headers.get("Access-Control-Allow-Credentials")
        observed.append((origin, acao, acac))
        verdict = evaluate(acao, acac, origin)
        if verdict:
            severity, reason = verdict
            return [
                Finding(
                    check_id="cors.policy",
                    title="Politique CORS dangereuse",
                    category=CAT,
                    severity=severity,
                    description=f"Lors d'une requête provenant de « {origin} », {reason}.",
                    impact=(
                        "Un site malveillant visité par un utilisateur connecté peut lire les réponses "
                        "de ce site en son nom (données personnelles, jetons CSRF, informations de compte)."
                    ),
                    recommendation=(
                        "Comparer l'origine à une liste blanche stricte ; ne jamais refléter l'en-tête Origin "
                        "tel quel ni accepter « null » avec les cookies."
                    ),
                    evidence=f"Origin: {origin}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac or 'absent'}",
                    fix=FIX,
                    owasp=Owasp.A01,
                    references=REFS,
                )
            ]

    wildcard = any(acao == "*" for _, acao, _ in observed)
    if wildcard:
        return [
            Finding(
                check_id="cors.policy",
                title="Ressources lisibles par tous les sites (CORS *)",
                category=CAT,
                severity=Severity.INFO,
                description="Access-Control-Allow-Origin vaut *, sans transmission des cookies.",
                impact="Acceptable pour du contenu public ; à éviter sur des API qui renvoient des données privées.",
                recommendation="Vérifier que les réponses concernées ne contiennent aucune donnée sensible.",
                evidence="Access-Control-Allow-Origin: *",
                owasp=Owasp.A01,
                references=REFS,
            )
        ]
    return [
        passed(
            "cors.policy",
            "Politique CORS restrictive",
            CAT,
            "Une origine inconnue n'est pas autorisée à lire les réponses du site.",
        )
    ]
