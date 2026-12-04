"""Cookies : Secure, HttpOnly, SameSite. On ne garde jamais la valeur des cookies."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..context import ScanContext
from ..models import Category, Finding, Owasp, Severity, passed

CAT = Category.COOKIES
SESSION_HINT = re.compile(
    r"sess|sid\b|^sid|token|auth|jwt|login|remember|phpsessid|jsessionid|asp\.net|connect\.sid|laravel|_session",
    re.I,
)
REFS = [
    "https://developer.mozilla.org/fr/docs/Web/HTTP/Cookies",
    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
]


@dataclass
class Cookie:
    name: str
    secure: bool
    httponly: bool
    samesite: str | None

    @property
    def looks_like_session(self) -> bool:
        return bool(SESSION_HINT.search(self.name))


def parse_set_cookie(header: str) -> Cookie | None:
    parts = [p.strip() for p in header.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    secure = httponly = False
    samesite = None
    for attr in parts[1:]:
        key, _, value = attr.partition("=")
        key = key.strip().lower()
        if key == "secure":
            secure = True
        elif key == "httponly":
            httponly = True
        elif key == "samesite":
            samesite = value.strip().capitalize() or None
    return Cookie(name=name, secure=secure, httponly=httponly, samesite=samesite)


def run(ctx: ScanContext) -> list[Finding]:
    cookies = [c for c in (parse_set_cookie(h) for h in ctx.page.set_cookies) if c]
    ctx.info["cookies"] = [
        {"name": c.name, "secure": c.secure, "httponly": c.httponly, "samesite": c.samesite or "non défini"}
        for c in cookies
    ]
    if not cookies:
        return [
            passed(
                "cookies.none",
                "Aucun cookie déposé sur la page d'accueil",
                CAT,
                "Les pages authentifiées peuvent en définir d'autres : à vérifier après connexion.",
            )
        ]

    findings: list[Finding] = []

    if ctx.is_https:
        missing_secure = [c for c in cookies if not c.secure]
        if missing_secure:
            sensitive = any(c.looks_like_session for c in missing_secure)
            findings.append(
                Finding(
                    check_id="cookies.secure",
                    title="Cookies sans attribut Secure",
                    category=CAT,
                    severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                    description="Ces cookies peuvent être envoyés sur une connexion HTTP non chiffrée.",
                    impact="Un attaquant sur le réseau peut intercepter un cookie de session et usurper le compte.",
                    recommendation="Ajouter l'attribut Secure à tous les cookies d'un site HTTPS.",
                    evidence=_names(missing_secure),
                    fix="Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax; Path=/",
                    owasp=Owasp.A02,
                    references=REFS,
                )
            )
        else:
            findings.append(passed("cookies.secure", "Tous les cookies sont marqués Secure", CAT))

    session_no_httponly = [c for c in cookies if c.looks_like_session and not c.httponly]
    if session_no_httponly:
        findings.append(
            Finding(
                check_id="cookies.httponly",
                title="Cookie de session lisible par JavaScript",
                category=CAT,
                severity=Severity.MEDIUM,
                description="L'attribut HttpOnly manque sur un cookie qui semble porter une session.",
                impact="Une faille XSS suffit à voler la session de l'utilisateur via document.cookie.",
                recommendation="Ajouter HttpOnly aux cookies d'authentification (session.cookie_httponly = 1 en PHP).",
                evidence=_names(session_no_httponly),
                fix="# PHP (php.ini)\nsession.cookie_httponly = 1\nsession.cookie_secure = 1\nsession.cookie_samesite = \"Lax\"",
                owasp=Owasp.A07,
                references=REFS,
            )
        )
    elif any(c.looks_like_session for c in cookies):
        findings.append(passed("cookies.httponly", "Cookies de session protégés par HttpOnly", CAT))

    no_samesite = [c for c in cookies if not c.samesite]
    none_insecure = [c for c in cookies if c.samesite == "None" and not c.secure]
    if none_insecure:
        findings.append(
            Finding(
                check_id="cookies.samesite_none",
                title="SameSite=None sans Secure",
                category=CAT,
                severity=Severity.MEDIUM,
                description="Les navigateurs récents rejettent ces cookies ; les anciens les envoient sur toute requête intersite.",
                impact="Exposition aux attaques CSRF et rejet du cookie par Chrome ou Firefox.",
                recommendation="Associer systématiquement SameSite=None à l'attribut Secure.",
                evidence=_names(none_insecure),
                owasp=Owasp.A01,
                references=REFS,
            )
        )
    if no_samesite:
        findings.append(
            Finding(
                check_id="cookies.samesite",
                title="Cookies sans attribut SameSite",
                category=CAT,
                severity=Severity.LOW,
                description="Le comportement dépend du navigateur (Lax par défaut sur les plus récents).",
                impact="Protection CSRF non garantie sur tous les navigateurs.",
                recommendation="Déclarer explicitement SameSite=Lax (ou Strict pour les cookies sensibles).",
                evidence=_names(no_samesite),
                owasp=Owasp.A01,
                references=REFS,
            )
        )
    elif not none_insecure:
        findings.append(passed("cookies.samesite", "Attribut SameSite défini sur tous les cookies", CAT))

    return findings


def _names(cookies: list[Cookie]) -> str:
    lines = []
    for c in cookies:
        flags = [
            "Secure" if c.secure else "sans Secure",
            "HttpOnly" if c.httponly else "sans HttpOnly",
            f"SameSite={c.samesite}" if c.samesite else "sans SameSite",
        ]
        lines.append(f"{c.name} : {', '.join(flags)}")
    return "\n".join(lines)
