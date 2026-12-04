"""En-tetes de securite HTTP."""

from __future__ import annotations

import re

from ..context import ScanContext
from ..models import Category, Finding, Owasp, Severity, passed

CAT = Category.HEADERS
MDN = "https://developer.mozilla.org/fr/docs/Web/HTTP/Headers/"
OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
HSTS_MIN_AGE = 15_552_000  # 180 jours


def parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def run(ctx: ScanContext) -> list[Finding]:
    headers = ctx.page.headers
    findings: list[Finding] = []
    if ctx.is_https:
        findings.append(_hsts(headers.get("Strict-Transport-Security")))
    csp_value = headers.get("Content-Security-Policy")
    csp = parse_csp(csp_value) if csp_value else {}
    findings.append(_csp(csp_value, csp, headers.get("Content-Security-Policy-Report-Only")))
    findings.append(_clickjacking(headers.get("X-Frame-Options"), csp))
    findings.append(_nosniff(headers.get("X-Content-Type-Options")))
    findings.append(_referrer(headers.get("Referrer-Policy")))
    findings.append(_permissions(headers.get("Permissions-Policy")))
    findings.append(_coop(headers.get("Cross-Origin-Opener-Policy")))
    xss = _xss_protection(headers.get("X-XSS-Protection"))
    if xss:
        findings.append(xss)
    return findings


def _hsts(value: str | None) -> Finding:
    fix = (
        '# Nginx\nadd_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n\n'
        '# Apache\nHeader always set Strict-Transport-Security "max-age=31536000; includeSubDomains"'
    )
    if not value:
        return Finding(
            check_id="headers.hsts",
            title="En-tête HSTS absent",
            category=CAT,
            severity=Severity.MEDIUM,
            description="Strict-Transport-Security n'est pas envoyé par le serveur.",
            impact=(
                "Le navigateur peut encore tenter une première connexion en HTTP, exploitable "
                "par une attaque de type SSL stripping."
            ),
            recommendation="Envoyer HSTS avec une durée d'au moins un an une fois HTTPS opérationnel.",
            evidence="Strict-Transport-Security : absent",
            fix=fix,
            owasp=Owasp.A05,
            references=[MDN + "Strict-Transport-Security", OWASP_HEADERS],
        )
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    max_age = int(match.group(1)) if match else 0
    if max_age < HSTS_MIN_AGE:
        return Finding(
            check_id="headers.hsts",
            title="Durée HSTS trop courte",
            category=CAT,
            severity=Severity.LOW,
            description=f"max-age vaut {max_age} secondes (moins de 180 jours).",
            impact="La protection expire rapidement entre deux visites.",
            recommendation="Utiliser max-age=31536000 (un an) au minimum.",
            evidence=f"Strict-Transport-Security : {value}",
            fix=fix,
            owasp=Owasp.A05,
            references=[MDN + "Strict-Transport-Security"],
        )
    extra = " Les sous-domaines sont inclus." if "includesubdomains" in value.lower() else ""
    return passed("headers.hsts", "HSTS activé", CAT, f"max-age de {max_age // 86400} jours.{extra}", value)


def _csp(value: str | None, csp: dict, report_only: str | None) -> Finding:
    fix = (
        "# Point de départ strict, à adapter aux ressources réellement utilisées\n"
        "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    refs = [MDN + "Content-Security-Policy", "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"]
    if not value:
        if report_only:
            return Finding(
                check_id="headers.csp",
                title="CSP en mode rapport uniquement",
                category=CAT,
                severity=Severity.LOW,
                description="La politique est observée mais jamais appliquée (Content-Security-Policy-Report-Only).",
                impact="Les scripts injectés sont signalés mais restent exécutés.",
                recommendation="Passer la politique en mode bloquant une fois les rapports analysés.",
                evidence=f"Content-Security-Policy-Report-Only : {report_only[:300]}",
                fix=fix,
                owasp=Owasp.A05,
                references=refs,
            )
        return Finding(
            check_id="headers.csp",
            title="Aucune Content Security Policy",
            category=CAT,
            severity=Severity.MEDIUM,
            description="Le serveur ne déclare pas quelles sources de scripts, styles et images sont autorisées.",
            impact=(
                "En cas de faille XSS, le navigateur exécute n'importe quel script injecté. "
                "La CSP est la principale défense en profondeur contre ces attaques."
            ),
            recommendation="Définir une CSP restrictive, en commençant par le mode Report-Only pour la mettre au point.",
            evidence="Content-Security-Policy : absent",
            fix=fix,
            owasp=Owasp.A05,
            references=refs,
        )

    script_src = csp.get("script-src", csp.get("default-src"))
    weaknesses = []
    if script_src is None:
        weaknesses.append("aucune directive script-src ni default-src : les scripts ne sont pas restreints")
    else:
        uses_nonce = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script_src)
        if "'unsafe-inline'" in script_src and not uses_nonce and "'strict-dynamic'" not in script_src:
            weaknesses.append("'unsafe-inline' autorise les scripts injectés dans la page")
        if "'unsafe-eval'" in script_src:
            weaknesses.append("'unsafe-eval' autorise eval() et ses équivalents")
        wide = [t for t in script_src if t in ("*", "http:", "https:", "data:")]
        if wide:
            weaknesses.append("sources trop larges : " + " ".join(wide))
    if weaknesses:
        return Finding(
            check_id="headers.csp",
            title="Content Security Policy trop permissive",
            category=CAT,
            severity=Severity.LOW,
            description="Une CSP est présente mais ses directives limitent peu les scripts : " + " ; ".join(weaknesses) + ".",
            impact="La politique n'empêcherait pas l'exploitation d'une faille XSS.",
            recommendation="Remplacer 'unsafe-inline' par des nonces ou des empreintes, et lister les domaines précis.",
            evidence=f"Content-Security-Policy : {value[:400]}",
            fix=fix,
            owasp=Owasp.A05,
            references=refs,
        )
    return passed("headers.csp", "Content Security Policy restrictive", CAT, "Les sources de scripts sont limitées.", value[:400])


def _clickjacking(xfo: str | None, csp: dict) -> Finding:
    if "frame-ancestors" in csp:
        return passed(
            "headers.clickjacking",
            "Protection contre le clickjacking",
            CAT,
            "La directive CSP frame-ancestors contrôle l'intégration du site dans des cadres.",
            "frame-ancestors " + " ".join(csp["frame-ancestors"]),
        )
    if xfo and xfo.strip().upper() in ("DENY", "SAMEORIGIN"):
        return passed(
            "headers.clickjacking",
            "Protection contre le clickjacking",
            CAT,
            "X-Frame-Options empêche l'intégration du site par un autre domaine.",
            f"X-Frame-Options : {xfo}",
        )
    return Finding(
        check_id="headers.clickjacking",
        title="Site intégrable dans une page tierce (clickjacking)",
        category=CAT,
        severity=Severity.MEDIUM,
        description=(
            "Ni X-Frame-Options ni frame-ancestors ne sont définis"
            + (f" (valeur X-Frame-Options non reconnue : {xfo})" if xfo else "")
            + "."
        ),
        impact=(
            "Un site malveillant peut afficher ce site dans une iframe invisible et piéger "
            "l'utilisateur pour qu'il clique sur des boutons à son insu."
        ),
        recommendation="Ajouter X-Frame-Options: DENY ou la directive CSP frame-ancestors 'none'.",
        evidence=f"X-Frame-Options : {xfo or 'absent'}",
        fix='# Nginx\nadd_header X-Frame-Options "DENY" always;\n\n# Apache\nHeader always set X-Frame-Options "DENY"',
        owasp=Owasp.A05,
        references=[MDN + "X-Frame-Options", "https://owasp.org/www-community/attacks/Clickjacking"],
    )


def _nosniff(value: str | None) -> Finding:
    if value and value.strip().lower() == "nosniff":
        return passed("headers.nosniff", "Détection de type MIME désactivée", CAT, "X-Content-Type-Options vaut nosniff.")
    return Finding(
        check_id="headers.nosniff",
        title="En-tête X-Content-Type-Options absent",
        category=CAT,
        severity=Severity.LOW,
        description="Le navigateur peut deviner le type d'un fichier au lieu de respecter celui déclaré.",
        impact="Un fichier téléversé (image, texte) peut être interprété comme un script.",
        recommendation="Envoyer X-Content-Type-Options: nosniff sur toutes les réponses.",
        evidence=f"X-Content-Type-Options : {value or 'absent'}",
        fix='# Nginx\nadd_header X-Content-Type-Options "nosniff" always;\n\n# Apache\nHeader always set X-Content-Type-Options "nosniff"',
        owasp=Owasp.A05,
        references=[MDN + "X-Content-Type-Options"],
    )


def _referrer(value: str | None) -> Finding:
    if value and value.strip().lower() not in ("unsafe-url", "no-referrer-when-downgrade"):
        return passed("headers.referrer", "Politique de référent définie", CAT, f"Referrer-Policy : {value}.")
    return Finding(
        check_id="headers.referrer",
        title="Politique de référent absente ou trop ouverte",
        category=CAT,
        severity=Severity.LOW,
        description="L'adresse complète des pages peut être transmise aux sites externes via l'en-tête Referer.",
        impact="Des paramètres sensibles présents dans les URL (jetons, identifiants) peuvent fuiter vers des tiers.",
        recommendation="Utiliser Referrer-Policy: strict-origin-when-cross-origin.",
        evidence=f"Referrer-Policy : {value or 'absent'}",
        fix='# Nginx\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        owasp=Owasp.A05,
        references=[MDN + "Referrer-Policy"],
    )


def _permissions(value: str | None) -> Finding:
    if value:
        return passed("headers.permissions", "Permissions-Policy définie", CAT, "Les API sensibles du navigateur sont encadrées.", value[:300])
    return Finding(
        check_id="headers.permissions",
        title="Permissions-Policy absente",
        category=CAT,
        severity=Severity.INFO,
        description="Aucune restriction n'est posée sur la caméra, le micro, la géolocalisation, etc.",
        impact="Un script tiers compromis pourrait demander l'accès à ces fonctionnalités.",
        recommendation="Désactiver les fonctionnalités inutilisées.",
        evidence="Permissions-Policy : absent",
        fix='add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;',
        owasp=Owasp.A05,
        references=[MDN + "Permissions-Policy"],
    )


def _coop(value: str | None) -> Finding:
    if value:
        return passed("headers.coop", "Isolation de la fenêtre (COOP)", CAT, f"Cross-Origin-Opener-Policy : {value}.")
    return Finding(
        check_id="headers.coop",
        title="Cross-Origin-Opener-Policy absente",
        category=CAT,
        severity=Severity.INFO,
        description="Les fenêtres ouvertes par d'autres sites peuvent garder une référence vers celle-ci.",
        impact="Facilite certaines attaques par canal auxiliaire (XS-Leaks).",
        recommendation="Envoyer Cross-Origin-Opener-Policy: same-origin si le site n'utilise pas de pop-ups tierces.",
        evidence="Cross-Origin-Opener-Policy : absent",
        fix='add_header Cross-Origin-Opener-Policy "same-origin" always;',
        owasp=Owasp.A05,
        references=[MDN + "Cross-Origin-Opener-Policy"],
    )


def _xss_protection(value: str | None) -> Finding | None:
    if value and value.strip().startswith("1"):
        return Finding(
            check_id="headers.xss_protection",
            title="En-tête X-XSS-Protection obsolète",
            category=CAT,
            severity=Severity.INFO,
            description="Ce filtre a été retiré des navigateurs et pouvait lui-même introduire des fuites.",
            impact="Aucune protection réelle ; donne une fausse impression de sécurité.",
            recommendation="Supprimer l'en-tête ou le fixer à 0, et s'appuyer sur une CSP.",
            evidence=f"X-XSS-Protection : {value}",
            owasp=Owasp.A05,
            references=[MDN + "X-XSS-Protection"],
        )
    return None
