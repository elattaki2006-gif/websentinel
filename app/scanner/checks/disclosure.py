"""Fuites d'infos : versions, pages d'erreur, technos utilisees."""

from __future__ import annotations

import re

from ..context import ScanContext
from ..models import Category, Finding, Owasp, Severity, passed

CAT = Category.DISCLOSURE
VERSION_RE = re.compile(r"\d+\.\d+")
TECH_HEADERS = ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Drupal-Cache", "X-Runtime")

# (motif, technologie, severite)
DEBUG_SIGNATURES = [
    ("Werkzeug Debugger", "console de débogage Werkzeug (exécution de code possible)", Severity.CRITICAL),
    ("Traceback (most recent call last)", "trace d'erreur Python", Severity.MEDIUM),
    ("DEBUG = True", "mode DEBUG de Django", Severity.HIGH),
    ("Whoops! There was an error", "page d'erreur Laravel (Whoops)", Severity.HIGH),
    ("Symfony\\Component\\", "trace d'erreur Symfony", Severity.MEDIUM),
    ("<b>Fatal error</b>:", "erreur fatale PHP", Severity.MEDIUM),
    ("<b>Warning</b>:", "avertissement PHP", Severity.LOW),
    ("<b>Parse error</b>:", "erreur de syntaxe PHP", Severity.MEDIUM),
    ("Server Error in '/' Application", "page d'erreur détaillée ASP.NET", Severity.MEDIUM),
    ("java.lang.", "trace d'exception Java", Severity.MEDIUM),
    ("at Module._compile", "trace d'erreur Node.js", Severity.MEDIUM),
    ("You have an error in your SQL syntax", "erreur SQL MySQL", Severity.HIGH),
    ("SQLSTATE[", "erreur SQL PDO", Severity.HIGH),
    ("pg_query():", "erreur SQL PostgreSQL", Severity.HIGH),
    ("ORA-0", "erreur Oracle", Severity.HIGH),
]

HTML_FINGERPRINTS = [
    ("/wp-content/", "WordPress"),
    ("/wp-includes/", "WordPress"),
    ("Joomla!", "Joomla"),
    ("Drupal.settings", "Drupal"),
    ("/_next/static/", "Next.js"),
    ("__NUXT__", "Nuxt"),
    ("ng-version=", "Angular"),
    ("data-reactroot", "React"),
    ("cdn.shopify.com", "Shopify"),
    ("/static/js/main.", "Application JavaScript (build)"),
]

COOKIE_FINGERPRINTS = [
    ("PHPSESSID", "PHP"),
    ("JSESSIONID", "Java (servlet)"),
    ("ASP.NET_SessionId", "ASP.NET"),
    ("laravel_session", "Laravel"),
    ("csrftoken", "Django"),
    ("connect.sid", "Node.js (Express)"),
    ("wordpress_", "WordPress"),
]


def run(ctx: ScanContext) -> list[Finding]:
    fingerprint(ctx)
    findings: list[Finding] = []
    findings.append(_server_header(ctx))
    findings.append(_tech_headers(ctx))
    generator = _generator(ctx)
    if generator:
        findings.append(generator)
    findings.append(_error_pages(ctx))
    return findings


def fingerprint(ctx: ScanContext) -> None:
    headers = ctx.page.headers
    if headers.get("Server"):
        ctx.add_technology(headers["Server"], "en-tête Server")
    for name in TECH_HEADERS:
        if headers.get(name):
            ctx.add_technology(headers[name], f"en-tête {name}")
    cookie_names = " ".join(h.split("=", 1)[0] for h in ctx.page.set_cookies)
    for marker, tech in COOKIE_FINGERPRINTS:
        if marker.lower() in cookie_names.lower():
            ctx.add_technology(tech, f"cookie {marker}")
    if ctx.page.is_html:
        text = ctx.page.text
        for marker, tech in HTML_FINGERPRINTS:
            if marker in text:
                ctx.add_technology(tech, "code HTML")


def _server_header(ctx: ScanContext) -> Finding:
    server = ctx.page.headers.get("Server")
    if server and VERSION_RE.search(server):
        return Finding(
            check_id="disclosure.server",
            title="Version du serveur web exposée",
            category=CAT,
            severity=Severity.LOW,
            description="L'en-tête Server indique le logiciel et sa version exacte.",
            impact=(
                "Un attaquant peut rechercher directement les vulnérabilités connues (CVE) "
                "de cette version et cibler ses attaques."
            ),
            recommendation="Masquer la version dans la configuration du serveur.",
            evidence=f"Server : {server}",
            fix="# Nginx\nserver_tokens off;\n\n# Apache\nServerTokens Prod\nServerSignature Off",
            owasp=Owasp.A05,
            references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"],
        )
    return passed(
        "disclosure.server",
        "Version du serveur masquée",
        CAT,
        f"En-tête Server : {server}" if server else "Aucun en-tête Server n'est envoyé.",
    )


def _tech_headers(ctx: ScanContext) -> Finding:
    leaked = [f"{name} : {ctx.page.headers[name]}" for name in TECH_HEADERS if ctx.page.headers.get(name)]
    if not leaked:
        return passed(
            "disclosure.tech_headers",
            "Aucun en-tête ne révèle la technologie utilisée",
            CAT,
            "X-Powered-By, X-AspNet-Version et équivalents sont absents.",
        )
    return Finding(
        check_id="disclosure.tech_headers",
        title="En-têtes révélant la technologie du site",
        category=CAT,
        severity=Severity.LOW,
        description="Le serveur annonce le langage ou le framework utilisé, parfois avec sa version.",
        impact="Facilite la phase de reconnaissance d'un attaquant.",
        recommendation="Supprimer ces en-têtes dans la configuration de l'application ou du serveur.",
        evidence="\n".join(leaked),
        fix="# PHP (php.ini)\nexpose_php = Off\n\n# Express (Node.js)\napp.disable('x-powered-by');\n\n# Nginx (proxy)\nproxy_hide_header X-Powered-By;",
        owasp=Owasp.A05,
        references=["https://owasp.org/www-project-secure-headers/"],
    )


def _generator(ctx: ScanContext) -> Finding | None:
    soup = ctx.soup
    if soup is None:
        return None
    meta = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    content = meta.get("content", "") if meta else ""
    if not content:
        return None
    ctx.add_technology(content, "balise meta generator")
    if not VERSION_RE.search(content):
        return None
    return Finding(
        check_id="disclosure.generator",
        title="Version du CMS affichée dans le code HTML",
        category=CAT,
        severity=Severity.LOW,
        description="La balise meta generator indique le CMS et sa version.",
        impact="Permet d'identifier instantanément un CMS non mis à jour.",
        recommendation="Retirer la balise generator et maintenir le CMS à jour.",
        evidence=f'<meta name="generator" content="{content}">',
        fix="// WordPress (functions.php)\nremove_action('wp_head', 'wp_generator');",
        owasp=Owasp.A05,
    )


def _error_pages(ctx: ScanContext) -> Finding:
    pages = [("page d'accueil", ctx.page)]
    if ctx.baseline_404 is not None:
        pages.append(("page inexistante", ctx.baseline_404))

    for label, page in pages:
        text = page.text[:200_000]
        for marker, tech, severity in DEBUG_SIGNATURES:
            if marker in text:
                index = text.find(marker)
                excerpt = re.sub(r"<[^>]+>", " ", text[max(0, index - 40): index + 200])
                excerpt = re.sub(r"\s+", " ", excerpt).strip()
                return Finding(
                    check_id="disclosure.debug",
                    title="Messages d'erreur détaillés visibles",
                    category=CAT,
                    severity=severity,
                    description=f"La {label} affiche une {tech}.",
                    impact=(
                        "Les traces d'erreur révèlent chemins de fichiers, requêtes SQL, versions et "
                        "parfois des secrets. Une console de débogage active permet d'exécuter du code."
                    ),
                    recommendation=(
                        "Désactiver le mode debug en production et afficher une page d'erreur générique ; "
                        "journaliser les détails côté serveur uniquement."
                    ),
                    evidence=f"{page.url} (HTTP {page.status})\n... {excerpt[:240]} ...",
                    fix="# Django\nDEBUG = False\n\n# Flask\napp.run(debug=False)\n\n# PHP (php.ini)\ndisplay_errors = Off\nlog_errors = On",
                    owasp=Owasp.A05,
                    references=["https://owasp.org/www-community/Improper_Error_Handling"],
                )
    return passed(
        "disclosure.debug",
        "Pas de message d'erreur technique",
        CAT,
        "La page d'accueil et une page inexistante ne révèlent aucune trace d'erreur.",
    )
