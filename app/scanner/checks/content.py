"""Analyse du HTML : contenu mixte, formulaires, SRI, librairies JS, secrets, commentaires."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup, Comment

from ..context import ScanContext
from ..models import Category, Finding, Owasp, Severity, SkipCheck, passed

CAT = Category.CONTENT
CSRF_FIELD = re.compile(r"csrf|xsrf|_token|authenticity|nonce|requestverificationtoken", re.I)
MAX_SCRIPT_FETCH = 6


def run(ctx: ScanContext) -> list[Finding]:
    soup = ctx.soup
    if soup is None:
        raise SkipCheck("la page principale n'est pas un document HTML")
    findings: list[Finding] = []
    findings += _mixed_content(ctx, soup)
    findings += _forms(ctx, soup)
    findings += _sri(ctx, soup)
    findings += _libraries(ctx, soup)
    findings += _secrets(ctx)
    findings += _comments(soup)
    return findings


# contenu mixte

def _mixed_content(ctx: ScanContext, soup: BeautifulSoup) -> list[Finding]:
    if not ctx.is_https:
        return []
    active, passive = [], []
    for tag, attr in (("script", "src"), ("iframe", "src"), ("object", "data"), ("embed", "src")):
        for el in soup.find_all(tag):
            value = (el.get(attr) or "").strip()
            if value.lower().startswith("http://"):
                active.append(f"<{tag}> {value}")
    for el in soup.find_all("link"):
        rel = " ".join(el.get("rel") or []).lower()
        href = (el.get("href") or "").strip()
        if "stylesheet" in rel and href.lower().startswith("http://"):
            active.append(f"<link stylesheet> {href}")
    for tag in ("img", "audio", "video", "source"):
        for el in soup.find_all(tag):
            value = (el.get("src") or "").strip()
            if value.lower().startswith("http://"):
                passive.append(f"<{tag}> {value}")

    refs = ["https://developer.mozilla.org/fr/docs/Web/Security/Mixed_content"]
    if active:
        return [
            Finding(
                check_id="content.mixed",
                title="Scripts ou styles chargés en HTTP sur une page HTTPS",
                category=CAT,
                severity=Severity.MEDIUM,
                description="La page chiffrée charge des ressources actives sans chiffrement (contenu mixte actif).",
                impact=(
                    "Un attaquant sur le réseau peut remplacer ces scripts et prendre le contrôle de la page. "
                    "Les navigateurs modernes les bloquent, ce qui casse aussi l'affichage."
                ),
                recommendation="Charger toutes les ressources en HTTPS, ou ajouter la directive CSP upgrade-insecure-requests.",
                evidence="\n".join(active[:10]),
                fix="Content-Security-Policy: upgrade-insecure-requests",
                owasp=Owasp.A02,
                references=refs,
            )
        ]
    if passive:
        return [
            Finding(
                check_id="content.mixed",
                title="Images ou médias chargés en HTTP",
                category=CAT,
                severity=Severity.LOW,
                description="Contenu mixte passif : des médias sont chargés sans chiffrement.",
                impact="Les médias peuvent être modifiés en transit et le cadenas du navigateur est dégradé.",
                recommendation="Remplacer les URL http:// par https://.",
                evidence="\n".join(passive[:10]),
                fix="Content-Security-Policy: upgrade-insecure-requests",
                owasp=Owasp.A02,
                references=refs,
            )
        ]
    return [passed("content.mixed", "Aucun contenu mixte", CAT, "Toutes les ressources de la page sont chargées en HTTPS.")]


# formulaires

def _describe_form(form) -> str:
    method = (form.get("method") or "GET").upper()
    action = form.get("action") or "(même page)"
    return f'<form method="{method}" action="{action}">'


def _forms(ctx: ScanContext, soup: BeautifulSoup) -> list[Finding]:
    forms = soup.find_all("form")
    if not forms:
        return []
    plain, in_url, no_token = [], [], []
    password_forms = 0
    post_forms = 0
    for form in forms:
        method = (form.get("method") or "get").strip().lower()
        action = urljoin(ctx.final_url, form.get("action") or ctx.final_url)
        has_password = form.find("input", attrs={"type": re.compile(r"^password$", re.I)}) is not None
        if has_password:
            password_forms += 1
            if urlsplit(action).scheme == "http":
                plain.append(_describe_form(form))
            if method == "get":
                in_url.append(_describe_form(form))
        if method == "post":
            post_forms += 1
            tokens = [
                i for i in form.find_all("input")
                if (i.get("type") or "").lower() == "hidden" and CSRF_FIELD.search((i.get("name") or "") + (i.get("id") or ""))
            ]
            if not tokens:
                no_token.append(_describe_form(form))

    findings: list[Finding] = []
    if plain:
        findings.append(
            Finding(
                check_id="content.form_plain",
                title="Mot de passe envoyé sans chiffrement",
                category=CAT,
                severity=Severity.HIGH,
                description="Un formulaire contenant un champ mot de passe est soumis vers une adresse HTTP.",
                impact="Les identifiants des utilisateurs circulent en clair et peuvent être interceptés.",
                recommendation="Soumettre tous les formulaires vers une adresse HTTPS.",
                evidence="\n".join(plain[:5]),
                owasp=Owasp.A02,
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"],
            )
        )
    if in_url:
        findings.append(
            Finding(
                check_id="content.form_get",
                title="Mot de passe transmis dans l'URL",
                category=CAT,
                severity=Severity.MEDIUM,
                description="Un formulaire de connexion utilise la méthode GET.",
                impact=(
                    "Le mot de passe apparaît dans l'adresse : il est conservé dans l'historique du navigateur, "
                    "les journaux du serveur et des proxys, et peut fuiter via l'en-tête Referer."
                ),
                recommendation='Utiliser method="post" pour tout formulaire contenant des données sensibles.',
                evidence="\n".join(in_url[:5]),
                fix='<form method="post" action="/connexion">',
                owasp=Owasp.A07,
                references=["https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url"],
            )
        )
    if password_forms and not plain and not in_url:
        findings.append(passed("content.forms", "Formulaire de connexion correctement transmis", CAT, "Envoi en POST vers une adresse chiffrée."))
    if no_token:
        findings.append(
            Finding(
                check_id="content.csrf",
                title="Formulaire sans jeton anti-CSRF apparent",
                category=CAT,
                severity=Severity.LOW,
                description=(
                    "Aucun champ caché de type jeton CSRF n'a été trouvé dans ce formulaire POST. "
                    "La protection peut exister ailleurs (en-tête, cookie SameSite) : vérification manuelle conseillée."
                ),
                impact="Un site tiers pourrait faire soumettre ce formulaire par un utilisateur connecté, à son insu.",
                recommendation="Ajouter un jeton aléatoire par session, vérifié côté serveur à chaque requête POST.",
                evidence="\n".join(no_token[:5]),
                fix='<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">',
                owasp=Owasp.A01,
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
            )
        )
    elif post_forms:
        findings.append(passed("content.csrf", "Jetons anti-CSRF présents dans les formulaires", CAT))
    return findings


# SRI

def _same_site(host: str, other: str) -> bool:
    base = host[4:] if host.startswith("www.") else host
    return other == host or other == base or other.endswith("." + base)


def _sri(ctx: ScanContext, soup: BeautifulSoup) -> list[Finding]:
    host = urlsplit(ctx.final_url).hostname or ""
    external, missing = 0, []
    candidates = [(el, "src") for el in soup.find_all("script", src=True)]
    candidates += [(el, "href") for el in soup.find_all("link", href=True) if "stylesheet" in " ".join(el.get("rel") or []).lower()]
    for el, attr in candidates:
        url = urljoin(ctx.final_url, el.get(attr))
        other = urlsplit(url).hostname or ""
        if other and not _same_site(host, other):
            external += 1
            if not el.get("integrity"):
                missing.append(url)
    if missing:
        return [
            Finding(
                check_id="content.sri",
                title="Ressources tierces sans contrôle d'intégrité (SRI)",
                category=CAT,
                severity=Severity.LOW,
                description=f"{len(missing)} script(s) ou feuille(s) de style d'un autre domaine sont chargés sans attribut integrity.",
                impact="Si le CDN est compromis, le code malveillant s'exécute directement sur ce site (attaque de la chaîne d'approvisionnement).",
                recommendation="Ajouter les attributs integrity et crossorigin aux ressources servies par un CDN.",
                evidence="\n".join(missing[:8]),
                fix='<script src="https://cdn.exemple.com/lib.min.js"\n        integrity="sha384-..." crossorigin="anonymous"></script>',
                owasp=Owasp.A08,
                references=["https://developer.mozilla.org/fr/docs/Web/Security/Subresource_Integrity"],
            )
        ]
    if external:
        return [passed("content.sri", "Ressources tierces protégées par SRI", CAT, f"{external} ressource(s) externe(s) vérifiée(s).")]
    return []


# bibliotheques

def _ver(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split(".")[:3])


LIBRARIES = [
    {
        "name": "jQuery",
        "url": [r"jquery[-.@]v?(\d+\.\d+\.\d+)", r"/jquery/v?(\d+\.\d+\.\d+)/", r"jquery(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)"],
        "banner": [r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"],
        "vulnerable": lambda v: v < (3, 5, 0),
        "severity": Severity.MEDIUM,
        "issue": "CVE-2020-11022 et CVE-2020-11023 : injection de script (XSS) via les fonctions de manipulation du HTML",
        "fixed": "3.5.0",
    },
    {
        "name": "Bootstrap",
        "url": [r"bootstrap[-.@/]v?(\d+\.\d+\.\d+)", r"/twitter-bootstrap/v?(\d+\.\d+\.\d+)/"],
        "banner": [r"Bootstrap v(\d+\.\d+\.\d+)"],
        "vulnerable": lambda v: v < (3, 4, 1) or (4, 0, 0) <= v < (4, 3, 1),
        "severity": Severity.MEDIUM,
        "issue": "CVE-2019-8331 : XSS via les attributs des infobulles (tooltip, popover)",
        "fixed": "3.4.1 ou 4.3.1",
    },
    {
        "name": "AngularJS",
        "url": [r"angular(?:js)?[-.@/]v?(1\.\d+\.\d+)"],
        "banner": [r"AngularJS v(1\.\d+\.\d+)"],
        "vulnerable": lambda v: True,
        "severity": Severity.MEDIUM,
        "issue": "branche 1.x arrivée en fin de support en décembre 2021 : plus aucun correctif de sécurité",
        "fixed": "une version d'Angular ou un framework maintenu",
    },
    {
        "name": "Lodash",
        "url": [r"lodash[-.@/]v?(\d+\.\d+\.\d+)", r"/lodash(?:\.js)?/v?(\d+\.\d+\.\d+)/"],
        "banner": [],
        "vulnerable": lambda v: v < (4, 17, 21),
        "severity": Severity.MEDIUM,
        "issue": "CVE-2021-23337 : injection de commande via la fonction template()",
        "fixed": "4.17.21",
    },
    {
        "name": "Moment.js",
        "url": [r"moment[-.@/]v?(\d+\.\d+\.\d+)"],
        "banner": [r"//! version : (\d+\.\d+\.\d+)"],
        "vulnerable": lambda v: v < (2, 29, 4),
        "severity": Severity.LOW,
        "issue": "CVE-2022-31129 : déni de service (ReDoS) lors de l'analyse de dates",
        "fixed": "2.29.4",
    },
]


def detect_libraries(script_urls: list[str], banners: dict[str, str] | None = None) -> dict[str, tuple[str, str]]:
    """Retourne {nom: (version, source)} a partir des URL de scripts et de leur contenu."""
    found: dict[str, tuple[str, str]] = {}
    for lib in LIBRARIES:
        for url in script_urls:
            for pattern in lib["url"]:
                m = re.search(pattern, url, re.I)
                if m:
                    found[lib["name"]] = (m.group(1), url)
                    break
            if lib["name"] in found:
                break
        if lib["name"] in found or not banners:
            continue
        for url, content in banners.items():
            for pattern in lib["banner"]:
                m = re.search(pattern, content)
                if m:
                    found[lib["name"]] = (m.group(1), url)
                    break
            if lib["name"] in found:
                break
    return found


def _libraries(ctx: ScanContext, soup: BeautifulSoup) -> list[Finding]:
    urls = [urljoin(ctx.final_url, el["src"]) for el in soup.find_all("script", src=True)]
    stylesheets = [
        urljoin(ctx.final_url, el["href"]) for el in soup.find_all("link", href=True)
        if "stylesheet" in " ".join(el.get("rel") or []).lower()
    ]
    found = detect_libraries(urls + stylesheets)
    banners: dict[str, str] = {}
    if ctx.client is not None:
        pending = [u for u in urls if not any(src == u for _, src in found.values())][:MAX_SCRIPT_FETCH]
        for url in pending:
            try:
                r = ctx.client.get(url, max_bytes=4096)
                if r.status == 200:
                    banners[url] = r.text
            except (requests.RequestException, ValueError):
                continue
        found.update({k: v for k, v in detect_libraries([], banners).items() if k not in found})

    findings, up_to_date = [], []
    for lib in LIBRARIES:
        if lib["name"] not in found:
            continue
        version, source = found[lib["name"]]
        ctx.add_technology(f"{lib['name']} {version}", "script JavaScript")
        if lib["vulnerable"](_ver(version)):
            findings.append(
                Finding(
                    check_id="content.lib." + lib["name"].lower().replace(".", ""),
                    title=f"{lib['name']} {version} comporte des vulnérabilités connues",
                    category=CAT,
                    severity=lib["severity"],
                    description=f"Version détectée : {version}. Problème connu : {lib['issue']}.",
                    impact="Une bibliothèque vulnérable peut être exploitée sans faille dans le code du site lui-même.",
                    recommendation=f"Mettre à jour vers {lib['fixed']} au minimum, puis tester le site.",
                    evidence=source,
                    fix="npm outdated\nnpm update\nnpm audit",
                    owasp=Owasp.A06,
                    references=["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/", "https://retirejs.github.io/retire.js/"],
                )
            )
        else:
            up_to_date.append(f"{lib['name']} {version}")
    if up_to_date:
        findings.append(passed("content.libs", "Bibliothèques JavaScript à jour", CAT, "Versions détectées : " + ", ".join(up_to_date) + "."))
    return findings


# secrets

SECRET_PATTERNS = [
    ("Clé privée", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL),
    ("Clé secrète Stripe", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"), Severity.CRITICAL),
    ("Jeton GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), Severity.CRITICAL),
    ("Identifiant de clé AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.HIGH),
    ("Jeton Slack", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), Severity.HIGH),
    ("Jeton JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), Severity.MEDIUM),
    ("Valeur sensible codée en dur", re.compile(
        r"\b(?:password|passwd|pwd|secret|api_?key|apikey|access_?token|client_?secret)\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{6,})[\"']", re.I
    ), Severity.MEDIUM),
    ("Clé d'API Google", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), Severity.LOW),
]


def mask(value: str) -> str:
    if len(value) <= 6:
        return "****"
    return value[:4] + "*" * min(12, len(value) - 6) + value[-2:]


def find_secrets(text: str) -> list[tuple[str, str, str]]:
    """Retourne [(type, extrait_masque, severite)]."""
    hits = []
    seen = set()
    for label, pattern, severity in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            raw = m.group(0)
            if raw in seen:
                continue
            seen.add(raw)
            if m.groups():
                shown = raw.replace(m.group(1), mask(m.group(1)))
            else:
                shown = mask(raw) if "PRIVATE KEY" not in raw else raw
            hits.append((label, shown, severity))
            if len(hits) >= 8:
                return hits
    return hits


def _secrets(ctx: ScanContext) -> list[Finding]:
    hits = find_secrets(ctx.page.text[:1_000_000])
    if not hits:
        return [passed("content.secrets", "Aucun secret détecté dans le code source", CAT, "Recherche de clés d'API, jetons et mots de passe codés en dur.")]
    severity = min((h[2] for h in hits), key=lambda s: Severity.ORDER[s])
    return [
        Finding(
            check_id="content.secrets",
            title="Secrets visibles dans le code source de la page",
            category=CAT,
            severity=severity,
            description="Le HTML ou le JavaScript envoyé au navigateur contient des valeurs qui ressemblent à des clés ou mots de passe.",
            impact="Tout visiteur peut lire ces valeurs (clic droit, Afficher le code source) et les réutiliser.",
            recommendation=(
                "Retirer les secrets du code client, les conserver côté serveur (variables d'environnement) "
                "et révoquer immédiatement ceux qui ont été exposés."
            ),
            evidence="\n".join(f"{label} : {shown}" for label, shown, _ in hits),
            owasp=Owasp.A02,
            references=["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"],
        )
    ]


# commentaires

COMMENT_KEYWORDS = re.compile(
    r"\b(password|mot de passe|mdp|passwd|todo|fixme|hack|debug|admin|secret|api[_ -]?key|token|identifiant)\b", re.I
)
SENSITIVE_ASSIGNMENT = re.compile(
    r"((?:password|passwd|pwd|mdp|mot de passe|secret|token|key|cl[ée])\s*[:=]\s*|=\s*)([^\s,;)]+)", re.I
)


def _comments(soup: BeautifulSoup) -> list[Finding]:
    comments = soup.find_all(string=lambda t: isinstance(t, Comment))
    hits = []
    for c in comments:
        text = " ".join(str(c).split())
        if text.startswith("[if") or not COMMENT_KEYWORDS.search(text):
            continue
        text = SENSITIVE_ASSIGNMENT.sub(lambda m: m.group(1) + mask(m.group(2)), text)
        hits.append("<!-- " + text[:160] + (" ..." if len(text) > 160 else "") + " -->")
    if not hits:
        return []
    return [
        Finding(
            check_id="content.comments",
            title="Commentaires HTML révélant des informations internes",
            category=CAT,
            severity=Severity.LOW,
            description=f"{len(hits)} commentaire(s) du code source mentionnent des éléments sensibles (identifiants, tâches, débogage).",
            impact="Les commentaires sont envoyés à chaque visiteur et renseignent un attaquant sur le fonctionnement interne.",
            recommendation="Supprimer les commentaires de développement lors de la mise en production (minification).",
            evidence="\n".join(hits[:5]),
            owasp=Owasp.A05,
            references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Web_Page_Content_for_Information_Leakage"],
        )
    ]
