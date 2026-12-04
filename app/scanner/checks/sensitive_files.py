"""Recherche de fichiers sensibles (.git, .env, backups...).

On verifie le contenu du fichier (signature) et pas juste le code 200,
sinon les sites qui repondent 200 a tout donnent des faux positifs.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

import requests

from ..context import ScanContext
from ..http_client import HttpResult
from ..models import Category, Finding, Owasp, Severity, SkipCheck, passed

CAT = Category.FILES
WSTG_FILES = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"


def _not_html(r: HttpResult) -> bool:
    head = r.body[:300].lower()
    return b"<html" not in head and b"<!doctype" not in head


def _contains(*needles: str) -> Callable[[HttpResult], bool]:
    return lambda r: r.status == 200 and any(n in r.text for n in needles)


def _regex(pattern: str, flags: int = re.M) -> Callable[[HttpResult], bool]:
    compiled = re.compile(pattern, flags)
    return lambda r: r.status == 200 and _not_html(r) and bool(compiled.search(r.text))


def _magic(prefix: bytes, offset: int = 0) -> Callable[[HttpResult], bool]:
    return lambda r: r.status == 200 and r.body[offset: offset + len(prefix)] == prefix


@dataclass
class Probe:
    path: str
    title: str
    severity: str
    match: Callable[[HttpResult], bool]
    impact: str
    recommendation: str
    mask: bool = True
    references: list[str] = field(default_factory=lambda: [WSTG_FILES])


PROBES = [
    Probe("/.git/HEAD", "Dépôt Git exposé", Severity.CRITICAL,
          _regex(r"\A(ref: refs/|[0-9a-f]{40}\s*\Z)"),
          "Tout l'historique du code source peut être reconstitué (outils comme git-dumper), "
          "avec les mots de passe et clés qui y ont été commités.",
          "Bloquer l'accès au dossier .git sur le serveur et ne jamais déployer ce dossier en production.",
          mask=False),
    Probe("/.git/config", "Configuration Git exposée", Severity.CRITICAL,
          _regex(r"^\[core\]"),
          "Révèle l'adresse du dépôt distant, parfois avec un jeton d'accès intégré.",
          "Bloquer l'accès au dossier .git sur le serveur."),
    Probe("/.env", "Fichier d'environnement .env exposé", Severity.CRITICAL,
          _regex(r"^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+"),
          "Contient généralement les mots de passe de base de données, clés d'API et secrets applicatifs.",
          "Placer le fichier .env hors de la racine web, bloquer les fichiers commençant par un point, "
          "et changer immédiatement tous les secrets exposés."),
    Probe("/.svn/wc.db", "Dépôt Subversion exposé", Severity.HIGH,
          _magic(b"SQLite format 3\x00"),
          "Permet de reconstituer le code source du site.",
          "Bloquer l'accès au dossier .svn."),
    Probe("/.DS_Store", "Fichier .DS_Store exposé", Severity.LOW,
          _magic(b"Bud1", 4),
          "Liste les noms des fichiers du dossier, y compris ceux non référencés.",
          "Supprimer ces fichiers du serveur et les ajouter au .gitignore.", mask=False),
    Probe("/backup.zip", "Archive de sauvegarde accessible", Severity.HIGH,
          _magic(b"PK\x03\x04"),
          "Une sauvegarde contient souvent le code source complet et la configuration.",
          "Stocker les sauvegardes hors de la racine web.", mask=False),
    Probe("/backup.tar.gz", "Archive de sauvegarde accessible", Severity.HIGH,
          _magic(b"\x1f\x8b"),
          "Une sauvegarde contient souvent le code source complet et la configuration.",
          "Stocker les sauvegardes hors de la racine web.", mask=False),
    Probe("/backup.sql", "Export de base de données accessible", Severity.CRITICAL,
          _regex(r"(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)", re.I),
          "Expose l'intégralité des données : comptes, e-mails, empreintes de mots de passe.",
          "Supprimer le fichier, le stocker hors de la racine web et évaluer la fuite de données (RGPD)."),
    Probe("/dump.sql", "Export de base de données accessible", Severity.CRITICAL,
          _regex(r"(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)", re.I),
          "Expose l'intégralité des données : comptes, e-mails, empreintes de mots de passe.",
          "Supprimer le fichier et le stocker hors de la racine web."),
    Probe("/wp-config.php.bak", "Copie de la configuration WordPress", Severity.CRITICAL,
          _contains("DB_PASSWORD"),
          "Le fichier contient les identifiants de la base de données en clair.",
          "Supprimer les copies de sauvegarde et changer le mot de passe de la base."),
    Probe("/config.php.bak", "Copie d'un fichier de configuration PHP", Severity.HIGH,
          _contains("<?php"),
          "Le serveur renvoie le code source au lieu de l'exécuter : identifiants potentiellement exposés.",
          "Supprimer les fichiers .bak, .old et ~ du serveur."),
    Probe("/.htpasswd", "Fichier de mots de passe .htpasswd exposé", Severity.HIGH,
          _regex(r"^[^:\s<]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$5\$|\$6\$)"),
          "Les empreintes de mots de passe peuvent être cassées hors ligne.",
          "Placer le fichier hors de la racine web ; Apache bloque normalement les fichiers .ht*."),
    Probe("/phpinfo.php", "Page phpinfo() publique", Severity.MEDIUM,
          _contains("phpinfo()", "PHP License"),
          "Révèle la configuration complète de PHP, les chemins et les variables d'environnement.",
          "Supprimer ce fichier de diagnostic.", mask=False),
    Probe("/info.php", "Page phpinfo() publique", Severity.MEDIUM,
          _contains("phpinfo()", "PHP License"),
          "Révèle la configuration complète de PHP, les chemins et les variables d'environnement.",
          "Supprimer ce fichier de diagnostic.", mask=False),
    Probe("/server-status", "Page server-status d'Apache publique", Severity.MEDIUM,
          _contains("Apache Server Status"),
          "Affiche en temps réel les adresses IP des visiteurs et les URL consultées.",
          "Restreindre mod_status à 127.0.0.1 (Require local).", mask=False),
    Probe("/web.config", "Fichier web.config exposé", Severity.HIGH,
          lambda r: r.status == 200 and _not_html(r) and "<configuration" in r.text,
          "Peut contenir des chaînes de connexion et des clés de chiffrement.",
          "Vérifier la configuration d'IIS, qui doit refuser ce fichier."),
    Probe("/docker-compose.yml", "Fichier docker-compose exposé", Severity.MEDIUM,
          _regex(r"^services:\s*$"),
          "Décrit l'infrastructure et contient parfois des mots de passe.",
          "Ne pas déployer les fichiers d'infrastructure dans le dossier public."),
    Probe("/id_rsa", "Clé privée SSH exposée", Severity.CRITICAL,
          _contains("PRIVATE KEY-----"),
          "Accès direct aux serveurs qui font confiance à cette clé.",
          "Supprimer la clé, la révoquer et en générer une nouvelle."),
    Probe("/actuator/env", "Endpoint Spring Boot Actuator exposé", Severity.HIGH,
          _contains('"propertySources"'),
          "Expose la configuration et les variables d'environnement de l'application.",
          "Limiter les endpoints Actuator exposés (management.endpoints.web.exposure.include=health)."),
]

LISTING_DIRS = ["/uploads/", "/images/", "/files/", "/backup/", "/static/", "/assets/"]
LISTING_MARKERS = ("<title>Index of /", "Directory listing for /", "[To Parent Directory]")

ADMIN_PATHS = [
    ("/phpmyadmin/", Severity.MEDIUM),
    ("/adminer.php", Severity.MEDIUM),
    ("/admin/", Severity.INFO),
    ("/administrator/", Severity.INFO),
    ("/wp-login.php", Severity.INFO),
    ("/user/login", Severity.INFO),
]

SECRET_VALUE = re.compile(r"(?m)^(\s*[\w.\-]+\s*[=:]\s*)(.+)$")


def mask_secrets(text: str) -> str:
    def repl(match: re.Match) -> str:
        value = match.group(2).strip()
        return match.group(1) + (value[:2] + "****" if len(value) > 4 else "****")
    return SECRET_VALUE.sub(repl, text)


def _excerpt(r: HttpResult, mask: bool) -> str:
    if not _not_html(r) and r.body[:4] != b"PK\x03\x04":
        return ""
    raw = r.body[:400]
    if any(b < 9 for b in raw[:64]):
        return f"Contenu binaire ({len(r.body)} octets lus), signature reconnue."
    text = r.text[:300]
    lines = text.splitlines()[:6]
    excerpt = "\n".join(lines)
    return mask_secrets(excerpt) if mask else excerpt


def run(ctx: ScanContext) -> list[Finding]:
    if ctx.client is None:
        raise SkipCheck("client HTTP indisponible")

    base = ctx.base_url
    client = ctx.client

    def fetch(path: str) -> tuple[str, HttpResult | None]:
        try:
            return path, client.get(base + path, follow_redirects=False, max_bytes=200_000)
        except (requests.RequestException, ValueError):
            return path, None

    paths = [p.path for p in PROBES] + LISTING_DIRS + [p for p, _ in ADMIN_PATHS] + ["/robots.txt", "/.well-known/security.txt"]
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = dict(pool.map(fetch, paths))

    findings: list[Finding] = []
    exposed = 0
    for probe in PROBES:
        result = results.get(probe.path)
        if result is not None and probe.match(result):
            exposed += 1
            findings.append(
                Finding(
                    check_id="files" + probe.path.replace("/", ".").replace("..", "."),
                    title=probe.title,
                    category=CAT,
                    severity=probe.severity,
                    description=f"Le fichier {probe.path} est téléchargeable par n'importe qui.",
                    impact=probe.impact,
                    recommendation=probe.recommendation,
                    evidence=f"GET {base}{probe.path} -> HTTP {result.status}\n{_excerpt(result, probe.mask)}".strip(),
                    fix=_BLOCK_FIX,
                    owasp=Owasp.A05,
                    references=probe.references,
                )
            )
    if not exposed:
        findings.append(
            passed(
                "files.sensitive",
                "Aucun fichier sensible exposé",
                CAT,
                f"{len(PROBES)} emplacements courants testés (.git, .env, sauvegardes, phpinfo...).",
            )
        )

    findings.append(_listing(results, base))
    findings.extend(_admin(results, base, ctx))
    findings.extend(_robots(results.get("/robots.txt")))
    findings.append(_security_txt(results.get("/.well-known/security.txt")))
    return [f for f in findings if f is not None]


_BLOCK_FIX = """# Nginx : refuser les fichiers cachés et les sauvegardes
location ~ /\\.(?!well-known) { deny all; }
location ~* \\.(bak|old|sql|zip|tar\\.gz|swp)$ { deny all; }

# Apache (.htaccess)
<FilesMatch "^\\.|\\.(bak|old|sql|zip|swp)$">
    Require all denied
</FilesMatch>"""


def _listing(results: dict, base: str) -> Finding:
    listed = [
        path for path in LISTING_DIRS
        if results.get(path) is not None and results[path].status == 200
        and any(marker in results[path].text for marker in LISTING_MARKERS)
    ]
    if not listed:
        return passed("files.listing", "Listage des répertoires désactivé", CAT, f"{len(LISTING_DIRS)} dossiers courants testés.")
    return Finding(
        check_id="files.listing",
        title="Listage de répertoire activé",
        category=CAT,
        severity=Severity.MEDIUM,
        description="Le serveur affiche la liste des fichiers lorsqu'un dossier n'a pas de page d'index.",
        impact="Des fichiers non destinés au public (documents, sauvegardes, téléversements) deviennent trouvables.",
        recommendation="Désactiver l'indexation automatique des dossiers.",
        evidence="\n".join(f"{base}{p}" for p in listed),
        fix="# Nginx\nautoindex off;\n\n# Apache\nOptions -Indexes",
        owasp=Owasp.A05,
        references=["https://cwe.mitre.org/data/definitions/548.html"],
    )


def _admin(results: dict, base: str, ctx: ScanContext) -> list[Finding]:
    baseline = ctx.baseline_404
    baseline_has_password = baseline is not None and 'type="password"' in baseline.text.lower()
    findings = []
    for path, severity in ADMIN_PATHS:
        r = results.get(path)
        if r is None:
            continue
        has_login = r.status == 200 and "type=\"password\"" in r.text.lower().replace("'", '"')
        basic_auth = r.status == 401 and "basic" in r.headers.get("WWW-Authenticate", "").lower()
        if (has_login and not baseline_has_password) or basic_auth:
            tool = "Outil d'administration de base de données accessible" if severity == Severity.MEDIUM else "Page d'administration accessible publiquement"
            findings.append(
                Finding(
                    check_id="files.admin" + path.replace("/", ".").rstrip("."),
                    title=tool,
                    category=CAT,
                    severity=severity,
                    description=f"Un formulaire d'authentification répond à l'adresse {path}.",
                    impact="Cible directe pour des attaques par force brute ou par réutilisation de mots de passe.",
                    recommendation=(
                        "Restreindre l'accès par adresse IP ou VPN, activer la double authentification "
                        "et limiter le nombre de tentatives."
                    ),
                    evidence=f"GET {base}{path} -> HTTP {r.status}",
                    fix="# Nginx\nlocation /admin/ {\n    allow 203.0.113.10;   # IP de l'administrateur\n    deny all;\n}",
                    owasp=Owasp.A07,
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"],
                )
            )
    return findings


SENSITIVE_ROBOTS = re.compile(r"admin|backup|private|secret|config|sql|old|test|dev|staging|internal|tmp|login", re.I)


def _robots(r: HttpResult | None) -> list[Finding]:
    if r is None or r.status != 200 or not _not_html(r):
        return []
    entries = re.findall(r"(?im)^\s*disallow:\s*(\S+)", r.text)
    interesting = [e for e in entries if SENSITIVE_ROBOTS.search(e)]
    if not interesting:
        return []
    return [
        Finding(
            check_id="files.robots",
            title="robots.txt signale des chemins sensibles",
            category=CAT,
            severity=Severity.INFO,
            description="Le fichier robots.txt est public : les chemins « cachés » aux moteurs de recherche y sont lisibles.",
            impact="Indique à un attaquant où chercher en priorité.",
            recommendation="Protéger ces zones par une authentification plutôt que par robots.txt.",
            evidence="\n".join(f"Disallow: {e}" for e in interesting[:10]),
            owasp=Owasp.A05,
            references=["https://developers.google.com/search/docs/crawling-indexing/robots/intro?hl=fr"],
        )
    ]


def _security_txt(r: HttpResult | None) -> Finding:
    if r is not None and r.status == 200 and "contact:" in r.text.lower() and _not_html(r):
        return passed("files.security_txt", "Fichier security.txt présent", CAT, "Les chercheurs savent comment signaler une faille.")
    return Finding(
        check_id="files.security_txt",
        title="Pas de fichier security.txt",
        category=CAT,
        severity=Severity.INFO,
        description="Aucun contact n'est publié pour signaler une vulnérabilité (RFC 9116).",
        impact="Une personne qui découvre une faille ne sait pas à qui la signaler.",
        recommendation="Publier /.well-known/security.txt avec au minimum les champs Contact et Expires.",
        evidence="/.well-known/security.txt introuvable",
        fix="Contact: mailto:securite@exemple.fr\nExpires: 2027-12-31T23:59:59.000Z\nPreferred-Languages: fr, en",
        references=["https://securitytxt.org/", "https://www.rfc-editor.org/rfc/rfc9116"],
    )
