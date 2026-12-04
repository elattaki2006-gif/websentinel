"""HTTPS, redirection HTTP -> HTTPS, certificat et versions TLS."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
from urllib.parse import urlsplit

import requests

from ..context import ScanContext
from ..models import Category, Finding, Owasp, Severity, passed

CAT = Category.TLS
REFS_TLS = [
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    "https://ssl-config.mozilla.org/",
]


def run(ctx: ScanContext) -> list[Finding]:
    if not ctx.is_https:
        return _check_plain_http(ctx)

    findings: list[Finding] = []
    parts = urlsplit(ctx.final_url)
    host = parts.hostname or ctx.target.host
    port = parts.port or 443

    cert_info, error = inspect_certificate(host, port, ctx.timeout)
    ctx.info["tls"] = cert_info
    findings.extend(_certificate_findings(cert_info, error))
    findings.extend(_protocol_findings(host, port, ctx.timeout, cert_info))
    findings.append(_check_http_redirect(ctx, host))
    return [f for f in findings if f is not None]


# HTTP seul

def _check_plain_http(ctx: ScanContext) -> list[Finding]:
    https_url = "https://" + ctx.target.host + "/"
    https_available = False
    if ctx.client is not None:
        try:
            ctx.client.get(https_url, verify=False, max_bytes=1024)
            https_available = True
        except (requests.RequestException, ValueError):
            https_available = False

    if https_available:
        return [
            Finding(
                check_id="tls.http_not_forced",
                title="Le site reste accessible en HTTP non chiffré",
                category=CAT,
                severity=Severity.HIGH,
                description=(
                    "Une version HTTPS existe, mais la page analysée est servie en HTTP "
                    "sans redirection automatique."
                ),
                impact=(
                    "Sur un réseau public (Wi-Fi, opérateur), les échanges peuvent être lus "
                    "ou modifiés par un tiers : vol de session, injection de contenu."
                ),
                recommendation="Rediriger tout le trafic HTTP vers HTTPS (code 301) puis activer HSTS.",
                evidence=f"{ctx.final_url} répond en HTTP, {https_url} est disponible.",
                fix=_REDIRECT_FIX,
                owasp=Owasp.A02,
                references=REFS_TLS,
            )
        ]

    return [
        Finding(
            check_id="tls.no_https",
            title="Aucun chiffrement HTTPS",
            category=CAT,
            severity=Severity.HIGH,
            description="Le site n'est disponible qu'en HTTP : aucune donnée échangée n'est chiffrée.",
            impact=(
                "Identifiants, cookies et formulaires circulent en clair. Les navigateurs "
                "affichent le site comme « Non sécurisé »."
            ),
            recommendation=(
                "Installer un certificat TLS (gratuit avec Let's Encrypt et certbot), "
                "puis rediriger HTTP vers HTTPS."
            ),
            evidence=f"Connexion HTTPS impossible sur {https_url}",
            fix="sudo certbot --nginx -d exemple.fr -d www.exemple.fr",
            owasp=Owasp.A02,
            references=REFS_TLS + ["https://letsencrypt.org/fr/getting-started/"],
        )
    ]


_REDIRECT_FIX = """# Nginx
server {
    listen 80;
    server_name exemple.fr www.exemple.fr;
    return 301 https://$host$request_uri;
}

# Apache (.htaccess)
RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]"""


def _check_http_redirect(ctx: ScanContext, host: str) -> Finding | None:
    if ctx.client is None:
        return None
    http_url = f"http://{host}/"
    try:
        result = ctx.client.get(http_url, follow_redirects=False, max_bytes=2048)
    except (requests.RequestException, ValueError):
        return passed(
            "tls.http_redirect",
            "Port HTTP fermé ou inaccessible",
            CAT,
            "Le site n'accepte pas de connexion HTTP non chiffrée.",
        )
    location = result.headers.get("Location", "")
    if result.status in (301, 302, 307, 308) and location.lower().startswith("https://"):
        return passed(
            "tls.http_redirect",
            "Redirection HTTP vers HTTPS",
            CAT,
            "Les visiteurs arrivant en HTTP sont renvoyés vers la version chiffrée.",
            evidence=f"{http_url} -> {result.status} {location}",
        )
    return Finding(
        check_id="tls.http_redirect",
        title="Pas de redirection de HTTP vers HTTPS",
        category=CAT,
        severity=Severity.MEDIUM,
        description="La version HTTP du site répond sans renvoyer vers HTTPS.",
        impact="Un visiteur qui tape l'adresse sans « https:// » navigue sans chiffrement.",
        recommendation="Configurer une redirection permanente (301) de HTTP vers HTTPS.",
        evidence=f"{http_url} -> HTTP {result.status}" + (f", Location: {location}" if location else ""),
        fix=_REDIRECT_FIX,
        owasp=Owasp.A02,
        references=REFS_TLS,
    )


# certificat

def inspect_certificate(host: str, port: int, timeout: float) -> tuple[dict, str | None]:
    """Etablit une connexion TLS verifiee et retourne les details du certificat."""
    info: dict = {"host": host, "port": port}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                info.update(_describe_cert(tls.getpeercert()))
                info["protocol"] = tls.version()
                info["cipher"] = tls.cipher()[0] if tls.cipher() else None
                info["valid"] = True
                return info, None
    except ssl.SSLCertVerificationError as exc:
        info["valid"] = False
        info.update(_describe_unverified(host, port, timeout))
        return info, exc.verify_message or str(exc)
    except (ssl.SSLError, OSError) as exc:
        info["valid"] = False
        return info, f"Négociation TLS impossible : {exc}"


def _describe_cert(cert: dict) -> dict:
    def flatten(items) -> dict:
        out = {}
        for rdn in items or ():
            for key, value in rdn:
                out[key] = value
        return out

    subject = flatten(cert.get("subject"))
    issuer = flatten(cert.get("issuer"))
    not_after = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
    not_before = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), dt.timezone.utc)
    san = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
    return {
        "subject": subject.get("commonName", ""),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": (not_after - dt.datetime.now(dt.timezone.utc)).days,
        "san": san[:20],
    }


def _describe_unverified(host: str, port: int, timeout: float) -> dict:
    """Recupere le certificat sans le verifier, pour l'afficher dans le rapport."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                details = {"protocol": tls.version(), "cipher": tls.cipher()[0] if tls.cipher() else None}
    except (ssl.SSLError, OSError):
        return {}
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        cert = x509.load_der_x509_certificate(der)

        def first(name, oid):
            values = name.get_attributes_for_oid(oid)
            return values[0].value if values else ""

        not_after = cert.not_valid_after_utc
        details.update(
            {
                "subject": first(cert.subject, NameOID.COMMON_NAME),
                "issuer": first(cert.issuer, NameOID.ORGANIZATION_NAME) or first(cert.issuer, NameOID.COMMON_NAME),
                "not_before": cert.not_valid_before_utc.isoformat(),
                "not_after": not_after.isoformat(),
                "days_left": (not_after - dt.datetime.now(dt.timezone.utc)).days,
                "self_signed": cert.issuer == cert.subject,
            }
        )
    except Exception:  # module cryptography absent ou certificat illisible
        pass
    return details


def _certificate_findings(info: dict, error: str | None) -> list[Finding]:
    if error:
        message = error.lower()
        if "expired" in message:
            severity, title = Severity.CRITICAL, "Certificat TLS expiré"
        elif "self-signed" in message or "self signed" in message or info.get("self_signed"):
            severity, title = Severity.HIGH, "Certificat TLS auto-signé"
        elif "hostname" in message or "mismatch" in message:
            severity, title = Severity.HIGH, "Certificat TLS émis pour un autre domaine"
        else:
            severity, title = Severity.HIGH, "Certificat TLS non reconnu"
        return [
            Finding(
                check_id="tls.certificate",
                title=title,
                category=CAT,
                severity=severity,
                description="Le navigateur ne peut pas vérifier l'identité du serveur.",
                impact=(
                    "Les visiteurs voient un avertissement de sécurité. Les utilisateurs habitués "
                    "à ignorer ces alertes deviennent vulnérables à une interception (attaque de "
                    "l'homme du milieu)."
                ),
                recommendation=(
                    "Utiliser un certificat délivré par une autorité reconnue, couvrant le nom de "
                    "domaine exact, et automatiser son renouvellement."
                ),
                evidence=error,
                fix="sudo certbot renew --dry-run   # vérifie le renouvellement automatique",
                owasp=Owasp.A02,
                references=REFS_TLS,
            )
        ]

    days = info.get("days_left")
    if days is None:
        return []
    if days < 15:
        return [
            Finding(
                check_id="tls.expiry",
                title=f"Le certificat expire dans {days} jour(s)",
                category=CAT,
                severity=Severity.MEDIUM,
                description="Le certificat arrive à échéance très prochainement.",
                impact="À expiration, le site devient inaccessible sans avertissement bloquant.",
                recommendation="Renouveler le certificat et vérifier que le renouvellement est automatisé.",
                evidence=f"Expiration : {info.get('not_after')}",
                owasp=Owasp.A02,
                references=REFS_TLS,
            )
        ]
    if days < 30:
        return [
            Finding(
                check_id="tls.expiry",
                title=f"Le certificat expire dans {days} jours",
                category=CAT,
                severity=Severity.LOW,
                description="Le certificat expire dans moins d'un mois.",
                impact="Risque d'interruption si le renouvellement automatique échoue.",
                recommendation="Vérifier la tâche de renouvellement (certbot renew, cron, systemd timer).",
                evidence=f"Expiration : {info.get('not_after')}",
                owasp=Owasp.A02,
                references=REFS_TLS,
            )
        ]
    return [
        passed(
            "tls.certificate",
            "Certificat TLS valide",
            CAT,
            f"Délivré par {info.get('issuer') or 'une autorité reconnue'}, valide encore {days} jours.",
        )
    ]


# protocoles

def accepts_protocol(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    """True si le serveur accepte la version, False sinon, None si non testable localement."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.minimum_version = version
        context.maximum_version = version
        context.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host):
                return True
    except ssl.SSLError as exc:
        if "NO_PROTOCOLS_AVAILABLE" in str(exc).upper() or "UNSUPPORTED_PROTOCOL" == getattr(exc, "reason", ""):
            return None
        return False
    except OSError:
        return None


def _protocol_findings(host: str, port: int, timeout: float, info: dict) -> list[Finding]:
    findings: list[Finding] = []
    negotiated = info.get("protocol")
    if negotiated in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(
            Finding(
                check_id="tls.negotiated",
                title=f"Protocole négocié obsolète ({negotiated})",
                category=CAT,
                severity=Severity.HIGH,
                description="Le serveur choisit par défaut une version de TLS dépréciée.",
                impact="Ces versions présentent des faiblesses cryptographiques connues (BEAST, POODLE).",
                recommendation="N'autoriser que TLS 1.2 et TLS 1.3.",
                evidence=f"Protocole négocié : {negotiated}",
                fix=_TLS_FIX,
                owasp=Owasp.A02,
                references=REFS_TLS,
            )
        )

    legacy = []
    tested = False
    for label, version in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        result = accepts_protocol(host, port, version, timeout)
        if result is not None:
            tested = True
        if result:
            legacy.append(label)
    info["legacy_protocols"] = legacy

    if legacy:
        findings.append(
            Finding(
                check_id="tls.legacy",
                title="Versions TLS obsolètes acceptées",
                category=CAT,
                severity=Severity.MEDIUM,
                description=f"Le serveur accepte encore {', '.join(legacy)}, dépréciés depuis 2021 (RFC 8996).",
                impact="Un attaquant en position d'interception peut forcer une connexion moins sûre.",
                recommendation="Désactiver TLS 1.0 et 1.1 dans la configuration du serveur.",
                evidence="Poignée de main réussie avec : " + ", ".join(legacy),
                fix=_TLS_FIX,
                owasp=Owasp.A02,
                references=REFS_TLS + ["https://datatracker.ietf.org/doc/html/rfc8996"],
            )
        )
    elif tested:
        findings.append(
            passed(
                "tls.legacy",
                "Seules les versions modernes de TLS sont acceptées",
                CAT,
                f"TLS 1.0 et 1.1 sont refusés. Protocole négocié : {negotiated or 'inconnu'}.",
            )
        )
    return findings


_TLS_FIX = """# Nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;

# Apache
SSLProtocol -all +TLSv1.2 +TLSv1.3"""
