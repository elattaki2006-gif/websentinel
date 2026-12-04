"""Verification de l'URL + protection SSRF.

Sans ca on pourrait utiliser le scanner pour atteindre le reseau interne
du serveur (127.0.0.1, 169.254.169.254...). La verification est refaite
a chaque redirection.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = ("http", "https")


class TargetError(ValueError):
    """URL refusee : message destine a l'utilisateur."""


@dataclass
class Target:
    url: str
    scheme: str
    host: str
    port: int
    ips: list[str] = field(default_factory=list)
    explicit_scheme: bool = True

    @property
    def site_key(self) -> str:
        """Identifie un site (hote et port non standard) pour comparer ses analyses."""
        default = 443 if self.scheme == "https" else 80
        return self.host if self.port in (80, 443, default) else f"{self.host}:{self.port}"

    @property
    def is_ip(self) -> bool:
        return _parse_ip(self.host) is not None


def _parse_ip(value: str):
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def normalize_url(raw: str) -> tuple[str, bool]:
    """Nettoie l'URL saisie. Retourne (url_normalisee, schema_explicite)."""
    raw = (raw or "").strip()
    if not raw:
        raise TargetError("Saisissez l'adresse du site à analyser.")
    if len(raw) > MAX_URL_LENGTH:
        raise TargetError("L'adresse dépasse 2048 caractères.")
    if any(ch.isspace() for ch in raw) or any(ord(ch) < 32 for ch in raw):
        raise TargetError("L'adresse contient des espaces ou des caractères de contrôle.")

    explicit = "://" in raw
    if not explicit:
        raw = "https://" + raw

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise TargetError("Seules les adresses http:// et https:// sont acceptées.")
    if parts.username or parts.password:
        raise TargetError("L'adresse ne doit pas contenir d'identifiants (utilisateur:motdepasse@).")
    if not parts.hostname:
        raise TargetError("Nom de domaine manquant dans l'adresse.")

    try:
        port = parts.port
    except ValueError as exc:
        raise TargetError("Numéro de port invalide.") from exc

    host = parts.hostname.lower().rstrip(".")
    ip = _parse_ip(host)
    if ip is None:
        if "." not in host and host != "localhost":
            raise TargetError("Nom de domaine incomplet (exemple attendu : monsite.ma).")
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise TargetError("Nom de domaine invalide.") from exc
        netloc_host = host
    else:
        netloc_host = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
        host = ip.compressed

    netloc = netloc_host if port is None else f"{netloc_host}:{port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, "")), explicit


def is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def resolve(host: str, port: int) -> list[str]:
    ip = _parse_ip(host)
    if ip is not None:
        return [ip.compressed]
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetError(f"Le domaine « {host} » n'existe pas ou ne répond pas au DNS.") from exc
    seen: list[str] = []
    for info in infos:
        address = info[4][0].split("%")[0]
        if address not in seen:
            seen.append(address)
    return seen


def check_url_allowed(url: str, allow_private: bool = False) -> list[str]:
    """Verifie qu'une URL pointe uniquement vers des adresses publiques."""
    parts = urlsplit(url)
    if parts.scheme not in ALLOWED_SCHEMES or not parts.hostname:
        raise TargetError("Redirection vers une adresse non prise en charge.")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    ips = resolve(parts.hostname, port)
    if not allow_private:
        blocked = [ip for ip in ips if not is_public_ip(ip)]
        if blocked:
            raise TargetError(
                f"L'adresse « {parts.hostname} » pointe vers un réseau privé ou local "
                f"({', '.join(blocked)}). L'analyse est refusée pour éviter une attaque SSRF."
            )
    return ips


def validate_target(raw: str, allow_private: bool = False) -> Target:
    url, explicit = normalize_url(raw)
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    ips = check_url_allowed(url, allow_private)
    return Target(
        url=url,
        scheme=parts.scheme,
        host=parts.hostname or "",
        port=port,
        ips=ips,
        explicit_scheme=explicit,
    )
