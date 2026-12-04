# liste des modules de scan, dans l'ordre d'execution

from dataclasses import dataclass
from typing import Callable

from . import content, cookies, cors, disclosure, dns_email, headers, https_tls, methods, sensitive_files


@dataclass(frozen=True)
class CheckSpec:
    id: str
    label: str
    run: Callable
    profiles: tuple[str, ...]


QUICK_AND_FULL = ("quick", "full")
FULL_ONLY = ("full",)

CHECKS = [
    CheckSpec("tls", "Chiffrement HTTPS et certificat", https_tls.run, QUICK_AND_FULL),
    CheckSpec("headers", "En-têtes de sécurité HTTP", headers.run, QUICK_AND_FULL),
    CheckSpec("cookies", "Attributs des cookies", cookies.run, QUICK_AND_FULL),
    CheckSpec("disclosure", "Fuites d'informations techniques", disclosure.run, QUICK_AND_FULL),
    CheckSpec("content", "Analyse du code de la page", content.run, QUICK_AND_FULL),
    CheckSpec("cors", "Politique CORS", cors.run, FULL_ONLY),
    CheckSpec("methods", "Méthodes HTTP autorisées", methods.run, FULL_ONLY),
    CheckSpec("files", "Fichiers et dossiers sensibles", sensitive_files.run, FULL_ONLY),
    CheckSpec("dns", "DNS et sécurité des e-mails", dns_email.run, FULL_ONLY),
]


def checks_for(profile: str) -> list[CheckSpec]:
    return [c for c in CHECKS if profile in c.profiles]
