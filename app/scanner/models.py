"""Classes de base (Finding, gravites, categories)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


class Severity:
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
    LABELS = {
        CRITICAL: "Critique",
        HIGH: "Élevée",
        MEDIUM: "Moyenne",
        LOW: "Faible",
        INFO: "Information",
    }
    ALL = (CRITICAL, HIGH, MEDIUM, LOW, INFO)


class Category:
    TLS = "tls"
    HEADERS = "headers"
    COOKIES = "cookies"
    DISCLOSURE = "disclosure"
    CONTENT = "content"
    CORS = "cors"
    METHODS = "methods"
    FILES = "files"
    DNS = "dns"

    LABELS = {
        TLS: "HTTPS et certificat",
        HEADERS: "En-têtes de sécurité",
        COOKIES: "Cookies",
        DISCLOSURE: "Fuites d'informations",
        CONTENT: "Contenu de la page",
        CORS: "Politique CORS",
        METHODS: "Méthodes HTTP",
        FILES: "Fichiers sensibles",
        DNS: "DNS et e-mail",
    }


class Owasp:
    """Correspondance avec l'OWASP Top 10 (edition 2021)."""

    A01 = "A01:2021 Broken Access Control"
    A02 = "A02:2021 Cryptographic Failures"
    A03 = "A03:2021 Injection"
    A05 = "A05:2021 Security Misconfiguration"
    A06 = "A06:2021 Vulnerable and Outdated Components"
    A07 = "A07:2021 Identification and Authentication Failures"
    A08 = "A08:2021 Software and Data Integrity Failures"


@dataclass
class Finding:
    """Resultat d'un controle : un probleme detecte ou un controle conforme."""

    check_id: str
    title: str
    category: str
    severity: str = Severity.INFO
    passed: bool = False
    description: str = ""
    impact: str = ""
    recommendation: str = ""
    evidence: str = ""
    fix: str = ""
    owasp: str = ""
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity_label"] = "Conforme" if self.passed else Severity.LABELS[self.severity]
        data["category_label"] = Category.LABELS.get(self.category, self.category)
        return data


def passed(check_id: str, title: str, category: str, description: str = "", evidence: str = "") -> Finding:
    """Raccourci pour declarer un controle conforme."""
    return Finding(
        check_id=check_id,
        title=title,
        category=category,
        passed=True,
        description=description,
        evidence=evidence,
    )


class SkipCheck(Exception):
    """Levee par un controle qui ne peut pas s'executer (module absent, cible incompatible...)."""


class ScanError(Exception):
    """Erreur bloquante : la cible ne peut pas etre analysee."""
