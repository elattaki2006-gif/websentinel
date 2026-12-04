"""SPF / DMARC / CAA. Besoin de dnspython, sinon le module est ignore."""

from __future__ import annotations

from ..context import ScanContext
from ..models import Category, Finding, Severity, SkipCheck, passed

try:
    import dns.exception
    import dns.resolver

    HAS_DNSPYTHON = True
except ImportError:  # pragma: no cover - depend de l'environnement
    HAS_DNSPYTHON = False

CAT = Category.DNS
REFS_EMAIL = [
    "https://www.rfc-editor.org/rfc/rfc7208",
    "https://dmarc.org/overview/",
]


def evaluate_spf(records: list[str]) -> Finding:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    fix = 'exemple.fr.  IN TXT  "v=spf1 include:_spf.fournisseur-mail.fr -all"'
    if not spf:
        return Finding(
            check_id="dns.spf",
            title="Aucun enregistrement SPF",
            category=CAT,
            severity=Severity.LOW,
            description="Le domaine ne déclare pas quels serveurs sont autorisés à envoyer des e-mails en son nom.",
            impact="N'importe qui peut envoyer des e-mails qui semblent provenir de ce domaine (hameçonnage).",
            recommendation="Publier un enregistrement SPF se terminant par -all, ou « v=spf1 -all » si le domaine n'envoie aucun e-mail.",
            evidence="Aucun enregistrement TXT commençant par v=spf1",
            fix=fix,
            references=REFS_EMAIL,
        )
    if len(spf) > 1:
        return Finding(
            check_id="dns.spf",
            title="Plusieurs enregistrements SPF",
            category=CAT,
            severity=Severity.MEDIUM,
            description="La RFC 7208 n'autorise qu'un seul enregistrement SPF : les serveurs de réception le considèrent invalide.",
            impact="La protection SPF est ignorée.",
            recommendation="Fusionner les enregistrements en un seul.",
            evidence="\n".join(spf),
            fix=fix,
            references=REFS_EMAIL,
        )
    record = spf[0]
    lowered = record.lower()
    if "+all" in lowered or lowered.rstrip().endswith(" all"):
        return Finding(
            check_id="dns.spf",
            title="SPF autorise tous les serveurs (+all)",
            category=CAT,
            severity=Severity.HIGH,
            description="La règle finale accepte n'importe quel expéditeur.",
            impact="Le SPF est inopérant : l'usurpation du domaine est validée par les filtres.",
            recommendation="Remplacer +all par -all (rejet) ou ~all (marquage).",
            evidence=record,
            fix=fix,
            references=REFS_EMAIL,
        )
    if "?all" in lowered or "all" not in lowered:
        return Finding(
            check_id="dns.spf",
            title="SPF en mode neutre",
            category=CAT,
            severity=Severity.LOW,
            description="La politique ne demande aucune action pour les expéditeurs non autorisés.",
            impact="Protection faible contre l'usurpation.",
            recommendation="Terminer l'enregistrement par -all ou ~all.",
            evidence=record,
            fix=fix,
            references=REFS_EMAIL,
        )
    return passed("dns.spf", "Enregistrement SPF valide", CAT, "Les serveurs d'envoi autorisés sont déclarés.", record)


def evaluate_dmarc(records: list[str]) -> Finding:
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    fix = '_dmarc.exemple.fr.  IN TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@exemple.fr"'
    if not dmarc:
        return Finding(
            check_id="dns.dmarc",
            title="Aucune politique DMARC",
            category=CAT,
            severity=Severity.LOW,
            description="Le domaine ne précise pas comment traiter un e-mail qui échoue aux contrôles SPF et DKIM.",
            impact="Les messages usurpant le domaine peuvent arriver en boîte de réception.",
            recommendation="Publier un enregistrement DMARC, d'abord en p=none avec rapports, puis en p=quarantine ou p=reject.",
            evidence="Aucun enregistrement TXT sur _dmarc",
            fix=fix,
            references=REFS_EMAIL,
        )
    record = dmarc[0]
    policy = ""
    for part in record.split(";"):
        key, _, value = part.strip().partition("=")
        if key.strip().lower() == "p":
            policy = value.strip().lower()
    if policy in ("quarantine", "reject"):
        return passed("dns.dmarc", f"Politique DMARC active (p={policy})", CAT, "Les e-mails usurpés sont filtrés.", record)
    return Finding(
        check_id="dns.dmarc",
        title="DMARC en mode observation uniquement",
        category=CAT,
        severity=Severity.LOW,
        description=f"La politique vaut p={policy or 'non définie'} : aucun message n'est bloqué.",
        impact="Les e-mails usurpés sont seulement signalés, pas filtrés.",
        recommendation="Passer progressivement à p=quarantine puis p=reject après analyse des rapports.",
        evidence=record,
        fix=fix,
        references=REFS_EMAIL,
    )


def evaluate_caa(records: list[str]) -> Finding:
    if records:
        return passed("dns.caa", "Enregistrement CAA présent", CAT, "Seules certaines autorités peuvent émettre un certificat.", "\n".join(records[:5]))
    return Finding(
        check_id="dns.caa",
        title="Aucun enregistrement CAA",
        category=CAT,
        severity=Severity.INFO,
        description="Toutes les autorités de certification peuvent émettre un certificat pour ce domaine.",
        impact="Réduit la protection contre l'émission frauduleuse d'un certificat.",
        recommendation="Déclarer l'autorité utilisée (par exemple Let's Encrypt).",
        evidence="Aucun enregistrement CAA",
        fix='exemple.fr.  IN CAA  0 issue "letsencrypt.org"',
        references=["https://letsencrypt.org/fr/docs/caa/"],
    )


def _query(resolver, name: str, rtype: str) -> list[str]:
    try:
        answers = resolver.resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    if rtype == "TXT":
        return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answers]
    return [r.to_text() for r in answers]


def run(ctx: ScanContext) -> list[Finding]:
    if ctx.target.is_ip:
        raise SkipCheck("la cible est une adresse IP, sans nom de domaine")
    if not HAS_DNSPYTHON:
        raise SkipCheck("le paquet dnspython n'est pas installé (pip install dnspython)")
    host = ctx.target.host
    domain = host[4:] if host.startswith("www.") else host
    if domain == "localhost":
        raise SkipCheck("domaine local")
    resolver = dns.resolver.Resolver()
    resolver.lifetime = ctx.timeout
    try:
        txt = _query(resolver, domain, "TXT")
        dmarc = _query(resolver, "_dmarc." + domain, "TXT")
        caa = _query(resolver, domain, "CAA")
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
        raise SkipCheck(f"serveurs DNS injoignables ({exc.__class__.__name__})") from exc
    return [evaluate_spf(txt), evaluate_dmarc(dmarc), evaluate_caa(caa)]
