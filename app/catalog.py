# liste des tests affichee sur la page Documentation

CATALOG = [
    {
        "id": "tls",
        "label": "HTTPS et certificat",
        "intro": "Le chiffrement protège les échanges entre le visiteur et le serveur.",
        "items": [
            ("Disponibilité de HTTPS et redirection depuis HTTP", "Moyenne à élevée"),
            ("Validité du certificat : autorité reconnue, domaine, date d'expiration", "Faible à critique"),
            ("Refus des versions obsolètes TLS 1.0 et TLS 1.1", "Moyenne"),
        ],
    },
    {
        "id": "headers",
        "label": "En-têtes de sécurité",
        "intro": "Instructions envoyées au navigateur pour limiter les attaques côté client.",
        "items": [
            ("Strict-Transport-Security (HSTS) et sa durée", "Faible à moyenne"),
            ("Content-Security-Policy et directives dangereuses (unsafe-inline, unsafe-eval)", "Faible à moyenne"),
            ("Protection anti-clickjacking (X-Frame-Options ou frame-ancestors)", "Moyenne"),
            ("X-Content-Type-Options, Referrer-Policy", "Faible"),
            ("Permissions-Policy, Cross-Origin-Opener-Policy, X-XSS-Protection", "Information"),
        ],
    },
    {
        "id": "cookies",
        "label": "Cookies",
        "intro": "Les cookies de session sont la cible principale d'un vol de compte.",
        "items": [
            ("Attribut Secure sur un site HTTPS", "Moyenne à élevée"),
            ("Attribut HttpOnly sur les cookies de session", "Moyenne"),
            ("Attribut SameSite et combinaison SameSite=None sans Secure", "Faible à moyenne"),
        ],
    },
    {
        "id": "disclosure",
        "label": "Fuites d'informations",
        "intro": "Tout ce qui aide un attaquant à identifier les logiciels et leurs versions.",
        "items": [
            ("Version du serveur dans l'en-tête Server", "Faible"),
            ("En-têtes X-Powered-By, X-AspNet-Version et équivalents", "Faible"),
            ("Balise meta generator avec version du CMS", "Faible"),
            ("Traces d'erreur, mode debug, erreurs SQL sur une page inexistante", "Faible à critique"),
        ],
    },
    {
        "id": "content",
        "label": "Contenu de la page",
        "intro": "Analyse statique du HTML et des scripts renvoyés au navigateur.",
        "items": [
            ("Contenu mixte : ressources HTTP sur une page HTTPS", "Faible à moyenne"),
            ("Formulaires de connexion en GET ou vers une adresse HTTP", "Moyenne à élevée"),
            ("Formulaires POST sans jeton anti-CSRF apparent", "Faible"),
            ("Scripts tiers sans contrôle d'intégrité (SRI)", "Faible"),
            ("Bibliothèques vulnérables : jQuery, Bootstrap, AngularJS, Lodash, Moment.js", "Faible à moyenne"),
            ("Secrets dans le code source : clés AWS, Stripe, GitHub, JWT, clés privées", "Faible à critique"),
            ("Commentaires HTML révélant des informations internes", "Faible"),
        ],
    },
    {
        "id": "cors",
        "label": "Politique CORS",
        "intro": "Détermine quels sites tiers peuvent lire les réponses du serveur.",
        "items": [
            ("Origine arbitraire renvoyée telle quelle, avec ou sans cookies", "Faible à critique"),
            ("Origine « null » acceptée", "Moyenne à élevée"),
        ],
    },
    {
        "id": "methods",
        "label": "Méthodes HTTP",
        "intro": "Seules OPTIONS et TRACE sont envoyées : aucune requête ne modifie le serveur.",
        "items": [
            ("Méthodes PUT, DELETE, WebDAV annoncées par l'en-tête Allow", "Faible"),
            ("Méthode TRACE active (Cross-Site Tracing)", "Moyenne"),
        ],
    },
    {
        "id": "files",
        "label": "Fichiers sensibles",
        "intro": "Une trentaine d'emplacements courants, validés par signature de contenu pour éviter les faux positifs.",
        "items": [
            ("Dépôts .git et .svn, fichier .env, clés privées", "Élevée à critique"),
            ("Sauvegardes et exports SQL, copies de fichiers de configuration", "Élevée à critique"),
            ("phpinfo(), server-status, Spring Actuator", "Moyenne à élevée"),
            ("Listage de répertoires", "Moyenne"),
            ("Interfaces d'administration publiques, robots.txt, security.txt", "Information à moyenne"),
        ],
    },
    {
        "id": "dns",
        "label": "DNS et e-mail",
        "intro": "Protège le nom de domaine contre l'usurpation dans les e-mails d'hameçonnage.",
        "items": [
            ("Enregistrement SPF unique et terminé par -all ou ~all", "Faible à élevée"),
            ("Politique DMARC en mode quarantine ou reject", "Faible"),
            ("Enregistrement CAA limitant les autorités de certification", "Information"),
        ],
    },
]
