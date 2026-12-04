# Fonctionnement de WebSentinel

## Déroulement d'un scan

1. L'utilisateur envoie l'URL depuis le formulaire (avec le jeton CSRF et la case d'autorisation cochée).
2. `target.py` vérifie l'URL : http/https uniquement, pas d'identifiants dans l'URL, puis résolution DNS. Si une des IP obtenues est privée ou locale, le scan est refusé (protection SSRF).
3. `scan_manager.py` crée le scan en base et le lance dans un thread. La page de progression interroge `/api/analyses/<id>` toutes les 700 ms pour afficher l'avancement.
4. `engine.py` charge la page d'accueil (en suivant les redirections, chacune est revérifiée), puis une page qui n'existe pas. Cette deuxième page sert à repérer les pages d'erreur qui affichent des traces et les serveurs qui répondent 200 pour tout.
5. Chaque module de `checks/` reçoit les mêmes données et renvoie une liste d'alertes (ou de contrôles OK). Si un module plante, il est marqué comme ignoré mais le scan continue.
6. `scoring.py` calcule la note, le rapport est enregistré en JSON dans SQLite.

Si le certificat du site est invalide, la page est rechargée sans vérification TLS pour pouvoir continuer le scan, et le problème de certificat apparaît dans les alertes.

## Les modules

**https_tls** : HTTPS disponible et forcé, redirection HTTP vers HTTPS, certificat (expiré, auto-signé, mauvais domaine, expiration proche), TLS 1.0 / 1.1 acceptés.

**headers** : HSTS (présence et durée), Content-Security-Policy (absente, en mode report-only, ou avec unsafe-inline / unsafe-eval / *), protection clickjacking (X-Frame-Options ou frame-ancestors), X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, X-XSS-Protection obsolète.

**cookies** : Secure, HttpOnly (pour les cookies qui ressemblent à une session), SameSite, SameSite=None sans Secure.

**disclosure** : version du serveur dans l'en-tête Server, X-Powered-By et équivalents, balise meta generator, messages d'erreur (trace Python, mode debug Django/Laravel, erreurs PHP, erreurs SQL...). Ce module remplit aussi la liste des technologies détectées.

**content** : contenu mixte, formulaires de connexion en GET ou vers HTTP, formulaires POST sans jeton CSRF, scripts externes sans SRI, librairies vulnérables (jQuery < 3.5.0, Bootstrap < 3.4.1 et 4.x < 4.3.1, AngularJS 1.x, Lodash < 4.17.21, Moment.js < 2.29.4), secrets dans le code (clés AWS, Stripe, GitHub, Slack, JWT, clés privées, mots de passe en dur), commentaires HTML sensibles.

**cors** : envoie une requête avec une fausse origine puis avec `Origin: null`, et regarde si le serveur les accepte (surtout avec `Access-Control-Allow-Credentials: true`).

**methods** : en-tête Allow renvoyé par OPTIONS, et test de TRACE avec un en-tête marqueur.

**sensitive_files** : une vingtaine de fichiers (.git/HEAD, .git/config, .env, .svn, .DS_Store, backup.zip, backup.sql, dump.sql, wp-config.php.bak, .htpasswd, phpinfo.php, server-status, web.config, docker-compose.yml, id_rsa, actuator/env), listage de dossiers, pages d'admin, robots.txt et security.txt. Un fichier n'est signalé que si son contenu correspond à ce qu'on attend (par exemple `ref: refs/` pour .git/HEAD ou l'en-tête `PK` pour un zip).

**dns_email** : SPF, DMARC et CAA (nécessite dnspython).

## Ajouter un module

Il suffit d'écrire une fonction `run(ctx)` qui renvoie une liste de `Finding`, par exemple :

```python
from ..models import Category, Finding, Owasp, Severity, passed

def run(ctx):
    value = ctx.page.headers.get("Cross-Origin-Resource-Policy")
    if value:
        return [passed("headers.corp", "CORP défini", Category.HEADERS)]
    return [Finding(
        check_id="headers.corp",
        title="Cross-Origin-Resource-Policy absent",
        category=Category.HEADERS,
        severity=Severity.INFO,
        description="...",
        recommendation="...",
        owasp=Owasp.A05,
    )]
```

Puis l'ajouter dans la liste `CHECKS` de `app/scanner/checks/__init__.py`. Pour le tester sans réseau, la fixture `make_ctx` des tests crée un faux contexte avec les en-têtes et le HTML qu'on veut.

Règles que j'ai suivies pour tous les modules :

- ne jamais envoyer de requête qui modifie quelque chose sur le serveur
- vérifier le contenu de la réponse, pas seulement le code HTTP
- masquer les secrets dans le champ `evidence`

## Format du rapport JSON

Le JSON exporté contient :

- `target` : URL saisie, URL finale après redirections, IP
- `score` : `value` (0 à 100), `grade`, `label`, et `capped_by` si la note a été plafonnée
- `counts` : nombre d'alertes par gravité et nombre de contrôles OK
- `categories` : résumé par module
- `findings` : les alertes (titre, gravité, description, impact, recommandation, preuve, exemple de correction, catégorie OWASP, liens)
- `passed` : les contrôles OK
- `skipped` : les modules non exécutés et pourquoi
- `info` : code HTTP, temps de réponse, en-têtes reçus, certificat, technologies, cookies

## Choix techniques

- Flask + SQLite : simple à installer, rien d'autre à lancer.
- Threads au lieu de Celery : un scan prend quelques secondes et attend surtout le réseau, un pool de threads suffit. Par contre l'appli doit tourner dans un seul processus.
- Pas de framework JS ni de CDN : comme ça la CSP peut rester stricte (`script-src 'self'`).
- Le moteur de scan ne dépend pas de Flask, il est utilisé à la fois par le site, par `scan_cli.py` et par les tests.
