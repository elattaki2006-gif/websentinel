# WebSentinel

Scanner de sécurité web que j'ai développé pour mon projet de licence en cybersécurité (FST Marrakech).

L'idée : on donne l'URL d'un site et l'outil cherche les problèmes de sécurité visibles de l'extérieur (mauvaise config HTTPS, en-têtes manquants, cookies mal protégés, fichiers oubliés sur le serveur comme `.git` ou `.env`, librairies JS vulnérables...). À la fin on obtient une note de A+ à F et la liste des alertes, avec pour chacune le risque et comment la corriger.

Le scan est **passif** : l'outil ne fait aucune attaque (pas d'injection SQL, pas de brute force), il lit seulement ce que le serveur renvoie.

Site : [elattaki2006-gif.github.io/websentinel](https://elattaki2006-gif.github.io/websentinel/) (page de présentation + démo)

La démo est une version statique : les rapports viennent de vrais scans du site vulnérable fourni dans `demo/`, mais pour scanner un autre site il faut installer le projet (voir plus bas).

![Tableau de bord](docs/screenshots/accueil.png)

## Fonctionnalités

- scan rapide (page d'accueil seulement) ou complet
- 9 modules : HTTPS/TLS, en-têtes de sécurité, cookies, fuites d'infos, analyse du HTML, CORS, méthodes HTTP, fichiers sensibles, DNS (SPF, DMARC, CAA)
- suivi du scan en direct (avancement de chaque module + logs)
- rapport avec note, score sur 100 et alertes classées par gravité, liées à l'OWASP Top 10 2021
- exemple de correction pour chaque alerte (config Nginx / Apache / PHP)
- export JSON et impression en PDF
- historique des scans et comparaison avec le scan précédent du même site
- version en ligne de commande
- un site volontairement vulnérable pour tester (dossier `demo/`)
- tests avec pytest

## Captures

Résultat d'un scan :

![Résultat](docs/screenshots/rapport-haut.png)

Détail d'une alerte :

![Alerte](docs/screenshots/rapport-constats.png)

Scan en cours :

![Scan en cours](docs/screenshots/progression.png)

## Installation

Il faut Python 3.10 ou plus.

```bash
git clone https://github.com/elattaki2006-gif/websentinel.git
cd websentinel
python -m venv .venv

# Windows
.venv\Scripts\activate
# Linux / Mac
source .venv/bin/activate

pip install -r requirements.txt
python run.py
```

Puis ouvrir http://127.0.0.1:5000

## Tester avec le site vulnérable

Par défaut l'outil refuse de scanner les adresses locales (127.0.0.1, 192.168.x.x...) pour éviter les attaques SSRF. Pour la démo il faut donc le lancer avec `--allow-private`.

Terminal 1 :

```bash
python demo/vulnerable_site.py
```

Terminal 2 :

```bash
python run.py --allow-private
```

Ensuite scanner `http://127.0.0.1:8081`. Résultat attendu : note F avec 34 alertes dont 5 critiques (dossier .git exposé, fichier .env, dump SQL, CORS mal configuré...).

Pour tester la partie certificat : `python demo/vulnerable_site.py --https` lance la même démo sur https://127.0.0.1:8443 avec un certificat auto-signé.

On peut aussi scanner WebSentinel lui-même (`http://127.0.0.1:5000`) : il a la note B, la seule alerte est l'absence de HTTPS (normal en local).

## En ligne de commande

```bash
python scan_cli.py monsite.ma
python scan_cli.py https://monsite.ma --profile quick
python scan_cli.py https://monsite.ma --json rapport.json
```

Le code de retour vaut 0 s'il n'y a pas d'alerte élevée ou critique, 1 sinon, et 2 si le scan a échoué. Pratique pour l'utiliser dans un script.

## Calcul de la note

On part de 100 et on enlève des points pour chaque alerte :

| Gravité | Points |
|---|---|
| Critique | -25 |
| Élevée | -15 |
| Moyenne | -8 |
| Faible | -3 |
| Info | 0 |

Ensuite la note est plafonnée : avec une alerte critique on ne peut pas dépasser D, avec une alerte élevée pas plus que B, avec une moyenne pas plus que A. Sinon un site avec un `.env` exposé pourrait quand même avoir une bonne note.

Barème : A+ à partir de 95, A dès 85, B dès 70, C dès 55, D dès 40, E dès 25, F en dessous.

## Organisation du code

```
app/
  scanner/          moteur de scan (indépendant de Flask)
    checks/         un fichier par module de scan
    target.py       vérification de l'URL + protection SSRF
    http_client.py  requêtes HTTP
    engine.py       lance les modules et construit le rapport
    scoring.py      calcul de la note
  routes.py         routes Flask
  security.py       CSP, CSRF, limite de scans
  scan_manager.py   scans en arrière-plan (threads)
  database.py       historique (SQLite)
  templates/        pages HTML (Jinja2)
  static/           CSS et JS
demo/               site vulnérable pour les tests
docs/               démo statique (GitHub Pages) + doc
scripts/            build_demo.py : génère la démo statique
tests/              tests pytest
scan_cli.py         version ligne de commande
run.py              lancement du site
```

Plus de détails sur le fonctionnement dans [docs/fonctionnement.md](docs/fonctionnement.md).

## Sécurité de l'outil

Comme c'est un outil de sécurité, j'ai fait en sorte qu'il soit lui-même sécurisé :

- protection SSRF : les IP privées et locales sont refusées, et c'est revérifié après chaque redirection
- CSP stricte (aucun JS inline), X-Frame-Options, nosniff, etc.
- jeton CSRF sur les formulaires
- 5 scans maximum par minute et par IP
- requêtes SQL paramétrées
- les valeurs des cookies ne sont pas enregistrées et les secrets trouvés sont masqués dans les rapports

## Démo GitHub Pages

GitHub Pages ne peut pas faire tourner du Python, donc la démo en ligne est une copie statique du site. Elle est générée par :

```bash
python scripts/build_demo.py
```

Le script lance le site vulnérable et WebSentinel en local, fait de vrais scans, puis enregistre les pages dans `docs/` (`tableau-de-bord.html`, rapports, historique...). Le bouton « Lancer le scan » de la démo rejoue le scan enregistré. GitHub Pages publie le dossier `docs/` de la branche `main`.

La page d'accueil du site (`docs/index.html`, avec `site.css`, `site.js` et les captures dans `docs/static/`) est la page de présentation : elle est écrite à la main et n'est pas modifiée par le script.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

## Limites et améliorations possibles

- une seule page est analysée (pas de crawler)
- pas de scan des pages accessibles après connexion
- pas de tests actifs (SQLi, XSS)
- les librairies JS sont détectées seulement par le nom du fichier ou le commentaire de version

Idées pour la suite : utiliser l'API OSV pour chercher les CVE, programmer des scans réguliers avec alerte par mail, ajouter un Dockerfile.

## Avertissement

À utiliser uniquement sur vos propres sites ou avec une autorisation. Scanner un site sans autorisation peut être illégal (au Maroc : loi 07-03, en France : article 323-1 du Code pénal).

## Auteur

Anass Elattaki, Licence Informatique parcours Cybersécurité, FST Marrakech.

Projet sous licence MIT.
