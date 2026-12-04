"""Site de demonstration VOLONTAIREMENT VULNERABLE.

Il reproduit les erreurs de configuration les plus frequentes afin de
verifier que WebSentinel les detecte. Toutes les donnees sont fictives.
A lancer uniquement en local, jamais sur un serveur expose.

    python demo/vulnerable_site.py            # http://127.0.0.1:8081
    python demo/vulnerable_site.py --https    # https://127.0.0.1:8443 (certificat auto-signe)
    python demo/vulnerable_site.py --delay 0.2   # simule un serveur lent

Puis, dans un autre terminal :

    python run.py --allow-private
    # ou
    python scan_cli.py http://127.0.0.1:8081 --allow-private
"""

from __future__ import annotations

import argparse
import time

from flask import Flask, Response, request
from werkzeug.serving import WSGIRequestHandler

app = Flask(__name__)


class ApacheLikeHandler(WSGIRequestHandler):
    """Imite la banniere d'un Apache non mis a jour."""

    server_version = "Apache/2.4.29"
    sys_version = "(Ubuntu)"

HOME = """<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="generator" content="WordPress 5.2.1">
  <title>Boutique Atlas</title>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/3.3.7/css/bootstrap.min.css">
  <script src="/static/js/jquery-1.12.4.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.min.js"></script>
</head>
<body>
  <!-- TODO: supprimer le compte de test avant la mise en ligne (login: admin / mdp: admin123) -->
  <h1>Boutique Atlas</h1>
  <p>Artisanat marocain, livraison dans tout le pays.</p>

  <form method="get" action="/connexion">
    <input type="text" name="email" placeholder="E-mail">
    <input type="password" name="password" placeholder="Mot de passe">
    <button>Se connecter</button>
  </form>

  <form method="post" action="/newsletter">
    <input type="email" name="email">
    <button>S'inscrire</button>
  </form>

  <script>
    var config = {
      awsAccessKey: "AKIAIOSFODNN7EXAMPLE",
      api_key: "demo-0123456789abcdef"
    };
  </script>
</body>
</html>"""

FAKE_TRACE = """<html><body><h1>Internal error</h1><pre>
Traceback (most recent call last):
  File "/var/www/atlas/app.py", line 42, in handle
    product = db.execute("SELECT * FROM products WHERE slug = '%s'" % slug)
sqlite3.OperationalError: no such table: products
</pre></body></html>"""


DELAY = 0.0


@app.before_request
def simulate_latency() -> None:
    if DELAY:
        time.sleep(DELAY)


@app.after_request
def insecure_headers(response: Response) -> Response:
    response.headers["X-Powered-By"] = "PHP/7.2.24"
    origin = request.headers.get("Origin")
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    if request.method == "OPTIONS":
        response.headers["Allow"] = "GET, POST, PUT, DELETE, OPTIONS, TRACE"
    return response


@app.route("/", methods=["GET", "TRACE"])
def home():
    if request.method == "TRACE":
        echoed = f"TRACE {request.full_path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in request.headers.items())
        return Response(echoed, mimetype="message/http")
    response = Response(HOME, mimetype="text/html")
    response.set_cookie("PHPSESSID", "d3m0s3ss10n1d", samesite=None)
    response.set_cookie("langue", "fr")
    return response


@app.route("/static/js/jquery-1.12.4.min.js")
def jquery():
    return Response("/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n", mimetype="application/javascript")


TEXT_FILES = {
    "/.git/HEAD": "ref: refs/heads/main\n",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://deploy:ghp_FAUXJETONDEMO@github.com/atlas/boutique.git\n",
    "/.env": "APP_ENV=production\nDB_HOST=127.0.0.1\nDB_USER=atlas\nDB_PASSWORD=Atlas2024!\nSTRIPE_SECRET=sk_test_fauxdemo\n",
    "/backup.sql": "-- MySQL dump 10.13\nCREATE TABLE users (id INT, email VARCHAR(255), password_hash VARCHAR(255));\nINSERT INTO users VALUES (1,'client@exemple.ma','$2y$10$fauxhash');\n",
    "/robots.txt": "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /panier/\n",
}


@app.route("/<path:anything>", methods=["GET"])
def catch_all(anything: str):
    path = "/" + anything
    if path in TEXT_FILES:
        return Response(TEXT_FILES[path], mimetype="text/plain")
    if path == "/phpinfo.php":
        return "<html><body><h1>PHP Version 7.2.24</h1><p>phpinfo()</p><p>PHP License</p></body></html>"
    if path == "/uploads/":
        return "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><a href='facture-2024.pdf'>facture-2024.pdf</a></body></html>"
    if path == "/admin/":
        return '<html><body><form method="post"><input name="user"><input type="password" name="pass"></form></body></html>'
    return Response(FAKE_TRACE, status=404, mimetype="text/html")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Site de démonstration vulnérable (usage local uniquement).")
    parser.add_argument("--https", action="store_true", help="servir en HTTPS avec un certificat auto-signé")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--delay", type=float, default=0.0, help="latence simulée par requête, en secondes")
    args = parser.parse_args()
    DELAY = args.delay
    port = args.port or (8443 if args.https else 8081)
    app.run(host="127.0.0.1", port=port, ssl_context="adhoc" if args.https else None, request_handler=ApacheLikeHandler)
