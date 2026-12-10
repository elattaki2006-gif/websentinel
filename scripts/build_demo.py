"""Genere la demo statique (dossier docs/) publiee sur GitHub Pages.

Le script lance le site vulnerable et WebSentinel en local, fait de vrais
scans, puis enregistre les pages HTML rendues par Flask avec des liens
relatifs. A relancer apres chaque modif de l'interface :

    python scripts/build_demo.py
"""

import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from flask import render_template  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

import demo.vulnerable_site as demo_site  # noqa: E402
from app import create_app  # noqa: E402
from app.database import Database  # noqa: E402
from app.scanner import ScanEngine  # noqa: E402
from app.scanner.checks import checks_for  # noqa: E402
from app.scanner.target import validate_target  # noqa: E402
from config import Config  # noqa: E402
from run import QuietServerHandler  # noqa: E402

OUT = os.path.join(ROOT, "docs")
REPO_URL = "https://github.com/elattaki2006-gif/websentinel"
DEMO_URL = "https://127.0.0.1:8443"
# docs/index.html et ses fichiers (static/css/site.css, static/js/site.js, static/img/*.jpg)
# forment la page de presentation, ecrite a la main : le script ne les touche pas
GENERATED = ["tableau-de-bord.html", "scan.html", "historique.html", "documentation.html", "scan-replay.json"]


def serve(app, port, ssl=False, handler=None):
    server = make_server("127.0.0.1", port, app, threaded=True, request_handler=handler,
                         ssl_context="adhoc" if ssl else None)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def scan(url, profile, record=False):
    events = []
    t0 = time.perf_counter()

    def on_event(event):
        if record:
            events.append(dict(event, t=round(time.perf_counter() - t0, 2)))

    report = ScanEngine(allow_private=True, timeout=5, progress=on_event).run(url, profile)
    return report, events


def write_landing_data(replay, report):
    """Donnees du scan reel utilisees par la page de presentation (docs/static/js/data.js)."""
    keep = ("severity", "severity_label", "title", "category_label", "description", "impact", "recommendation", "evidence")
    data = {
        "replay": replay,
        "report": {
            "url": report["target"]["final_url"],
            "score": report["score"],
            "counts": report["counts"],
            "duration": report["duration"],
            "findings": [{k: f.get(k, "") for k in keep} for f in report["findings"]],
        },
    }
    os.makedirs(os.path.join(OUT, "static", "js"), exist_ok=True)
    with open(os.path.join(OUT, "static", "js", "data.js"), "w", encoding="utf-8") as fh:
        fh.write("// genere par scripts/build_demo.py, ne pas modifier a la main\n")
        fh.write("window.WS_DATA = " + json.dumps(data, ensure_ascii=False) + ";\n")


def main():
    tmp = tempfile.mkdtemp()
    db_path = os.path.join(tmp, "demo.db")
    db = Database(db_path)

    # WebSentinel lui-meme, pour avoir un exemple de site "propre"
    class SelfConfig(Config):
        DATABASE = os.path.join(tmp, "self.db")

    servers = [
        serve(demo_site.app, 8081, handler=demo_site.ApacheLikeHandler),
        serve(demo_site.app, 8443, ssl=True, handler=demo_site.ApacheLikeHandler),
        serve(create_app(SelfConfig), 5000, handler=QuietServerHandler),
    ]
    time.sleep(1)

    scans = {}  # id -> slug
    plan = [
        ("http://127.0.0.1:8081", "quick", "demo-http", False),
        ("http://127.0.0.1:5000", "full", "websentinel", False),
        (DEMO_URL, "full", "demo-https", True),
    ]
    replay = None
    for url, profile, slug, record in plan:
        demo_site.DELAY = 0.45 if record else 0.0
        print(f"scan {url} ({profile})...")
        report, events = scan(url, profile, record)
        scan_id = uuid.uuid4().hex
        db.create(scan_id, url, validate_target(url, True).site_key, profile, report["started_at"])
        db.finish(scan_id, report)
        scans[scan_id] = slug
        if record:
            main_id, main_report = scan_id, report
            steps = [{"id": "prepare", "label": "Résolution et connexion au site"}]
            steps += [{"id": c.id, "label": c.label} for c in checks_for(profile)]
            replay = {"steps": steps, "events": events, "report": f"rapport-{slug}.html"}
        time.sleep(1.1)  # dates differentes dans l'historique

    for server in servers:
        server.shutdown()

    class DemoConfig(Config):
        DATABASE = db_path
        STATIC_DEMO = True
        DEMO_REPO_URL = REPO_URL
        DEMO_SCAN_URL = DEMO_URL
        SECRET_KEY = "demo"

    app = create_app(DemoConfig)
    client = app.test_client()

    def relink(html):
        def fix(match):
            attr, url = match.group(1), match.group(2)
            path = url.split("?")[0]
            if path.startswith("/static/"):
                new = url[1:]
            elif path == "/":
                new = "tableau-de-bord.html"
            elif path == "/historique":
                new = "historique.html"
            elif path == "/methodologie":
                new = "documentation.html"
            elif path == "/analyse" or path.startswith("/analyse/") or path.startswith("/api/analyses/"):
                new = "scan-replay.json" if path.startswith("/api/") else "scan.html"
            elif path.startswith("/rapport/"):
                parts = path.split("/")
                slug = scans.get(parts[2], "inconnu")
                new = f"rapport-{slug}.json" if path.endswith("export.json") else f"rapport-{slug}.html"
            else:
                return match.group(0)
            return f'{attr}="{new}"'

        return re.sub(r'\b(href|src|action|data-status-url)="(/[^"]*)"', fix, html)

    pages = {"/": "tableau-de-bord.html", "/historique": "historique.html", "/methodologie": "documentation.html"}
    for scan_id, slug in scans.items():
        pages[f"/rapport/{scan_id}"] = f"rapport-{slug}.html"

    # nettoyage des anciens fichiers generes
    for name in os.listdir(OUT) if os.path.isdir(OUT) else []:
        if name in GENERATED or re.match(r"rapport-.*\.(html|json)$", name):
            target = os.path.join(OUT, name)
            shutil.rmtree(target) if os.path.isdir(target) else os.remove(target)
    os.makedirs(OUT, exist_ok=True)

    for route, filename in pages.items():
        html = client.get(route).get_data(as_text=True)
        with open(os.path.join(OUT, filename), "w", encoding="utf-8") as fh:
            fh.write(relink(html))

    for scan_id, slug in scans.items():
        data = client.get(f"/rapport/{scan_id}/export.json").get_data(as_text=True)
        with open(os.path.join(OUT, f"rapport-{slug}.json"), "w", encoding="utf-8") as fh:
            fh.write(data)

    # page de progression : rendue avec un scan "en cours", puis rejouee en JS
    record = db.get(main_id)
    fake_scan = dict(record, status="running", url=main_report["target"]["final_url"])
    state = {
        "percent": 0,
        "steps": [dict(s, status="pending", count=None) for s in replay["steps"]],
        "log": [],
    }
    with app.test_request_context("/"):
        html = render_template("progress.html", scan=fake_scan, state=state)
    with open(os.path.join(OUT, "scan.html"), "w", encoding="utf-8") as fh:
        fh.write(relink(html))
    with open(os.path.join(OUT, "scan-replay.json"), "w", encoding="utf-8") as fh:
        json.dump(replay, fh, ensure_ascii=False)

    shutil.copytree(os.path.join(ROOT, "app", "static"), os.path.join(OUT, "static"), dirs_exist_ok=True)
    write_landing_data(replay, main_report)
    with open(os.path.join(OUT, ".nojekyll"), "w") as fh:
        fh.write("pas de traitement Jekyll : le site est deja en HTML\n")
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"demo generee dans {OUT}")


if __name__ == "__main__":
    main()
