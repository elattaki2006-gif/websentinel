"""Analyse en ligne de commande, sans lancer l'interface web.

Exemples :
    python scan_cli.py exemple.fr
    python scan_cli.py https://exemple.fr --profile quick
    python scan_cli.py https://exemple.fr --json rapport.json
    python scan_cli.py http://127.0.0.1:8081 --allow-private
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from app.scanner import ScanEngine, ScanError
from app.scanner.models import Severity

COLORS = {
    Severity.CRITICAL: "\033[41;97m",
    Severity.HIGH: "\033[91m",
    Severity.MEDIUM: "\033[93m",
    Severity.LOW: "\033[94m",
    Severity.INFO: "\033[90m",
    "ok": "\033[92m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def paint(text: str, key: str, enabled: bool) -> str:
    return f"{COLORS[key]}{text}{COLORS['reset']}" if enabled else text


def main() -> int:
    parser = argparse.ArgumentParser(description="WebSentinel : audit de sécurité passif d'un site web.")
    parser.add_argument("url", help="adresse du site à analyser")
    parser.add_argument("--profile", choices=["quick", "full"], default="full", help="profondeur de l'analyse")
    parser.add_argument("--json", metavar="FICHIER", help="enregistrer le rapport complet au format JSON")
    parser.add_argument("--timeout", type=float, default=8.0, help="délai maximal par requête (secondes)")
    parser.add_argument("--allow-private", action="store_true", help="autoriser les adresses locales (tests uniquement)")
    parser.add_argument("--no-color", action="store_true", help="désactiver les couleurs")
    args = parser.parse_args()
    color = sys.stdout.isatty() and not args.no_color and os.environ.get("NO_COLOR") is None

    def progress(event: dict) -> None:
        if event.get("type") == "log":
            print(paint("  " + event["message"], Severity.INFO, color))

    print(paint(f"\nWebSentinel : analyse de {args.url}\n", "bold", color))
    try:
        report = ScanEngine(allow_private=args.allow_private, timeout=args.timeout, progress=progress).run(args.url, args.profile)
    except ScanError as exc:
        print(paint(f"Analyse impossible : {exc}", Severity.HIGH, color))
        return 2

    score = report["score"]
    print(paint(f"\nNote {score['grade']} ({score['value']}/100, {score['label']})", "bold", color))
    print(f"Durée : {report['duration']} s, {report['counts']['problems']} alerte(s), {report['counts']['passed']} contrôle(s) OK\n")

    for f in report["findings"]:
        label = f"[{f['severity_label']:<11}]"
        print(f"{paint(label, f['severity'], color)} {f['title']}  ({f['category_label']})")
    for f in report["passed"]:
        print(f"{paint('[OK         ]', 'ok', color)} {f['title']}")
    for s in report["skipped"]:
        print(paint(f"[Ignoré     ] {s['label']} : {s['reason']}", Severity.INFO, color))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
        print(f"\nRapport enregistré dans {args.json}")
    return 1 if report["counts"][Severity.CRITICAL] or report["counts"][Severity.HIGH] else 0


if __name__ == "__main__":
    sys.exit(main())
