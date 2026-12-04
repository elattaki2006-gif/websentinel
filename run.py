"""Point d'entree de l'application web.

    python run.py                    # http://127.0.0.1:5000
    python run.py --allow-private    # autorise l'analyse du site de demonstration local
    python run.py --port 8000

Les options peuvent aussi etre fixees par variables d'environnement
(voir .env.example).
"""

import argparse
import os

from werkzeug.serving import WSGIRequestHandler


class QuietServerHandler(WSGIRequestHandler):
    """Masque les versions de Python et de Werkzeug dans l'en-tete Server."""

    server_version = "WebSentinel"
    sys_version = ""


def main() -> None:
    parser = argparse.ArgumentParser(description="Lance l'interface web de WebSentinel.")
    parser.add_argument("--host", default=os.environ.get("WEBSENTINEL_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("WEBSENTINEL_PORT", "5000")))
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="autoriser les adresses locales et privées (tests en local uniquement)",
    )
    args = parser.parse_args()

    # doit etre fait avant create_app() car la config est lue a ce moment-la
    if args.allow_private:
        os.environ["WEBSENTINEL_ALLOW_PRIVATE"] = "1"

    from app import create_app

    app = create_app()
    print(f" * WebSentinel disponible sur http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False, threaded=True, request_handler=QuietServerHandler)


if __name__ == "__main__":
    main()
