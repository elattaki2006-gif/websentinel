"""Point d'entree pour un serveur WSGI de production.

    pip install gunicorn
    gunicorn --workers 1 --threads 8 --bind 127.0.0.1:8000 wsgi:app

Un seul processus (workers 1) : l'etat des analyses en cours et la
limitation de debit sont conserves en memoire.
"""

from app import create_app

app = create_app()
