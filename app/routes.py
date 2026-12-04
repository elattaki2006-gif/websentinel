"""Routes Flask (pages + API)."""

from __future__ import annotations

import datetime as dt
import json
import re

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from .catalog import CATALOG
from .scanner.models import Severity
from .scanner.scoring import GRADES, PENALTIES
from .scanner.target import TargetError, validate_target
from .security import check_rate_limit, verify_csrf

bp = Blueprint("main", __name__)
SCAN_ID = re.compile(r"^[0-9a-f]{32}$")
PROFILES = ("quick", "full")


def _db():
    return current_app.extensions["websentinel.db"]


def _manager():
    return current_app.extensions["websentinel.manager"]


def _valid_id(scan_id: str) -> str:
    if not SCAN_ID.match(scan_id):
        abort(404)
    return scan_id


def _render_home(url: str = "", profile: str = "full", error: str | None = None, status: int = 200):
    db = _db()
    return (
        render_template("index.html", recent=db.recent(5), stats=db.stats(), url=url, profile=profile, error=error),
        status,
    )


@bp.get("/")
def index():
    return _render_home(url=request.args.get("url", "")[:2048])


@bp.post("/analyse")
def start_scan():
    verify_csrf()
    url = request.form.get("url", "").strip()[:2048]
    profile = request.form.get("profile", "full")
    profile = profile if profile in PROFILES else "full"

    if request.form.get("consent") != "on":
        return _render_home(
            url, profile,
            "Vous devez confirmer que vous avez l'autorisation de scanner ce site.",
            400,
        )
    try:
        target = validate_target(url, allow_private=current_app.config["ALLOW_PRIVATE_TARGETS"])
    except TargetError as exc:
        return _render_home(url, profile, str(exc), 400)

    retry = check_rate_limit()
    if retry:
        return _render_home(url, profile, f"Trop de scans en peu de temps, réessayez dans {retry} s.", 429)

    scan_id = _manager().submit(url, target.url, target.site_key, profile)
    return redirect(url_for("main.progress", scan_id=scan_id))


@bp.get("/analyse/<scan_id>")
def progress(scan_id: str):
    record = _db().get(_valid_id(scan_id))
    if record is None:
        abort(404)
    if record["status"] == "done":
        return redirect(url_for("main.report", scan_id=scan_id))
    state = _manager().state(scan_id)
    return render_template("progress.html", scan=record, state=state)


@bp.get("/api/analyses/<scan_id>")
def api_status(scan_id: str):
    _valid_id(scan_id)
    state = _manager().state(scan_id)
    if state is None:
        record = _db().get(scan_id)
        if record is None:
            return jsonify({"error": "Analyse introuvable."}), 404
        state = {"id": scan_id, "status": record["status"], "error": record["error"], "percent": 100, "steps": [], "log": []}
    if state["status"] == "done":
        state["report_url"] = url_for("main.report", scan_id=scan_id)
    return jsonify(state)


@bp.get("/rapport/<scan_id>")
def report(scan_id: str):
    record = _db().get(_valid_id(scan_id))
    if record is None:
        abort(404)
    if record["status"] != "done":
        return redirect(url_for("main.progress", scan_id=scan_id))
    previous = _db().previous_for_host(record["host"], record["created_at"], scan_id)
    return render_template("report.html", scan=record, report=record["report"], previous=previous, severities=Severity)


@bp.get("/rapport/<scan_id>/export.json")
def export_json(scan_id: str):
    record = _db().get(_valid_id(scan_id))
    if record is None or record["report"] is None:
        abort(404)
    host = re.sub(r"[^A-Za-z0-9.-]", "_", record["host"])
    date = record["created_at"][:10]
    body = json.dumps(record["report"], ensure_ascii=False, indent=2)
    return Response(
        body,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="websentinel-{host}-{date}.json"'},
    )


@bp.get("/historique")
def history():
    db = _db()
    return render_template("history.html", scans=db.recent(200), stats=db.stats())


@bp.post("/historique/<scan_id>/supprimer")
def delete_scan(scan_id: str):
    verify_csrf()
    _db().delete(_valid_id(scan_id))
    flash("Scan supprimé.")
    return redirect(url_for("main.history"))


@bp.post("/historique/effacer")
def clear_history():
    verify_csrf()
    _db().clear()
    flash("Historique vidé.")
    return redirect(url_for("main.history"))


@bp.get("/methodologie")
def methodology():
    return render_template(
        "methodology.html",
        catalog=CATALOG,
        penalties=PENALTIES,
        grades=GRADES,
        severities=Severity,
    )


@bp.get("/.well-known/security.txt")
def security_txt():
    """Point de contact pour signaler une faille (RFC 9116)."""
    contact = current_app.config.get("SECURITY_CONTACT", "mailto:securite@exemple.ma")
    expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365)).strftime("%Y-%m-%dT00:00:00.000Z")
    body = f"Contact: {contact}\nExpires: {expires}\nPreferred-Languages: fr, en\n"
    return Response(body, mimetype="text/plain")


# filtres

@bp.app_template_filter("date_fr")
def date_fr(value: str | None) -> str:
    if not value:
        return ""
    try:
        moment = dt.datetime.fromisoformat(value).astimezone()
    except ValueError:
        return value
    return moment.strftime("%d/%m/%Y à %H:%M")


@bp.app_template_filter("grade_class")
def grade_class(grade: str | None) -> str:
    if not grade:
        return "grade-none"
    return "grade-" + grade.lower().replace("+", "plus")
