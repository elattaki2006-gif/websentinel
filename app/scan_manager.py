"""Lance les scans dans des threads et garde l'avancement en memoire."""

from __future__ import annotations

import datetime as dt
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from .database import Database
from .scanner import ScanEngine, ScanError
from .scanner.checks import checks_for

STATE_TTL = 15 * 60


class ScanManager:
    def __init__(self, db: Database, allow_private: bool, timeout: float, max_workers: int) -> None:
        self.db = db
        self.allow_private = allow_private
        self.timeout = timeout
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="scan")
        self._states: dict[str, dict] = {}
        self._lock = threading.Lock()

    def submit(self, raw_url: str, url: str, host: str, profile: str) -> str:
        """raw_url est transmise au moteur (qui gere le repli HTTP si aucun schema
        n'a ete saisi) ; url est la forme normalisee affichee a l'utilisateur."""
        scan_id = uuid.uuid4().hex
        created_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        steps = [{"id": "prepare", "label": "Résolution et connexion au site", "status": "pending", "count": None}]
        steps += [{"id": c.id, "label": c.label, "status": "pending", "count": None} for c in checks_for(profile)]
        with self._lock:
            self._purge()
            self._states[scan_id] = {
                "id": scan_id,
                "url": url,
                "status": "running",
                "steps": steps,
                "log": [],
                "error": None,
                "updated": time.time(),
            }
        self.db.create(scan_id, url, host, profile, created_at)
        self._pool.submit(self._run, scan_id, raw_url, profile)
        return scan_id

    def state(self, scan_id: str) -> dict | None:
        with self._lock:
            state = self._states.get(scan_id)
            if state is None:
                return None
            done = sum(1 for s in state["steps"] if s["status"] in ("done", "skipped", "error"))
            return {
                "id": state["id"],
                "url": state["url"],
                "status": state["status"],
                "error": state["error"],
                "percent": round(100 * done / len(state["steps"])),
                "steps": [dict(s) for s in state["steps"]],
                "log": list(state["log"][-60:]),
            }

    # interne
    def _update(self, scan_id: str, event: dict) -> None:
        with self._lock:
            state = self._states.get(scan_id)
            if state is None:
                return
            state["updated"] = time.time()
            if event.get("type") == "step":
                for step in state["steps"]:
                    if step["id"] == event.get("step"):
                        step["status"] = event.get("status", step["status"])
                        if "count" in event:
                            step["count"] = event["count"]
            elif event.get("type") == "log":
                stamp = dt.datetime.now().strftime("%H:%M:%S")
                state["log"].append({"time": stamp, "message": event.get("message", "")})

    def _finish(self, scan_id: str, status: str, error: str | None = None) -> None:
        with self._lock:
            state = self._states.get(scan_id)
            if state:
                state["status"] = status
                state["error"] = error
                state["updated"] = time.time()

    def _run(self, scan_id: str, url: str, profile: str) -> None:
        engine = ScanEngine(
            allow_private=self.allow_private,
            timeout=self.timeout,
            progress=lambda event: self._update(scan_id, event),
        )
        try:
            report = engine.run(url, profile)
        except ScanError as exc:
            self.db.fail(scan_id, str(exc))
            self._update(scan_id, {"type": "log", "message": f"Scan interrompu : {exc}"})
            self._finish(scan_id, "error", str(exc))
            return
        except Exception as exc:  # erreur inattendue : jamais de trace envoyee au client
            message = "Erreur interne pendant l'analyse."
            self.db.fail(scan_id, message)
            self._update(scan_id, {"type": "log", "message": f"{message} ({exc.__class__.__name__})"})
            self._finish(scan_id, "error", message)
            return
        self.db.finish(scan_id, report)
        self._update(scan_id, {"type": "log", "message": f"Scan terminé : note {report['score']['grade']} ({report['score']['value']}/100)"})
        self._finish(scan_id, "done")

    def _purge(self) -> None:
        limit = time.time() - STATE_TTL
        for key in [k for k, v in self._states.items() if v["status"] != "running" and v["updated"] < limit]:
            del self._states[key]
