"""Historique des scans (SQLite, requetes parametrees)."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          TEXT PRIMARY KEY,
    url         TEXT NOT NULL,
    host        TEXT NOT NULL,
    profile     TEXT NOT NULL,
    status      TEXT NOT NULL,
    score       INTEGER,
    grade       TEXT,
    problems    INTEGER,
    critical    INTEGER,
    created_at  TEXT NOT NULL,
    duration    REAL,
    error       TEXT,
    report      TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_host ON scans(host, created_at);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);
"""


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def create(self, scan_id: str, url: str, host: str, profile: str, created_at: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO scans (id, url, host, profile, status, created_at) VALUES (?, ?, ?, ?, 'running', ?)",
                (scan_id, url, host, profile, created_at),
            )

    def finish(self, scan_id: str, report: dict) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """UPDATE scans SET status = 'done', score = ?, grade = ?, problems = ?, critical = ?,
                   duration = ?, url = ?, report = ? WHERE id = ?""",
                (
                    report["score"]["value"],
                    report["score"]["grade"],
                    report["counts"]["problems"],
                    report["counts"]["critical"],
                    report["duration"],
                    report["target"]["final_url"],
                    json.dumps(report, ensure_ascii=False),
                    scan_id,
                ),
            )

    def fail(self, scan_id: str, error: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE scans SET status = 'error', error = ? WHERE id = ?", (error, scan_id))

    def get(self, scan_id: str) -> dict | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["report"] = json.loads(data["report"]) if data["report"] else None
        return data

    def recent(self, limit: int = 50) -> list[dict]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, url, host, profile, status, score, grade, problems, critical, created_at, duration, error "
                "FROM scans ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def previous_for_host(self, host: str, before: str, exclude_id: str) -> dict | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT id, score, grade, created_at FROM scans WHERE host = ? AND status = 'done' "
                "AND created_at < ? AND id != ? ORDER BY created_at DESC LIMIT 1",
                (host, before, exclude_id),
            ).fetchone()
        return dict(row) if row else None

    def stats(self) -> dict:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS total, AVG(score) AS average, COUNT(DISTINCT host) AS hosts "
                "FROM scans WHERE status = 'done'"
            ).fetchone()
        return {"total": row["total"], "average": round(row["average"]) if row["average"] is not None else None, "hosts": row["hosts"]}

    def delete(self, scan_id: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))

    def clear(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM scans")

    def mark_interrupted(self) -> None:
        """Au demarrage, les analyses restees 'running' ont ete interrompues."""
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE scans SET status = 'error', error = 'Analyse interrompue par un redémarrage du serveur.' WHERE status = 'running'")
