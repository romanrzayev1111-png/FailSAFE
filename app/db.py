"""SQLite history scoped to the browser's audit session."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone


class History:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or os.environ.get("FAILSAFE_DB_PATH") or "failsafe.db"

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        with closing(self._connect()) as connection, connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS audit_history (
                    id INTEGER PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK (kind IN ('scan', 'rua')),
                    created_at TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS audit_history_session
                    ON audit_history (session_id, id DESC);
                CREATE INDEX IF NOT EXISTS audit_history_session_kind
                    ON audit_history (session_id, kind, id DESC);
            """)

    def save(self, session_id: str, kind: str, subject: str, status: str, payload: dict) -> dict:
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """INSERT INTO audit_history (session_id, kind, created_at, subject, status, payload)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (session_id, kind, timestamp, subject, status, json.dumps(payload, ensure_ascii=False)),
            )
        return dict(id=cursor.lastrowid, kind=kind, created_at=timestamp, subject=subject,
                    status=status, payload=payload)

    def recent(self, session_id: str, limit: int = 25) -> list[dict]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """SELECT id, kind, created_at, subject, status FROM audit_history
                   WHERE session_id = ? ORDER BY id DESC LIMIT ?""",
                (session_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def load(self, session_id: str, entry_id: int) -> dict | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM audit_history WHERE session_id = ? AND id = ?", (session_id, entry_id),
            ).fetchone()
        return self._entry(row)

    def latest(self, session_id: str, kind: str) -> dict | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """SELECT * FROM audit_history WHERE session_id = ? AND kind = ?
                   ORDER BY id DESC LIMIT 1""", (session_id, kind),
            ).fetchone()
        return self._entry(row)

    @staticmethod
    def _entry(row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        entry = dict(row)
        del entry["session_id"]
        entry["payload"] = json.loads(entry["payload"])
        return entry
