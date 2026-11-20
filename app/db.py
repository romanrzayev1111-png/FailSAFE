"""sqlite3 schema + queries.

One short-lived connection per call (safe across FastAPI's worker threads).
Location: FAILSAFE_DB env var, default ./failsafe.db. The schema is created on
first use. Every function catches sqlite errors and returns None / [] / False
instead of raising, so a database problem never breaks a scan.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

log = logging.getLogger("failsafe.db")

DEFAULT_PATH = "failsafe.db"
HISTORY_LIMIT = 10

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    domain        TEXT NOT NULL,
    scanned_at    TEXT NOT NULL,          -- ISO 8601 UTC
    verdict       TEXT,                   -- NULL when the scan failed
    summary       TEXT,
    policy        TEXT,                   -- e.g. "p=reject", "p=quarantine pct=25", "none"
    spf_state     TEXT,
    dkim_state    TEXT,
    offline       INTEGER NOT NULL DEFAULT 0,
    cached_at     TEXT,                   -- capture time when served from the offline cache
    error         TEXT,
    findings_json TEXT NOT NULL DEFAULT '[]',
    records_json  TEXT NOT NULL DEFAULT '{}'   -- full collector output
);
CREATE INDEX IF NOT EXISTS scans_domain_time ON scans (domain, scanned_at DESC);

CREATE TABLE IF NOT EXISTS inventories (
    session_id     TEXT PRIMARY KEY,
    uploaded_at    TEXT NOT NULL,
    policy_domains TEXT NOT NULL DEFAULT '[]',
    inventory_json TEXT NOT NULL
);
"""


def db_path() -> str:
    return os.environ.get("FAILSAFE_DB_PATH") or os.environ.get("FAILSAFE_DB") or DEFAULT_PATH


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect():
    conn = sqlite3.connect(db_path(), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> bool:
    try:
        with closing(_connect()) as conn:
            conn.executescript(SCHEMA)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.commit()
        return True
    except sqlite3.Error as exc:
        log.error("could not initialise database at %s: %s", db_path(), exc)
        return False


def _execute(sql, params=(), fetch=None):
    """fetch: None (write), 'one' or 'all'. Creates the schema if it is missing."""
    for attempt in (1, 2):
        try:
            with closing(_connect()) as conn:
                cur = conn.execute(sql, params)
                if fetch == "one":
                    return cur.fetchone()
                if fetch == "all":
                    return cur.fetchall()
                conn.commit()
                return cur.lastrowid
        except sqlite3.OperationalError as exc:
            if attempt == 1 and "no such table" in str(exc) and init_db():
                continue
            log.error("db error: %s", exc)
            return None
        except sqlite3.Error as exc:
            log.error("db error: %s", exc)
            return None


# ---------------------------------------------------------------- derived columns

def describe_policy(dmarc) -> str:
    if not dmarc or dmarc.get("error"):
        return "unknown"
    if not dmarc.get("found"):
        return "none (no record)"
    p = dmarc.get("effective_policy") or "?"
    text = f"p={p}"
    if isinstance(dmarc.get("pct"), int) and dmarc["pct"] < 100:
        text += f" pct={dmarc['pct']}"
    if dmarc.get("source") == "organizational":
        text += " (inherited)"
    return text


def describe_spf(spf) -> str:
    if not spf or spf.get("error"):
        return "lookup failed"
    if not spf.get("found"):
        return "missing"
    if spf.get("multiple_records"):
        return "duplicate records"
    if spf.get("exceeds_lookup_limit"):
        return f"over limit ({spf.get('lookup_count')} lookups)"
    if spf.get("failed_includes"):
        return f"{spf.get('all_qualifier') or 'no all'} · broken include"
    return f"{spf.get('all_qualifier') or 'no all'} · {spf.get('lookup_count', 0)} lookups"


def describe_dkim(dkim) -> str:
    if not dkim or dkim.get("error"):
        return "unknown"
    if dkim.get("wildcard"):
        return "wildcard (revoked)"
    found = [k for k in dkim.get("found", []) if not k.get("revoked")]
    if not found:
        return "not found at common selectors"
    return f"{len(found)} selector{'s' if len(found) != 1 else ''} ({', '.join(k['selector'] for k in found[:3])})"


# ---------------------------------------------------------------- scans

def save_scan(domain: str, scan: dict, verdict: dict | None) -> int | None:
    """Store one scan (successful or failed). Returns the row id."""
    try:
        verdict = verdict or {}
        err = scan.get("error") or verdict.get("error")
        return _execute(
            "INSERT INTO scans (domain, scanned_at, verdict, summary, policy, spf_state, dkim_state, offline, "
            "cached_at, error, findings_json, records_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (domain, _now(), None if err else verdict.get("verdict"), None if err else verdict.get("summary"),
             None if err else describe_policy(scan.get("dmarc")), None if err else describe_spf(scan.get("spf")),
             None if err else describe_dkim(scan.get("dkim")),
             1 if scan.get("offline") else 0, scan.get("cached_at"), err,
             json.dumps(verdict.get("reason_chain") or []), json.dumps(scan, default=str)))
    except (TypeError, ValueError) as exc:
        log.error("could not serialise scan of %s: %s", domain, exc)
        return None


def _row(r, full=False) -> dict:
    d = {k: r[k] for k in ("id", "domain", "scanned_at", "verdict", "summary", "policy", "spf_state",
                           "dkim_state", "cached_at", "error")}
    d["offline"] = bool(r["offline"])
    if full:
        d["findings"] = json.loads(r["findings_json"] or "[]")
        d["scan"] = json.loads(r["records_json"] or "{}")
    return d


def latest_scan(domain: str, max_age_seconds: int | None = None, successful_only=True) -> dict | None:
    sql = "SELECT * FROM scans WHERE domain = ?" + (" AND error IS NULL" if successful_only else "")
    params = [domain]
    if max_age_seconds is not None:
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sql += " AND scanned_at >= ?"
        params.append(cutoff)
    r = _execute(sql + " ORDER BY scanned_at DESC, id DESC LIMIT 1", tuple(params), fetch="one")
    return _row(r, full=True) if r else None


def scan_history(domain: str, limit: int = HISTORY_LIMIT) -> list[dict]:
    rows = _execute("SELECT * FROM scans WHERE domain = ? ORDER BY scanned_at DESC, id DESC LIMIT ?",
                    (domain, limit), fetch="all") or []
    return [_row(r) for r in rows]


def portfolio(limit_domains: int = 500) -> list[dict]:
    """Latest scan per domain, each with its recent history (newest first)."""
    rows = _execute(
        "SELECT s.* FROM scans s JOIN (SELECT domain, MAX(id) AS mid FROM scans GROUP BY domain) m "
        "ON s.id = m.mid ORDER BY s.domain LIMIT ?", (limit_domains,), fetch="all") or []
    out = []
    for r in rows:
        d = _row(r)
        d["history"] = scan_history(d["domain"])
        verdicts = [h["verdict"] for h in d["history"] if h["verdict"]]
        d["scan_count"] = len(d["history"])
        d["changed"] = len(set(verdicts)) > 1
        out.append(d)
    return out


# ---------------------------------------------------------------- inventories

def save_inventory(session_id: str, inventory: dict) -> bool:
    try:
        payload = json.dumps(inventory, default=str)
    except (TypeError, ValueError):
        return False
    rid = _execute(
        "INSERT INTO inventories (session_id, uploaded_at, policy_domains, inventory_json) VALUES (?,?,?,?) "
        "ON CONFLICT(session_id) DO UPDATE SET uploaded_at=excluded.uploaded_at, "
        "policy_domains=excluded.policy_domains, inventory_json=excluded.inventory_json",
        (session_id, _now(), json.dumps(inventory.get("policy_domains") or []), payload))
    return rid is not None


def load_inventory(session_id: str, max_age_seconds: int | None = None) -> dict | None:
    if not session_id:
        return None
    r = _execute("SELECT * FROM inventories WHERE session_id = ?", (session_id,), fetch="one")
    if not r:
        return None
    if max_age_seconds is not None:
        uploaded = datetime.strptime(r["uploaded_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - uploaded > timedelta(seconds=max_age_seconds):
            return None
    try:
        return json.loads(r["inventory_json"])
    except ValueError:
        return None


# ---------------------------------------------------------------- browser session history

class History:
    def __init__(self, path: str | None = None) -> None:
        self.path = path

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path or db_path(), timeout=10)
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
