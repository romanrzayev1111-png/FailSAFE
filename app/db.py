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
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from app.verdict import posture_score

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
    records_json  TEXT NOT NULL DEFAULT '{}',  -- full collector output
    seeded        INTEGER NOT NULL DEFAULT 0   -- 1 = written by scripts/seed_drift.py (demo data, not a real scan)
);
CREATE INDEX IF NOT EXISTS scans_domain_time ON scans (domain, scanned_at DESC);

CREATE TABLE IF NOT EXISTS inventories (
    session_id     TEXT PRIMARY KEY,
    uploaded_at    TEXT NOT NULL,
    policy_domains TEXT NOT NULL DEFAULT '[]',
    inventory_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitored_domains (
    domain   TEXT PRIMARY KEY,
    added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS change_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    domain       TEXT NOT NULL,
    detected_at  TEXT NOT NULL,          -- ISO 8601 UTC
    type         TEXT NOT NULL,          -- e.g. verdict_changed, dmarc_p_changed, spf_lookup_limit
    severity     TEXT NOT NULL,          -- critical / high / medium / low / info
    description  TEXT NOT NULL,
    old_value    TEXT,                   -- JSON
    new_value    TEXT,                   -- JSON
    scan_id      INTEGER,                -- the scan that revealed the change
    prev_scan_id INTEGER,                -- the scan it was compared against
    seeded       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS change_events_domain_time ON change_events (domain, detected_at DESC);
CREATE INDEX IF NOT EXISTS change_events_time ON change_events (detected_at DESC);
"""

# Columns added after the first release. init_db() adds whichever are missing, so old databases upgrade in place.
# A monitored domain is a "watch". Scheduler times (next_run_at, last_run_at, claimed_until) are Unix seconds.
MIGRATIONS = {
    "monitored_domains": (
        ("label", "TEXT"),
        ("interval_seconds", "INTEGER"),          # NULL = FAILSAFE_MONITOR_INTERVAL
        ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ("next_run_at", "REAL"),                  # NULL = due now
        ("last_run_at", "REAL"),
        ("last_status", "TEXT"),                  # 'ok' | 'error'
        ("last_error", "TEXT"),
        ("consecutive_failures", "INTEGER NOT NULL DEFAULT 0"),
        ("claimed_until", "REAL"),                # run lock; see claim_watch()
        ("lookalikes_enabled", "INTEGER NOT NULL DEFAULT 0"),   # also run lookalike scans for this watch
        ("lookalike_last_run_at", "REAL"),        # last scheduled lookalike scan; NULL = due with the next run
    ),
    "scans": (("score", "INTEGER"),),             # verdict.posture_score(), NULL for failed scans
    "change_events": (("acknowledged_at", "TEXT"),),
    # 1 = written by scripts/seed_lookalike.py (demo data, not a real scan)
    "lookalike_scans": (("seeded", "INTEGER NOT NULL DEFAULT 0"),),
}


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
            conn.executescript(LOOKALIKE_SCHEMA)   # defined in the lookalike section at the end
            conn.executescript(AUTH_SCHEMA)        # users, server-side sessions, login rate limits
            # Databases created before monitoring existed lack scans.seeded.
            if "seeded" not in [row[1] for row in conn.execute("PRAGMA table_info(scans)")]:
                conn.execute("ALTER TABLE scans ADD COLUMN seeded INTEGER NOT NULL DEFAULT 0")
            # Scheduled watches, posture score and event acknowledgement: idempotent column additions.
            for table, columns in MIGRATIONS.items():
                have = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
                for name, decl in columns:
                    if name not in have:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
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
            if attempt == 1 and ("no such table" in str(exc) or "no such column" in str(exc)) and init_db():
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

def save_scan(domain: str, scan: dict, verdict: dict | None, *, seeded: bool = False,
              scanned_at: str | None = None) -> int | None:
    """Store one scan (successful or failed). Returns the row id.
    seeded/scanned_at are only used by scripts/seed_drift.py to write marked demo history."""
    try:
        verdict = verdict or {}
        err = scan.get("error") or verdict.get("error")
        return _execute(
            "INSERT INTO scans (domain, scanned_at, verdict, summary, policy, spf_state, dkim_state, offline, "
            "cached_at, error, findings_json, records_json, seeded, score) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (domain, scanned_at or _now(), None if err else verdict.get("verdict"), None if err else verdict.get("summary"),
             None if err else describe_policy(scan.get("dmarc")), None if err else describe_spf(scan.get("spf")),
             None if err else describe_dkim(scan.get("dkim")),
             1 if scan.get("offline") else 0, scan.get("cached_at"), err,
             json.dumps(verdict.get("reason_chain") or []), json.dumps(scan, default=str), 1 if seeded else 0,
             None if err else posture_score(verdict)))
    except (TypeError, ValueError) as exc:
        log.error("could not serialise scan of %s: %s", domain, exc)
        return None


def _row(r, full=False) -> dict:
    d = {k: r[k] for k in ("id", "domain", "scanned_at", "verdict", "summary", "policy", "spf_state",
                           "dkim_state", "cached_at", "error")}
    d["offline"] = bool(r["offline"])
    d["seeded"] = bool(r["seeded"]) if "seeded" in r.keys() else False
    d["score"] = r["score"] if "score" in r.keys() else None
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


def scan_history_since(domain: str, since: str | None = None, limit: int = 200) -> list[dict]:
    """Scans for one domain at or after `since` (ISO 8601 UTC), newest first."""
    sql = "SELECT * FROM scans WHERE domain = ?"
    params: list = [domain]
    if since:
        sql += " AND scanned_at >= ?"
        params.append(since)
    sql += " ORDER BY scanned_at DESC, id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 1000)))
    rows = _execute(sql, tuple(params), fetch="all") or []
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


def latest_global_inventory() -> dict | None:
    """Most recent stored RUA sender inventory across the single-tenant DB (inventories or audit_history)."""
    candidates: list[tuple[str, dict]] = []
    r = _execute("SELECT uploaded_at, inventory_json FROM inventories ORDER BY uploaded_at DESC LIMIT 1", fetch="one")
    if r:
        try:
            inv = json.loads(r["inventory_json"])
            if isinstance(inv, dict) and not inv.get("error"):
                inv.setdefault("uploaded_at", r["uploaded_at"])
                candidates.append((str(r["uploaded_at"] or ""), inv))
        except ValueError:
            pass
    try:
        with closing(_connect()) as conn:
            hr = conn.execute(
                "SELECT created_at, payload FROM audit_history WHERE kind = 'rua' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if hr:
                inv = json.loads(hr["payload"])
                if isinstance(inv, dict) and not inv.get("error"):
                    inv.setdefault("uploaded_at", hr["created_at"])
                    candidates.append((str(hr["created_at"] or ""), inv))
    except (sqlite3.Error, ValueError):
        pass
    if not candidates:
        return None
    candidates.sort(key=lambda pair: pair[0], reverse=True)
    return candidates[0][1]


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


# ---------------------------------------------------------------- continuous monitoring

def add_monitored(domain: str) -> bool:
    return _execute("INSERT OR IGNORE INTO monitored_domains (domain, added_at) VALUES (?, ?)",
                    (domain, _now())) is not None


def remove_monitored(domain: str) -> bool:
    return _execute("DELETE FROM monitored_domains WHERE domain = ?", (domain,)) is not None


def list_monitored() -> list[str]:
    rows = _execute("SELECT domain FROM monitored_domains ORDER BY domain", fetch="all") or []
    return [r["domain"] for r in rows]


# ---------------------------------------------------------------- watches (monitored domains with a schedule)

WATCH_FIELDS = ("domain", "added_at", "label", "interval_seconds", "enabled", "next_run_at", "last_run_at",
                "last_status", "last_error", "consecutive_failures", "claimed_until", "lookalikes_enabled",
                "lookalike_last_run_at")


def _watch(r) -> dict:
    d = {k: r[k] for k in WATCH_FIELDS}
    d["enabled"] = bool(d["enabled"])
    d["lookalikes_enabled"] = bool(d["lookalikes_enabled"])
    d["consecutive_failures"] = d["consecutive_failures"] or 0
    return d


def add_watch(domain: str, label: str | None, interval_seconds: int | None, lookalikes: bool = False) -> bool:
    """Insert a new watch. False if it already exists or the write failed."""
    if get_watch(domain):
        return False
    return _execute("INSERT INTO monitored_domains (domain, added_at, label, interval_seconds, enabled, "
                    "lookalikes_enabled) VALUES (?, ?, ?, ?, 1, ?)",
                    (domain, _now(), label, interval_seconds, int(bool(lookalikes)))) is not None


def get_watch(domain: str) -> dict | None:
    r = _execute("SELECT * FROM monitored_domains WHERE domain = ?", (domain,), fetch="one")
    return _watch(r) if r else None


def list_watches() -> list[dict]:
    rows = _execute("SELECT * FROM monitored_domains ORDER BY domain", fetch="all") or []
    return [_watch(r) for r in rows]


def update_watch(domain: str, **fields) -> bool:
    """Set any of label, interval_seconds, enabled, next_run_at, lookalikes_enabled, lookalike_last_run_at."""
    allowed = {k: v for k, v in fields.items() if k in ("label", "interval_seconds", "enabled", "next_run_at",
                                                        "lookalikes_enabled", "lookalike_last_run_at")}
    if not allowed:
        return True
    sets = ", ".join(f"{k} = ?" for k in allowed)
    return _execute(f"UPDATE monitored_domains SET {sets} WHERE domain = ?",
                    (*[int(v) if isinstance(v, bool) else v for v in allowed.values()], domain)) is not None


def due_watches(now: float, limit: int = 50) -> list[str]:
    """Enabled, unclaimed watches whose next run is due; never-run and most overdue first."""
    rows = _execute(
        "SELECT domain FROM monitored_domains WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= ?) "
        "AND (claimed_until IS NULL OR claimed_until < ?) ORDER BY COALESCE(next_run_at, 0), domain LIMIT ?",
        (now, now, limit), fetch="all") or []
    return [r["domain"] for r in rows]


def claim_watch(domain: str, now: float, hold_seconds: float, require_due: bool = True) -> bool:
    """Atomically take the run lock. Only one process (or --reload twin) gets True for a given run.
    require_due (scheduled runs): the watch must also still be due, so a process that read the due list
    before another one finished the run cannot claim it again straight after the lock is released."""
    due = " AND (next_run_at IS NULL OR next_run_at <= ?)" if require_due else ""
    for attempt in (1, 2):
        try:
            with closing(_connect()) as conn:
                cur = conn.execute(
                    "UPDATE monitored_domains SET claimed_until = ? "
                    "WHERE domain = ? AND (claimed_until IS NULL OR claimed_until < ?)" + due,
                    (now + hold_seconds, domain, now, *((now,) if require_due else ())))
                conn.commit()
                return cur.rowcount == 1
        except sqlite3.OperationalError as exc:
            if attempt == 1 and "no such" in str(exc) and init_db():
                continue
            log.error("db error: %s", exc)
            return False
        except sqlite3.Error as exc:
            log.error("db error: %s", exc)
            return False
    return False


def finish_watch(domain: str, *, now: float, ok: bool, error: str | None, next_run_at: float,
                 consecutive_failures: int) -> bool:
    """Record a run's outcome and release the lock."""
    return _execute(
        "UPDATE monitored_domains SET last_run_at = ?, last_status = ?, last_error = ?, consecutive_failures = ?, "
        "next_run_at = ?, claimed_until = NULL WHERE domain = ?",
        (now, "ok" if ok else "error", None if ok else (error or "scan failed")[:300], consecutive_failures,
         next_run_at, domain)) is not None


def spread_overdue(now: float, window: float, rand) -> int:
    """At startup, reschedule overdue (or never-run) enabled watches across the next `window` seconds."""
    rows = _execute("SELECT domain FROM monitored_domains WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= ?)",
                    (now,), fetch="all") or []
    for r in rows:
        _execute("UPDATE monitored_domains SET next_run_at = ? WHERE domain = ?", (now + rand() * window, r["domain"]))
    return len(rows)


def ack_event(event_id: int) -> dict | None:
    """Mark a change event acknowledged (keeps the first acknowledgement time). None if it does not exist."""
    _execute("UPDATE change_events SET acknowledged_at = COALESCE(acknowledged_at, ?) WHERE id = ?", (_now(), event_id))
    r = _execute("SELECT * FROM change_events WHERE id = ?", (event_id,), fetch="one")
    return _event(r) if r else None


def scan_by_id(scan_id: int) -> dict | None:
    r = _execute("SELECT * FROM scans WHERE id = ?", (scan_id,), fetch="one")
    return _row(r, full=True) if r else None


def save_events(events: list[dict]) -> int:
    """Insert change events; returns how many were stored."""
    stored = 0
    for e in events:
        try:
            rid = _execute(
                "INSERT INTO change_events (domain, detected_at, type, severity, description, old_value, new_value, "
                "scan_id, prev_scan_id, seeded) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (e["domain"], e.get("detected_at") or _now(), e["type"], e["severity"], e["description"],
                 json.dumps(e.get("old_value"), default=str), json.dumps(e.get("new_value"), default=str),
                 e.get("scan_id"), e.get("prev_scan_id"), 1 if e.get("seeded") else 0))
        except (KeyError, TypeError, ValueError) as exc:
            log.error("could not store change event %r: %s", e, exc)
            continue
        if rid is not None:
            stored += 1
    return stored


def _event(r) -> dict:
    d = {k: r[k] for k in ("id", "domain", "detected_at", "type", "severity", "description", "scan_id", "prev_scan_id")}
    for k in ("old_value", "new_value"):
        try:
            d[k] = json.loads(r[k]) if r[k] is not None else None
        except ValueError:
            d[k] = r[k]
    d["seeded"] = bool(r["seeded"])
    d["acknowledged_at"] = r["acknowledged_at"] if "acknowledged_at" in r.keys() else None
    return d


def list_events(domain: str | None = None, severities=None, since: str | None = None, until: str | None = None,
                limit: int = 200) -> list[dict]:
    """Change events newest first, filtered by domain, severities and an ISO 8601 UTC time range."""
    sql, params = "SELECT * FROM change_events WHERE 1=1", []
    if domain:
        sql += " AND domain = ?"
        params.append(domain)
    if severities:
        sql += f" AND severity IN ({','.join('?' * len(severities))})"
        params.extend(severities)
    if since:
        sql += " AND detected_at >= ?"
        params.append(since)
    if until:
        sql += " AND detected_at <= ?"
        params.append(until)
    sql += " ORDER BY detected_at DESC, id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 1000)))
    return [_event(r) for r in (_execute(sql, tuple(params), fetch="all") or [])]


def domains_with_events_since(since: str) -> list[str]:
    """Domains with at least one change event detected at or after `since` (ISO 8601 UTC)."""
    rows = _execute("SELECT DISTINCT domain FROM change_events WHERE detected_at >= ? ORDER BY domain",
                    (since,), fetch="all") or []
    return [r["domain"] for r in rows]


def count_unack_events() -> int:
    r = _execute("SELECT COUNT(*) AS n FROM change_events WHERE acknowledged_at IS NULL", fetch="one")
    return int(r["n"]) if r else 0


def domains_changed_at_latest_scan() -> list[str]:
    """Domains whose most recent scan produced at least one change event (posture changed since the previous scan)."""
    rows = _execute(
        "SELECT DISTINCT e.domain FROM change_events e JOIN (SELECT domain, MAX(id) AS mid FROM scans GROUP BY domain) m "
        "ON e.domain = m.domain AND e.scan_id = m.mid ORDER BY e.domain", fetch="all") or []
    return [r["domain"] for r in rows]


# ---------------------------------------------------------------- lookalike domains

LOOKALIKE_SCHEMA = """
CREATE TABLE IF NOT EXISTS lookalike_scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    domain       TEXT NOT NULL,           -- organizational domain that was checked
    scanned_at   TEXT NOT NULL,           -- ISO 8601 UTC
    counts       TEXT NOT NULL DEFAULT '{}',
    results_json TEXT NOT NULL            -- the full app.lookalike.scan() result, before marks
);
CREATE INDEX IF NOT EXISTS lookalike_scans_domain_time ON lookalike_scans (domain, scanned_at DESC);

CREATE TABLE IF NOT EXISTS lookalike_marks (
    domain     TEXT NOT NULL,
    candidate  TEXT NOT NULL,             -- ASCII (punycode) form
    mark       TEXT NOT NULL CHECK (mark IN ('owned', 'known')),
    note       TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (domain, candidate)
);
"""


def save_lookalike_scan(domain: str, result: dict, *, seeded: bool = False, scanned_at: str | None = None) -> int | None:
    """seeded/scanned_at are only used by scripts/seed_lookalike.py to write marked demo history."""
    try:
        payload = json.dumps(result, default=str, ensure_ascii=False)
        counts = json.dumps(result.get("counts") or {})
    except (TypeError, ValueError) as exc:
        log.error("could not serialise lookalike scan of %s: %s", domain, exc)
        return None
    return _execute("INSERT INTO lookalike_scans (domain, scanned_at, counts, results_json, seeded) VALUES (?,?,?,?,?)",
                    (domain, scanned_at or _now(), counts, payload, 1 if seeded else 0))


def latest_lookalike_scan(domain: str, real_only: bool = False) -> dict | None:
    """Newest by scan time. real_only skips rows written by scripts/seed_lookalike.py."""
    r = _execute("SELECT * FROM lookalike_scans WHERE domain = ?" + (" AND seeded = 0" if real_only else "") +
                 " ORDER BY scanned_at DESC, id DESC LIMIT 1", (domain,), fetch="one")
    if not r:
        return None
    try:
        result = json.loads(r["results_json"])
    except ValueError:
        return None
    result["stored_at"] = r["scanned_at"]
    return result


def set_lookalike_mark(domain: str, candidate: str, mark: str, note: str | None) -> bool:
    return _execute(
        "INSERT INTO lookalike_marks (domain, candidate, mark, note, created_at) VALUES (?,?,?,?,?) "
        "ON CONFLICT(domain, candidate) DO UPDATE SET mark=excluded.mark, note=excluded.note",
        (domain, candidate, mark, note, _now())) is not None


def remove_lookalike_mark(domain: str, candidate: str) -> bool:
    """True if a mark existed and was removed."""
    if not _execute("SELECT 1 FROM lookalike_marks WHERE domain = ? AND candidate = ?", (domain, candidate),
                    fetch="one"):
        return False
    return _execute("DELETE FROM lookalike_marks WHERE domain = ? AND candidate = ?", (domain, candidate)) is not None


def lookalike_marks(domain: str) -> dict:
    """{candidate (ASCII): {"mark", "note", "created_at"}} for one domain."""
    rows = _execute("SELECT * FROM lookalike_marks WHERE domain = ?", (domain,), fetch="all") or []
    return {r["candidate"]: {"mark": r["mark"], "note": r["note"], "created_at": r["created_at"]} for r in rows}


def lookalike_report(domain: str) -> dict | None:
    """The "Lookalike exposure" block for /report and the PDF: the latest stored lookalike scan of the
    domain's organizational domain, with marks applied, if it is at most 7 days old; else None."""
    from app.dmarc import organizational_domain
    from app.lookalike import apply_marks, report_section
    try:
        org = organizational_domain(domain)
        stored = latest_lookalike_scan(org)
        return report_section(apply_marks(stored, lookalike_marks(org))) if stored else None
    except Exception as exc:   # a report must render even if this block cannot
        log.error("lookalike report block for %s failed: %s", domain, exc)
        return None



def last_stored_lookalike_scan(domain: str) -> dict | None:
    """The most recently STORED lookalike scan (highest id, manual, scheduled or seeded), as
    {"id", "scanned_at", "seeded", "result"}: what a scheduled scan is compared against. A seeded
    row is back-dated but stored last, so the next scheduled scan compares against it."""
    r = _execute("SELECT * FROM lookalike_scans WHERE domain = ? ORDER BY id DESC LIMIT 1", (domain,), fetch="one")
    if not r:
        return None
    try:
        result = json.loads(r["results_json"])
    except ValueError:
        return None
    return {"id": r["id"], "scanned_at": r["scanned_at"], "seeded": bool(r["seeded"]), "result": result}


def lookalike_mail_ready(domain: str) -> dict | None:
    """MAIL-READY count of the latest stored lookalike scan (HIGH only; marked, defensive and likely-yours
    names excluded), for the /dashboard tables. None if the domain was never checked."""
    from app.dmarc import organizational_domain
    from app.lookalike import apply_marks, panel_counts
    try:
        org = organizational_domain(domain)
        stored = latest_lookalike_scan(org)
        if not stored:
            return None
        return {"mail_ready": panel_counts(apply_marks(stored, lookalike_marks(org)))["mail"],
                "checked_at": stored.get("stored_at")}
    except Exception as exc:
        log.error("lookalike count for %s failed: %s", domain, exc)
        return None


def latest_lookalike_overview() -> dict:
    """Aggregate lookalike exposure across the latest stored lookalike scan per domain."""
    from app.lookalike import apply_marks, panel_counts
    rows = _execute(
        "SELECT s.* FROM lookalike_scans s "
        "JOIN (SELECT domain, MAX(id) AS mid FROM lookalike_scans GROUP BY domain) m "
        "ON s.id = m.mid ORDER BY s.scanned_at DESC, s.id DESC",
        fetch="all",
    ) or []
    total_mail = total_locked = total_checked = total_unresolved = 0
    per_domain = []
    for r in rows:
        try:
            raw = json.loads(r["results_json"])
        except ValueError:
            continue
        raw["stored_at"] = r["scanned_at"]
        marked = apply_marks(raw, lookalike_marks(r["domain"]))
        counts = panel_counts(marked)
        unresolved = int((marked.get("counts") or {}).get("unresolved") or 0)
        total_mail += counts["mail"]
        total_locked += counts["locked"]
        total_checked += counts["checked"]
        total_unresolved += unresolved
        top = [
            {
                "domain": cand.get("domain"),
                "ascii": cand.get("ascii"),
                "risk": cand.get("risk"),
                "defensive": bool(cand.get("defensive")),
                "mark": cand.get("mark"),
                "why": cand.get("why"),
            }
            for cand in (marked.get("results") or [])[:5]
        ]
        per_domain.append({
            "domain": r["domain"],
            "checked": counts["checked"],
            "mail_ready": counts["mail"],
            "locked_down": counts["locked"],
            "website_only": counts["web"],
            "defensive_or_yours": counts["yours"],
            "unresolved": unresolved,
            "stored_at": r["scanned_at"],
            "top_results": top,
        })
    per_domain.sort(key=lambda item: (-item["mail_ready"], -(item["checked"]), item["domain"]))
    return {
        "domains_checked": len(per_domain),
        "total_mail_ready": total_mail,
        "total_locked_down": total_locked,
        "total_checked": total_checked,
        "total_unresolved": total_unresolved,
        "primary": per_domain[0] if per_domain else None,
    }



# ---------------------------------------------------------------- authentication (local single-tenant)

AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash        TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    last_login_at        TEXT
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL,
    csrf_token   TEXT NOT NULL,
    created_at   REAL NOT NULL,
    expires_at   REAL NOT NULL,
    last_seen_at REAL NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS auth_sessions_user ON auth_sessions (user_id);
CREATE INDEX IF NOT EXISTS auth_sessions_expires ON auth_sessions (expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_key     TEXT PRIMARY KEY,
    failures        INTEGER NOT NULL DEFAULT 0,
    first_failed_at REAL NOT NULL,
    locked_until    REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS auth_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def get_or_create_secret_key() -> bytes | None:
    """Return a persistent 32-byte signing key stored in SQLite (created once on first use)."""
    for attempt in (1, 2):
        try:
            with closing(_connect()) as conn:
                conn.execute("CREATE TABLE IF NOT EXISTS auth_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                candidate = secrets.token_hex(32)
                conn.execute("INSERT OR IGNORE INTO auth_meta (key, value) VALUES ('secret_key', ?)", (candidate,))
                conn.commit()
                row = conn.execute("SELECT value FROM auth_meta WHERE key = 'secret_key'").fetchone()
                if row and row["value"]:
                    return bytes.fromhex(row["value"])
                return None
        except (sqlite3.Error, ValueError) as exc:
            if attempt == 1 and init_db():
                continue
            log.error("could not read/create auth secret key: %s", exc)
            return None
    return None


def reset_demo_data() -> bool:
    """Reset demo domain/audit tables while preserving users, active sessions, and signing keys."""
    if not init_db():
        return False
    try:
        with closing(_connect()) as conn:
            conn.executescript(
                """
                DELETE FROM change_events;
                DELETE FROM scans;
                DELETE FROM inventories;
                DELETE FROM monitored_domains;
                DELETE FROM lookalike_scans;
                DELETE FROM lookalike_marks;
                DELETE FROM login_attempts;
                """
            )
            has_seq = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
            ).fetchone()
            if has_seq:
                conn.execute(
                    "DELETE FROM sqlite_sequence WHERE name IN ('scans', 'change_events', 'lookalike_scans')"
                )
            conn.commit()
        return True
    except sqlite3.Error as exc:
        log.error("could not reset demo data: %s", exc)
        return False


def clear_all_login_attempts() -> bool:
    return _execute("DELETE FROM login_attempts") is not None


def first_user() -> dict | None:
    r = _execute("SELECT * FROM users ORDER BY id ASC LIMIT 1", fetch="one")
    return _user_row(r) if r else None


def sync_auth_from(source_path: str) -> bool:
    """Sync configured users (must_change_password=0) and signing key when target is empty or older."""
    if not source_path or not os.path.isfile(source_path):
        return False
    if os.path.abspath(source_path) == os.path.abspath(db_path()):
        return False
    if not init_db():
        return False
    try:
        with closing(sqlite3.connect(source_path, timeout=5)) as src:
            src.row_factory = sqlite3.Row
            has_users = src.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'"
            ).fetchone()
            if not has_users:
                return False
            src_users = src.execute(
                "SELECT username, password_hash, must_change_password, created_at, updated_at, last_login_at "
                "FROM users WHERE must_change_password = 0 ORDER BY updated_at DESC, id ASC"
            ).fetchall()
            if not src_users:
                return False
            src_newest = max((u["updated_at"] or "" for u in src_users), default="")
            has_meta = src.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'auth_meta'"
            ).fetchone()
            src_secret = (
                src.execute("SELECT value FROM auth_meta WHERE key = 'secret_key'").fetchone()
                if has_meta else None
            )
        with closing(_connect()) as dst:
            dst_row = dst.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_at), '') AS newest "
                "FROM users WHERE must_change_password = 0"
            ).fetchone()
            dst_cnt = int(dst_row["cnt"]) if dst_row else 0
            dst_newest = str(dst_row["newest"] or "") if dst_row else ""
            if dst_cnt > 0 and src_newest <= dst_newest:
                return False
            if src_secret and src_secret["value"]:
                dst.execute(
                    "INSERT INTO auth_meta (key, value) VALUES ('secret_key', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (src_secret["value"],),
                )
            if dst_cnt == 1 and len(src_users) == 1:
                u0 = src_users[0]
                dst.execute(
                    "UPDATE users SET username = ?, password_hash = ?, must_change_password = 0, "
                    "updated_at = ?, last_login_at = ? WHERE id = (SELECT id FROM users ORDER BY id ASC LIMIT 1)",
                    (u0["username"], u0["password_hash"], u0["updated_at"], u0["last_login_at"]),
                )
            else:
                for u in src_users:
                    dst.execute(
                        "INSERT INTO users "
                        "(username, password_hash, must_change_password, created_at, updated_at, last_login_at) "
                        "VALUES (?, ?, 0, ?, ?, ?) "
                        "ON CONFLICT(username) DO UPDATE SET "
                        "password_hash = excluded.password_hash, must_change_password = 0, "
                        "updated_at = excluded.updated_at, last_login_at = excluded.last_login_at",
                        (u["username"], u["password_hash"], u["created_at"], u["updated_at"], u["last_login_at"]),
                    )
            dst.commit()
        return user_count() > 0
    except sqlite3.Error as exc:
        log.error("could not sync auth from %s: %s", source_path, exc)
        return False


def _user_row(r) -> dict:
    return {
        "id": r["id"],
        "username": r["username"],
        "password_hash": r["password_hash"],
        "must_change_password": bool(r["must_change_password"]),
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
        "last_login_at": r["last_login_at"],
    }


def user_count() -> int:
    r = _execute("SELECT COUNT(*) AS n FROM users", fetch="one")
    return int(r["n"]) if r else 0


def get_user_by_id(user_id: int) -> dict | None:
    r = _execute("SELECT * FROM users WHERE id = ?", (user_id,), fetch="one")
    return _user_row(r) if r else None


def get_user_by_username(username: str) -> dict | None:
    r = _execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,), fetch="one")
    return _user_row(r) if r else None


def create_user(username: str, password_hash: str, *, must_change_password: bool = False) -> dict | None:
    now = _now()
    rid = _execute(
        "INSERT INTO users (username, password_hash, must_change_password, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (username, password_hash, 1 if must_change_password else 0, now, now),
    )
    return get_user_by_id(rid) if rid is not None else None


def update_user_password(user_id: int, password_hash: str, *, must_change_password: bool = False) -> bool:
    return _execute(
        "UPDATE users SET password_hash = ?, must_change_password = ?, updated_at = ? WHERE id = ?",
        (password_hash, 1 if must_change_password else 0, _now(), user_id),
    ) is not None


def update_user_username(user_id: int, new_username: str) -> tuple[bool, str | None]:
    for attempt in (1, 2):
        try:
            with closing(_connect()) as conn:
                cur = conn.execute(
                    "UPDATE users SET username = ?, updated_at = ? WHERE id = ?",
                    (new_username, _now(), user_id),
                )
                conn.commit()
                return (cur.rowcount == 1, None if cur.rowcount == 1 else "account not found")
        except sqlite3.IntegrityError:
            return False, "username is already taken"
        except sqlite3.OperationalError as exc:
            if attempt == 1 and "no such table" in str(exc) and init_db():
                continue
            log.error("db error: %s", exc)
            return False, "could not update username"
        except sqlite3.Error as exc:
            log.error("db error: %s", exc)
            return False, "could not update username"
    return False, "could not update username"


def touch_user_login(user_id: int) -> bool:
    return _execute("UPDATE users SET last_login_at = ? WHERE id = ?", (_now(), user_id)) is not None


def create_auth_session(token_hash: str, user_id: int, csrf_token: str, *, now: float, expires_at: float) -> bool:
    return _execute(
        "INSERT INTO auth_sessions (token_hash, user_id, csrf_token, created_at, expires_at, last_seen_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_hash, user_id, csrf_token, now, expires_at, now),
    ) is not None


def get_auth_session(token_hash: str, *, now: float) -> dict | None:
    r = _execute(
        "SELECT s.token_hash, s.user_id, s.csrf_token, s.created_at, s.expires_at, s.last_seen_at, "
        "u.username, u.must_change_password, u.last_login_at "
        "FROM auth_sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.expires_at > ?",
        (token_hash, now),
        fetch="one",
    )
    if not r:
        return None
    return {
        "token_hash": r["token_hash"],
        "user_id": r["user_id"],
        "username": r["username"],
        "must_change_password": bool(r["must_change_password"]),
        "last_login_at": r["last_login_at"],
        "csrf_token": r["csrf_token"],
        "created_at": r["created_at"],
        "expires_at": r["expires_at"],
        "last_seen_at": r["last_seen_at"],
    }


def delete_auth_session(token_hash: str) -> bool:
    return _execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,)) is not None


def delete_user_sessions(user_id: int, *, keep_token_hash: str | None = None) -> bool:
    if keep_token_hash:
        return _execute(
            "DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?",
            (user_id, keep_token_hash),
        ) is not None
    return _execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,)) is not None


def count_user_sessions(user_id: int, *, now: float) -> int:
    r = _execute(
        "SELECT COUNT(*) AS n FROM auth_sessions WHERE user_id = ? AND expires_at > ?",
        (user_id, now),
        fetch="one",
    )
    return int(r["n"]) if r else 0


def purge_expired_sessions(*, now: float) -> bool:
    return _execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (now,)) is not None


def get_login_attempt(attempt_key: str) -> dict | None:
    r = _execute("SELECT * FROM login_attempts WHERE attempt_key = ?", (attempt_key,), fetch="one")
    if not r:
        return None
    return {
        "attempt_key": r["attempt_key"],
        "failures": int(r["failures"]),
        "first_failed_at": float(r["first_failed_at"]),
        "locked_until": float(r["locked_until"]),
    }


def upsert_login_attempt(attempt_key: str, failures: int, first_failed_at: float, locked_until: float) -> bool:
    return _execute(
        "INSERT INTO login_attempts (attempt_key, failures, first_failed_at, locked_until) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(attempt_key) DO UPDATE SET failures = excluded.failures, "
        "first_failed_at = excluded.first_failed_at, locked_until = excluded.locked_until",
        (attempt_key, failures, first_failed_at, locked_until),
    ) is not None


def clear_login_attempt(attempt_key: str) -> bool:
    return _execute("DELETE FROM login_attempts WHERE attempt_key = ?", (attempt_key,)) is not None
