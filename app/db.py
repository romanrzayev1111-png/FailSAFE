"""sqlite3 schema + queries (multi-tenant organisations, verified domains, RBAC, append-only audit log).

One short-lived connection per call (safe across FastAPI's worker threads).
Location: FAILSAFE_DB_PATH / FAILSAFE_DB env var, default ./failsafe.db. The schema and
idempotent migrations run on first use. Every function catches sqlite errors and returns
None / [] / False instead of raising, so a database problem never crashes the server.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from app.rbac import ALL_PERMISSIONS_SET, BACKFILL_PERMISSIONS, DEFAULT_ROLES, REVOKE_DEFAULTS
from app.verdict import posture_score

log = logging.getLogger("failsafe.db")

DEFAULT_PATH = "failsafe.db"
HISTORY_LIMIT = 10
DOMAIN_STATUSES = ("pending", "verified", "verification_lost", "failed")

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id        INTEGER NOT NULL DEFAULT 1,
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
    seeded        INTEGER NOT NULL DEFAULT 0,  -- 1 = written by scripts/seed_drift.py
    score         INTEGER
);
CREATE INDEX IF NOT EXISTS scans_domain_time ON scans (domain, scanned_at DESC);

CREATE TABLE IF NOT EXISTS inventories (
    org_id         INTEGER NOT NULL DEFAULT 1,
    session_id     TEXT NOT NULL,
    uploaded_at    TEXT NOT NULL,
    policy_domains TEXT NOT NULL DEFAULT '[]',
    inventory_json TEXT NOT NULL,
    PRIMARY KEY (org_id, session_id)
);

CREATE TABLE IF NOT EXISTS monitored_domains (
    org_id                INTEGER NOT NULL DEFAULT 1,
    domain                TEXT NOT NULL,
    added_at              TEXT NOT NULL,
    label                 TEXT,
    interval_seconds      INTEGER,
    enabled               INTEGER NOT NULL DEFAULT 1,
    next_run_at           REAL,
    last_run_at           REAL,
    last_status           TEXT,
    last_error            TEXT,
    consecutive_failures  INTEGER NOT NULL DEFAULT 0,
    claimed_until         REAL,
    lookalikes_enabled    INTEGER NOT NULL DEFAULT 0,
    lookalike_last_run_at REAL,
    PRIMARY KEY (org_id, domain)
);

CREATE TABLE IF NOT EXISTS change_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL DEFAULT 1,
    domain          TEXT NOT NULL,
    detected_at     TEXT NOT NULL,          -- ISO 8601 UTC
    type            TEXT NOT NULL,          -- e.g. verdict_changed, dmarc_p_changed, spf_lookup_limit
    severity        TEXT NOT NULL,          -- critical / high / medium / low / info
    description     TEXT NOT NULL,
    old_value       TEXT,                   -- JSON
    new_value       TEXT,                   -- JSON
    scan_id         INTEGER,                -- the scan that revealed the change
    prev_scan_id    INTEGER,                -- the scan it was compared against
    seeded          INTEGER NOT NULL DEFAULT 0,
    acknowledged_at TEXT
);
CREATE INDEX IF NOT EXISTS change_events_domain_time ON change_events (domain, detected_at DESC);
CREATE INDEX IF NOT EXISTS change_events_time ON change_events (detected_at DESC);
"""

ORG_RBAC_SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    slug       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domains (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT NOT NULL COLLATE NOCASE,
    status          TEXT NOT NULL CHECK (status IN ('pending', 'verified', 'verification_lost', 'failed')),
    verify_token    TEXT NOT NULL,
    verified_at     TEXT,
    last_checked_at TEXT,
    last_error      TEXT,
    seeded_demo     INTEGER NOT NULL DEFAULT 0,
    created_by      INTEGER,
    created_at      TEXT NOT NULL,
    UNIQUE (org_id, name)
);
CREATE INDEX IF NOT EXISTS domains_org_status ON domains (org_id, status, name);

CREATE TABLE IF NOT EXISTS roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id      INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name        TEXT NOT NULL COLLATE NOCASE,
    slug        TEXT NOT NULL COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    is_system   INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (org_id, slug),
    UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id    INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    PRIMARY KEY (role_id, permission)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id        INTEGER,
    actor_user_id INTEGER,
    actor_email   TEXT,
    action        TEXT NOT NULL,
    target_type   TEXT,
    target_id     TEXT,
    ip_address    TEXT,
    detail_json   TEXT NOT NULL DEFAULT '{}',
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_org_id ON audit_log (org_id, id DESC);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TABLE IF NOT EXISTS reputation_checks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id      INTEGER NOT NULL DEFAULT 1,
    domain      TEXT NOT NULL,
    checked_at  TEXT NOT NULL,
    rating      TEXT NOT NULL,
    offline     INTEGER NOT NULL DEFAULT 0,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reputation_checks_org_dom_time
    ON reputation_checks (org_id, domain, checked_at DESC, id DESC);
"""

MIGRATIONS = {
    "monitored_domains": (
        ("org_id", "INTEGER NOT NULL DEFAULT 1"),
        ("label", "TEXT"),
        ("interval_seconds", "INTEGER"),
        ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ("next_run_at", "REAL"),
        ("last_run_at", "REAL"),
        ("last_status", "TEXT"),
        ("last_error", "TEXT"),
        ("consecutive_failures", "INTEGER NOT NULL DEFAULT 0"),
        ("claimed_until", "REAL"),
        ("lookalikes_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("lookalike_last_run_at", "REAL"),
    ),
    "scans": (
        ("org_id", "INTEGER NOT NULL DEFAULT 1"),
        ("score", "INTEGER"),
    ),
    "change_events": (
        ("org_id", "INTEGER NOT NULL DEFAULT 1"),
        ("acknowledged_at", "TEXT"),
    ),
    "lookalike_scans": (
        ("org_id", "INTEGER NOT NULL DEFAULT 1"),
        ("seeded", "INTEGER NOT NULL DEFAULT 0"),
    ),
    "users": (
        ("org_id", "INTEGER"),
        ("email", "TEXT COLLATE NOCASE"),
        ("display_name", "TEXT NOT NULL DEFAULT ''"),
        ("role_id", "INTEGER"),
        ("disabled", "INTEGER NOT NULL DEFAULT 0"),
        ("invite_token_hash", "TEXT"),
        ("invite_expires_at", "REAL"),
        ("auth_provider", "TEXT NOT NULL DEFAULT 'local'"),
        ("external_subject", "TEXT"),
        ("mfa_enabled", "INTEGER NOT NULL DEFAULT 0"),
    ),
}


def db_path() -> str:
    return os.environ.get("FAILSAFE_DB_PATH") or os.environ.get("FAILSAFE_DB") or DEFAULT_PATH


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect():
    conn = sqlite3.connect(db_path(), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _pk_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return [r[1] for r in sorted((r for r in rows if r[5] > 0), key=lambda x: x[5])]


def _seed_org_roles_conn(conn: sqlite3.Connection, org_id: int) -> dict[str, int]:
    now = _now()
    slug_to_id: dict[str, int] = {}
    existing = conn.execute("SELECT id, slug FROM roles WHERE org_id = ?", (org_id,)).fetchall()
    for r in existing:
        slug_to_id[r["slug"].lower()] = r["id"]
    for spec in DEFAULT_ROLES:
        slug = spec["slug"]
        if slug in slug_to_id:
            continue
        cur = conn.execute(
            "INSERT INTO roles (org_id, name, slug, description, is_system, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (org_id, spec["name"], slug, spec["description"], 1 if spec["is_system"] else 0, now, now),
        )
        rid = cur.lastrowid
        slug_to_id[slug] = rid
        for perm in spec["permissions"]:
            conn.execute(
                "INSERT OR IGNORE INTO role_permissions (role_id, permission) VALUES (?, ?)",
                (rid, perm),
            )
    return slug_to_id


def _upgrade_composite_pks(conn: sqlite3.Connection) -> None:
    if _pk_columns(conn, "monitored_domains") != ["org_id", "domain"]:
        conn.executescript("""
            CREATE TABLE monitored_domains_v2 (
                org_id                INTEGER NOT NULL DEFAULT 1,
                domain                TEXT NOT NULL,
                added_at              TEXT NOT NULL,
                label                 TEXT,
                interval_seconds      INTEGER,
                enabled               INTEGER NOT NULL DEFAULT 1,
                next_run_at           REAL,
                last_run_at           REAL,
                last_status           TEXT,
                last_error            TEXT,
                consecutive_failures  INTEGER NOT NULL DEFAULT 0,
                claimed_until         REAL,
                lookalikes_enabled    INTEGER NOT NULL DEFAULT 0,
                lookalike_last_run_at REAL,
                PRIMARY KEY (org_id, domain)
            );
            INSERT OR IGNORE INTO monitored_domains_v2 (
                org_id, domain, added_at, label, interval_seconds, enabled, next_run_at,
                last_run_at, last_status, last_error, consecutive_failures, claimed_until,
                lookalikes_enabled, lookalike_last_run_at
            )
            SELECT COALESCE(org_id, 1), domain, added_at, label, interval_seconds, COALESCE(enabled, 1),
                   next_run_at, last_run_at, last_status, last_error, COALESCE(consecutive_failures, 0),
                   claimed_until, COALESCE(lookalikes_enabled, 0), lookalike_last_run_at
            FROM monitored_domains;
            DROP TABLE monitored_domains;
            ALTER TABLE monitored_domains_v2 RENAME TO monitored_domains;
        """)
    if _pk_columns(conn, "inventories") != ["org_id", "session_id"]:
        have_org = "org_id" in {r[1] for r in conn.execute("PRAGMA table_info(inventories)")}
        if not have_org:
            conn.execute("ALTER TABLE inventories ADD COLUMN org_id INTEGER NOT NULL DEFAULT 1")
        conn.executescript("""
            CREATE TABLE inventories_v2 (
                org_id         INTEGER NOT NULL DEFAULT 1,
                session_id     TEXT NOT NULL,
                uploaded_at    TEXT NOT NULL,
                policy_domains TEXT NOT NULL DEFAULT '[]',
                inventory_json TEXT NOT NULL,
                PRIMARY KEY (org_id, session_id)
            );
            INSERT OR IGNORE INTO inventories_v2 (org_id, session_id, uploaded_at, policy_domains, inventory_json)
            SELECT COALESCE(org_id, 1), session_id, uploaded_at, policy_domains, inventory_json FROM inventories;
            DROP TABLE inventories;
            ALTER TABLE inventories_v2 RENAME TO inventories;
        """)
    mark_schema = conn.execute("SELECT sql FROM sqlite_master WHERE name = 'lookalike_marks'").fetchone()[0]
    if _pk_columns(conn, "lookalike_marks") != ["org_id", "domain", "candidate"] or "'ignore'" not in mark_schema:
        have_org = "org_id" in {r[1] for r in conn.execute("PRAGMA table_info(lookalike_marks)")}
        if not have_org:
            conn.execute("ALTER TABLE lookalike_marks ADD COLUMN org_id INTEGER NOT NULL DEFAULT 1")
        conn.executescript("""
            BEGIN IMMEDIATE;
            CREATE TABLE lookalike_marks_v2 (
                org_id     INTEGER NOT NULL DEFAULT 1,
                domain     TEXT NOT NULL,
                candidate  TEXT NOT NULL,
                mark       TEXT NOT NULL CHECK (mark IN ('owned', 'known', 'ignore')),
                note       TEXT,
                created_at TEXT NOT NULL,
                PRIMARY KEY (org_id, domain, candidate)
            );
            INSERT OR IGNORE INTO lookalike_marks_v2 (org_id, domain, candidate, mark, note, created_at)
            SELECT COALESCE(org_id, 1), domain, candidate, mark, note, created_at FROM lookalike_marks;
            DROP TABLE lookalike_marks;
            ALTER TABLE lookalike_marks_v2 RENAME TO lookalike_marks;
            COMMIT;
        """)


def _backfill_role_permissions(conn: sqlite3.Connection) -> None:
    """Give existing orgs' system roles a permission added after they were seeded, once per permission.
    The marker in auth_meta stops a later run from re-adding a permission an admin removed on purpose."""
    conn.execute("CREATE TABLE IF NOT EXISTS auth_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    for perm in BACKFILL_PERMISSIONS:
        key = f"perm_backfill:{perm}"
        if conn.execute("SELECT 1 FROM auth_meta WHERE key = ?", (key,)).fetchone():
            continue
        slugs = [spec["slug"] for spec in DEFAULT_ROLES if perm in spec["permissions"]]
        for slug in slugs:
            conn.execute(
                "INSERT OR IGNORE INTO role_permissions (role_id, permission) "
                "SELECT id, ? FROM roles WHERE slug = ? AND is_system = 1",
                (perm, slug),
            )
        conn.execute("INSERT INTO auth_meta (key, value) VALUES (?, ?)", (key, _now()))
    for slug, perm in REVOKE_DEFAULTS:
        key = f"perm_revoke:{slug}:{perm}"
        if conn.execute("SELECT 1 FROM auth_meta WHERE key = ?", (key,)).fetchone():
            continue
        conn.execute(
            "DELETE FROM role_permissions WHERE permission = ? AND role_id IN "
            "(SELECT id FROM roles WHERE slug = ? AND is_system = 1)",
            (perm, slug),
        )
        conn.execute("INSERT INTO auth_meta (key, value) VALUES (?, ?)", (key, _now()))


def demo_mode() -> bool:
    return os.getenv("FAILSAFE_DEMO_MODE", "").strip() == "1"


def init_db() -> bool:
    try:
        with closing(_connect()) as conn:
            conn.executescript(SCHEMA)
            conn.executescript(LOOKALIKE_SCHEMA)
            conn.executescript(AUTH_SCHEMA)
            conn.executescript(ORG_RBAC_SCHEMA)
            conn.executescript(SUPPLIER_SCHEMA)
            conn.executescript(HOLDQUEUE_SCHEMA)
            conn.executescript(AUTOMATION_SCHEMA)
            conn.executescript(BREACH_SCHEMA)
            conn.executescript(POSTURE_SCHEDULE_SCHEMA)
            if "seeded" not in [row[1] for row in conn.execute("PRAGMA table_info(scans)")]:
                conn.execute("ALTER TABLE scans ADD COLUMN seeded INTEGER NOT NULL DEFAULT 0")
            for table, columns in MIGRATIONS.items():
                have = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
                for name, decl in columns:
                    if name not in have:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
            if not demo_mode():
                conn.execute(
                    "UPDATE domains SET status = 'pending', seeded_demo = 0, verified_at = NULL, "
                    "last_checked_at = NULL, last_error = NULL WHERE seeded_demo = 1 OR "
                    "(status = 'verified' AND name IN ('demo.failsafe.example', 'contoso-sandbox.example'))"
                )
            _upgrade_composite_pks(conn)
            conn.executescript("""
                CREATE INDEX IF NOT EXISTS scans_org_domain_time ON scans (org_id, domain, scanned_at DESC);
                CREATE INDEX IF NOT EXISTS change_events_org_time ON change_events (org_id, detected_at DESC);
                CREATE INDEX IF NOT EXISTS lookalike_scans_org_domain_time ON lookalike_scans (org_id, domain, scanned_at DESC);
                CREATE UNIQUE INDEX IF NOT EXISTS users_email_uq ON users (email COLLATE NOCASE) WHERE email IS NOT NULL;
            """)
            # Ensure default organisation id=1 exists and all orgs have default roles seeded
            now = _now()
            org_row = conn.execute("SELECT id FROM organizations ORDER BY id ASC LIMIT 1").fetchone()
            if not org_row:
                conn.execute(
                    "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (1, 'Default Organisation', 'default-org', ?, ?)",
                    (now, now),
                )
            org_ids = [r["id"] for r in conn.execute("SELECT id FROM organizations").fetchall()]
            org_roles: dict[int, dict[str, int]] = {}
            for oid in org_ids:
                org_roles[oid] = _seed_org_roles_conn(conn, oid)
            _backfill_role_permissions(conn)

            # Backfill legacy users missing org_id, role_id, or email
            legacy_users = conn.execute(
                "SELECT id, username, org_id, role_id, email FROM users ORDER BY id ASC"
            ).fetchall()
            default_oid = org_ids[0] if org_ids else 1
            for idx, u in enumerate(legacy_users):
                oid = u["org_id"] or default_oid
                rmap = org_roles.get(oid) or _seed_org_roles_conn(conn, oid)
                rid = u["role_id"] or (rmap["org_owner"] if idx == 0 else rmap["read_only"])
                em = u["email"]
                if not em:
                    em = u["username"].lower() if "@" in u["username"] else f"{u['username'].lower()}@setup.failsafe.internal"
                if u["org_id"] != oid or u["role_id"] != rid or u["email"] != em:
                    conn.execute(
                        "UPDATE users SET org_id = ?, role_id = ?, email = ? WHERE id = ?",
                        (oid, rid, em, u["id"]),
                    )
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
                if fetch == "write_one":
                    row = cur.fetchone()
                    cur.close()
                    conn.commit()
                    return row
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
              scanned_at: str | None = None, org_id: int = 1) -> int | None:
    """Store one scan (successful or failed). Returns the row id."""
    try:
        verdict = verdict or {}
        err = scan.get("error") or verdict.get("error")
        return _execute(
            "INSERT INTO scans (org_id, domain, scanned_at, verdict, summary, policy, spf_state, dkim_state, offline, "
            "cached_at, error, findings_json, records_json, seeded, score) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_id, domain, scanned_at or _now(), None if err else verdict.get("verdict"),
             None if err else verdict.get("summary"), None if err else describe_policy(scan.get("dmarc")),
             None if err else describe_spf(scan.get("spf")), None if err else describe_dkim(scan.get("dkim")),
             1 if scan.get("offline") else 0, scan.get("cached_at"), err,
             json.dumps(verdict.get("reason_chain") or []), json.dumps(scan, default=str), 1 if seeded else 0,
             None if err else posture_score(verdict)))
    except (TypeError, ValueError) as exc:
        log.error("could not serialise scan of %s: %s", domain, exc)
        return None


def _row(r, full=False) -> dict:
    d = {k: r[k] for k in ("id", "domain", "scanned_at", "verdict", "summary", "policy", "spf_state",
                           "dkim_state", "cached_at", "error")}
    d["org_id"] = r["org_id"] if "org_id" in r.keys() else 1
    d["offline"] = bool(r["offline"])
    d["seeded"] = bool(r["seeded"]) if "seeded" in r.keys() else False
    d["score"] = r["score"] if "score" in r.keys() else None
    if full:
        d["findings"] = json.loads(r["findings_json"] or "[]")
        d["scan"] = json.loads(r["records_json"] or "{}")
    return d


def latest_scan(domain: str, max_age_seconds: int | None = None, successful_only=True, *, org_id: int = 1) -> dict | None:
    sql = "SELECT * FROM scans WHERE org_id = ? AND domain = ?" + (" AND error IS NULL" if successful_only else "")
    params: list = [org_id, domain]
    if max_age_seconds is not None:
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sql += " AND scanned_at >= ?"
        params.append(cutoff)
    r = _execute(sql + " ORDER BY scanned_at DESC, id DESC LIMIT 1", tuple(params), fetch="one")
    return _row(r, full=True) if r else None


def scan_history(domain: str, limit: int = HISTORY_LIMIT, *, org_id: int = 1) -> list[dict]:
    rows = _execute("SELECT * FROM scans WHERE org_id = ? AND domain = ? ORDER BY scanned_at DESC, id DESC LIMIT ?",
                    (org_id, domain, limit), fetch="all") or []
    return [_row(r) for r in rows]


def scan_history_since(domain: str, since: str | None = None, limit: int = 200, *, org_id: int = 1) -> list[dict]:
    """Scans for one domain at or after `since` (ISO 8601 UTC), newest first."""
    sql = "SELECT * FROM scans WHERE org_id = ? AND domain = ?"
    params: list = [org_id, domain]
    if since:
        sql += " AND scanned_at >= ?"
        params.append(since)
    sql += " ORDER BY scanned_at DESC, id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 1000)))
    rows = _execute(sql, tuple(params), fetch="all") or []
    return [_row(r) for r in rows]


def portfolio(limit_domains: int = 500, *, org_id: int = 1, verified_only: bool = False) -> list[dict]:
    """Latest scan per domain in `org_id` (restricted to verified org domains when `verified_only=True`)."""
    if verified_only:
        rows = _execute(
            "SELECT s.*, dom.name AS dom_name, dom.status AS dom_status, "
            "dom.seeded_demo AS dom_seeded_demo, dom.verified_at AS dom_verified_at "
            "FROM domains dom "
            "JOIN (SELECT domain, MAX(id) AS mid FROM scans WHERE org_id = ? GROUP BY domain) m "
            "ON m.domain = dom.name COLLATE NOCASE "
            "JOIN scans s ON s.id = m.mid "
            "WHERE dom.org_id = ? AND dom.status = 'verified' "
            "ORDER BY dom.name LIMIT ?",
            (org_id, org_id, limit_domains),
            fetch="all",
        ) or []
        out = []
        for r in rows:
            d = _row(r)
            d["history"] = scan_history(d["domain"], org_id=org_id)
            verdicts = [h["verdict"] for h in d["history"] if h["verdict"]]
            d["scan_count"] = len(d["history"])
            d["changed"] = len(set(verdicts)) > 1
            d["domain_status"] = r["dom_status"]
            d["seeded_demo"] = bool(r["dom_seeded_demo"])
            d["verified_at"] = r["dom_verified_at"]
            out.append(d)
        return out

    rows = _execute(
        "SELECT s.* FROM scans s JOIN (SELECT domain, MAX(id) AS mid FROM scans WHERE org_id = ? GROUP BY domain) m "
        "ON s.id = m.mid WHERE s.org_id = ? ORDER BY s.domain LIMIT ?",
        (org_id, org_id, limit_domains), fetch="all",
    ) or []
    out = []
    for r in rows:
        d = _row(r)
        d["history"] = scan_history(d["domain"], org_id=org_id)
        verdicts = [h["verdict"] for h in d["history"] if h["verdict"]]
        d["scan_count"] = len(d["history"])
        d["changed"] = len(set(verdicts)) > 1
        out.append(d)
    return out


# ---------------------------------------------------------------- inventories

def save_inventory(session_id: str, inventory: dict, *, org_id: int = 1) -> bool:
    try:
        payload = json.dumps(inventory, default=str)
    except (TypeError, ValueError):
        return False
    rid = _execute(
        "INSERT INTO inventories (org_id, session_id, uploaded_at, policy_domains, inventory_json) VALUES (?,?,?,?,?) "
        "ON CONFLICT(org_id, session_id) DO UPDATE SET uploaded_at=excluded.uploaded_at, "
        "policy_domains=excluded.policy_domains, inventory_json=excluded.inventory_json",
        (org_id, session_id, _now(), json.dumps(inventory.get("policy_domains") or []), payload))
    return rid is not None


def load_inventory(session_id: str, max_age_seconds: int | None = None, *, org_id: int = 1) -> dict | None:
    if not session_id:
        return None
    r = _execute("SELECT * FROM inventories WHERE org_id = ? AND session_id = ?", (org_id, session_id), fetch="one")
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


def latest_global_inventory(*, org_id: int = 1) -> dict | None:
    """Most recent stored RUA sender inventory within `org_id`."""
    candidates: list[tuple[str, dict]] = []
    r = _execute(
        "SELECT uploaded_at, inventory_json FROM inventories WHERE org_id = ? ORDER BY uploaded_at DESC LIMIT 1",
        (org_id,), fetch="one",
    )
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
            cols = {row[1] for row in conn.execute("PRAGMA table_info(audit_history)")}
            if "org_id" in cols:
                hr = conn.execute(
                    "SELECT created_at, payload FROM audit_history WHERE org_id = ? AND kind = 'rua' ORDER BY id DESC LIMIT 1",
                    (org_id,),
                ).fetchone()
            elif org_id == 1:
                hr = conn.execute(
                    "SELECT created_at, payload FROM audit_history WHERE kind = 'rua' ORDER BY id DESC LIMIT 1"
                ).fetchone()
            else:
                hr = None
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
                    org_id INTEGER NOT NULL DEFAULT 1,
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
            cols = {row[1] for row in connection.execute("PRAGMA table_info(audit_history)")}
            if "org_id" not in cols:
                connection.execute("ALTER TABLE audit_history ADD COLUMN org_id INTEGER NOT NULL DEFAULT 1")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS audit_history_org_session ON audit_history (org_id, session_id, id DESC)"
            )

    def save(self, session_id: str, kind: str, subject: str, status: str, payload: dict, *, org_id: int = 1) -> dict:
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for attempt in (1, 2):
            try:
                with closing(self._connect()) as connection, connection:
                    cursor = connection.execute(
                        """INSERT INTO audit_history (org_id, session_id, kind, created_at, subject, status, payload)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (org_id, session_id, kind, timestamp, subject, status, json.dumps(payload, ensure_ascii=False)),
                    )
                return dict(id=cursor.lastrowid, kind=kind, created_at=timestamp, subject=subject,
                            status=status, payload=payload)
            except sqlite3.OperationalError:
                if attempt == 1:
                    self.initialize()
                    continue
                raise

    def recent(self, session_id: str, limit: int = 25, *, org_id: int = 1) -> list[dict]:
        for attempt in (1, 2):
            try:
                with closing(self._connect()) as connection:
                    rows = connection.execute(
                        """SELECT id, kind, created_at, subject, status FROM audit_history
                           WHERE org_id = ? AND session_id = ? ORDER BY id DESC LIMIT ?""",
                        (org_id, session_id, limit),
                    ).fetchall()
                return [dict(row) for row in rows]
            except sqlite3.OperationalError:
                if attempt == 1:
                    self.initialize()
                    continue
                return []
        return []

    def load(self, session_id: str, entry_id: int, *, org_id: int = 1) -> dict | None:
        for attempt in (1, 2):
            try:
                with closing(self._connect()) as connection:
                    row = connection.execute(
                        "SELECT * FROM audit_history WHERE org_id = ? AND session_id = ? AND id = ?",
                        (org_id, session_id, entry_id),
                    ).fetchone()
                return self._entry(row)
            except sqlite3.OperationalError:
                if attempt == 1:
                    self.initialize()
                    continue
                return None
        return None

    def latest(self, session_id: str, kind: str, *, org_id: int = 1) -> dict | None:
        for attempt in (1, 2):
            try:
                with closing(self._connect()) as connection:
                    row = connection.execute(
                        """SELECT * FROM audit_history WHERE org_id = ? AND session_id = ? AND kind = ?
                           ORDER BY id DESC LIMIT 1""", (org_id, session_id, kind),
                    ).fetchone()
                return self._entry(row)
            except sqlite3.OperationalError:
                if attempt == 1:
                    self.initialize()
                    continue
                return None
        return None

    @staticmethod
    def _entry(row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        entry = dict(row)
        entry.pop("session_id", None)
        entry.pop("org_id", None)
        entry["payload"] = json.loads(entry["payload"])
        return entry


# ---------------------------------------------------------------- continuous monitoring

def add_monitored(domain: str, *, org_id: int = 1) -> bool:
    return _execute("INSERT OR IGNORE INTO monitored_domains (org_id, domain, added_at) VALUES (?, ?, ?)",
                    (org_id, domain, _now())) is not None


def remove_monitored(domain: str, *, org_id: int = 1) -> bool:
    return _execute("DELETE FROM monitored_domains WHERE org_id = ? AND domain = ?", (org_id, domain)) is not None


def list_monitored(*, org_id: int = 1) -> list[str]:
    rows = _execute("SELECT domain FROM monitored_domains WHERE org_id = ? ORDER BY domain", (org_id,), fetch="all") or []
    return [r["domain"] for r in rows]


def list_all_monitored() -> list[tuple[int, str]]:
    rows = _execute("SELECT org_id, domain FROM monitored_domains ORDER BY org_id, domain", fetch="all") or []
    return [(int(r["org_id"]), r["domain"]) for r in rows]


# ---------------------------------------------------------------- watches (monitored domains with a schedule)

WATCH_FIELDS = ("domain", "added_at", "label", "interval_seconds", "enabled", "next_run_at", "last_run_at",
                "last_status", "last_error", "consecutive_failures", "claimed_until", "lookalikes_enabled",
                "lookalike_last_run_at")


def _watch(r) -> dict:
    d = {k: r[k] for k in WATCH_FIELDS}
    d["org_id"] = int(r["org_id"]) if "org_id" in r.keys() else 1
    d["enabled"] = bool(d["enabled"])
    d["lookalikes_enabled"] = bool(d["lookalikes_enabled"])
    d["consecutive_failures"] = d["consecutive_failures"] or 0
    return d


def add_watch(domain: str, label: str | None, interval_seconds: int | None, lookalikes: bool = False,
              *, org_id: int = 1) -> bool:
    """Insert a new watch. False if it already exists or the write failed."""
    if get_watch(domain, org_id=org_id):
        return False
    return _execute(
        "INSERT INTO monitored_domains (org_id, domain, added_at, label, interval_seconds, enabled, "
        "lookalikes_enabled) VALUES (?, ?, ?, ?, ?, 1, ?)",
        (org_id, domain, _now(), label, interval_seconds, int(bool(lookalikes))),
    ) is not None


def get_watch(domain: str, *, org_id: int = 1) -> dict | None:
    r = _execute("SELECT * FROM monitored_domains WHERE org_id = ? AND domain = ?", (org_id, domain), fetch="one")
    return _watch(r) if r else None


def list_watches(*, org_id: int = 1) -> list[dict]:
    rows = _execute("SELECT * FROM monitored_domains WHERE org_id = ? ORDER BY domain", (org_id,), fetch="all") or []
    return [_watch(r) for r in rows]


def update_watch(domain: str, *, org_id: int = 1, **fields) -> bool:
    """Set any of label, interval_seconds, enabled, next_run_at, last_status, last_error, lookalikes_enabled, lookalike_last_run_at."""
    allowed = {k: v for k, v in fields.items() if k in (
        "label", "interval_seconds", "enabled", "next_run_at", "last_status", "last_error",
        "lookalikes_enabled", "lookalike_last_run_at",
    )}
    if not allowed:
        return True
    sets = ", ".join(f"{k} = ?" for k in allowed)
    return _execute(f"UPDATE monitored_domains SET {sets} WHERE org_id = ? AND domain = ?",
                    (*[int(v) if isinstance(v, bool) else v for v in allowed.values()], org_id, domain)) is not None


def due_watches(now: float, limit: int = 50, *, org_id: int = 1) -> list[str]:
    """Enabled, unclaimed watches in `org_id` whose next run is due; never-run and most overdue first."""
    rows = _execute(
        "SELECT domain FROM monitored_domains WHERE org_id = ? AND enabled = 1 "
        "AND (next_run_at IS NULL OR next_run_at <= ?) AND (claimed_until IS NULL OR claimed_until < ?) "
        "ORDER BY COALESCE(next_run_at, 0), domain LIMIT ?",
        (org_id, now, now, limit), fetch="all") or []
    return [r["domain"] for r in rows]


def due_watch_targets(now: float, limit: int = 50) -> list[tuple[int, str]]:
    """Enabled, unclaimed watches across all organisations whose next run is due."""
    rows = _execute(
        "SELECT org_id, domain FROM monitored_domains WHERE enabled = 1 "
        "AND (next_run_at IS NULL OR next_run_at <= ?) AND (claimed_until IS NULL OR claimed_until < ?) "
        "ORDER BY COALESCE(next_run_at, 0), org_id, domain LIMIT ?",
        (now, now, limit), fetch="all") or []
    return [(int(r["org_id"]), r["domain"]) for r in rows]


def claim_watch(domain: str, now: float, hold_seconds: float, require_due: bool = True, *, org_id: int = 1) -> bool:
    """Atomically take the run lock for (org_id, domain)."""
    due = " AND (next_run_at IS NULL OR next_run_at <= ?)" if require_due else ""
    for attempt in (1, 2):
        try:
            with closing(_connect()) as conn:
                cur = conn.execute(
                    "UPDATE monitored_domains SET claimed_until = ? "
                    "WHERE org_id = ? AND domain = ? AND (claimed_until IS NULL OR claimed_until < ?)" + due,
                    (now + hold_seconds, org_id, domain, now, *((now,) if require_due else ())))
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
                 consecutive_failures: int, org_id: int = 1) -> bool:
    """Record a run's outcome and release the lock."""
    return _execute(
        "UPDATE monitored_domains SET last_run_at = ?, last_status = ?, last_error = ?, consecutive_failures = ?, "
        "next_run_at = ?, claimed_until = NULL WHERE org_id = ? AND domain = ?",
        (now, "ok" if ok else "error", None if ok else (error or "scan failed")[:300], consecutive_failures,
         next_run_at, org_id, domain)) is not None


def spread_overdue(now: float, window: float, rand) -> int:
    """At startup, reschedule overdue (or never-run) enabled watches across the next `window` seconds."""
    rows = _execute(
        "SELECT org_id, domain FROM monitored_domains WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= ?)",
        (now,), fetch="all",
    ) or []
    for r in rows:
        _execute(
            "UPDATE monitored_domains SET next_run_at = ? WHERE org_id = ? AND domain = ?",
            (now + rand() * window, r["org_id"], r["domain"]),
        )
    return len(rows)


def ack_event(event_id: int, *, org_id: int | None = None) -> dict | None:
    """Mark a change event acknowledged (scoped to `org_id` when provided). None if not found."""
    if org_id is not None:
        _execute(
            "UPDATE change_events SET acknowledged_at = COALESCE(acknowledged_at, ?) WHERE id = ? AND org_id = ?",
            (_now(), event_id, org_id),
        )
        r = _execute("SELECT * FROM change_events WHERE id = ? AND org_id = ?", (event_id, org_id), fetch="one")
    else:
        _execute("UPDATE change_events SET acknowledged_at = COALESCE(acknowledged_at, ?) WHERE id = ?", (_now(), event_id))
        r = _execute("SELECT * FROM change_events WHERE id = ?", (event_id,), fetch="one")
    return _event(r) if r else None


def scan_by_id(scan_id: int, *, org_id: int | None = None) -> dict | None:
    if org_id is not None:
        r = _execute("SELECT * FROM scans WHERE id = ? AND org_id = ?", (scan_id, org_id), fetch="one")
    else:
        r = _execute("SELECT * FROM scans WHERE id = ?", (scan_id,), fetch="one")
    return _row(r, full=True) if r else None


def save_events(events: list[dict], *, org_id: int = 1, conn: sqlite3.Connection | None = None) -> int:
    """Insert change events; returns how many were stored."""
    stored = 0
    for e in events:
        try:
            ev_org = int(e.get("org_id") or org_id)
            execute = conn.execute if conn is not None else _execute
            rid = execute(
                "INSERT INTO change_events (org_id, domain, detected_at, type, severity, description, old_value, new_value, "
                "scan_id, prev_scan_id, seeded) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (ev_org, e["domain"], e.get("detected_at") or _now(), e["type"], e["severity"], e["description"],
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
    d["org_id"] = int(r["org_id"]) if "org_id" in r.keys() else 1
    for k in ("old_value", "new_value"):
        try:
            d[k] = json.loads(r[k]) if r[k] is not None else None
        except ValueError:
            d[k] = r[k]
    d["seeded"] = bool(r["seeded"])
    d["acknowledged_at"] = r["acknowledged_at"] if "acknowledged_at" in r.keys() else None
    return d


def list_events(domain: str | None = None, severities=None, since: str | None = None, until: str | None = None,
                limit: int = 200, *, org_id: int = 1) -> list[dict]:
    """Change events newest first in `org_id`."""
    sql, params = "SELECT * FROM change_events WHERE org_id = ?", [org_id]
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


def domains_with_events_since(since: str, *, org_id: int = 1) -> list[str]:
    rows = _execute(
        "SELECT DISTINCT domain FROM change_events WHERE org_id = ? AND detected_at >= ? ORDER BY domain",
        (org_id, since), fetch="all",
    ) or []
    return [r["domain"] for r in rows]


def count_unack_events(*, org_id: int = 1) -> int:
    r = _execute(
        "SELECT COUNT(*) AS n FROM change_events WHERE org_id = ? AND acknowledged_at IS NULL",
        (org_id,), fetch="one",
    )
    return int(r["n"]) if r else 0


def domains_changed_at_latest_scan(*, org_id: int = 1) -> list[str]:
    rows = _execute(
        "SELECT DISTINCT e.domain FROM change_events e "
        "JOIN (SELECT domain, MAX(id) AS mid FROM scans WHERE org_id = ? GROUP BY domain) m "
        "ON e.domain = m.domain AND e.scan_id = m.mid WHERE e.org_id = ? ORDER BY e.domain",
        (org_id, org_id), fetch="all",
    ) or []
    return [r["domain"] for r in rows]


# ---------------------------------------------------------------- lookalike domains

LOOKALIKE_SCHEMA = """
CREATE TABLE IF NOT EXISTS lookalike_scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL DEFAULT 1,
    domain       TEXT NOT NULL,
    scanned_at   TEXT NOT NULL,
    counts       TEXT NOT NULL DEFAULT '{}',
    results_json TEXT NOT NULL,
    seeded       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS lookalike_scans_domain_time ON lookalike_scans (domain, scanned_at DESC);

CREATE TABLE IF NOT EXISTS lookalike_schedules (
    org_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    cadence TEXT NOT NULL CHECK (cadence IN ('off', 'daily', 'weekly')),
    next_run_at REAL,
    claimed_until REAL,
    last_error TEXT,
    PRIMARY KEY (org_id, domain)
);

CREATE TABLE IF NOT EXISTS lookalike_marks (
    org_id     INTEGER NOT NULL DEFAULT 1,
    domain     TEXT NOT NULL,
    candidate  TEXT NOT NULL,
    mark       TEXT NOT NULL CHECK (mark IN ('owned', 'known', 'ignore')),
    note       TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, domain, candidate)
);
"""


LOOKALIKE_CADENCES = {"daily": 86400, "weekly": 604800}


def lookalike_schedule(org_id: int, domain: str) -> dict | None:
    row = _execute("SELECT cadence, next_run_at, last_error FROM lookalike_schedules WHERE org_id = ? AND domain = ?",
                   (org_id, domain), fetch="one")
    return dict(row) if row else None


def set_lookalike_schedule(org_id: int, domain: str, cadence: str, now: float) -> bool:
    interval = LOOKALIKE_CADENCES.get(cadence)
    return _execute(
        "INSERT INTO lookalike_schedules (org_id, domain, cadence, next_run_at) SELECT ?, ?, ?, ? "
        "WHERE EXISTS (SELECT 1 FROM domains WHERE org_id = ? AND name = ? AND status = 'verified') "
        "ON CONFLICT(org_id, domain) DO UPDATE SET cadence = excluded.cadence, "
        "next_run_at = CASE WHEN lookalike_schedules.cadence = excluded.cadence THEN lookalike_schedules.next_run_at "
        "ELSE excluded.next_run_at END, "
        "last_error = CASE WHEN lookalike_schedules.cadence = excluded.cadence THEN lookalike_schedules.last_error END "
        "RETURNING cadence",
        (org_id, domain, cadence, now + interval if interval else None, org_id, domain), fetch="write_one",
    ) is not None


def due_lookalike_schedules(now: float) -> list[tuple[int, str]]:
    rows = _execute(
        "SELECT s.org_id, s.domain FROM lookalike_schedules s JOIN domains d ON d.org_id = s.org_id AND d.name = s.domain "
        "WHERE d.status = 'verified' AND s.next_run_at <= ? AND (s.claimed_until IS NULL OR s.claimed_until < ?) "
        "ORDER BY s.next_run_at, s.org_id, s.domain LIMIT 50",
        (now, now), fetch="all",
    ) or []
    return [(row["org_id"], row["domain"]) for row in rows]


def claim_lookalike_schedule(org_id: int, domain: str, now: float, lease: float) -> str | None:
    with closing(_connect()) as conn, conn:
        row = conn.execute(
            "UPDATE lookalike_schedules SET claimed_until = ? WHERE org_id = ? AND domain = ? AND next_run_at <= ? "
            "AND (claimed_until IS NULL OR claimed_until < ?) "
            "AND EXISTS (SELECT 1 FROM domains WHERE org_id = ? AND name = ? AND status = 'verified') RETURNING cadence",
            (lease, org_id, domain, now, now, org_id, domain),
        ).fetchone()
        return row["cadence"] if row else None


def finish_lookalike_schedule(org_id: int, domain: str, cadence: str, lease: float, now: float, error: str | None) -> None:
    _execute(
        "UPDATE lookalike_schedules SET claimed_until = NULL, "
        "next_run_at = CASE WHEN cadence = ? THEN ? ELSE next_run_at END, "
        "last_error = CASE WHEN cadence = ? THEN ? ELSE last_error END "
        "WHERE org_id = ? AND domain = ? AND claimed_until = ?",
        (cadence, now + LOOKALIKE_CADENCES[cadence], cadence, error, org_id, domain, lease),
    )


def save_lookalike_scan(domain: str, result: dict, *, seeded: bool = False, scanned_at: str | None = None,
                        org_id: int = 1) -> int | None:
    try:
        payload = json.dumps(result, default=str, ensure_ascii=False)
        counts = json.dumps(result.get("counts") or {})
    except (TypeError, ValueError) as exc:
        log.error("could not serialise lookalike scan of %s: %s", domain, exc)
        return None
    return _execute(
        "INSERT INTO lookalike_scans (org_id, domain, scanned_at, counts, results_json, seeded) VALUES (?,?,?,?,?,?)",
        (org_id, domain, scanned_at or _now(), counts, payload, 1 if seeded else 0),
    )


def save_lookalike_observation(domain: str, result: dict, *, org_id: int) -> tuple[int, list[dict]]:
    """Store an observation and its drift events in the same org-scoped transaction."""
    from app.lookalike import stamp_observations
    from app.monitor import detect_lookalike_changes

    with closing(_connect()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute(
            "SELECT 1 FROM domains WHERE org_id = ? AND name = ? AND status = 'verified'",
            (org_id, domain),
        ).fetchone():
            raise PermissionError("lookalike scan requires a verified organizational domain")
        now = _now()
        rows = conn.execute(
            "SELECT id, scanned_at, seeded, results_json FROM lookalike_scans "
            "WHERE org_id = ? AND domain = ? AND COALESCE(json_extract(results_json, '$.offline'), 0) = ? "
            "ORDER BY id DESC LIMIT 1",
            (org_id, domain, int(bool(result.get("offline")))),
        ).fetchone()
        previous = json.loads(rows["results_json"]) if rows else {}
        stamp_observations(result, previous, rows["scanned_at"] if rows else now, now)
        sid = conn.execute(
            "INSERT INTO lookalike_scans (org_id, domain, scanned_at, counts, results_json, seeded) VALUES (?,?,?,?,?,0)",
            (org_id, domain, now, json.dumps(result.get("counts") or {}), json.dumps(result, ensure_ascii=False)),
        ).lastrowid
        events = []
        if rows and not result.get("offline"):
            marks = {row["candidate"]: dict(row) for row in conn.execute(
                "SELECT candidate, mark, note FROM lookalike_marks WHERE org_id = ? AND domain = ?", (org_id, domain),
            )}
            events = detect_lookalike_changes(domain, previous, result, marks)
            for event in events:
                event["new_value"].update(lookalike_scan_id=sid, prev_lookalike_scan_id=rows["id"])
                event.update(seeded=bool(rows["seeded"]), org_id=org_id)
            if save_events(events, org_id=org_id, conn=conn) != len(events):
                raise ValueError("could not store lookalike events")
        return sid, events


def latest_lookalike_scan(domain: str, real_only: bool = False, *, org_id: int = 1) -> dict | None:
    r = _execute("SELECT * FROM lookalike_scans WHERE org_id = ? AND domain = ?" + (" AND seeded = 0" if real_only else "") +
                 " ORDER BY scanned_at DESC, id DESC LIMIT 1", (org_id, domain), fetch="one")
    if not r:
        return None
    try:
        result = json.loads(r["results_json"])
    except ValueError:
        return None
    result["stored_at"] = r["scanned_at"]
    return result


def set_lookalike_mark(domain: str, candidate: str, mark: str, note: str | None, *, org_id: int = 1) -> bool:
    return _execute(
        "INSERT INTO lookalike_marks (org_id, domain, candidate, mark, note, created_at) VALUES (?,?,?,?,?,?) "
        "ON CONFLICT(org_id, domain, candidate) DO UPDATE SET mark=excluded.mark, note=excluded.note",
        (org_id, domain, candidate, mark, note, _now())) is not None


def remove_lookalike_mark(domain: str, candidate: str, *, org_id: int = 1) -> bool:
    if not _execute("SELECT 1 FROM lookalike_marks WHERE org_id = ? AND domain = ? AND candidate = ?",
                    (org_id, domain, candidate), fetch="one"):
        return False
    return _execute("DELETE FROM lookalike_marks WHERE org_id = ? AND domain = ? AND candidate = ?",
                    (org_id, domain, candidate)) is not None


def lookalike_marks(domain: str, *, org_id: int = 1) -> dict:
    rows = _execute("SELECT * FROM lookalike_marks WHERE org_id = ? AND domain = ?", (org_id, domain), fetch="all") or []
    return {r["candidate"]: {"mark": r["mark"], "note": r["note"], "created_at": r["created_at"]} for r in rows}


def lookalike_report(domain: str, *, org_id: int = 1) -> dict | None:
    from app.dmarc import organizational_domain
    from app.lookalike import apply_marks, report_section
    try:
        org = organizational_domain(domain)
        stored = latest_lookalike_scan(org, org_id=org_id)
        return report_section(apply_marks(stored, lookalike_marks(org, org_id=org_id))) if stored else None
    except Exception as exc:
        log.error("lookalike report block for %s failed: %s", domain, exc)
        return None


def lookalike_trend(domain: str, *, org_id: int, candidates: frozenset[str] = frozenset()) -> list[dict]:
    from app.lookalike import apply_marks, panel_counts

    rows = _execute(
        "SELECT scanned_at, seeded, results_json FROM lookalike_scans WHERE org_id = ? AND domain = ? "
        "ORDER BY scanned_at DESC, id DESC LIMIT 20",
        (org_id, domain), fetch="all",
    ) or []
    marks = lookalike_marks(domain, org_id=org_id)
    trend = []
    for row in reversed(rows):
        try:
            snapshot = json.loads(row["results_json"])
        except ValueError:
            continue
        if isinstance(snapshot, dict):
            marked = apply_marks(snapshot, marks)
            variants = {}
            for result in marked.get("results", []):
                if result.get("ascii") in candidates:
                    variants[result["ascii"]] = {
                        "status": result.get("status") or "resolves", "risk": result.get("risk"),
                        "mx": (result.get("mx") or []) if result.get("mx_observed") else None,
                        "spf": result.get("spf"), "spf_observed": result.get("spf_observed", False),
                        "dmarc": result.get("dmarc"), "web_available": result.get("web_available"),
                    }
            for result in marked.get("not_resolving", []):
                if result.get("ascii") in candidates:
                    variants[result["ascii"]] = {"status": result.get("status")}
            trend.append({
                "scanned_at": row["scanned_at"], "sample": bool(row["seeded"] or snapshot.get("offline")),
                "variants": variants, **panel_counts(marked),
            })
    return trend


def last_stored_lookalike_scan(domain: str, *, org_id: int = 1) -> dict | None:
    r = _execute(
        "SELECT * FROM lookalike_scans WHERE org_id = ? AND domain = ? ORDER BY id DESC LIMIT 1",
        (org_id, domain), fetch="one",
    )
    if not r:
        return None
    try:
        result = json.loads(r["results_json"])
    except ValueError:
        return None
    return {"id": r["id"], "scanned_at": r["scanned_at"], "seeded": bool(r["seeded"]), "result": result}


def lookalike_mail_ready(domain: str, *, org_id: int = 1) -> dict | None:
    from app.dmarc import organizational_domain
    from app.lookalike import apply_marks, panel_counts
    try:
        org = organizational_domain(domain)
        stored = latest_lookalike_scan(org, org_id=org_id)
        if not stored:
            return None
        return {"mail_ready": panel_counts(apply_marks(stored, lookalike_marks(org, org_id=org_id)))["mail"],
                "checked_at": stored.get("stored_at")}
    except Exception as exc:
        log.error("lookalike count for %s failed: %s", domain, exc)
        return None


def latest_lookalike_overview(*, org_id: int = 1, verified_only: bool = False) -> dict:
    from app.lookalike import apply_marks, panel_counts
    if verified_only:
        rows = _execute(
            "SELECT s.* FROM lookalike_scans s "
            "JOIN (SELECT domain, MAX(id) AS mid FROM lookalike_scans WHERE org_id = ? GROUP BY domain) m ON s.id = m.mid "
            "JOIN domains dom ON dom.org_id = s.org_id AND dom.name = s.domain AND dom.status = 'verified' "
            "WHERE s.org_id = ? ORDER BY s.scanned_at DESC, s.id DESC",
            (org_id, org_id), fetch="all",
        ) or []
    else:
        rows = _execute(
            "SELECT s.* FROM lookalike_scans s "
            "JOIN (SELECT domain, MAX(id) AS mid FROM lookalike_scans WHERE org_id = ? GROUP BY domain) m "
            "ON s.id = m.mid WHERE s.org_id = ? ORDER BY s.scanned_at DESC, s.id DESC",
            (org_id, org_id), fetch="all",
        ) or []
    total_mail = total_locked = total_checked = total_unresolved = 0
    per_domain = []
    for r in rows:
        try:
            raw = json.loads(r["results_json"])
        except ValueError:
            continue
        raw["stored_at"] = r["scanned_at"]
        marked = apply_marks(raw, lookalike_marks(r["domain"], org_id=org_id))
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


# ---------------------------------------------------------------- organisations, verified domains, RBAC & audit log

def _org_row(r) -> dict:
    return {
        "id": int(r["id"]),
        "name": r["name"],
        "slug": r["slug"],
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
    }


BREACH_SCHEMA = """
CREATE TABLE IF NOT EXISTS breach_notifications (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    notice TEXT NOT NULL,
    breach_date TEXT NOT NULL,
    data_classes TEXT NOT NULL,
    affected_accounts INTEGER NOT NULL,
    received_at TEXT NOT NULL,
    UNIQUE (org_id, domain, notice, breach_date)
);
"""


def save_breach_notification(org_id: int, domain: str, notice: str, breach_date: str,
                             data_classes: list[str], affected_accounts: int) -> bool:
    return _execute(
        "INSERT INTO breach_notifications (org_id, domain, notice, breach_date, data_classes, affected_accounts, received_at) "
        "SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS ("
        "SELECT 1 FROM domains WHERE org_id = ? AND name = ? AND status = 'verified') "
        "ON CONFLICT (org_id, domain, notice, breach_date) DO NOTHING RETURNING id",
        (org_id, domain, notice, breach_date, json.dumps(data_classes), affected_accounts, _now(), org_id, domain),
        fetch="write_one",
    ) is not None


def breach_notifications(org_id: int, *, since: str, notification_id: int | None = None) -> list[dict]:
    rows = _execute(
        "SELECT b.* FROM breach_notifications b JOIN domains d ON d.org_id = b.org_id AND d.name = b.domain "
        "WHERE b.org_id = ? AND d.status = 'verified' AND b.received_at >= ? AND (? IS NULL OR b.id = ?) "
        "ORDER BY b.id DESC LIMIT 200",
        (org_id, since, notification_id, notification_id), fetch="all",
    ) or []
    return [{**dict(row), "data_classes": json.loads(row["data_classes"])} for row in rows]


def purge_breach_notifications(org_id: int, before: str) -> None:
    _execute("DELETE FROM breach_notifications WHERE org_id = ? AND received_at < ?", (org_id, before))


POSTURE_SCHEDULE_SCHEMA = """
CREATE TABLE IF NOT EXISTS integration_options (
    org_id INTEGER PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    telegram INTEGER NOT NULL DEFAULT 0,
    webhook INTEGER NOT NULL DEFAULT 0,
    weekly INTEGER NOT NULL DEFAULT 0,
    monthly INTEGER NOT NULL DEFAULT 0,
    report_delivery INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS posture_pdfs (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cadence TEXT NOT NULL,
    period_start TEXT NOT NULL,
    period_end TEXT NOT NULL,
    pdf BLOB NOT NULL,
    UNIQUE (org_id, cadence, period_start)
);
CREATE TABLE IF NOT EXISTS integration_deliveries (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    event_key TEXT NOT NULL,
    result TEXT NOT NULL,
    UNIQUE (org_id, channel, event_key)
);
"""


def integration_options(org_id: int) -> dict:
    row = _execute("SELECT telegram, webhook, weekly, monthly, report_delivery FROM integration_options WHERE org_id = ?",
                   (org_id,), fetch="one")
    return {key: bool(row and row[key]) for key in ("telegram", "webhook", "weekly", "monthly", "report_delivery")}


def save_integration_options(org_id: int, options: dict) -> bool:
    return _execute(
        "INSERT INTO integration_options (org_id, telegram, webhook, weekly, monthly, report_delivery) VALUES (?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (org_id) DO UPDATE SET telegram = excluded.telegram, webhook = excluded.webhook, "
        "weekly = excluded.weekly, monthly = excluded.monthly, report_delivery = excluded.report_delivery",
        (org_id, *(int(options[key]) for key in ("telegram", "webhook", "weekly", "monthly")), int(options.get("report_delivery", False))),
    ) is not None


def patch_integration_options(org_id: int, options: dict) -> bool:
    values = [options.get(key) for key in ("telegram", "webhook", "weekly", "monthly", "report_delivery")]
    return _execute(
        "INSERT INTO integration_options (org_id, telegram, webhook, weekly, monthly, report_delivery) "
        "VALUES (?, COALESCE(?, 0), COALESCE(?, 0), COALESCE(?, 0), COALESCE(?, 0), COALESCE(?, 0)) "
        "ON CONFLICT (org_id) DO UPDATE SET telegram = COALESCE(?, telegram), webhook = COALESCE(?, webhook), "
        "weekly = COALESCE(?, weekly), monthly = COALESCE(?, monthly), report_delivery = COALESCE(?, report_delivery)",
        (org_id, *values, *values),
    ) is not None


def integration_orgs() -> list[int]:
    return [row["org_id"] for row in (_execute("SELECT org_id FROM integration_options", fetch="all") or [])]


def claim_integration_delivery(org_id: int, channel: str, event_key: str) -> int | None:
    row = _execute(
        "INSERT INTO integration_deliveries (org_id, channel, event_key, result) VALUES (?, ?, ?, 'attempted') "
        "ON CONFLICT (org_id, channel, event_key) DO NOTHING RETURNING id",
        (org_id, channel, event_key), fetch="write_one",
    )
    return row["id"] if row else None


def finish_integration_delivery(org_id: int, delivery_id: int, result: str) -> None:
    _execute("UPDATE integration_deliveries SET result = ? WHERE org_id = ? AND id = ?", (result, org_id, delivery_id))


def save_posture_pdf(org_id: int, cadence: str, start: str, end: str, pdf: bytes) -> bool:
    return _execute(
        "INSERT INTO posture_pdfs (org_id, cadence, period_start, period_end, pdf) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT (org_id, cadence, period_start) DO NOTHING RETURNING id",
        (org_id, cadence, start, end, pdf), fetch="write_one",
    ) is not None


def list_posture_pdfs(org_id: int) -> list[dict]:
    rows = _execute(
        "SELECT id, cadence, period_start, period_end FROM posture_pdfs WHERE org_id = ? ORDER BY period_end DESC, id DESC LIMIT 52",
        (org_id,), fetch="all",
    ) or []
    return [dict(row) for row in rows]


def get_posture_pdf(org_id: int, report_id: int) -> bytes | None:
    row = _execute("SELECT pdf FROM posture_pdfs WHERE org_id = ? AND id = ?", (org_id, report_id), fetch="one")
    return row["pdf"] if row else None


def posture_inventory_history(org_id: int, end: str) -> list[dict]:
    rows = _execute(
        "SELECT uploaded_at, inventory_json FROM inventories WHERE org_id = ? AND uploaded_at < ? "
        "ORDER BY uploaded_at DESC LIMIT 2",
        (org_id, end), fetch="all",
    ) or []
    return [{"uploaded_at": row["uploaded_at"], **json.loads(row["inventory_json"])} for row in rows]


def posture_lookalike_snapshot(org_id: int, domain: str, end: str) -> dict | None:
    row = _execute(
        "SELECT results_json FROM lookalike_scans WHERE org_id = ? AND domain = ? AND seeded = 0 AND scanned_at < ? "
        "ORDER BY scanned_at DESC, id DESC LIMIT 1",
        (org_id, domain, end), fetch="one",
    )
    return json.loads(row["results_json"]) if row else None


def phishing_case_count(org_id: int, start: str, end: str) -> int:
    row = _execute(
        "SELECT COUNT(DISTINCT case_id) AS count FROM automation_runs "
        "WHERE org_id = ? AND verdict = 'phishing' AND started_at >= ? AND started_at < ?",
        (org_id, start, end), fetch="one",
    )
    return row["count"] if row else 0


def create_org(name: str, slug: str) -> dict | None:
    now = _now()
    for attempt in (1, 2):
        try:
            with closing(_connect()) as conn:
                cur = conn.execute(
                    "INSERT INTO organizations (name, slug, created_at, updated_at) VALUES (?, ?, ?, ?)",
                    (name.strip(), slug.strip().lower(), now, now),
                )
                oid = cur.lastrowid
                _seed_org_roles_conn(conn, oid)
                conn.commit()
                r = conn.execute("SELECT * FROM organizations WHERE id = ?", (oid,)).fetchone()
                return _org_row(r) if r else None
        except sqlite3.OperationalError as exc:
            if attempt == 1 and "no such table" in str(exc) and init_db():
                continue
            log.error("db error: %s", exc)
            return None
        except sqlite3.Error as exc:
            log.error("db error: %s", exc)
            return None
    return None


def get_org(org_id: int) -> dict | None:
    r = _execute("SELECT * FROM organizations WHERE id = ?", (org_id,), fetch="one")
    return _org_row(r) if r else None


def get_org_by_slug(slug: str) -> dict | None:
    r = _execute("SELECT * FROM organizations WHERE slug = ? COLLATE NOCASE", (slug,), fetch="one")
    return _org_row(r) if r else None


def update_org_name(org_id: int, name: str) -> bool:
    return _execute(
        "UPDATE organizations SET name = ?, updated_at = ? WHERE id = ?",
        (name.strip(), _now(), org_id),
    ) is not None


def _domain_row(r) -> dict:
    return {
        "id": int(r["id"]),
        "org_id": int(r["org_id"]),
        "name": r["name"].lower(),
        "status": r["status"],
        "verify_token": r["verify_token"],
        "verified_at": r["verified_at"],
        "last_checked_at": r["last_checked_at"],
        "last_error": r["last_error"],
        "seeded_demo": bool(r["seeded_demo"]),
        "created_by": r["created_by"],
        "created_at": r["created_at"],
    }


def add_org_domain(org_id: int, name: str, verify_token: str, *, status: str = "pending",
                   seeded_demo: bool = False, created_by: int | None = None) -> tuple[dict | None, str | None]:
    if status not in DOMAIN_STATUSES:
        return None, "invalid domain status"
    if seeded_demo and not demo_mode():
        return None, "demo mode is disabled"
    clean = name.strip().lower()
    now = _now()
    verified_at = now if status == "verified" else None
    try:
        with closing(_connect()) as conn:
            cur = conn.execute(
                "INSERT INTO domains (org_id, name, status, verify_token, verified_at, seeded_demo, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (org_id, clean, status, verify_token, verified_at, 1 if seeded_demo else 0, created_by, now),
            )
            conn.commit()
            r = conn.execute("SELECT * FROM domains WHERE id = ?", (cur.lastrowid,)).fetchone()
            return (_domain_row(r) if r else None, None)
    except sqlite3.IntegrityError:
        return None, "domain is already registered in this organisation"
    except sqlite3.Error as exc:
        log.error("db error adding domain %s: %s", clean, exc)
        return None, "could not register domain"


def upsert_verified_domain(org_id: int, name: str, *, seeded_demo: bool = False,
                           verify_token: str | None = None) -> dict | None:
    clean = name.strip().lower()
    if seeded_demo and not demo_mode():
        return None
    tok = verify_token or ("failsafe-verify=" + secrets.token_hex(24))
    now = _now()
    _execute(
        "INSERT INTO domains (org_id, name, status, verify_token, verified_at, last_checked_at, seeded_demo, created_at) "
        "VALUES (?, ?, 'verified', ?, ?, ?, ?, ?) "
        "ON CONFLICT(org_id, name) DO UPDATE SET status='verified', "
        "verified_at=COALESCE(domains.verified_at, excluded.verified_at), "
        "last_checked_at=excluded.last_checked_at, last_error=NULL, seeded_demo=excluded.seeded_demo",
        (org_id, clean, tok, now, now, 1 if seeded_demo else 0, now),
    )
    return get_org_domain(org_id, clean)


def get_org_domain(org_id: int, name: str) -> dict | None:
    r = _execute(
        "SELECT * FROM domains WHERE org_id = ? AND name = ? COLLATE NOCASE",
        (org_id, name.strip().lower()), fetch="one",
    )
    return _domain_row(r) if r else None


def list_org_domains(org_id: int) -> list[dict]:
    rows = _execute("SELECT * FROM domains WHERE org_id = ? ORDER BY name ASC", (org_id,), fetch="all") or []
    return [_domain_row(r) for r in rows]


def due_domain_verifications(cutoff: str, limit: int = 50) -> list[tuple[int, str]]:
    rows = _execute(
        "SELECT org_id, name FROM domains WHERE status = 'verified' AND seeded_demo = 0 "
        "AND (last_checked_at IS NULL OR last_checked_at <= ?) "
        "ORDER BY last_checked_at, org_id, name LIMIT ?", (cutoff, limit), fetch="all",
    ) or []
    return [(row["org_id"], row["name"]) for row in rows]


def record_domain_verification_error(org_id: int, name: str, token: str, error: str | None) -> None:
    _execute(
        "UPDATE domains SET last_checked_at = ?, last_error = ? "
        "WHERE org_id = ? AND name = ? AND verify_token = ? AND status = 'verified'",
        (_now(), (error or "")[:300] or None, org_id, name, token),
    )


def set_domain_verification(org_id: int, name: str, *, status: str, error: str | None = None) -> dict | None:
    if status not in DOMAIN_STATUSES:
        return None
    clean = name.strip().lower()
    now = _now()
    if status == "verified":
        _execute(
            "UPDATE domains SET status = 'verified', verified_at = COALESCE(verified_at, ?), "
            "last_checked_at = ?, last_error = NULL WHERE org_id = ? AND name = ? COLLATE NOCASE",
            (now, now, org_id, clean),
        )
    else:
        _execute(
            "UPDATE domains SET status = ?, last_checked_at = ?, last_error = ? "
            "WHERE org_id = ? AND name = ? COLLATE NOCASE",
            (status, now, (error or "")[:300] or None, org_id, clean),
        )
    return get_org_domain(org_id, clean)


def remove_org_domain(org_id: int, name: str) -> bool:
    clean = name.strip().lower()
    if not get_org_domain(org_id, clean):
        return False
    _execute("DELETE FROM monitored_domains WHERE org_id = ? AND domain = ? COLLATE NOCASE", (org_id, clean))
    return _execute("DELETE FROM domains WHERE org_id = ? AND name = ? COLLATE NOCASE", (org_id, clean)) is not None


def is_verified(domain: str, org: int) -> bool:
    """Return whether an organisation can use this exact domain for mailbox intake."""
    return is_verified_org_domain(org, domain)


def is_verified_org_domain(org_id: int, domain: str) -> bool:
    r = _execute(
        "SELECT 1 FROM domains WHERE org_id = ? AND name = ? COLLATE NOCASE AND status = 'verified'",
        (org_id, (domain or "").strip().lower()), fetch="one",
    )
    return r is not None


def is_verified_org_domain_or_subdomain(org_id: int, candidate_domain: str) -> bool:
    """True if `candidate_domain` equals or is a subdomain of a `verified` domain in `org_id`."""
    cand = (candidate_domain or "").strip().lower().rstrip(".")
    if not cand:
        return False
    verified = [
        r["name"].lower()
        for r in (_execute("SELECT name FROM domains WHERE org_id = ? AND status = 'verified'", (org_id,), fetch="all") or [])
    ]
    return any(cand == vd or cand.endswith("." + vd) for vd in verified)


def ensure_default_roles(org_id: int) -> list[dict]:
    try:
        with closing(_connect()) as conn:
            _seed_org_roles_conn(conn, org_id)
            conn.commit()
    except sqlite3.Error as exc:
        log.error("could not seed default roles for org %s: %s", org_id, exc)
    return list_roles(org_id)


def _role_dict(conn: sqlite3.Connection, r) -> dict:
    perms = [
        p["permission"]
        for p in conn.execute("SELECT permission FROM role_permissions WHERE role_id = ? ORDER BY permission", (r["id"],)).fetchall()
    ]
    cnt_row = conn.execute("SELECT COUNT(*) AS n FROM users WHERE role_id = ?", (r["id"],)).fetchone()
    return {
        "id": int(r["id"]),
        "org_id": int(r["org_id"]),
        "name": r["name"],
        "slug": r["slug"],
        "description": r["description"],
        "is_system": bool(r["is_system"]),
        "permissions": perms,
        "user_count": int(cnt_row["n"]) if cnt_row else 0,
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
    }


def list_roles(org_id: int) -> list[dict]:
    try:
        with closing(_connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM roles WHERE org_id = ? ORDER BY is_system DESC, id ASC", (org_id,)
            ).fetchall()
            return [_role_dict(conn, r) for r in rows]
    except sqlite3.Error as exc:
        log.error("db error listing roles: %s", exc)
        return []


def get_role(org_id: int, role_id: int) -> dict | None:
    try:
        with closing(_connect()) as conn:
            r = conn.execute("SELECT * FROM roles WHERE org_id = ? AND id = ?", (org_id, role_id)).fetchone()
            return _role_dict(conn, r) if r else None
    except sqlite3.Error:
        return None


def get_role_by_slug(org_id: int, slug: str) -> dict | None:
    try:
        with closing(_connect()) as conn:
            r = conn.execute(
                "SELECT * FROM roles WHERE org_id = ? AND slug = ? COLLATE NOCASE", (org_id, slug),
            ).fetchone()
            return _role_dict(conn, r) if r else None
    except sqlite3.Error:
        return None


def create_role(org_id: int, name: str, slug: str, description: str, permissions: tuple[str, ...]) -> tuple[dict | None, str | None]:
    now = _now()
    try:
        with closing(_connect()) as conn:
            cur = conn.execute(
                "INSERT INTO roles (org_id, name, slug, description, is_system, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, 0, ?, ?)",
                (org_id, name.strip(), slug.strip().lower(), (description or "").strip()[:300], now, now),
            )
            rid = cur.lastrowid
            for p in permissions:
                conn.execute("INSERT OR IGNORE INTO role_permissions (role_id, permission) VALUES (?, ?)", (rid, p))
            conn.commit()
            r = conn.execute("SELECT * FROM roles WHERE id = ?", (rid,)).fetchone()
            return (_role_dict(conn, r) if r else None, None)
    except sqlite3.IntegrityError:
        return None, "a role with that name already exists in this organisation"
    except sqlite3.Error as exc:
        log.error("db error creating role: %s", exc)
        return None, "could not create role"


def update_role(org_id: int, role_id: int, *, name: str | None = None, description: str | None = None,
                permissions: tuple[str, ...] | None = None) -> tuple[dict | None, str | None]:
    now = _now()
    try:
        with closing(_connect()) as conn:
            r = conn.execute("SELECT * FROM roles WHERE org_id = ? AND id = ?", (org_id, role_id)).fetchone()
            if not r:
                return None, "role not found"
            if r["slug"] == "org_owner" and permissions is not None and not ALL_PERMISSIONS_SET.issubset(set(permissions)):
                return None, "Org owner role must retain all permissions"
            new_name = name.strip() if (name is not None and not r["is_system"]) else r["name"]
            new_desc = description.strip()[:300] if description is not None else r["description"]
            conn.execute(
                "UPDATE roles SET name = ?, description = ?, updated_at = ? WHERE id = ?",
                (new_name, new_desc, now, role_id),
            )
            if permissions is not None:
                conn.execute("DELETE FROM role_permissions WHERE role_id = ?", (role_id,))
                for p in permissions:
                    conn.execute("INSERT OR IGNORE INTO role_permissions (role_id, permission) VALUES (?, ?)", (role_id, p))
            conn.commit()
            updated = conn.execute("SELECT * FROM roles WHERE id = ?", (role_id,)).fetchone()
            return (_role_dict(conn, updated) if updated else None, None)
    except sqlite3.IntegrityError:
        return None, "a role with that name already exists"
    except sqlite3.Error as exc:
        log.error("db error updating role: %s", exc)
        return None, "could not update role"


def delete_role(org_id: int, role_id: int) -> tuple[bool, str | None]:
    try:
        with closing(_connect()) as conn:
            r = conn.execute("SELECT * FROM roles WHERE org_id = ? AND id = ?", (org_id, role_id)).fetchone()
            if not r:
                return False, "role not found"
            if r["is_system"]:
                return False, "default system roles cannot be deleted"
            used = conn.execute("SELECT COUNT(*) AS n FROM users WHERE role_id = ?", (role_id,)).fetchone()
            if used and int(used["n"]) > 0:
                return False, "reassign users before deleting this role"
            conn.execute("DELETE FROM roles WHERE id = ?", (role_id,))
            conn.commit()
            return True, None
    except sqlite3.Error as exc:
        log.error("db error deleting role: %s", exc)
        return False, "could not delete role"


def user_permissions(user_id: int) -> frozenset[str]:
    rows = _execute(
        "SELECT rp.permission FROM users u JOIN role_permissions rp ON rp.role_id = u.role_id WHERE u.id = ?",
        (user_id,), fetch="all",
    ) or []
    return frozenset(r["permission"] for r in rows)


def count_active_owners(org_id: int, *, exclude_user_id: int | None = None) -> int:
    """Count active (disabled=0) users in `org_id` whose role grants every permission in ALL_PERMISSIONS_SET."""
    try:
        with closing(_connect()) as conn:
            users = conn.execute(
                "SELECT id, role_id FROM users WHERE org_id = ? AND COALESCE(disabled, 0) = 0",
                (org_id,),
            ).fetchall()
            owner_roles: set[int] = set()
            for r in conn.execute("SELECT id FROM roles WHERE org_id = ?", (org_id,)).fetchall():
                perms = {
                    p["permission"]
                    for p in conn.execute("SELECT permission FROM role_permissions WHERE role_id = ?", (r["id"],)).fetchall()
                }
                if ALL_PERMISSIONS_SET.issubset(perms):
                    owner_roles.add(int(r["id"]))
            return sum(
                1 for u in users
                if u["role_id"] in owner_roles and (exclude_user_id is None or int(u["id"]) != exclude_user_id)
            )
    except sqlite3.Error:
        return 0


_AUDIT_REDACT_SUBSTRS = ("password", "secret", "token", "csrf", "hash", "cookie")


def _sanitize_audit_detail(detail: dict | None) -> str:
    if not isinstance(detail, dict):
        return "{}"
    clean = {}
    for k, v in detail.items():
        ks = str(k)
        if any(sub in ks.lower() for sub in _AUDIT_REDACT_SUBSTRS):
            continue
        clean[ks] = v
    try:
        return json.dumps(clean, default=str, ensure_ascii=False)[:4000]
    except (TypeError, ValueError):
        return "{}"


def append_audit_log(
    org_id: int | None,
    actor_user_id: int | None,
    actor_email: str | None,
    action: str,
    *,
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
    detail: dict | None = None,
) -> int | None:
    return _execute(
        "INSERT INTO audit_log (org_id, actor_user_id, actor_email, action, target_type, target_id, ip_address, detail_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            org_id,
            actor_user_id,
            (actor_email or "")[:160] or None,
            action[:80],
            (target_type or "")[:40] or None,
            (str(target_id)[:160] if target_id is not None else None),
            (ip_address or "")[:64] or None,
            _sanitize_audit_detail(detail),
            _now(),
        ),
    )


def list_audit_log(
    org_id: int,
    *,
    action: str | None = None,
    actor_email: str | None = None,
    target_type: str | None = None,
    limit: int = 200,
) -> list[dict]:
    act = action.strip() if action and action.strip() else None
    actor = actor_email.strip() if actor_email and actor_email.strip() else None
    ttype = target_type.strip() if target_type and target_type.strip() else None
    cap = max(1, min(int(limit), 500))
    rows = _execute(
        "SELECT * FROM audit_log WHERE org_id = ? "
        "AND (? IS NULL OR action = ?) "
        "AND (? IS NULL OR actor_email = ? COLLATE NOCASE) "
        "AND (? IS NULL OR target_type = ?) "
        "ORDER BY id DESC LIMIT ?",
        (org_id, act, act, actor, actor, ttype, ttype, cap),
        fetch="all",
    ) or []
    out = []
    for r in rows:
        try:
            det = json.loads(r["detail_json"] or "{}")
        except ValueError:
            det = {}
        out.append({
            "id": int(r["id"]),
            "org_id": r["org_id"],
            "actor_user_id": r["actor_user_id"],
            "actor_email": r["actor_email"],
            "action": r["action"],
            "target_type": r["target_type"],
            "target_id": r["target_id"],
            "ip_address": r["ip_address"],
            "detail": det,
            "created_at": r["created_at"],
        })
    return out


# ---------------------------------------------------------------- authentication & org users

AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id               INTEGER NOT NULL DEFAULT 1,
    email                TEXT COLLATE NOCASE,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name         TEXT NOT NULL DEFAULT '',
    role_id              INTEGER,
    password_hash        TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    disabled             INTEGER NOT NULL DEFAULT 0,
    invite_token_hash    TEXT,
    invite_expires_at    REAL,
    auth_provider        TEXT NOT NULL DEFAULT 'local',
    external_subject     TEXT,
    mfa_enabled          INTEGER NOT NULL DEFAULT 0,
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
                DELETE FROM lookalike_schedules;
                DELETE FROM reputation_checks;
                DELETE FROM login_attempts;
                DELETE FROM domains WHERE seeded_demo = 1;
                """
            )
            has_hist = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_history'"
            ).fetchone()
            if has_hist:
                conn.execute("DELETE FROM audit_history")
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
            src_cols = {row[1] for row in src.execute("PRAGMA table_info(users)")}
            if "email" in src_cols:
                src_users = src.execute(
                    "SELECT username, email, password_hash, must_change_password, created_at, updated_at, last_login_at "
                    "FROM users WHERE must_change_password = 0 ORDER BY updated_at DESC, id ASC"
                ).fetchall()
            else:
                src_users = src.execute(
                    "SELECT username, NULL AS email, password_hash, must_change_password, created_at, updated_at, last_login_at "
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
            rmap = _seed_org_roles_conn(dst, 1)
            if dst_cnt == 1 and len(src_users) == 1:
                u0 = src_users[0]
                em0 = u0["email"] or (u0["username"] if "@" in u0["username"] else f"{u0['username']}@setup.failsafe.internal")
                dst.execute(
                    "UPDATE users SET username = ?, email = ?, password_hash = ?, must_change_password = 0, "
                    "updated_at = ?, last_login_at = ? WHERE id = (SELECT id FROM users ORDER BY id ASC LIMIT 1)",
                    (u0["username"], em0, u0["password_hash"], u0["updated_at"], u0["last_login_at"]),
                )
            else:
                for idx, u in enumerate(src_users):
                    em = u["email"] or (u["username"] if "@" in u["username"] else f"{u['username']}@setup.failsafe.internal")
                    rid = rmap["org_owner"] if idx == 0 else rmap["read_only"]
                    dst.execute(
                        "INSERT INTO users "
                        "(org_id, email, username, role_id, password_hash, must_change_password, created_at, updated_at, last_login_at) "
                        "VALUES (1, ?, ?, ?, ?, 0, ?, ?, ?) "
                        "ON CONFLICT(username) DO UPDATE SET "
                        "password_hash = excluded.password_hash, must_change_password = 0, "
                        "updated_at = excluded.updated_at, last_login_at = excluded.last_login_at",
                        (em, u["username"], rid, u["password_hash"], u["created_at"], u["updated_at"], u["last_login_at"]),
                    )
            dst.commit()
        return user_count() > 0
    except sqlite3.Error as exc:
        log.error("could not sync auth from %s: %s", source_path, exc)
        return False


def _user_row(r) -> dict:
    keys = r.keys()
    return {
        "id": int(r["id"]),
        "org_id": int(r["org_id"]) if ("org_id" in keys and r["org_id"] is not None) else 1,
        "email": r["email"] if "email" in keys else None,
        "username": r["username"],
        "display_name": r["display_name"] if ("display_name" in keys and r["display_name"]) else "",
        "role_id": int(r["role_id"]) if ("role_id" in keys and r["role_id"] is not None) else None,
        "password_hash": r["password_hash"],
        "must_change_password": bool(r["must_change_password"]),
        "disabled": bool(r["disabled"]) if "disabled" in keys else False,
        "invite_expires_at": r["invite_expires_at"] if "invite_expires_at" in keys else None,
        "auth_provider": r["auth_provider"] if "auth_provider" in keys else "local",
        "mfa_enabled": bool(r["mfa_enabled"]) if "mfa_enabled" in keys else False,
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
        "last_login_at": r["last_login_at"],
    }


def user_count(*, org_id: int | None = None) -> int:
    if org_id is not None:
        r = _execute("SELECT COUNT(*) AS n FROM users WHERE org_id = ?", (org_id,), fetch="one")
    else:
        r = _execute("SELECT COUNT(*) AS n FROM users", fetch="one")
    return int(r["n"]) if r else 0


def get_user_by_id(user_id: int, *, org_id: int | None = None) -> dict | None:
    if org_id is not None:
        r = _execute("SELECT * FROM users WHERE id = ? AND org_id = ?", (user_id, org_id), fetch="one")
    else:
        r = _execute("SELECT * FROM users WHERE id = ?", (user_id,), fetch="one")
    return _user_row(r) if r else None


def get_user_by_username(username: str) -> dict | None:
    clean = (username or "").strip()
    if not clean:
        return None
    r = _execute(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE LIMIT 1",
        (clean, clean), fetch="one",
    )
    return _user_row(r) if r else None


def get_user_by_email(email: str) -> dict | None:
    clean = (email or "").strip().lower()
    if not clean:
        return None
    r = _execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (clean,), fetch="one")
    return _user_row(r) if r else None


def list_org_users(org_id: int) -> list[dict]:
    rows = _execute(
        "SELECT u.id, u.org_id, u.email, u.username, u.display_name, u.role_id, u.must_change_password, "
        "u.disabled, u.auth_provider, u.mfa_enabled, u.created_at, u.updated_at, u.last_login_at, "
        "r.name AS role_name, r.slug AS role_slug "
        "FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.org_id = ? ORDER BY u.id ASC",
        (org_id,), fetch="all",
    ) or []
    return [
        {
            "id": int(r["id"]),
            "org_id": int(r["org_id"]),
            "email": r["email"] or r["username"],
            "username": r["username"],
            "display_name": r["display_name"] or "",
            "role_id": int(r["role_id"]) if r["role_id"] is not None else None,
            "role_name": r["role_name"] or "Unassigned",
            "role_slug": r["role_slug"] or "",
            "must_change_password": bool(r["must_change_password"]),
            "disabled": bool(r["disabled"]),
            "auth_provider": r["auth_provider"] or "local",
            "mfa_enabled": bool(r["mfa_enabled"]),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
            "last_login_at": r["last_login_at"],
        }
        for r in rows
    ]


def create_user(
    username: str,
    password_hash: str,
    *,
    must_change_password: bool = False,
    org_id: int = 1,
    email: str | None = None,
    display_name: str = "",
    role_id: int | None = None,
    role_slug: str | None = None,
    invite_token_hash: str | None = None,
    invite_expires_at: float | None = None,
) -> dict | None:
    init_db()
    now = _now()
    clean_user = username.strip()
    clean_email = (email.strip().lower() if email else (clean_user.lower() if "@" in clean_user else f"{clean_user.lower()}@setup.failsafe.internal"))
    if role_id is None:
        target_slug = role_slug or ("org_owner" if user_count(org_id=org_id) == 0 else "read_only")
        role_obj = get_role_by_slug(org_id, target_slug)
        if not role_obj:
            ensure_default_roles(org_id)
            role_obj = get_role_by_slug(org_id, target_slug)
        role_id = role_obj["id"] if role_obj else None
    rid = _execute(
        "INSERT INTO users (org_id, email, username, display_name, role_id, password_hash, must_change_password, "
        "disabled, invite_token_hash, invite_expires_at, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
        (org_id, clean_email, clean_user, display_name.strip()[:80], role_id, password_hash,
         1 if must_change_password else 0, invite_token_hash, invite_expires_at, now, now),
    )
    return get_user_by_id(rid) if rid is not None else None


def create_org_user(
    org_id: int,
    email: str,
    display_name: str,
    password_hash: str,
    *,
    role_id: int | None = None,
    must_change_password: bool = True,
    invite_token_hash: str | None = None,
    invite_expires_at: float | None = None,
) -> tuple[dict | None, str | None]:
    clean_email = (email or "").strip().lower()
    if role_id is None:
        ro = get_role_by_slug(org_id, "read_only")
        if not ro:
            ensure_default_roles(org_id)
            ro = get_role_by_slug(org_id, "read_only")
        role_id = ro["id"] if ro else None
    now = _now()
    try:
        with closing(_connect()) as conn:
            cur = conn.execute(
                "INSERT INTO users (org_id, email, username, display_name, role_id, password_hash, "
                "must_change_password, disabled, invite_token_hash, invite_expires_at, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
                (org_id, clean_email, clean_email, (display_name or "").strip()[:80], role_id, password_hash,
                 1 if must_change_password else 0, invite_token_hash, invite_expires_at, now, now),
            )
            conn.commit()
            u = get_user_by_id(cur.lastrowid, org_id=org_id)
            return u, None
    except sqlite3.IntegrityError:
        return None, "an account with that email already exists"
    except sqlite3.Error as exc:
        log.error("db error creating org user: %s", exc)
        return None, "could not create user"


def set_user_disabled(org_id: int, user_id: int, disabled: bool) -> bool:
    try:
        with closing(_connect()) as conn:
            cur = conn.execute(
                "UPDATE users SET disabled = ?, updated_at = ? WHERE id = ? AND org_id = ?",
                (1 if disabled else 0, _now(), user_id, org_id),
            )
            if cur.rowcount != 1:
                return False
            if disabled:
                conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
            conn.commit()
            return True
    except sqlite3.Error as exc:
        log.error("db error toggling user disabled: %s", exc)
        return False


def set_user_display_name(org_id: int, user_id: int, display_name: str) -> bool:
    return _execute(
        "UPDATE users SET display_name = ?, updated_at = ? WHERE id = ? AND org_id = ?",
        (display_name, _now(), user_id, org_id),
    ) is not None


def set_user_role(org_id: int, user_id: int, role_id: int) -> bool:
    return _execute(
        "UPDATE users SET role_id = ?, updated_at = ? WHERE id = ? AND org_id = ?",
        (role_id, _now(), user_id, org_id),
    ) is not None


def reset_org_user_password(org_id: int, user_id: int, password_hash: str, *,
                            invite_token_hash: str | None = None, invite_expires_at: float | None = None) -> bool:
    try:
        with closing(_connect()) as conn:
            cur = conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 1, invite_token_hash = ?, "
                "invite_expires_at = ?, updated_at = ? WHERE id = ? AND org_id = ?",
                (password_hash, invite_token_hash, invite_expires_at, _now(), user_id, org_id),
            )
            if cur.rowcount != 1:
                return False
            conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
            conn.commit()
            return True
    except sqlite3.Error as exc:
        log.error("db error resetting user password: %s", exc)
        return False


def get_user_by_invite_hash(token_hash: str, *, now: float) -> dict | None:
    if not token_hash:
        return None
    r = _execute(
        "SELECT * FROM users WHERE invite_token_hash = ? AND invite_expires_at > ? AND COALESCE(disabled, 0) = 0",
        (token_hash, now), fetch="one",
    )
    return _user_row(r) if r else None


def consume_invite(user_id: int, password_hash: str) -> bool:
    return _execute(
        "UPDATE users SET password_hash = ?, must_change_password = 0, invite_token_hash = NULL, "
        "invite_expires_at = NULL, updated_at = ? WHERE id = ?",
        (password_hash, _now(), user_id),
    ) is not None


def update_user_password(user_id: int, password_hash: str, *, must_change_password: bool = False) -> bool:
    return _execute(
        "UPDATE users SET password_hash = ?, must_change_password = ?, invite_token_hash = NULL, "
        "invite_expires_at = NULL, updated_at = ? WHERE id = ?",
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


def update_user_email(user_id: int, new_email: str) -> tuple[bool, str | None]:
    clean = new_email.strip().lower()
    try:
        with closing(_connect()) as conn:
            cur = conn.execute(
                "UPDATE users SET email = ?, username = ?, updated_at = ? WHERE id = ?",
                (clean, clean, _now(), user_id),
            )
            conn.commit()
            return (cur.rowcount == 1, None if cur.rowcount == 1 else "account not found")
    except sqlite3.IntegrityError:
        return False, "email is already in use"
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return False, "could not update email"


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
        "u.org_id, u.email, u.username, u.display_name, u.role_id, u.must_change_password, u.last_login_at, "
        "o.name AS org_name, o.slug AS org_slug, rl.name AS role_name, rl.slug AS role_slug "
        "FROM auth_sessions s "
        "JOIN users u ON u.id = s.user_id "
        "LEFT JOIN organizations o ON o.id = u.org_id "
        "LEFT JOIN roles rl ON rl.id = u.role_id "
        "WHERE s.token_hash = ? AND s.expires_at > ? AND COALESCE(u.disabled, 0) = 0",
        (token_hash, now),
        fetch="one",
    )
    if not r:
        return None
    oid = int(r["org_id"]) if r["org_id"] is not None else 1
    perms = user_permissions(int(r["user_id"]))
    return {
        "token_hash": r["token_hash"],
        "user_id": int(r["user_id"]),
        "org_id": oid,
        "org_name": r["org_name"] or "Default Organisation",
        "org_slug": r["org_slug"] or "default-org",
        "email": r["email"] or r["username"],
        "username": r["username"],
        "display_name": r["display_name"] or "",
        "role_id": int(r["role_id"]) if r["role_id"] is not None else None,
        "role_name": r["role_name"] or "Read-only / Auditor",
        "role_slug": r["role_slug"] or "read_only",
        "permissions": perms,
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


# ---------------------------------------------------------------- sender reputation

def save_reputation(domain: str, result: dict, *, org_id: int = 1, checked_at: str | None = None) -> int | None:
    """Persist an org-scoped sender reputation check; returns row id or None."""
    if not isinstance(result, dict):
        return None
    ts = checked_at or result.get("checked_at") or _now()
    rating = str(result.get("rating") or "UNKNOWN")
    is_off = 1 if result.get("offline") else 0
    return _execute(
        "INSERT INTO reputation_checks (org_id, domain, checked_at, rating, offline, result_json) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (org_id, domain.strip().lower(), ts, rating, is_off, json.dumps(result, sort_keys=True)),
    )


def latest_reputation(domain: str, max_age_seconds: int | None = None, *, org_id: int = 1) -> dict | None:
    """Return the latest stored reputation dict for (org_id, domain), or None."""
    clean = domain.strip().lower()
    if max_age_seconds is not None:
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        row = _execute(
            "SELECT * FROM reputation_checks WHERE org_id = ? AND domain = ? AND checked_at >= ? "
            "ORDER BY checked_at DESC, id DESC LIMIT 1",
            (org_id, clean, cutoff),
            fetch="one",
        )
    else:
        row = _execute(
            "SELECT * FROM reputation_checks WHERE org_id = ? AND domain = ? "
            "ORDER BY checked_at DESC, id DESC LIMIT 1",
            (org_id, clean),
            fetch="one",
        )
    if not row:
        return None
    try:
        parsed = json.loads(row["result_json"])
    except ValueError:
        return None
    if isinstance(parsed, dict):
        parsed.setdefault("checked_at", row["checked_at"])
        parsed.setdefault("rating", row["rating"])
    return parsed


def latest_reputations_for_org(org_id: int = 1) -> dict[str, dict]:
    """Return {domain: reputation_dict} for the newest reputation row per domain in org_id."""
    rows = _execute(
        "SELECT r.domain, r.checked_at, r.rating, r.result_json "
        "FROM reputation_checks r "
        "JOIN (SELECT domain, MAX(id) AS max_id FROM reputation_checks WHERE org_id = ? GROUP BY domain) m "
        "ON r.id = m.max_id WHERE r.org_id = ?",
        (org_id, org_id),
        fetch="all",
    ) or []
    out: dict[str, dict] = {}
    for r in rows:
        try:
            parsed = json.loads(r["result_json"])
        except ValueError:
            continue
        if isinstance(parsed, dict):
            out[r["domain"]] = parsed
    return out


# ---------------------------------------------------------------- supplier & partner check

SUPPLIER_SCHEMA = """
CREATE TABLE IF NOT EXISTS suppliers (
    org_id        INTEGER NOT NULL,
    domain        TEXT NOT NULL,
    label         TEXT,
    added_at      TEXT NOT NULL,
    checked_at    REAL,
    verdict       TEXT,
    prev_verdict  TEXT,
    score         INTEGER,
    policy        TEXT,
    error         TEXT,
    PRIMARY KEY (org_id, domain)
);
"""


def add_supplier(domain: str, label: str | None, *, org_id: int = 1) -> bool:
    """Insert or relabel a supplier domain. Keeps its last check result."""
    return _execute(
        "INSERT INTO suppliers (org_id, domain, label, added_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(org_id, domain) DO UPDATE SET label = COALESCE(excluded.label, suppliers.label)",
        (org_id, domain, label, _now()),
    ) is not None


def remove_supplier(domain: str, *, org_id: int = 1) -> bool:
    return _execute("DELETE FROM suppliers WHERE org_id = ? AND domain = ?", (org_id, domain)) is not None


def save_supplier_check(domain: str, *, checked_at: float, verdict: str | None, score: int | None,
                        policy: str | None, error: str | None, org_id: int = 1) -> bool:
    """Store the newest check. A failed check keeps the last good verdict so a DNS blip is not a downgrade."""
    return _execute(
        "UPDATE suppliers SET checked_at = ?, error = ?, "
        "prev_verdict = CASE WHEN ? IS NULL THEN prev_verdict ELSE verdict END, "
        "verdict = COALESCE(?, verdict), score = COALESCE(?, score), policy = COALESCE(?, policy) "
        "WHERE org_id = ? AND domain = ?",
        (checked_at, error, verdict, verdict, score, policy, org_id, domain),
    ) is not None


def list_suppliers(*, org_id: int = 1) -> list[dict]:
    rows = _execute("SELECT * FROM suppliers WHERE org_id = ? ORDER BY domain", (org_id,), fetch="all") or []
    return [dict(r) for r in rows]


def due_supplier_targets(now: float, every: float, limit: int = 20) -> list[tuple[int, str]]:
    """(org_id, domain) of suppliers never checked or last checked more than `every` seconds ago."""
    rows = _execute(
        "SELECT org_id, domain FROM suppliers WHERE checked_at IS NULL OR checked_at <= ? "
        "ORDER BY checked_at IS NOT NULL, checked_at LIMIT ?",
        (now - every, limit), fetch="all",
    ) or []
    return [(r["org_id"], r["domain"]) for r in rows]


def update_supplier(domain: str, *, new_domain: str | None = None, label: str | None = None,
                    org_id: int = 1) -> str | None:
    """Relabel and/or rename a supplier. A new domain drops the old check result (it described another domain).
    Returns None on success, else "not_found", "exists" or "db_error"."""
    try:
        with closing(_connect()) as conn:
            if not conn.execute("SELECT 1 FROM suppliers WHERE org_id = ? AND domain = ?", (org_id, domain)).fetchone():
                return "not_found"
            if new_domain and new_domain != domain:
                if conn.execute("SELECT 1 FROM suppliers WHERE org_id = ? AND domain = ?", (org_id, new_domain)).fetchone():
                    return "exists"
                conn.execute(
                    "UPDATE suppliers SET domain = ?, checked_at = NULL, verdict = NULL, prev_verdict = NULL, "
                    "score = NULL, policy = NULL, error = NULL WHERE org_id = ? AND domain = ?",
                    (new_domain, org_id, domain),
                )
                domain = new_domain
            conn.execute("UPDATE suppliers SET label = ? WHERE org_id = ? AND domain = ?", (label, org_id, domain))
            conn.commit()
        return None
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return "db_error"


# ---------------------------------------------------------------- reject hold queue (inbound DMARC-fail mail)

HOLDQUEUE_SCHEMA = """
CREATE TABLE IF NOT EXISTS held_messages (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id            INTEGER NOT NULL,
    held_at           TEXT NOT NULL,
    expires_at        TEXT NOT NULL,
    source            TEXT NOT NULL,
    rcpt              TEXT NOT NULL,
    rcpt_domain       TEXT NOT NULL,
    header_from       TEXT,
    from_domain       TEXT,
    envelope_from     TEXT,
    subject           TEXT,
    message_id        TEXT,
    sent_date         TEXT,
    spf               TEXT,
    dkim              TEXT,
    dmarc             TEXT,
    dmarc_policy      TEXT,
    auth_results      TEXT,
    size_bytes        INTEGER NOT NULL,
    sha256            TEXT NOT NULL,
    attachments_json  TEXT,
    preview           TEXT,
    raw               BLOB,
    status            TEXT NOT NULL DEFAULT 'held' CHECK (status IN ('held', 'discarded', 'release_approved')),
    decided_by        INTEGER,
    decided_by_email  TEXT,
    decided_at        TEXT,
    decision_note     TEXT,
    UNIQUE (org_id, sha256)
);
CREATE INDEX IF NOT EXISTS held_messages_org_status ON held_messages (org_id, status, held_at DESC);
CREATE INDEX IF NOT EXISTS held_messages_org_expiry ON held_messages (org_id, expires_at);

CREATE TABLE IF NOT EXISTS holdqueue_settings (
    org_id          INTEGER PRIMARY KEY,
    enabled         INTEGER NOT NULL DEFAULT 0,
    retention_days  INTEGER NOT NULL DEFAULT 30,
    updated_at      TEXT,
    updated_by      INTEGER
);
"""

_HELD_LIST_COLS = (
    "id, org_id, held_at, expires_at, source, rcpt, rcpt_domain, header_from, from_domain, envelope_from, "
    "subject, message_id, sent_date, spf, dkim, dmarc, dmarc_policy, size_bytes, sha256, status, "
    "decided_by_email, decided_at, decision_note, attachments_json, raw IS NOT NULL AS has_raw"
)


def _held_row(r) -> dict:
    d = dict(r)
    try:
        d["attachments"] = json.loads(d.pop("attachments_json", None) or "[]")
    except ValueError:
        d["attachments"] = []
    d["has_raw"] = bool(d.get("has_raw"))
    d.pop("raw", None)
    return d


def get_holdqueue_settings(org_id: int, default_retention: int = 30) -> dict:
    r = _execute("SELECT enabled, retention_days, updated_at FROM holdqueue_settings WHERE org_id = ?",
                 (org_id,), fetch="one")
    if not r:
        return {"enabled": False, "retention_days": default_retention, "updated_at": None}
    return {"enabled": bool(r["enabled"]), "retention_days": int(r["retention_days"]), "updated_at": r["updated_at"]}


def set_holdqueue_settings(org_id: int, *, enabled: bool, retention_days: int, user_id: int | None) -> bool:
    return _execute(
        "INSERT INTO holdqueue_settings (org_id, enabled, retention_days, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(org_id) DO UPDATE SET enabled = excluded.enabled, retention_days = excluded.retention_days, "
        "updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        (org_id, 1 if enabled else 0, retention_days, _now(), user_id),
    ) is not None


def add_held_message(org_id: int, parsed: dict, raw: bytes, *, source: str,
                     retention_days: int) -> tuple[int | None, str | None]:
    """Store a held message. Returns (id, None), (existing_id, "duplicate") or (None, "db_error")."""
    now = datetime.now(timezone.utc)
    held_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_at = (now + timedelta(days=retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for attempt in (1, 2):
        try:
            with closing(_connect()) as conn:
                dup = conn.execute("SELECT id FROM held_messages WHERE org_id = ? AND sha256 = ?",
                                   (org_id, parsed["sha256"])).fetchone()
                if dup:
                    return dup["id"], "duplicate"
                cur = conn.execute(
                    "INSERT INTO held_messages (org_id, held_at, expires_at, source, rcpt, rcpt_domain, header_from, "
                    "from_domain, envelope_from, subject, message_id, sent_date, spf, dkim, dmarc, dmarc_policy, "
                    "auth_results, size_bytes, sha256, attachments_json, preview, raw) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (org_id, held_at, expires_at, source, parsed["rcpt"], parsed["rcpt_domain"],
                     parsed["header_from"], parsed["from_domain"], parsed["envelope_from"], parsed["subject"],
                     parsed["message_id"], parsed["sent_date"], parsed["spf"], parsed["dkim"], parsed["dmarc"],
                     parsed["dmarc_policy"], parsed["auth_results"], parsed["size_bytes"], parsed["sha256"],
                     json.dumps(parsed.get("attachments") or []), parsed.get("preview") or "", bytes(raw)),
                )
                conn.commit()
                return cur.lastrowid, None
        except sqlite3.OperationalError as exc:
            if attempt == 1 and "no such table" in str(exc) and init_db():
                continue
            log.error("db error: %s", exc)
            return None, "db_error"
        except sqlite3.Error as exc:
            log.error("db error: %s", exc)
            return None, "db_error"
    return None, "db_error"


def list_held_messages(org_id: int, *, status: str | None = None, limit: int = 200) -> list[dict]:
    if status:
        rows = _execute(f"SELECT {_HELD_LIST_COLS} FROM held_messages WHERE org_id = ? AND status = ? "
                        "ORDER BY held_at DESC, id DESC LIMIT ?", (org_id, status, limit), fetch="all")
    else:
        rows = _execute(f"SELECT {_HELD_LIST_COLS} FROM held_messages WHERE org_id = ? "
                        "ORDER BY held_at DESC, id DESC LIMIT ?", (org_id, limit), fetch="all")
    return [_held_row(r) for r in rows or []]


def count_held_messages(org_id: int) -> dict:
    rows = _execute("SELECT status, COUNT(*) AS n FROM held_messages WHERE org_id = ? GROUP BY status",
                    (org_id,), fetch="all") or []
    out = {"held": 0, "discarded": 0, "release_approved": 0}
    for r in rows:
        out[r["status"]] = int(r["n"])
    return out


def get_held_message(org_id: int, message_id: int, *, with_raw: bool = False) -> dict | None:
    r = _execute(f"SELECT {_HELD_LIST_COLS}, auth_results, preview{', raw' if with_raw else ''} "
                 "FROM held_messages WHERE org_id = ? AND id = ?", (org_id, message_id), fetch="one")
    if not r:
        return None
    d = dict(r)
    raw = d.get("raw")
    out = _held_row(d)
    if with_raw:
        out["raw"] = raw
    return out


def decide_held_message(org_id: int, message_id: int, *, status: str, user_id: int | None,
                        user_email: str | None, note: str) -> str | None:
    """Move a held message to 'discarded' or 'release_approved'. Only a message still 'held' can be decided.
    A discarded message loses its raw body at once (metadata and SHA-256 stay for the audit trail).
    Returns None on success, else "not_found", "already_decided", "bad_status" or "db_error"."""
    if status not in ("discarded", "release_approved"):
        return "bad_status"
    try:
        with closing(_connect()) as conn:
            row = conn.execute("SELECT status FROM held_messages WHERE org_id = ? AND id = ?",
                               (org_id, message_id)).fetchone()
            if not row:
                return "not_found"
            cur = conn.execute(
                "UPDATE held_messages SET status = ?, decided_by = ?, decided_by_email = ?, decided_at = ?, "
                "decision_note = ?, raw = CASE WHEN ? = 'discarded' THEN NULL ELSE raw END, "
                "preview = CASE WHEN ? = 'discarded' THEN '' ELSE preview END "
                "WHERE org_id = ? AND id = ? AND status = 'held'",
                (status, user_id, user_email, _now(), note, status, status, org_id, message_id),
            )
            conn.commit()
            return None if cur.rowcount == 1 else "already_decided"
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return "db_error"


def purge_expired_held_messages(org_id: int, now: str | None = None) -> int:
    """Delete messages past their retention date. Returns how many were removed (0 on error)."""
    try:
        with closing(_connect()) as conn:
            cur = conn.execute("DELETE FROM held_messages WHERE org_id = ? AND expires_at <= ?",
                               (org_id, now or _now()))
            conn.commit()
            return max(cur.rowcount, 0)
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return 0


# ---------------------------------------------------------------- automation (SOAR) cases, settings, history

AUTOMATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS automation_cases (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id              INTEGER NOT NULL,
    held_message_id     INTEGER,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    source              TEXT NOT NULL,
    mailbox_ref         TEXT,
    status              TEXT NOT NULL DEFAULT 'new'
                        CHECK (status IN ('new', 'analysing', 'review', 'blocked', 'released', 'closed')),
    verdict             TEXT,
    score               INTEGER,
    engine_action       TEXT,
    shadow              INTEGER NOT NULL DEFAULT 1,
    assigned_to         INTEGER,
    assigned_email      TEXT,
    header_from         TEXT,
    from_domain         TEXT,
    rcpt                TEXT,
    rcpt_domain         TEXT,
    subject             TEXT,
    sha256              TEXT NOT NULL,
    spf                 TEXT,
    dkim                TEXT,
    dmarc               TEXT,
    summary_json        TEXT,
    triage_json         TEXT,
    final_decision      TEXT,
    decided_by_email    TEXT,
    decided_at          TEXT,
    decision_note       TEXT,
    UNIQUE (org_id, sha256)
);
CREATE INDEX IF NOT EXISTS automation_cases_org_status ON automation_cases (org_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS automation_case_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      INTEGER NOT NULL,
    org_id       INTEGER NOT NULL,
    at           TEXT NOT NULL,
    actor_email  TEXT,
    kind         TEXT NOT NULL,
    detail_json  TEXT
);
CREATE INDEX IF NOT EXISTS automation_case_events_case ON automation_case_events (org_id, case_id, id);

CREATE TABLE IF NOT EXISTS automation_runs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id           INTEGER NOT NULL,
    org_id            INTEGER NOT NULL,
    playbook_id       TEXT NOT NULL,
    playbook_version  INTEGER NOT NULL,
    started_at        TEXT NOT NULL,
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    trigger           TEXT NOT NULL,
    shadow            INTEGER NOT NULL DEFAULT 1,
    verdict           TEXT,
    score             INTEGER,
    action            TEXT,
    action_result     TEXT,
    run_json          TEXT
);
CREATE INDEX IF NOT EXISTS automation_runs_case ON automation_runs (org_id, case_id, id DESC);

CREATE TABLE IF NOT EXISTS automation_settings (
    org_id            INTEGER PRIMARY KEY,
    intake_enabled    INTEGER NOT NULL DEFAULT 0,
    shadow_mode       INTEGER NOT NULL DEFAULT 1,
    ai_provider       TEXT NOT NULL DEFAULT 'off',
    ai_model          TEXT NOT NULL DEFAULT '',
    ai_approved       INTEGER NOT NULL DEFAULT 0,
    ai_redact_pii     INTEGER NOT NULL DEFAULT 1,
    ai_daily_limit    INTEGER NOT NULL DEFAULT 200,
    playbook_json     TEXT,
    updated_at        TEXT,
    updated_by        INTEGER
);
CREATE TABLE IF NOT EXISTS automation_sandbox_pending (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id      INTEGER NOT NULL,
    case_id     INTEGER NOT NULL,
    task_id     INTEGER NOT NULL,
    sha256      TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'waiting',
    attempts    INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    checked_at  TEXT,
    UNIQUE (org_id, case_id, task_id)
);
CREATE INDEX IF NOT EXISTS automation_sandbox_pending_state ON automation_sandbox_pending (state, id);
CREATE TABLE IF NOT EXISTS automation_workflows (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id      INTEGER NOT NULL,
    version     INTEGER NOT NULL,
    doc_json    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    created_by  TEXT,
    UNIQUE (org_id, version)
);
CREATE TABLE IF NOT EXISTS automation_run_steps (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL,
    case_id      INTEGER NOT NULL,
    run_token    TEXT NOT NULL,
    node_id      TEXT NOT NULL,
    node_type    TEXT NOT NULL,
    status       TEXT NOT NULL,
    started_at   TEXT,
    ended_at     TEXT,
    duration_ms  INTEGER NOT NULL DEFAULT 0,
    step_json    TEXT NOT NULL,
    UNIQUE (org_id, run_token, node_id)
);
CREATE INDEX IF NOT EXISTS automation_run_steps_case ON automation_run_steps (org_id, case_id, id);
CREATE TABLE IF NOT EXISTS automation_mailbox_refs (
    org_id       INTEGER NOT NULL,
    source       TEXT NOT NULL,
    ref          TEXT NOT NULL,
    seen_at      TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    case_id      INTEGER,
    PRIMARY KEY (org_id, source, ref)
);
"""


def known_mailbox_refs(org_id: int, source: str, refs: list[str]) -> set[str]:
    """The mailbox message ids FailSafe already took (read-only intake never flags mail in the mailbox)."""
    _ensure_automation_schema()
    known: set[str] = set()
    refs = [r for r in refs if isinstance(r, str)]
    for i in range(0, len(refs), 500):
        chunk = refs[i:i + 500]
        marks = ",".join("?" * len(chunk))
        rows = _execute(f"SELECT ref FROM automation_mailbox_refs WHERE org_id = ? AND source = ? "  # nosec B608
                        f"AND ref IN ({marks})", (org_id, source, *chunk), fetch="all")
        known.update(r["ref"] for r in rows or [])
    return known


def is_known_mailbox_ref(org_id: int, source: str, ref: str) -> bool:
    return bool(known_mailbox_refs(org_id, source, [ref]))


def record_mailbox_ref(org_id: int, source: str, ref: str, outcome: str, case_id: int | None = None) -> None:
    """Remember a mailbox message after a poll took it (created, duplicate or rejected), so it is not taken again."""
    _ensure_automation_schema()
    _execute("INSERT OR IGNORE INTO automation_mailbox_refs (org_id, source, ref, seen_at, outcome, case_id) "
             "VALUES (?, ?, ?, ?, ?, ?)", (org_id, source, ref[:400], _now(), outcome[:20], case_id))


def save_workflow_version(org_id: int, doc: dict, actor_email: str | None) -> int | None:
    """Store a validated workflow as the organisation's next version. Returns the version number."""
    _ensure_automation_schema()
    try:
        with closing(_connect()) as conn:
            row = conn.execute("SELECT MAX(version) FROM automation_workflows WHERE org_id = ?", (org_id,)).fetchone()
            version = int(row[0] or 1) + 1 if row and row[0] else 2
            doc = {**doc, "version": version}
            conn.execute("INSERT INTO automation_workflows (org_id, version, doc_json, created_at, created_by) "
                         "VALUES (?, ?, ?, ?, ?)", (org_id, version, json.dumps(doc), _now(), actor_email))
            conn.commit()
            return version
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return None


def get_workflow(org_id: int, version: int | None = None) -> dict | None:
    """The organisation's latest saved workflow (or one version), or None when it uses the default."""
    _ensure_automation_schema()
    if version is None:
        r = _execute("SELECT doc_json FROM automation_workflows WHERE org_id = ? ORDER BY version DESC LIMIT 1",
                     (org_id,), fetch="one")
    else:
        r = _execute("SELECT doc_json FROM automation_workflows WHERE org_id = ? AND version = ?",
                     (org_id, version), fetch="one")
    if not r:
        return None
    try:
        return json.loads(r["doc_json"])
    except ValueError:
        return None


def list_workflow_versions(org_id: int, limit: int = 50) -> list[dict]:
    _ensure_automation_schema()
    rows = _execute("SELECT version, created_at, created_by FROM automation_workflows WHERE org_id = ? "
                    "ORDER BY version DESC LIMIT ?", (org_id, limit), fetch="all") or []
    return [dict(r) for r in rows]


def save_run_step(org_id: int, case_id: int, run_token: str, step: dict) -> None:
    """Insert or update one workflow step (called when a node starts and again when it ends)."""
    _ensure_automation_schema()
    try:
        with closing(_connect()) as conn:
            conn.execute(
                "INSERT INTO automation_run_steps (org_id, case_id, run_token, node_id, node_type, status, started_at, "
                "ended_at, duration_ms, step_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (org_id, run_token, node_id) DO UPDATE SET status = excluded.status, "
                "ended_at = excluded.ended_at, duration_ms = excluded.duration_ms, step_json = excluded.step_json",
                (org_id, case_id, run_token, step["node_id"], step["type"], step["status"], step.get("started_at"),
                 step.get("ended_at"), int(step.get("duration_ms") or 0), json.dumps(step)))
            conn.commit()
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)


def list_run_steps(org_id: int, case_id: int, run_token: str | None = None) -> tuple[str | None, list[dict]]:
    """Steps of one run of a case (the latest when run_token is None): (run_token, [step dicts])."""
    _ensure_automation_schema()
    if run_token is None:
        r = _execute("SELECT run_token FROM automation_run_steps WHERE org_id = ? AND case_id = ? "
                     "ORDER BY id DESC LIMIT 1", (org_id, case_id), fetch="one")
        if not r:
            return None, []
        run_token = r["run_token"]
    rows = _execute("SELECT step_json FROM automation_run_steps WHERE org_id = ? AND case_id = ? AND run_token = ? "
                    "ORDER BY id", (org_id, case_id, run_token), fetch="all") or []
    out = []
    for row in rows:
        try:
            out.append(json.loads(row["step_json"]))
        except ValueError:
            continue
    return (run_token if out else None), out

SANDBOX_PENDING_STATES = ("waiting", "done", "failed", "expired", "closed")


def add_sandbox_pending(org_id: int, case_id: int, task_id: int, sha256: str) -> bool:
    """Remember a sandbox task whose report was not ready during a playbook run (T27). Duplicates are ignored."""
    _ensure_automation_schema()
    try:
        with closing(_connect()) as conn:
            conn.execute("INSERT OR IGNORE INTO automation_sandbox_pending (org_id, case_id, task_id, sha256, created_at) "
                         "VALUES (?, ?, ?, ?, ?)", (org_id, case_id, int(task_id), sha256, _now()))
            conn.commit()
            return True
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return False


def list_sandbox_pending(org_id: int | None = None, *, state: str = "waiting", limit: int = 100) -> list[dict]:
    """Waiting sandbox tasks, oldest first (all organisations for the background job, or one organisation)."""
    _ensure_automation_schema()
    if org_id is None:
        rows = _execute("SELECT * FROM automation_sandbox_pending WHERE state = ? ORDER BY id LIMIT ?",
                        (state, limit), fetch="all") or []
    else:
        rows = _execute("SELECT * FROM automation_sandbox_pending WHERE org_id = ? AND state = ? ORDER BY id LIMIT ?",
                        (org_id, state, limit), fetch="all") or []
    return [dict(r) for r in rows]


def update_sandbox_pending(pending_id: int, *, state: str | None = None, attempts: int | None = None) -> bool:
    if state is not None and state not in SANDBOX_PENDING_STATES:
        return False
    _ensure_automation_schema()
    try:
        with closing(_connect()) as conn:
            conn.execute("UPDATE automation_sandbox_pending SET state = COALESCE(?, state), "
                         "attempts = COALESCE(?, attempts), checked_at = ? WHERE id = ?",
                         (state, attempts, _now(), pending_id))
            conn.commit()
            return True
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return False

CASE_STATUSES = ("new", "analysing", "review", "blocked", "released", "closed")
AUTOMATION_SETTING_DEFAULTS = {
    "intake_enabled": False, "shadow_mode": True, "ai_provider": "off", "ai_model": "",
    "ai_approved": False, "ai_redact_pii": True, "ai_daily_limit": 200, "playbook_json": None,
}
_BOOL_SETTINGS = ("intake_enabled", "shadow_mode", "ai_approved", "ai_redact_pii")
_CASE_JSON = {"summary_json": {}, "triage_json": None}


def _ensure_automation_schema() -> None:
    try:
        with closing(_connect()) as conn:
            conn.executescript(AUTOMATION_SCHEMA)
            conn.commit()
    except sqlite3.Error as exc:
        log.error("could not create automation tables: %s", exc)


def _case_row(r) -> dict:
    d = dict(r)
    for key, default in _CASE_JSON.items():
        if key not in d:
            continue
        raw = d.pop(key)
        try:
            d[key[:-5]] = json.loads(raw) if raw else default
        except ValueError:
            d[key[:-5]] = default
    d["shadow"] = bool(d.get("shadow"))
    return d


def get_automation_settings(org_id: int) -> dict:
    _ensure_automation_schema()
    r = _execute("SELECT * FROM automation_settings WHERE org_id = ?", (org_id,), fetch="one")
    out = dict(AUTOMATION_SETTING_DEFAULTS)
    out["updated_at"] = None
    if r:
        d = dict(r)
        for k in AUTOMATION_SETTING_DEFAULTS:
            if k in d and d[k] is not None:
                out[k] = bool(d[k]) if k in _BOOL_SETTINGS else d[k]
        out["updated_at"] = d.get("updated_at")
    return out


def set_automation_settings(org_id: int, values: dict, user_id: int | None) -> bool:
    current = get_automation_settings(org_id)
    cols = list(AUTOMATION_SETTING_DEFAULTS)
    merged = {k: values.get(k, current[k]) for k in cols}
    params = [org_id] + [int(bool(merged[k])) if k in _BOOL_SETTINGS else merged[k] for k in cols] + [_now(), user_id]
    sql = (f"INSERT INTO automation_settings (org_id, {', '.join(cols)}, updated_at, updated_by) "  # nosec B608
           f"VALUES ({', '.join('?' * (len(cols) + 3))}) ON CONFLICT(org_id) DO UPDATE SET "
           + ", ".join(f"{c} = excluded.{c}" for c in cols + ["updated_at", "updated_by"]))
    return _execute(sql, tuple(params)) is not None


def add_automation_case(org_id: int, summary: dict, *, source: str, held_message_id: int | None,
                        actor_email: str | None = None, mailbox_ref: str | None = None,
                        dedupe_message_id: bool = False) -> tuple[int | None, str | None]:
    """Create a case for a parsed message. Returns (id, None), (existing_id, "duplicate") or (None, "db_error").
    Duplicate: the same bytes (SHA-256), or with dedupe_message_id the same Message-ID, sender, recipient and subject."""
    _ensure_automation_schema()
    now = _now()
    auth = summary.get("auth") or {}
    try:
        with closing(_connect()) as conn:
            dup = conn.execute("SELECT id FROM automation_cases WHERE org_id = ? AND sha256 = ?",
                               (org_id, summary["sha256"])).fetchone()
            if dup:
                return dup["id"], "duplicate"
            mid = (summary.get("message_id") or "").strip()
            if dedupe_message_id and mid:
                # The same message seen again with other bytes (a mailbox adds or rewrites headers): same Message-ID,
                # sender domain, recipient and subject. Only for mailbox sources: an upload is always a new case.
                dup = conn.execute(
                    "SELECT id FROM automation_cases WHERE org_id = ? AND from_domain = ? AND rcpt = ? AND subject = ? "
                    "AND json_extract(summary_json, '$.message_id') = ?",
                    (org_id, summary.get("from_domain", ""), summary.get("rcpt", ""), summary.get("subject", ""),
                     mid)).fetchone()
                if dup:
                    return dup["id"], "duplicate"
            cur = conn.execute(
                "INSERT INTO automation_cases (org_id, held_message_id, created_at, updated_at, source, mailbox_ref, status, "
                "header_from, from_domain, rcpt, rcpt_domain, subject, sha256, spf, dkim, dmarc, summary_json) "
                "VALUES (?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (org_id, held_message_id, now, now, source, mailbox_ref, summary.get("from_header", ""), summary.get("from_domain", ""),
                 summary.get("rcpt", ""), summary.get("rcpt_domain", ""), summary.get("subject", ""), summary["sha256"],
                 auth.get("spf", "none"), auth.get("dkim", "none"), auth.get("dmarc", "none"), json.dumps(summary)),
            )
            case_id = cur.lastrowid
            conn.execute("INSERT INTO automation_case_events (case_id, org_id, at, actor_email, kind, detail_json) "
                         "VALUES (?, ?, ?, ?, 'created', ?)",
                         (case_id, org_id, now, actor_email, json.dumps({"source": source})))
            conn.commit()
            return case_id, None
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return None, "db_error"


# SQL below only splices module constants or allow-listed column names into the text; every value is a
# "?" parameter. Bandit B608 cannot see that, hence the "# nosec B608" markers.
_CASE_LIST_COLS = ("id, org_id, held_message_id, created_at, updated_at, source, mailbox_ref, status, verdict, score, engine_action, "
                   "shadow, assigned_to, assigned_email, header_from, from_domain, rcpt, rcpt_domain, subject, sha256, "
                   "spf, dkim, dmarc, final_decision, decided_by_email, decided_at, decision_note")


def list_case_reports(org_id: int, *, outcome: str | None = None, since: str | None = None, until: str | None = None,
                      domain: str | None = None, limit: int = 500) -> list[dict]:
    """Cases for the Reports page (v14 A5) with the outcome of their latest run, newest first. Filters: outcome TP / FP /
    REVIEW (or "none": not analysed), received from `since` to `until` (ISO dates, inclusive), sender domain or its
    subdomains."""
    _ensure_automation_schema()
    sql = ("SELECT id, created_at, status, header_from, from_domain, rcpt, subject, score, verdict, final_decision, "
           "decided_by_email, json_extract(triage_json, '$.outcome') AS outcome FROM automation_cases WHERE org_id = ?")
    args: list = [org_id]
    if outcome == "none":
        sql += " AND json_extract(triage_json, '$.outcome') IS NULL"
    elif outcome:
        sql += " AND json_extract(triage_json, '$.outcome') = ?"
        args.append(outcome)
    if since:
        sql += " AND created_at >= ?"
        args.append(since)
    if until:
        sql += " AND created_at < ?"
        args.append(until + "T99")          # inclusive: every time on that day sorts below "T99"
    if domain:
        sql += " AND (from_domain = ? OR from_domain LIKE ? ESCAPE '!')"
        esc = domain.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        args += [domain, "%." + esc]
    sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in _execute(sql, tuple(args), fetch="all") or []]


def list_automation_cases(org_id: int, *, status: str | None = None, limit: int = 200) -> list[dict]:
    _ensure_automation_schema()
    if status:
        rows = _execute(f"SELECT {_CASE_LIST_COLS} FROM automation_cases WHERE org_id = ? AND status = ? "  # nosec B608
                        "ORDER BY created_at DESC, id DESC LIMIT ?", (org_id, status, limit), fetch="all")
    else:
        rows = _execute(f"SELECT {_CASE_LIST_COLS} FROM automation_cases WHERE org_id = ? "  # nosec B608
                        "ORDER BY created_at DESC, id DESC LIMIT ?", (org_id, limit), fetch="all")
    return [_case_row(r) for r in rows or []]


def count_automation_cases(org_id: int) -> dict:
    _ensure_automation_schema()
    rows = _execute("SELECT status, COUNT(*) AS n FROM automation_cases WHERE org_id = ? GROUP BY status",
                    (org_id,), fetch="all") or []
    out = {s: 0 for s in CASE_STATUSES}
    for r in rows:
        out[r["status"]] = int(r["n"])
    return out


def get_automation_case(org_id: int, case_id: int) -> dict | None:
    _ensure_automation_schema()
    r = _execute(f"SELECT {_CASE_LIST_COLS}, summary_json, triage_json FROM automation_cases WHERE org_id = ? AND id = ?",  # nosec B608
                 (org_id, case_id), fetch="one")
    return _case_row(r) if r else None


def list_case_events(org_id: int, case_id: int, limit: int = 200) -> list[dict]:
    _ensure_automation_schema()
    rows = _execute("SELECT id, at, actor_email, kind, detail_json FROM automation_case_events "
                    "WHERE org_id = ? AND case_id = ? ORDER BY id ASC LIMIT ?", (org_id, case_id, limit), fetch="all") or []
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["detail"] = json.loads(d.pop("detail_json") or "{}")
        except ValueError:
            d["detail"] = {}
        out.append(d)
    return out


def add_case_event(org_id: int, case_id: int, kind: str, detail: dict | None = None, actor_email: str | None = None) -> bool:
    _ensure_automation_schema()
    return _execute(
        "INSERT INTO automation_case_events (case_id, org_id, at, actor_email, kind, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
        (case_id, org_id, _now(), actor_email, kind, json.dumps(detail or {}))) is not None


def update_automation_case(org_id: int, case_id: int, **fields) -> bool:
    """Set selected columns. `triage` and `summary` are stored as JSON."""
    allowed = {"status", "verdict", "score", "engine_action", "shadow", "assigned_to", "assigned_email", "final_decision",
               "decided_by_email", "decided_at", "decision_note", "triage", "summary"}
    sets, params = [], []
    for k, v in fields.items():
        if k not in allowed:
            raise ValueError(f"unknown case field {k}")
        col = f"{k}_json" if k in ("triage", "summary") else k
        sets.append(f"{col} = ?")
        params.append(json.dumps(v) if k in ("triage", "summary") else (int(v) if isinstance(v, bool) else v))
    if not sets:
        return True
    sets.append("updated_at = ?")
    params += [_now(), org_id, case_id]
    _ensure_automation_schema()
    try:
        with closing(_connect()) as conn:
            cur = conn.execute(f"UPDATE automation_cases SET {', '.join(sets)} WHERE org_id = ? AND id = ?", params)  # nosec B608
            conn.commit()
            return cur.rowcount == 1
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return False


ENGINE_ACTOR_PREFIX = "engine ("     # decided_by_email of a decision the playbook engine took in live mode


def decide_automation_case(org_id: int, case_id: int, *, decision: str, status: str, actor_email: str | None,
                           note: str, allow_engine_override: bool = False) -> str | None:
    """Record a decision on an open case. Returns None, "not_found", "already_decided" or "db_error".
    With allow_engine_override (a person's decision), a case the engine closed in live mode can still be changed once;
    a case a person closed stays closed."""
    _ensure_automation_schema()
    try:
        with closing(_connect()) as conn:
            row = conn.execute("SELECT status, final_decision, decided_by_email FROM automation_cases "
                               "WHERE org_id = ? AND id = ?", (org_id, case_id)).fetchone()
            if not row:
                return "not_found"
            now = _now()
            reopen = ("OR (status IN ('blocked', 'released') AND decided_by_email LIKE ?)"
                      if allow_engine_override else "OR 0 = ?")
            cur = conn.execute(
                "UPDATE automation_cases SET status = ?, final_decision = ?, decided_by_email = ?, decided_at = ?, "
                "decision_note = ?, updated_at = ? WHERE org_id = ? AND id = ? "
                f"AND (status NOT IN ('blocked', 'released', 'closed') {reopen})",  # nosec B608 - fixed text, no input
                (status, decision, actor_email, now, note, now, org_id, case_id,
                 ENGINE_ACTOR_PREFIX + "%" if allow_engine_override else 1))
            if cur.rowcount != 1:
                return "already_decided"
            detail = {"decision": decision, "note": note}
            if row["status"] in ("blocked", "released"):
                detail["overrides"] = {"decision": row["final_decision"], "by": row["decided_by_email"]}
            conn.execute("INSERT INTO automation_case_events (case_id, org_id, at, actor_email, kind, detail_json) "
                         "VALUES (?, ?, ?, ?, 'decided', ?)",
                         (case_id, org_id, now, actor_email, json.dumps(detail)))
            conn.commit()
            return None
    except sqlite3.Error as exc:
        log.error("db error: %s", exc)
        return "db_error"


def case_for_held_message(org_id: int, held_message_id: int) -> dict | None:
    _ensure_automation_schema()
    r = _execute(f"SELECT {_CASE_LIST_COLS} FROM automation_cases WHERE org_id = ? AND held_message_id = ?",  # nosec B608
                 (org_id, held_message_id), fetch="one")
    return _case_row(r) if r else None


def extend_held_message_retention(org_id: int, message_id: int, days: int) -> bool:
    """Keep a held message (evidence of a blocked case) for `days` from now."""
    until = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return _execute("UPDATE held_messages SET expires_at = ? WHERE org_id = ? AND id = ? AND expires_at < ?",
                    (until, org_id, message_id, until)) is not None


def automation_case_stats(org_id: int, since: str | None = None, *, before: str | None = None) -> dict:
    """Counts for reports and alerts (Pair C): by status, engine action, and engine-vs-human disagreement.
    A false positive is a case the engine would block that a human released; a false negative the reverse."""
    _ensure_automation_schema()
    where, params = "org_id = ?", [org_id]
    if since:
        where += " AND created_at >= ?"
        params.append(since)
    if before:
        where += " AND created_at < ?"
        params.append(before)
    rows = _execute(f"SELECT status, engine_action, final_decision FROM automation_cases WHERE {where}",  # nosec B608
                    tuple(params), fetch="all") or []
    out = {"total": 0, "blocked": 0, "released": 0, "review": 0, "open": 0,
           "engine": {"block": 0, "release": 0, "review": 0}, "human_decided": 0,
           "false_positives": 0, "false_negatives": 0, "agreements": 0, "since": since}
    for r in rows:
        out["total"] += 1
        st = r["status"]
        if st in ("blocked", "released", "review"):
            out[st] += 1
        if st in ("new", "analysing", "review"):
            out["open"] += 1
        ea, fd = r["engine_action"], r["final_decision"]
        if ea in out["engine"]:
            out["engine"][ea] += 1
        if fd in ("block", "release") and ea in ("block", "release"):
            out["human_decided"] += 1
            if ea == fd:
                out["agreements"] += 1
            elif ea == "block":
                out["false_positives"] += 1
            else:
                out["false_negatives"] += 1
    decided = out["human_decided"]
    out["fp_rate"] = round(out["false_positives"] / decided, 3) if decided else None
    out["fn_rate"] = round(out["false_negatives"] / decided, 3) if decided else None
    return out


def known_sender_domains(org_id: int, exclude_sha256: str | None = None) -> set[str]:
    """Sender domains this organisation has received automation or hold-queue mail from (minus one message)."""
    _ensure_automation_schema()
    ex = exclude_sha256 or ""
    rows = (_execute("SELECT DISTINCT from_domain FROM automation_cases WHERE org_id = ? AND sha256 != ? AND from_domain != ''",
                     (org_id, ex), fetch="all") or []) + \
           (_execute("SELECT DISTINCT from_domain FROM held_messages WHERE org_id = ? AND sha256 != ? AND from_domain != ''",
                     (org_id, ex), fetch="all") or [])
    return {r["from_domain"].lower() for r in rows if r["from_domain"]}


def add_automation_run(org_id: int, case_id: int, run: dict, *, trigger: str, shadow: bool, action: str,
                       action_result: str) -> int | None:
    _ensure_automation_schema()
    t = run.get("triage") or {}
    return _execute(
        "INSERT INTO automation_runs (case_id, org_id, playbook_id, playbook_version, started_at, duration_ms, trigger, "
        "shadow, verdict, score, action, action_result, run_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (case_id, org_id, run.get("playbook_id", ""), int(run.get("playbook_version") or 1), _now(),
         int(run.get("duration_ms") or 0), trigger, int(bool(shadow)), t.get("verdict"), t.get("score"), action,
         action_result, json.dumps(run)))


def list_automation_runs(org_id: int, case_id: int, limit: int = 20) -> list[dict]:
    _ensure_automation_schema()
    rows = _execute("SELECT * FROM automation_runs WHERE org_id = ? AND case_id = ? ORDER BY id DESC LIMIT ?",
                    (org_id, case_id, limit), fetch="all") or []
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["run"] = json.loads(d.pop("run_json") or "{}")
        except ValueError:
            d["run"] = {}
        d["shadow"] = bool(d["shadow"])
        out.append(d)
    return out


def latest_runs_for_org(org_id: int, limit: int = 200) -> list[dict]:
    """Latest run per case (without the full JSON) for the playbook overview."""
    _ensure_automation_schema()
    rows = _execute("SELECT r.id, r.case_id, r.started_at, r.duration_ms, r.shadow, r.verdict, r.score, r.action, "
                    "r.action_result, r.playbook_version FROM automation_runs r WHERE r.org_id = ? AND r.id IN "
                    "(SELECT MAX(id) FROM automation_runs WHERE org_id = ? GROUP BY case_id) ORDER BY r.id DESC LIMIT ?",
                    (org_id, org_id, limit), fetch="all") or []
    return [{**dict(r), "shadow": bool(r["shadow"])} for r in rows]
