"""Scheduled watches: migration, posture score, scheduler, API. No network: collect is injected."""
import asyncio
import sqlite3

import pytest

from app import db
from app.verdict import SCORE_BANDS, posture_score
from tests.test_monitor import make_scan, with_dns


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "watch.db"))
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.delenv("FAILSAFE_MONITOR_INTERVAL", raising=False)
    db.init_db()


# ---------------------------------------------------------------- posture score

def _result(verdict, *severities):
    return {"verdict": verdict, "reason_chain": [{"severity": s} for s in severities]}


@pytest.mark.parametrize("verdict", list(SCORE_BANDS))
def test_score_starts_at_band_top_and_clamps_to_band(verdict):
    low, high = SCORE_BANDS[verdict]
    assert posture_score(_result(verdict)) == high
    assert posture_score(_result(verdict, "info", "info")) == high
    assert posture_score(_result(verdict, "critical", "high", "medium", "low")) == max(low, high - 17)
    assert posture_score(_result(verdict, *["critical"] * 20)) == low


def test_score_bands_follow_the_verdict_order():
    assert SCORE_BANDS == {"SPOOFABLE": (0, 24), "MONITORED_ONLY": (25, 49),
                           "PARTIALLY_PROTECTED": (50, 74), "ENFORCED": (75, 100)}
    assert posture_score(_result("ENFORCED", "low")) == 99
    assert posture_score(_result("SPOOFABLE", "critical")) == 16
    assert posture_score({"verdict": None, "error": "scan failed"}) is None


def test_score_is_stored_with_each_scan():
    from app.verdict import evaluate
    scan = make_scan()
    verdict = evaluate(scan)
    sid = db.save_scan("x.test", scan, verdict)
    row = db.scan_by_id(sid)
    assert row["score"] == posture_score(verdict) and 75 <= row["score"] <= 100
    failed = db.save_scan("x.test", {"domain": "x.test", "error": "boom"}, None)
    assert db.scan_by_id(failed)["score"] is None


# ---------------------------------------------------------------- migration

def test_migration_from_the_original_table_shape(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:   # the schema as shipped on main before watches
        conn.executescript("""
            CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, scanned_at TEXT NOT NULL,
              verdict TEXT, summary TEXT, policy TEXT, spf_state TEXT, dkim_state TEXT, offline INTEGER NOT NULL DEFAULT 0,
              cached_at TEXT, error TEXT, findings_json TEXT NOT NULL DEFAULT '[]', records_json TEXT NOT NULL DEFAULT '{}',
              seeded INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE monitored_domains (domain TEXT PRIMARY KEY, added_at TEXT NOT NULL);
            CREATE TABLE change_events (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, detected_at TEXT NOT NULL,
              type TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL, old_value TEXT, new_value TEXT,
              scan_id INTEGER, prev_scan_id INTEGER, seeded INTEGER NOT NULL DEFAULT 0);
            INSERT INTO monitored_domains VALUES ('old.test', '2026-11-20T10:00:00Z');
            INSERT INTO scans (domain, scanned_at, verdict) VALUES ('old.test', '2026-11-20T10:00:00Z', 'SPOOFABLE');
        """)
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(path))
    assert db.init_db() and db.init_db()          # idempotent
    w = db.get_watch("old.test")
    assert w["enabled"] is True and w["interval_seconds"] is None and w["next_run_at"] is None
    assert w["consecutive_failures"] == 0 and w["label"] is None
    assert db.due_watches(now=1e10) == ["old.test"]   # existing domains keep running on the default interval
    assert db.list_monitored() == ["old.test"]
    assert db.latest_scan("old.test")["score"] is None
