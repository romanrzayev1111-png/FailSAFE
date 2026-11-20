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


# ---------------------------------------------------------------- scheduler

from app.monitor import FAILING_AFTER, Monitor, backoff_delay, jittered  # noqa: E402

NOW = 1_800_000_000.0


class Collect:
    """Injected collect(): no network. fail=True makes every scan of that domain fail."""
    def __init__(self):
        self.calls, self.fail = {}, set()

    def __call__(self, domain):
        self.calls[domain] = self.calls.get(domain, 0) + 1
        if domain in self.fail:
            return {"domain": domain, "error": "dns timeout"}
        return make_scan(domain=domain)


def tick(m, now):
    return asyncio.run(m.tick(now=now))


def mon(collect, **kw):
    return Monitor(interval=kw.pop("interval", 3600), collect_fn=collect, tick=1, rand=kw.pop("rand", lambda: 0.5), **kw)


def test_claim_is_exclusive_until_it_expires():
    db.add_watch("a.test", None, None)
    assert db.claim_watch("a.test", NOW, 60) is True
    assert db.claim_watch("a.test", NOW + 1, 60) is False        # a second process / --reload twin loses
    assert db.due_watches(NOW + 1) == []                          # a claimed watch is not offered again
    assert db.claim_watch("a.test", NOW + 61, 60) is True         # a crashed run's claim expires


def test_claim_prevents_double_runs_across_two_monitors():
    db.add_watch("a.test", None, None)
    c = Collect()
    m1, m2 = mon(c), mon(c)

    async def both():
        return await asyncio.gather(m1.run_watch("a.test", NOW), m2.run_watch("a.test", NOW))

    results = asyncio.run(both())
    assert c.calls == {"a.test": 1}
    assert sorted(bool(r.get("skipped")) for r in results) == [False, True]
    assert db.get_watch("a.test")["claimed_until"] is None        # released after the run


def test_due_selection_order_enabled_and_schedule():
    for d in ("new.test", "late.test", "soon.test", "off.test"):
        db.add_watch(d, None, None)
    db.update_watch("late.test", next_run_at=NOW - 100)
    db.update_watch("soon.test", next_run_at=NOW + 100)
    db.update_watch("off.test", enabled=False)
    assert db.due_watches(NOW) == ["new.test", "late.test"]       # never-run first, then most overdue
    assert db.due_watches(NOW + 100) == ["new.test", "late.test", "soon.test"]


def test_success_schedules_next_run_within_jitter_bounds():
    for r in (0.0, 1.0, 0.5):
        assert 3420 <= jittered(3600, lambda: r) <= 3780
    assert jittered(3600, lambda: 0.0) == pytest.approx(3420) and jittered(3600, lambda: 1.0) == pytest.approx(3780)
    db.add_watch("a.test", None, 900)
    tick(mon(Collect(), rand=lambda: 0.0), NOW)
    w = db.get_watch("a.test")
    assert w["last_status"] == "ok" and w["last_run_at"] == NOW
    assert w["next_run_at"] == pytest.approx(NOW + 900 * 0.95)


def test_backoff_sequence():
    assert [backoff_delay(n, 86400) for n in range(1, 7)] == [60, 120, 240, 480, 960, 1920]
    assert [backoff_delay(n, 900) for n in range(1, 7)] == [60, 120, 240, 480, 900, 900]
    assert backoff_delay(1, 10) == 10                              # never longer than the interval
    c = Collect()
    c.fail.add("a.test")
    db.add_watch("a.test", None, 86400)
    m, now = mon(c), NOW
    for expected in (60, 120, 240):
        tick(m, now)
        w = db.get_watch("a.test")
        assert w["last_status"] == "error" and w["last_error"]
        assert w["next_run_at"] == pytest.approx(now + expected)
        now = w["next_run_at"]


def _types(domain):
    return [e["type"] for e in db.list_events(domain=domain)]


def test_scan_failing_once_after_three_failures_and_recovered_once():
    c = Collect()
    c.fail.add("a.test")
    db.add_watch("a.test", None, 900)
    m, now = mon(c), NOW
    for _ in range(FAILING_AFTER + 2):                             # 5 failures in a row
        tick(m, now)
        now = db.get_watch("a.test")["next_run_at"]
    assert db.get_watch("a.test")["consecutive_failures"] == 5
    assert _types("a.test").count("SCAN_FAILING") == 1
    c.fail.clear()
    tick(m, now)
    now = db.get_watch("a.test")["next_run_at"]
    tick(m, now)
    assert _types("a.test").count("SCAN_RECOVERED") == 1
    assert db.get_watch("a.test")["consecutive_failures"] == 0


def test_two_failures_then_success_writes_no_failure_events():
    c = Collect()
    c.fail.add("a.test")
    db.add_watch("a.test", None, 900)
    m, now = mon(c), NOW
    for _ in range(2):
        tick(m, now)
        now = db.get_watch("a.test")["next_run_at"]
    c.fail.clear()
    tick(m, now)
    assert "SCAN_FAILING" not in _types("a.test") and "SCAN_RECOVERED" not in _types("a.test")


def test_pause_stops_runs_and_resume_restarts_them():
    c = Collect()
    db.add_watch("a.test", None, 900)
    m = mon(c)
    tick(m, NOW)
    db.update_watch("a.test", enabled=False)
    for k in range(1, 5):
        tick(m, NOW + k * 10_000)
    assert c.calls["a.test"] == 1
    db.update_watch("a.test", enabled=True, next_run_at=NOW + 50_000)
    tick(m, NOW + 50_000)
    assert c.calls["a.test"] == 2


def test_startup_spreads_overdue_watches_over_the_window():
    for i in range(10):
        db.add_watch(f"d{i}.test", None, None)
    vals = iter([i / 10 for i in range(10)])
    assert db.spread_overdue(NOW, 60, lambda: next(vals)) == 10
    times = sorted(w["next_run_at"] for w in db.list_watches())
    assert NOW <= times[0] and times[-1] < NOW + 60 and len(set(times)) == 10


def test_watch_runs_create_drift_events_but_manual_saves_do_not():
    from app.verdict import evaluate
    c = Collect()
    db.add_watch("x.test", None, 900)
    tick(mon(c), NOW)
    weak = make_scan(with_dns(dmarc_x__test="v=DMARC1; p=none"))
    db.save_scan("x.test", weak, evaluate(weak))                  # what a manual scan does
    assert db.list_events(domain="x.test") == []
