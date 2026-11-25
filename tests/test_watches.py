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
    assert SCORE_BANDS == {
        "SPOOFABLE": (0, 24),
        "MONITORING": (25, 49),
        "WEAK_ENFORCEMENT": (50, 69),
        "PROTECTED_QUARANTINE": (70, 89),
        "PROTECTED_REJECT": (90, 100),
    }
    assert posture_score(_result("PROTECTED_REJECT", "low")) == 99
    assert posture_score(_result("PROTECTED_QUARANTINE", "info")) == 89
    assert posture_score(_result("SPOOFABLE", "critical")) == 16
    assert posture_score({"verdict": None, "error": "scan failed"}) is None


def test_score_is_stored_with_each_scan():
    from app.verdict import evaluate
    scan = make_scan()
    verdict = evaluate(scan)
    sid = db.save_scan("x.test", scan, verdict)
    row = db.scan_by_id(sid)
    assert row["score"] == posture_score(verdict) and 90 <= row["score"] <= 100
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


# ---------------------------------------------------------------- API

from httpx import ASGITransport, AsyncClient  # noqa: E402


def api(calls, monitor_obj=None):
    """Run (method, path, json) calls against the app without the lifespan (no background task)."""
    from app import main
    from tests.conftest import authenticate_client

    async def go():
        prev = main.monitor
        main.monitor = monitor_obj
        try:
            async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
                authenticate_client(client)
                out = []
                for method, path, body in calls:
                    r = await client.request(method, path, json=body)
                    out.append((r.status_code, r.json()))
                return out
        finally:
            main.monitor = prev
    return asyncio.run(go())


def test_watch_validation_bad_domain_unknown_interval_duplicate():
    from tests.conftest import verify_test_domains
    verify_test_domains("a.test")
    res = api([
        ("POST", "/api/watches", {"domain": "not a domain!", "interval_seconds": 3600}),
        ("POST", "/api/watches", {"domain": "a.test", "interval_seconds": 1234}),
        ("POST", "/api/watches", {"domain": "a.test", "label": "x" * 61}),
        ("POST", "/api/watches", {"domain": "A.test", "label": " Finance ", "interval_seconds": 86400}),
        ("POST", "/api/watches", {"domain": "a.test", "interval_seconds": 3600}),
        ("PATCH", "/api/watches/a.test", {"interval_seconds": 5}),
        ("PATCH", "/api/watches/nope.test", {"enabled": False}),
    ])
    codes = [c for c, _ in res]
    assert codes == [400, 400, 400, 201, 409, 400, 404]
    assert all(body["error"] for c, body in res if c != 201)
    assert "900, 3600, 21600, 86400, 604800" in res[1][1]["error"]
    created = res[3][1]
    assert created["domain"] == "a.test" and created["label"] == "Finance" and created["interval_seconds"] == 86400
    assert created["status"] == "pending" and created["error"] is None


def test_env_default_interval_is_offered_and_accepted(monkeypatch):
    from tests.conftest import verify_test_domains
    verify_test_domains("a.test")
    monkeypatch.setenv("FAILSAFE_MONITOR_INTERVAL", "10")
    (c1, listing), (c2, made) = api([("GET", "/api/watches", None),
                                     ("POST", "/api/watches", {"domain": "a.test", "interval_seconds": 10})])
    assert listing["intervals"][0] == {"seconds": 10, "label": "env default (10 s)", "env_default": True}
    assert c2 == 201 and made["uses_default_interval"] and made["interval_seconds"] == 10


def test_watch_crud_pause_resume_remove_keeps_history():
    from app.verdict import evaluate
    from tests.conftest import verify_test_domains
    verify_test_domains("a.test")
    db.save_scan("a.test", make_scan(domain="a.test"), evaluate(make_scan(domain="a.test")))
    res = api([
        ("POST", "/api/watches", {"domain": "a.test", "label": "Client A", "interval_seconds": 900}),
        ("PATCH", "/api/watches/a.test", {"enabled": False, "label": "Client B"}),
        ("GET", "/api/watches", None),
        ("PATCH", "/api/watches/a.test", {"enabled": True}),
        ("DELETE", "/api/watches/a.test", None),
        ("GET", "/api/watches/a.test/history", None),
    ])
    paused = res[1][1]
    assert paused["status"] == "paused" and paused["label"] == "Client B" and paused["next_in_seconds"] is None
    row = res[2][1]["watches"][0]
    assert row["verdict"] == "PROTECTED_REJECT" and 90 <= row["score"] <= 100
    assert res[3][1]["enabled"] is True and res[3][1]["next_in_seconds"] == 0
    assert res[4][1]["removed"] and db.get_watch("a.test") is None
    hist = res[5][1]
    assert not hist["watched"] and len(hist["scans"]) == 1 and hist["scans"][0]["score"] == row["score"]


def test_run_now_goes_through_the_claim():
    from tests.conftest import verify_test_domains
    verify_test_domains("a.test")
    c = Collect()
    db.add_watch("a.test", None, 900)
    m = mon(c)
    db.claim_watch("a.test", __import__("time").time(), 60)          # someone else is running it
    (busy, body), = api([("POST", "/api/watches/a.test/run", None)], monitor_obj=m)
    assert busy == 409 and "already" in body["error"] and c.calls == {}
    db.finish_watch("a.test", now=NOW, ok=True, error=None, next_run_at=NOW + 10**9, consecutive_failures=0)
    (ok, row), = api([("POST", "/api/watches/a.test/run", None)], monitor_obj=m)
    assert ok == 200 and c.calls == {"a.test": 1} and row["status"] == "ok"   # forced even though not due
    (off, body), = api([("POST", "/api/watches/a.test/run", None)], monitor_obj=None)
    assert off == 409 and "FAILSAFE_MONITOR=0" in body["error"]


def test_ack_endpoint_and_unacknowledged_sort_first():
    for sev in ("critical", "info"):
        db.save_events([{"domain": "a.test", "type": "verdict_changed", "severity": sev, "description": sev,
                         "old_value": None, "new_value": None}])
    crit = next(e["id"] for e in db.list_events(domain="a.test") if e["severity"] == "critical")
    res = api([("POST", f"/api/events/{crit}/ack", None), ("POST", f"/api/events/{crit}/ack", None),
               ("POST", "/api/events/99999/ack", None), ("GET", "/api/changes", None)])
    (c1, first), (c2, again), (c3, missing), (_, changes) = res
    assert c1 == 200 and first["event"]["acknowledged_at"]
    assert again["event"]["acknowledged_at"] == first["event"]["acknowledged_at"]   # first ack time is kept
    assert c3 == 404 and missing["error"]
    assert [e["severity"] for e in changes["events"]] == ["info", "critical"]       # unacknowledged first
