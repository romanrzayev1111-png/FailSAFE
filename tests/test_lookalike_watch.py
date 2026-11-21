"""Lookalike checks on scheduled watches. No network: collect and the lookalike scan are injected."""
import asyncio

import pytest

from app import db
from app.monitor import Monitor
from tests.test_watches import NOW, Collect, api


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "la_watch.db"))
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.delenv("FAILSAFE_MONITOR_INTERVAL", raising=False)
    monkeypatch.delenv("FAILSAFE_LOOKALIKE_INTERVAL", raising=False)
    db.init_db()


class LookalikeScan:
    """Injected app.lookalike.scan(): returns whatever `result` holds, counts calls."""
    def __init__(self, result=None):
        self.calls, self.result = 0, result

    def __call__(self, domain):
        self.calls += 1
        if self.result is None:
            return {"domain": domain, "results": [], "counts": {}, "checked": 0, "error": None}
        return dict(self.result, domain=domain)


def mon(lookalike_fn, collect=None, every=30):
    return Monitor(interval=3600, collect_fn=collect or Collect(), tick=1, rand=lambda: 0.5,
                   lookalike_fn=lookalike_fn, lookalike_every=every)


def run(m, domain, now, force=True):
    return asyncio.run(m.run_watch(domain, now, force=force))


# ---------------------------------------------------------------- step 1: option + scheduling

def test_lookalikes_are_off_by_default_and_stored_per_watch():
    db.add_watch("a.test", None, None)
    db.add_watch("b.test", None, None, lookalikes=True)
    assert db.get_watch("a.test")["lookalikes_enabled"] is False
    assert db.get_watch("b.test")["lookalikes_enabled"] is True
    assert db.get_watch("b.test")["lookalike_last_run_at"] is None
    db.update_watch("a.test", lookalikes_enabled=True)
    assert db.get_watch("a.test")["lookalikes_enabled"] is True


def test_watch_without_lookalikes_never_runs_a_lookalike_scan():
    db.add_watch("a.test", None, None)
    la = LookalikeScan()
    res = run(mon(la), "a.test", NOW)
    assert la.calls == 0 and "lookalike" not in res


def test_lookalike_scan_runs_at_most_every_interval():
    db.add_watch("a.test", None, None, lookalikes=True)
    la, c = LookalikeScan(), Collect()
    m = mon(la, c, every=30)
    run(m, "a.test", NOW)
    assert la.calls == 1 and db.get_watch("a.test")["lookalike_last_run_at"] == NOW
    run(m, "a.test", NOW + 10)                 # DNS scan runs, lookalikes not yet due
    assert la.calls == 1 and c.calls["a.test"] == 2
    run(m, "a.test", NOW + 30)
    assert la.calls == 2
    assert db.latest_lookalike_scan("a.test") is not None   # stored like a manual check


def test_lookalike_interval_from_env(monkeypatch):
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_INTERVAL", "30")
    assert Monitor(interval=10, collect_fn=Collect()).lookalike_every == 30
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_INTERVAL", "nonsense")
    assert Monitor(interval=10, collect_fn=Collect()).lookalike_every == 86400
    monkeypatch.delenv("FAILSAFE_LOOKALIKE_INTERVAL")
    assert Monitor(interval=10, collect_fn=Collect()).lookalike_every == 86400


def test_two_monitors_run_one_lookalike_scan_through_the_same_claim():
    db.add_watch("a.test", None, None, lookalikes=True)
    la = LookalikeScan()
    m1, m2 = mon(la), mon(la)

    async def both():
        return await asyncio.gather(m1.run_watch("a.test", NOW), m2.run_watch("a.test", NOW))

    results = asyncio.run(both())
    assert la.calls == 1
    assert sorted(bool(r.get("skipped")) for r in results) == [False, True]
    assert db.get_watch("a.test")["claimed_until"] is None


def test_failed_lookalike_scan_does_not_fail_the_watch():
    db.add_watch("a.test", None, None, lookalikes=True)
    la = LookalikeScan({"error": "a.test is not in the offline lookalike cache"})
    res = run(mon(la), "a.test", NOW)
    assert res["error"] is None and "offline lookalike cache" in res["lookalike"]["error"]
    w = db.get_watch("a.test")
    assert w["last_status"] == "ok" and w["consecutive_failures"] == 0
    assert w["lookalike_last_run_at"] == NOW          # attempted: not retried on every tick
    assert db.latest_lookalike_scan("a.test") is None


def test_api_add_and_toggle_lookalikes():
    res = api([
        ("POST", "/api/watches", {"domain": "a.test", "interval_seconds": 3600, "lookalikes_enabled": True}),
        ("POST", "/api/watches", {"domain": "b.test", "interval_seconds": 3600}),
        ("POST", "/api/watches", {"domain": "c.test", "lookalikes_enabled": "yes"}),
        ("PATCH", "/api/watches/b.test", {"lookalikes_enabled": True}),
        ("PATCH", "/api/watches/a.test", {"lookalikes_enabled": False}),
        ("PATCH", "/api/watches/a.test", {"lookalikes_enabled": 1}),
        ("GET", "/api/watches", None),
    ])
    assert [c for c, _ in res] == [201, 201, 400, 200, 200, 400, 200]
    assert res[0][1]["lookalikes_enabled"] is True and res[1][1]["lookalikes_enabled"] is False
    assert res[3][1]["lookalikes_enabled"] is True and res[4][1]["lookalikes_enabled"] is False
    rows = {w["domain"]: w for w in res[6][1]["watches"]}
    assert rows["a.test"]["lookalikes_enabled"] is False and rows["b.test"]["lookalikes_enabled"] is True


def page(path):
    from httpx import ASGITransport, AsyncClient
    from app import main

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
            return (await client.get(path)).text
    return asyncio.run(go())


def test_dashboard_has_the_lookalike_option_in_the_form_and_rows():
    html = page("/dashboard")
    assert 'id="watch-lookalikes"' in html and "Also watch lookalikes" in html
    assert "lookalikes_enabled: box.checked" in html
