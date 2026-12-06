import asyncio
import json
import socket
from datetime import datetime, timedelta, timezone
from threading import Event

import pytest
from httpx import ASGITransport, AsyncClient

from app import db, monitor
from app.dmarc import analyze_dmarc
from app.monitor import Monitor, detect_changes, posture_report, rescan_domain
from app.spf import analyze_spf
from app.verdict import evaluate

KEY = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsample"
GOOD_DNS = {
    "x.test": ["v=spf1 include:_spf.vendor.test -all"],
    "_spf.vendor.test": ["v=spf1 ip4:198.51.100.0/24 -all"],
    "_dmarc.x.test": ["v=DMARC1; p=reject; sp=reject; rua=mailto:d@x.test"],
}


def make_scan(dns=None, domain="x.test", dkim=("default",), mx=("mx1.x.test",), null_mx=False, wildcard=False):
    dns = dict(GOOD_DNS if dns is None else dns)
    if domain != "x.test":   # same fixture records, published for the other domain
        dns = {k.replace("x.test", domain): [v.replace("x.test", domain) for v in vals] for k, vals in dns.items()}
    lookup = lambda n: (dns[n], "ok") if n in dns else ([], "nxdomain")  # noqa: E731
    found = [{"selector": s, "revoked": False, "key_type": "rsa", "testing": False, "record": KEY} for s in dkim]
    hosts = [{"preference": 10, "exchange": h} for h in mx]
    if null_mx:
        hosts = [{"preference": 0, "exchange": ""}]
    return {"domain": domain, "spf": analyze_spf(domain, lookup), "dmarc": analyze_dmarc(domain, lookup),
            "dkim": {"found": found, "wildcard": wildcard, "error": None},
            "mx": {"status": "ok" if hosts else "nodata", "hosts": hosts, "null_mx": null_mx, "error": None},
            "mta_sts": {"found": False}, "error": None}


def with_dns(**changes):
    dns = dict(GOOD_DNS)
    for name, value in changes.items():
        key = name.replace("__", ".").replace("dmarc_", "_dmarc.")
        if value is None:
            dns.pop(key, None)
        else:
            dns[key] = [value]
    return dns


def diff(old, new):
    return detect_changes("x.test", old, evaluate(old)["verdict"], new, evaluate(new)["verdict"])


def types(events):
    return [e["type"] for e in events]


def find(events, etype):
    return next(e for e in events if e["type"] == etype)


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "monitor.db"))
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    db.init_db()


# ---------------------------------------------------------------- detection

def test_no_event_when_nothing_changed():
    assert diff(make_scan(), make_scan()) == []


def test_policy_downgrade_reject_to_none_is_critical_and_reverse_is_info():
    strong, weak = make_scan(), make_scan(with_dns(dmarc_x__test="v=DMARC1; p=none; sp=reject; rua=mailto:d@x.test"))
    down = find(diff(strong, weak), "dmarc_p_changed")
    assert down["severity"] == "critical" and (down["old_value"], down["new_value"]) == ("reject", "none")
    assert "weakened" in down["description"]
    up = find(diff(weak, strong), "dmarc_p_changed")
    assert up["severity"] == "info" and (up["old_value"], up["new_value"]) == ("none", "reject")
    assert "strengthened" in up["description"]


def test_verdict_regression_and_improvement():
    strong, weak = make_scan(), make_scan(with_dns(dmarc_x__test="v=DMARC1; p=none"))
    reg = find(diff(strong, weak), "verdict_changed")
    assert reg["direction"] == "regression" and reg["severity"] == "critical"
    assert (reg["old_value"], reg["new_value"]) == ("PROTECTED_REJECT", "SPOOFABLE")
    imp = find(diff(weak, strong), "verdict_changed")
    assert imp["direction"] == "improvement" and imp["severity"] == "info"


def test_reject_to_quarantine_is_high_and_record_removed_is_critical():
    q = make_scan(with_dns(dmarc_x__test="v=DMARC1; p=quarantine; sp=reject; rua=mailto:d@x.test"))
    assert find(diff(make_scan(), q), "dmarc_p_changed")["severity"] == "high"
    gone = make_scan(with_dns(dmarc_x__test=None))
    ev = diff(make_scan(), gone)
    assert find(ev, "dmarc_p_changed")["severity"] == "critical"
    assert find(ev, "rua_removed")["severity"] == "high"


def test_sp_and_pct_changes():
    base = make_scan()
    sp_none = make_scan(with_dns(dmarc_x__test="v=DMARC1; p=reject; sp=none; rua=mailto:d@x.test"))
    ev = find(diff(base, sp_none), "dmarc_sp_changed")
    assert ev["severity"] == "high" and (ev["old_value"], ev["new_value"]) == ("reject", "none")
    pct = make_scan(with_dns(dmarc_x__test="v=DMARC1; p=reject; sp=reject; pct=25; rua=mailto:d@x.test"))
    down = find(diff(base, pct), "dmarc_pct_changed")
    assert down["severity"] == "medium" and (down["old_value"], down["new_value"]) == (100, 25)
    assert find(diff(pct, base), "dmarc_pct_changed")["severity"] == "info"


def test_rua_added_and_removed():
    two = make_scan(with_dns(dmarc_x__test="v=DMARC1; p=reject; sp=reject; rua=mailto:d@x.test,mailto:e@vendor.test"))
    added = find(diff(make_scan(), two), "rua_added")
    assert added["new_value"] == "mailto:e@vendor.test" and added["severity"] == "info"
    removed = find(diff(two, make_scan()), "rua_removed")
    assert removed["old_value"] == "mailto:e@vendor.test" and removed["severity"] == "low"   # one address remains


def test_spf_record_change_and_lookup_limit_crossing():
    changed = make_scan(with_dns(x__test="v=spf1 include:_spf.vendor.test ip4:192.0.2.1 -all"))
    ev = diff(make_scan(), changed)
    assert types(ev) == ["spf_record_changed"] and ev[0]["severity"] == "low"
    over_rec = "v=spf1 " + " ".join(f"a:h{i}.test" for i in range(11)) + " -all"
    over = make_scan(with_dns(x__test=over_rec))
    crossing = find(diff(make_scan(), over), "spf_lookup_limit")
    assert crossing["severity"] == "critical" and (crossing["old_value"], crossing["new_value"]) == (1, 11)
    assert "spf_record_changed" in types(diff(make_scan(), over))
    back = find(diff(over, make_scan()), "spf_lookup_limit")
    assert back["severity"] == "info"
    over2 = make_scan(with_dns(x__test=over_rec.replace(" -all", " a:h99.test -all")))
    assert "spf_lookup_limit" not in types(diff(over, over2))            # still over: no crossing event
    gone = find(diff(make_scan(), make_scan(with_dns(x__test=None))), "spf_record_changed")
    assert gone["severity"] == "high" and gone["new_value"] is None


def test_dkim_keys_appear_and_disappear():
    two = make_scan(dkim=("default", "s2024"))
    removed = find(diff(two, make_scan()), "dkim_key_removed")
    assert removed["old_value"] == "s2024" and removed["severity"] == "high"
    added = find(diff(make_scan(), two), "dkim_key_added")
    assert added["new_value"] == "s2024" and added["severity"] == "info"
    assert "dkim_key_removed" in types(diff(make_scan(), make_scan(wildcard=True)))   # wildcard is not a key


def test_mx_changes_and_parking():
    ev = find(diff(make_scan(), make_scan(mx=("mx2.x.test",))), "mx_changed")
    assert ev["old_value"] == ["mx1.x.test"] and ev["new_value"] == ["mx2.x.test"] and ev["severity"] == "low"
    parked = find(diff(make_scan(), make_scan(null_mx=True)), "mx_parked")
    assert parked["severity"] == "info"                                   # p=reject: locked down
    weak_dns = with_dns(dmarc_x__test="v=DMARC1; p=none; rua=mailto:d@x.test")
    weak_parked = find(diff(make_scan(weak_dns), make_scan(weak_dns, mx=())), "mx_parked")
    assert weak_parked["severity"] == "high" and "free to spoof" in weak_parked["description"]
    assert find(diff(make_scan(null_mx=True), make_scan()), "mx_unparked")["severity"] == "medium"


def test_failed_scans_never_produce_events():
    assert detect_changes("x.test", make_scan(), "PROTECTED_REJECT", {"domain": "x.test", "error": "DNS timeout"}, None) == []


def test_events_carry_required_fields_and_are_worst_first():
    old = make_scan(dkim=("default", "s2024"))
    new = make_scan(with_dns(dmarc_x__test="v=DMARC1; p=none; rua=mailto:d@x.test"))
    events = diff(old, new)
    order = ["critical", "high", "medium", "low", "info"]
    assert [order.index(e["severity"]) for e in events] == sorted(order.index(e["severity"]) for e in events)
    for e in events:
        assert set(e) >= {"domain", "detected_at", "type", "severity", "description", "old_value", "new_value"}
        assert e["domain"] == "x.test" and e["description"]


# ---------------------------------------------------------------- re-scan + storage

def test_rescan_stores_scan_events_and_links():
    first = rescan_domain("x.test", lambda d: make_scan())
    assert first["events"] == [] and first["scan_id"]
    second = rescan_domain("x.test", lambda d: make_scan(with_dns(dmarc_x__test="v=DMARC1; p=none")))
    assert second["verdict"] == "SPOOFABLE" and second["events"]
    stored = db.list_events(domain="x.test")
    assert {e["type"] for e in stored} == {e["type"] for e in second["events"]}
    assert all(e["scan_id"] == second["scan_id"] and e["prev_scan_id"] == first["scan_id"] for e in stored)
    assert db.domains_changed_at_latest_scan() == ["x.test"]
    rescan_domain("x.test", lambda d: make_scan(with_dns(dmarc_x__test="v=DMARC1; p=none")))
    assert db.domains_changed_at_latest_scan() == []                       # unchanged since previous scan
    hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert db.domains_with_events_since(hour_ago) == ["x.test"]           # still "changed recently" for the marker
    assert db.domains_with_events_since("2999-01-01T00:00:00Z") == []


def test_event_queries_by_domain_severity_and_time():
    old = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.save_events([
        {"domain": "a.test", "type": "t", "severity": "critical", "description": "a", "detected_at": old},
        {"domain": "a.test", "type": "t", "severity": "info", "description": "b"},
        {"domain": "b.test", "type": "t", "severity": "high", "description": "c"},
    ])
    assert len(db.list_events()) == 3
    assert {e["description"] for e in db.list_events(domain="a.test")} == {"a", "b"}
    assert [e["description"] for e in db.list_events(severities=["critical", "high"])] == ["c", "a"]
    day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert {e["description"] for e in db.list_events(since=day_ago)} == {"b", "c"}
    assert [e["description"] for e in db.list_events(until=day_ago)] == ["a"]


def test_rescan_never_raises():
    def boom(domain):
        raise RuntimeError("resolver exploded")
    r = rescan_domain("x.test", boom)
    assert "RuntimeError" in r["error"] and r["events"] == []


# ---------------------------------------------------------------- scheduler

def test_scheduler_survives_a_scan_that_raises_and_a_failed_cycle(monkeypatch, caplog):
    db.add_monitored("bad.test")
    db.add_monitored("x.test")
    calls = {"x.test": 0, "bad.test": 0}

    def collect_fn(domain):
        calls[domain] += 1
        if domain == "bad.test":
            raise RuntimeError("boom")
        return make_scan()

    real_due = db.due_watch_targets
    queries = 0

    def flaky_due(now):
        nonlocal queries
        queries += 1
        if queries == 2:
            raise RuntimeError("database hiccup")
        return real_due(now)

    monkeypatch.setattr(db, "due_watch_targets", flaky_due)

    async def run():
        m = Monitor(interval=1, tick=0, rand=lambda: 0.5, collect_fn=collect_fn)
        tick = m.tick
        next_tick = datetime.now(timezone.utc).timestamp() + 2
        recovered = asyncio.Event()

        async def advance_tick():
            nonlocal next_tick
            next_tick += 2
            results = await tick(now=next_tick)
            if m.cycles >= 2 and queries >= 3:
                recovered.set()
            return results

        monkeypatch.setattr(m, "tick", advance_tick)
        m.start()
        try:
            await asyncio.wait_for(recovered.wait(), timeout=5)
            return not m.task.done(), m.status()
        finally:
            await m.stop()

    alive, status = asyncio.run(run())
    assert alive and status["enabled"]
    assert calls["x.test"] >= 2 and calls["bad.test"] >= 2                  # kept cycling after both failures
    assert status["cycles"] >= 2
    assert "tick failed; continuing" in caplog.text
    assert "database hiccup" in caplog.text


def test_slow_database_write_is_not_reported_as_timed_out(monkeypatch):
    """The timeout covers only the network scan: a write that started is awaited, never left running unseen."""
    import time as _time

    db.add_monitored("x.test")
    real_store = monitor._store_domain_scan

    def slow_store(*args, **kwargs):
        _time.sleep(0.4)                                   # longer than scan_timeout below
        return real_store(*args, **kwargs)

    monkeypatch.setattr(monitor, "_store_domain_scan", slow_store)

    async def run():
        m = Monitor(interval=3600, collect_fn=lambda d: make_scan(domain=d), scan_timeout=0.2)
        try:
            return {r["domain"]: r for r in await m.run_cycle()}
        finally:
            await m.stop()

    result = asyncio.run(run())["x.test"]
    assert result["error"] is None and result["scan_id"]
    assert db.latest_scan("x.test")["verdict"] == "PROTECTED_REJECT"


@pytest.mark.parametrize("scheduled_watch", [False, True])
def test_scan_timeout_does_not_block_the_cycle(tmp_path, monkeypatch, scheduled_watch):
    db.add_monitored("slow.test")
    db.add_monitored("x.test")
    original_db = db.db_path()
    next_db = str(tmp_path / "next-test.db")
    started = Event()
    release = Event()

    def collect_fn(domain):
        if domain == "slow.test":
            started.set()
            release.wait()
        return make_scan(domain=domain)

    async def run():
        m = Monitor(interval=3600, collect_fn=collect_fn, scan_timeout=0.2)
        try:
            if scheduled_watch:
                results = await m.tick()
            else:
                results = await m.run_cycle()
            by_domain = {r["domain"]: r for r in results}
            assert started.is_set()
            assert by_domain["slow.test"]["error"] == "timed out"
            assert by_domain["x.test"]["error"] is None
            assert db.latest_scan("x.test")["verdict"] == "PROTECTED_REJECT"
            await m.stop()
            monkeypatch.setenv("FAILSAFE_DB_PATH", next_db)
            db.init_db()
        finally:
            release.set()
            await asyncio.to_thread(m.pool.shutdown, wait=True, cancel_futures=True)

    asyncio.run(run())
    assert db.portfolio() == []
    monkeypatch.setenv("FAILSAFE_DB_PATH", original_db)
    assert db.latest_scan("slow.test", successful_only=False) is None


def test_offline_mode_issues_no_dns(tmp_path, monkeypatch):
    cache = {"captured_at": "2026-11-20T16:00:00Z", "scans": {"x.test": make_scan()}}
    path = tmp_path / "cache.json"
    path.write_text(json.dumps(cache))
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setenv("FAILSAFE_CACHE", str(path))

    def no_network(*a, **k):
        raise AssertionError("offline monitor touched the network")
    import dns.resolver
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    db.add_monitored("x.test")

    async def run():
        m = Monitor(interval=3600)                                         # default collect (offline-aware)
        results = await m.run_cycle()
        await m.stop()
        return results, m.status()

    results, status = asyncio.run(run())
    assert results[0]["error"] is None and status["offline"] is True
    assert db.latest_scan("x.test")["offline"] is True


def test_enable_and_interval_settings(monkeypatch):
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    assert monitor.monitor_enabled() is False
    monkeypatch.setenv("FAILSAFE_MONITOR", "1")
    assert monitor.monitor_enabled() is True
    monkeypatch.setenv("FAILSAFE_MONITOR_INTERVAL", "10")
    assert monitor.monitor_interval() == 10
    for bad in ("0", "-5", "soon"):
        monkeypatch.setenv("FAILSAFE_MONITOR_INTERVAL", bad)
        assert monitor.monitor_interval() == monitor.DEFAULT_INTERVAL
    monkeypatch.delenv("FAILSAFE_MONITOR_INTERVAL")
    assert monitor.monitor_interval() == 3600


# ---------------------------------------------------------------- posture report

def _seed(domain, earlier, now):
    when = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sid = db.save_scan(domain, earlier, evaluate(earlier), seeded=True, scanned_at=when)
    db.add_monitored(domain)
    return rescan_domain(domain, lambda d: now, baseline=db.scan_by_id(sid))


def test_posture_report_over_seeded_history():
    weak = with_dns(dmarc_x__test="v=DMARC1; p=none; rua=mailto:d@x.test")
    _seed("x.test", make_scan(), make_scan(weak))                                     # regression, seeded
    q = with_dns(dmarc_x__test="v=DMARC1; p=quarantine; rua=mailto:d@x.test")
    _seed("q.test", make_scan(q, domain="q.test"), make_scan(q, domain="q.test"))     # no change
    _seed("e.test", make_scan(domain="e.test"), make_scan(domain="e.test"))           # enforced, no change

    r = posture_report(86400)
    # p=none *with* rua is MONITORING, so x.test regressed PROTECTED_REJECT -> MONITORING
    assert r["counts"] == {
        "SPOOFABLE": 0,
        "MONITORING": 1,
        "WEAK_ENFORCEMENT": 0,
        "PROTECTED_QUARANTINE": 1,
        "PROTECTED_REJECT": 1,
    }
    assert r["monitored"] == ["e.test", "q.test", "x.test"]
    assert r["changes"]["by_severity"]["critical"] >= 1
    assert [g["domain"] for g in r["regressed"]] == ["x.test"]
    assert r["changes"]["by_severity"]["critical"] >= 1 and r["regressed"][0]["from"]   # verdict event wins over the critical policy event
    assert (r["regressed"][0]["from"], r["regressed"][0]["to"]) == ("PROTECTED_REJECT", "MONITORING")
    assert r["includes_seeded_demo_data"] is True and all(e["seeded"] for e in r["changes"]["events"])
    closest = [c["domain"] for c in r["closest_to_enforcement"]]
    assert closest == ["q.test", "x.test"]                                 # q.test needs fewer steps
    assert r["closest_to_enforcement"][0]["next_step"]
    assert db.latest_scan("x.test")["seeded"] is False and db.scan_history("x.test")[-1]["seeded"] is True


# ---------------------------------------------------------------- API + UI wiring

def test_api_endpoints(monkeypatch):
    monkeypatch.setenv("FAILSAFE_MONITOR_INTERVAL", "3600")
    import app.main as main
    weak = with_dns(dmarc_x__test="v=DMARC1; p=none; rua=mailto:d@x.test")
    _seed("x.test", make_scan(), make_scan(weak))

    async def exercise():
        from tests.conftest import authenticate_client, ensure_test_user, verify_test_domains
        ensure_test_user()
        verify_test_domains("x.test", "example.com")
        async with main.app.router.lifespan_context(main.app), AsyncClient(
            transport=ASGITransport(app=main.app), base_url="http://test") as client:
            authenticate_client(client)
            status = (await client.get("/api/monitor")).json()
            assert status["monitor"]["enabled"] is True and status["monitored"] == ["x.test"]
            added = await client.post("/api/monitor", json={"domain": "https://www.Example.com/", "action": "add"})
            assert added.status_code == 200 and added.json()["monitored"] == ["example.com", "x.test"]
            removed = await client.post("/api/monitor", json={"domain": "example.com", "action": "remove"})
            assert removed.json()["monitored"] == ["x.test"]
            assert (await client.post("/api/monitor", json={"domain": "nope nope", "action": "add"})).status_code == 400
            assert (await client.post("/api/monitor", json={"domain": "a.test", "action": "pause"})).status_code == 400

            changes = (await client.get("/api/changes")).json()
            assert changes["count"] >= 1 and changes["changed_domains"] == ["x.test"]
            assert changes["events"][0]["severity"] == "critical" and changes["events"][0]["seeded"] is True
            crit = (await client.get("/api/changes", params={"severity": "critical", "domain": "x.test"})).json()
            assert crit["count"] >= 1 and all(e["severity"] == "critical" for e in crit["events"])
            future = (await client.get("/api/changes", params={"since": "2999-01-01"})).json()
            assert future["count"] == 0
            assert (await client.get("/api/changes", params={"severity": "urgent"})).status_code == 400
            assert (await client.get("/api/changes", params={"since": "yesterday"})).status_code == 400

            posture = (await client.get("/api/posture", params={"period": 3600})).json()
            assert posture["regressed"][0]["domain"] == "x.test" and posture["monitor"]["enabled"] is True

            assert (await client.get("/dashboard")).status_code == 302
            page = await client.get("/monitoring")
            assert page.status_code == 200 and 'id="fsm-alerts"' in page.text and "/api/changes" in page.text

    asyncio.run(exercise())


def test_monitor_can_be_disabled(monkeypatch):
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    import app.main as main

    async def exercise():
        from tests.conftest import authenticate_client, ensure_test_user, verify_test_domains
        ensure_test_user()
        verify_test_domains("x.test", "example.com")
        async with main.app.router.lifespan_context(main.app), AsyncClient(
            transport=ASGITransport(app=main.app), base_url="http://test") as client:
            authenticate_client(client)
            return (await client.get("/api/monitor")).json()

    status = asyncio.run(exercise())
    assert status["monitor"]["enabled"] is False and "FAILSAFE_MONITOR=0" in status["monitor"]["reason"]


# ---------------------------------------------------------------- supplier & partner check

def test_supplier_check_stores_risk_keeps_verdict_on_failure_and_flags_downgrade(tmp_db):
    from app.monitor import check_supplier
    db.add_supplier("x.test", "Acme invoices", org_id=1)
    assert db.due_supplier_targets(1000.0, 86400) == [(1, "x.test")]

    out = check_supplier("x.test", lambda d: make_scan(), org_id=1, now=1000.0)
    assert out["verdict"] == "PROTECTED_REJECT" and out["risk"] == "low" and out["error"] is None
    assert db.due_supplier_targets(1000.0 + 3600, 86400) == []   # checked recently: not due
    assert db.due_supplier_targets(1000.0 + 86400, 86400) == [(1, "x.test")]

    # a DNS failure keeps the last good verdict (no false downgrade)
    check_supplier("x.test", lambda d: {"error": "timeout"}, org_id=1, now=2000.0)
    row = db.list_suppliers(org_id=1)[0]
    assert row["verdict"] == "PROTECTED_REJECT" and row["error"] == "timeout"

    # supplier drops to p=none: high invoice-spoofing risk, previous verdict kept for the downgrade badge
    out = check_supplier("x.test", lambda d: make_scan(with_dns(dmarc_x__test="v=DMARC1; p=none; rua=mailto:d@x.test")), org_id=1, now=3000.0)
    assert out["risk"] == "high"
    row = db.list_suppliers(org_id=1)[0]
    assert row["prev_verdict"] == "PROTECTED_REJECT" and row["verdict"] == "MONITORING"
    assert row["label"] == "Acme invoices"

    # suppliers are per organisation
    assert db.list_suppliers(org_id=2) == []
    db.remove_supplier("x.test", org_id=1)
    assert db.list_suppliers(org_id=1) == []


def test_supplier_api_add_check_list_remove(tmp_db, monkeypatch, make_auth_client):
    from app import main
    monkeypatch.setattr(main, "collect", lambda d: make_scan(with_dns(dmarc_x__test="v=DMARC1; p=none; rua=mailto:d@x.test"), domain=d))

    async def run():
        async with make_auth_client() as client:
            r = await client.post("/api/suppliers", json={"domain": "Supplier.TEST", "label": "Bank"})
            assert r.status_code == 200, r.text
            assert r.json()["domain"] == "supplier.test" and r.json()["risk"] == "high"
            r = await client.post("/api/suppliers", json={"domain": "not a domain"})
            assert r.status_code == 400
            r = await client.post("/api/suppliers/unknown.test/check")
            assert r.status_code == 404
            r = await client.post("/api/suppliers/supplier.test/check")
            assert r.status_code == 200 and r.json()["verdict"] == "MONITORING"
            r = await client.get("/api/suppliers")
            assert [s["domain"] for s in r.json()["suppliers"]] == ["supplier.test"]
            r = await client.delete("/api/suppliers/supplier.test")
            assert r.status_code == 200
            assert (await client.get("/api/suppliers")).json()["suppliers"] == []
            page = await client.get("/quick-check")
            assert "Supplier &amp; partner check" in page.text

    asyncio.run(run())


def test_supplier_edit_label_and_domain_and_next_check(tmp_db, monkeypatch, make_auth_client):
    from app import main
    monkeypatch.setattr(main, "collect", lambda d: make_scan(domain=d))

    async def run():
        async with make_auth_client() as client:
            await client.post("/api/suppliers", json={"domain": "a.test"})
            await client.post("/api/suppliers", json={"domain": "b.test"})
            r = await client.patch("/api/suppliers/a.test", json={"domain": "a.test", "label": "Payroll"})
            assert r.status_code == 200 and r.json()["label"] == "Payroll"
            r = await client.patch("/api/suppliers/a.test", json={"domain": "b.test", "label": "x"})
            assert r.status_code == 409                                   # target already listed
            r = await client.patch("/api/suppliers/missing.test", json={"label": "x"})
            assert r.status_code == 404
            r = await client.patch("/api/suppliers/a.test", json={"domain": "c.test", "label": "Payroll"})
            assert r.status_code == 200 and r.json()["domain"] == "c.test"
            assert r.json()["verdict"] == "PROTECTED_REJECT"              # renamed domain checked again
            body = (await client.get("/api/suppliers")).json()
            row = next(s for s in body["suppliers"] if s["domain"] == "c.test")
            assert row["label"] == "Payroll"
            assert row["next_check_at"] == row["checked_at"] + body["interval_seconds"]
            assert "Checked / next" in (await client.get("/quick-check")).text

    asyncio.run(run())


def test_supplier_limits_cap_recheck_spacing_and_suggestion_visibility(tmp_db, monkeypatch, make_auth_client):
    from app import main
    calls = []
    monkeypatch.setattr(main, "collect", lambda d: calls.append(d) or make_scan(domain=d))
    monkeypatch.setattr(main, "MAX_SUPPLIERS_PER_ORG", 2)

    async def run():
        async with make_auth_client() as client:
            assert (await client.post("/api/suppliers", json={"domain": "a.test"})).status_code == 200
            assert (await client.post("/api/suppliers", json={"domain": "b.test"})).status_code == 200
            r = await client.post("/api/suppliers", json={"domain": "c.test"})
            assert r.status_code == 409                                  # cap reached
            before = len(calls)
            assert (await client.post("/api/suppliers", json={"domain": "a.test", "label": "x"})).status_code == 200
            assert (await client.post("/api/suppliers/a.test/check")).status_code == 200
            assert len(calls) == before                                  # checked seconds ago: no new lookup

    asyncio.run(run())
