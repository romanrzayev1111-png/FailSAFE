"""Lookalike checks on scheduled watches. No network: collect and the lookalike scan are injected."""
import asyncio

import pytest

from app import db
from app.monitor import Monitor
from tests.conftest import verify_test_domains
from tests.test_watches import NOW, Collect, api


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "la_watch.db"))
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.delenv("FAILSAFE_MONITOR_INTERVAL", raising=False)
    monkeypatch.delenv("FAILSAFE_LOOKALIKE_INTERVAL", raising=False)
    db.init_db()
    verify_test_domains("a.test", "brand.test")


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
    from tests.conftest import verify_test_domains
    verify_test_domains("a.test", "b.test", "c.test")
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
    from tests.conftest import authenticate_client

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
            authenticate_client(client)
            return (await client.get(path)).text
    return asyncio.run(go())


def test_dashboard_has_the_lookalike_option_in_the_form_and_rows():
    html = page("/monitoring")
    assert 'id="watch-lookalikes"' in html and "Also watch lookalikes" in html
    assert "lookalikes_enabled: box.checked" in html


# ---------------------------------------------------------------- step 2: lookalike drift events

import json  # noqa: E402

from app.lookalike import assess, spf_authorizes  # noqa: E402
from app.monitor import detect_lookalike_changes, rescan_lookalikes  # noqa: E402
from tests.test_lookalike import FORBIDDEN  # noqa: E402

ORG = "brand.test"
ORIGINAL = {"ascii": ORG, "domain": ORG, "ns": ["ns1.brand-dns.test"], "mx": [{"preference": 10, "exchange": "mx.brand.test"}]}


def cand(name, mx=(), spf=None, a=("203.0.113.7",), ns=("ns1.hoster.test",), junk=False, technique="omission"):
    """A check() record for one resolving candidate. junk=True marks its MX hosts as unable to receive mail."""
    return {"domain": name, "ascii": name, "technique": technique, "detail": "drops a letter", "rank": 1,
            "status": "resolves", "resolves": True, "ns": list(ns), "a": list(a), "aaaa": [],
            "mx": [{"preference": 10, "exchange": h, "usable": not junk,
                    "unusable_reason": "does not resolve" if junk else None} for h in mx],
            "null_mx": False, "spf": spf, "spf_authorizes": spf_authorizes(spf), "dmarc": None, "error": None}


def result(*cands):
    res = assess(ORIGINAL, list(cands))
    assert res["error"] is None
    return {"domain": ORG, "results": res["results"], "counts": {}, "checked": len(cands), "error": None}


def types(events):
    return sorted((e["type"], e["new_value"]["candidate"]) for e in events)


MAIL = dict(mx=("mx.other.test",), spf="v=spf1 include:_spf.other.test ~all")


def test_activity_change_uses_observed_mail_policy_and_web_evidence():
    before = cand("brnd.test", spf="v=spf1 ip4:192.0.2.25 -all")
    after = cand("brnd.test", spf="v=spf1 ip4:192.0.2.26 -all")
    for item, policy, available in ((before, "none", True), (after, "reject", False)):
        item.update(spf_observed=True, dmarc={"found": True, "p": policy, "error": None}, web_available=available)
    events = detect_lookalike_changes(ORG, result(before), result(after))
    assert len(events) == 1 and events[0]["type"] == "LOOKALIKE_ACTIVITY_CHANGED"
    assert events[0]["new_value"]["changed"] == ["spf", "dmarc", "web_available"]
    assert not detect_lookalike_changes(ORG, result(before), result(after), {"brnd.test": {"mark": "owned"}})


def test_new_resolving_names_create_events_by_risk():
    prev = result(cand("brnd.test"))
    new = result(cand("brnd.test"), cand("bran.test", **MAIL), cand("brand-web.test"),
                 cand("brandd.test", a=()))       # resolves with no web and no mail: LOW, no event
    ev = detect_lookalike_changes(ORG, prev, new)
    assert types(ev) == [("LOOKALIKE_NEW", "bran.test"), ("LOOKALIKE_NEW", "brand-web.test")]
    high = ev[0]
    assert high["severity"] == "high" and high["new_value"]["candidate"] == "bran.test"
    assert ev[1]["severity"] == "medium"
    e = high["new_value"]
    assert e["technique"] == "Typo" and e["mx"] == "mx.other.test" and e["spf"].startswith("v=spf1")
    assert e["why"].startswith("Resembles brand.test")
    assert "bran.test" in high["description"] and "can send or receive email" in high["description"]


def test_mail_ready_event_when_a_usable_mx_or_authorizing_spf_appears():
    prev = result(cand("bran.test"), cand("brnd.test"), cand("brabd.test"))
    new = result(cand("bran.test", mx=("mx.other.test",)), cand("brnd.test", spf="v=spf1 ip4:198.51.100.1 -all"),
                 cand("brabd.test", spf="v=spf1 -all"))           # bare -all authorizes no one
    ev = detect_lookalike_changes(ORG, prev, new)
    assert types(ev) == [("LOOKALIKE_MAIL_READY", "bran.test"), ("LOOKALIKE_MAIL_READY", "brnd.test")]
    assert all(e["severity"] == "high" for e in ev)
    by = {e["new_value"]["candidate"]: e for e in ev}
    assert "MX mx.other.test" in by["bran.test"]["description"]
    assert "SPF 'v=spf1 ip4:198.51.100.1 -all'" in by["brnd.test"]["description"]
    assert by["bran.test"]["old_value"] == {"mx_hosts": [], "spf": None}


def test_junk_mx_only_creates_no_event():
    prev = result(cand("bran.test"), cand("brnd.test", a=()))
    new = result(cand("bran.test", mx=("localhost",), junk=True), cand("brnd.test", a=(), mx=("~",), junk=True))
    assert detect_lookalike_changes(ORG, prev, new) == []


def test_marked_defensive_and_likely_yours_are_skipped():
    prev = result(cand("brnd.test"))
    new = result(cand("brnd.test", **MAIL),                                    # marked below
                 cand("bran.test", **MAIL, ns=("ns1.markmonitor.com",)),       # defensive registration
                 cand("brandd.test", **MAIL, ns=tuple(ORIGINAL["ns"])),        # same name servers: likely yours
                 cand("brabd.test", mx=("mx.brand.test",)))                    # the brand's own mail server
    marks = {"brnd.test": {"mark": "known", "note": None}}
    assert detect_lookalike_changes(ORG, prev, new, marks) == []
    assert types(detect_lookalike_changes(ORG, prev, new)) == [("LOOKALIKE_MAIL_READY", "brnd.test")]


def test_no_event_when_nothing_changed():
    r = result(cand("bran.test", **MAIL), cand("brand-web.test"))
    assert detect_lookalike_changes(ORG, r, json.loads(json.dumps(r))) == []


def test_event_wording_follows_the_lookalike_rule():
    prev = result(cand("brnd.test"))
    new = result(cand("brnd.test", **MAIL), cand("bran.test", **MAIL), cand("brand-web.test"))
    ev = detect_lookalike_changes(ORG, prev, new)
    assert len(ev) == 3
    text = json.dumps(ev)
    assert not FORBIDDEN.search(text) and "registered" not in text


def test_first_scheduled_scan_creates_no_events_then_changes_are_stored():
    db.add_watch(ORG, None, None, lookalikes=True)
    la = LookalikeScan(result(cand("brnd.test")))
    m = mon(la, every=30)
    first = run(m, ORG, NOW)
    assert first["lookalike"]["error"] is None and first["events"] == []
    assert db.list_events(ORG) == []
    la.result = result(cand("brnd.test"), cand("bran.test", **MAIL))
    second = run(m, ORG, NOW + 30)
    assert types(second["events"]) == [("LOOKALIKE_NEW", "bran.test")]
    stored = db.list_events(ORG)
    assert [e["type"] for e in stored] == ["LOOKALIKE_NEW"] and stored[0]["seeded"] is False
    ev = stored[0]["new_value"]
    assert ev["candidate"] == "bran.test" and ev["lookalike_scan_id"] > ev["prev_lookalike_scan_id"]
    assert stored[0]["scan_id"] is None                     # scan_id belongs to the scans table
    # it shows up like any other event and can be acknowledged
    res = api([("GET", "/api/changes", None), ("POST", f"/api/events/{stored[0]['id']}/ack", None)])
    assert any(e["type"] == "LOOKALIKE_NEW" for e in res[0][1]["events"])
    assert res[1][0] == 200 and res[1][1]["event"]["acknowledged_at"]
    third = run(m, ORG, NOW + 60)                            # unchanged: nothing new
    assert third["events"] == [] and len(db.list_events(ORG)) == 1


def test_manual_lookalike_scans_create_events_and_serve_as_the_baseline(monkeypatch):
    from app import main
    from tests.conftest import verify_test_domains
    verify_test_domains(ORG)
    scans = iter([result(cand("brnd.test")), result(cand("brnd.test"), cand("bran.test", **MAIL))])
    monkeypatch.setattr(main, "lookalike_scan", lambda d: next(scans))
    res = api([("POST", "/api/lookalike", {"domain": ORG}), ("POST", "/api/lookalike", {"domain": ORG})])
    assert [c for c, _ in res] == [200, 200]
    assert types(db.list_events(ORG)) == [("LOOKALIKE_NEW", "bran.test")]
    db.add_watch(ORG, None, None, lookalikes=True)
    la = LookalikeScan(result(cand("brnd.test"), cand("bran.test", **MAIL), cand("brand-web.test")))
    out = run(mon(la), ORG, NOW)                              # compared with the last manual scan
    assert types(out["events"]) == [("LOOKALIKE_NEW", "brand-web.test")]


def test_unverified_apex_never_reaches_scheduled_discovery():
    verify_test_domains("portal.unowned.example")
    db.add_watch("portal.unowned.example", None, None, lookalikes=True)
    scanner = LookalikeScan()
    outcome = run(mon(scanner), "portal.unowned.example", NOW)
    assert scanner.calls == 0
    assert "verified organizational domain" in outcome["lookalike"]["error"]


def test_daily_and_weekly_schedules_are_independent_of_posture_watches():
    other = db.create_org("Other", "other")["id"]
    verify_test_domains(ORG, org_id=other)
    assert db.set_lookalike_schedule(1, ORG, "daily", NOW)
    assert db.set_lookalike_schedule(other, ORG, "weekly", NOW)
    assert db.set_lookalike_schedule(1, ORG, "daily", NOW + 60)
    assert db.get_watch(ORG) is None
    scanner = LookalikeScan()

    async def exercise():
        first, second = mon(scanner), mon(scanner)
        try:
            await asyncio.gather(first.run_lookalike_schedules(NOW + 86400), second.run_lookalike_schedules(NOW + 86400))
            assert scanner.calls == 1
            assert db.latest_lookalike_scan(ORG, org_id=other) is None
            assert db.lookalike_schedule(1, ORG)["next_run_at"] == NOW + 2 * 86400
            assert db.set_lookalike_schedule(1, ORG, "off", NOW + 86400)
            await first.run_lookalike_schedules(NOW + 604800)
            assert scanner.calls == 2
            assert db.latest_lookalike_scan(ORG, org_id=other) is not None
        finally:
            await first.stop()
            await second.stop()

    asyncio.run(exercise())


def test_candidate_timestamps_track_confirmed_changes(monkeypatch):
    candidate = "braand.test"
    times = iter(("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z"))
    first = result(dict(cand(candidate, a=["192.0.2.10"]), dns_observed=["A"]))
    unchanged = result(dict(cand(candidate, a=[]), dns_observed=[]))
    changed = result(dict(cand(candidate, a=["192.0.2.11"]), dns_observed=["A"]))
    monkeypatch.setattr(db, "_now", lambda: next(times))
    db.save_lookalike_observation(ORG, first, org_id=1)
    db.save_lookalike_observation(ORG, changed, org_id=1)
    db.save_lookalike_observation(ORG, unchanged, org_id=1)
    row = db.latest_lookalike_scan(ORG)["results"][0]
    assert row["first_seen"] == "2026-01-01T00:00:00Z"
    assert row["last_changed"] == "2026-01-02T00:00:00Z"
    event, = db.list_events(ORG)
    assert event["new_value"]["changed"] == ["a"]
    assert db.list_events(ORG, org_id=2) == []


def test_rescan_lookalikes_never_raises():
    def boom(_domain):
        raise RuntimeError("resolver exploded")
    out = rescan_lookalikes(ORG, boom)
    assert out["error"] == "lookalike scan failed: RuntimeError" and out["events"] == []


# ---------------------------------------------------------------- step 3: /dashboard "Lookalikes" columns

def test_mail_ready_count_excludes_marked_defensive_and_likely_yours():
    assert db.lookalike_mail_ready(ORG) is None                                   # never checked
    db.save_lookalike_scan(ORG, result(
        cand("bran.test", **MAIL), cand("brnd.test", **MAIL),                      # 2 HIGH
        cand("brand-web.test"),                                                   # MEDIUM: not mail-ready
        cand("brabd.test", **MAIL, ns=("ns1.markmonitor.com",)),                  # defensive
        cand("brandd.test", **MAIL, ns=tuple(ORIGINAL["ns"]))))                   # likely yours
    assert db.lookalike_mail_ready(ORG)["mail_ready"] == 2
    db.set_lookalike_mark(ORG, "brnd.test", "owned", None)
    got = db.lookalike_mail_ready("www." + ORG)                                   # organizational domain is used
    assert got["mail_ready"] == 1 and got["checked_at"]


def test_dashboard_apis_carry_the_lookalike_count():
    from app.verdict import evaluate
    from tests.conftest import verify_test_domains
    from tests.test_monitor import make_scan
    verify_test_domains(ORG, "other.test")
    for d in (ORG, "other.test"):
        s = make_scan(domain=d)
        db.save_scan(d, s, evaluate(s))
        db.add_watch(d, None, None)
    db.save_lookalike_scan(ORG, result(cand("bran.test", **MAIL), cand("brand-web.test")))
    res = api([("GET", "/api/dashboard", None), ("GET", "/api/watches", None)])
    portfolio = {d["domain"]: d for d in res[0][1]["domains"]}
    watches = {w["domain"]: w for w in res[1][1]["watches"]}
    for rows in (portfolio, watches):
        assert rows[ORG]["lookalikes_mail_ready"] == 1 and rows[ORG]["lookalikes_checked_at"]
        assert rows["other.test"]["lookalikes_mail_ready"] is None                 # shown as "—"


def test_dashboard_tables_have_the_lookalikes_column():
    dom_html = page("/domains")
    mon_html = page("/monitoring")
    assert ">Lookalikes</th>" in dom_html and ">Lookalikes</th>" in mon_html
    assert "?tab=lookalikes" in dom_html and '"—"' in dom_html
    assert "?tab=lookalikes" in mon_html and '"—"' in mon_html


# ---------------------------------------------------------------- step 4: scripts/seed_lookalike.py

import importlib.util  # noqa: E402
from pathlib import Path  # noqa: E402


def seed_module():
    path = Path(__file__).resolve().parent.parent / "scripts" / "seed_lookalike.py"
    spec = importlib.util.spec_from_file_location("seed_lookalike", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_refuses_without_a_stored_scan(capsys):
    assert seed_module().main([ORG]) == 1
    assert "no real lookalike scan is stored" in capsys.readouterr().out


def test_seed_refuses_without_an_eligible_candidate(capsys):
    db.save_lookalike_scan(ORG, result(
        cand("brand-web.test"),                                                    # MEDIUM only
        cand("brabd.test", **MAIL, ns=("ns1.markmonitor.com",)),                   # defensive
        cand("brandd.test", **MAIL, ns=tuple(ORIGINAL["ns"])),                     # likely yours
        cand("brnd.test", **MAIL)))                                                # marked below
    db.set_lookalike_mark(ORG, "brnd.test", "owned", None)
    before = db.last_stored_lookalike_scan(ORG)["id"]
    assert seed_module().main([ORG]) == 1
    assert "no HIGH lookalike" in capsys.readouterr().out
    assert db.last_stored_lookalike_scan(ORG)["id"] == before                     # nothing written
    assert db.get_watch(ORG) is None


def test_seed_makes_the_next_run_report_the_candidate_as_new(capsys):
    real = result(cand("bran.test", **MAIL), cand("brand-web.test"),
                  cand("brabd.test", **MAIL, ns=("ns1.markmonitor.com",)))
    db.save_lookalike_scan(ORG, real)
    assert seed_module().main([ORG]) == 0
    out = capsys.readouterr().out
    assert "SEEDED DEMO DATA" in out and "bran.test" in out
    seeded = db.last_stored_lookalike_scan(ORG)
    assert seeded["seeded"] is True and seeded["result"]["seeded_demo"] is True
    assert "bran.test" not in [r["ascii"] for r in seeded["result"]["results"]]
    assert db.latest_lookalike_scan(ORG)["results"] and not db.latest_lookalike_scan(ORG).get("seeded_demo")  # page shows the real scan
    w = db.get_watch(ORG)
    assert w["lookalikes_enabled"] and w["lookalike_last_run_at"] is None and w["next_run_at"] is None
    res = run(mon(LookalikeScan(real)), ORG, NOW)
    assert types(res["events"]) == [("LOOKALIKE_NEW", "bran.test")]
    assert db.list_events(ORG)[0]["seeded"] is True                               # labelled as demo data
