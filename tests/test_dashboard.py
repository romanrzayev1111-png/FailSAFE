import asyncio
import json
import socket
import time

import pytest

from app import collector, db
from app.dmarc import analyze_dmarc
from app.spf import analyze_spf
from app.verdict import evaluate

DNS = {
    "a.test": ["v=spf1 -all"], "_dmarc.a.test": ["v=DMARC1; p=reject; rua=mailto:d@a.test"],
    "b.test": ["v=spf1 -all"], "_dmarc.b.test": ["v=DMARC1; p=none"],
    "c.test": ["v=spf1 ~all"], "_dmarc.c.test": ["v=DMARC1; p=quarantine; rua=mailto:d@c.test"],
    "d.test": ["v=spf1 -all"], "_dmarc.d.test": ["v=DMARC1; p=none; rua=mailto:d@d.test"],
}


def lookup(name):
    return (DNS[name], "ok") if name in DNS else ([], "nxdomain")


def make_scan(domain):
    return {"domain": domain, "spf": analyze_spf(domain, lookup), "dmarc": analyze_dmarc(domain, lookup),
            "dkim": {"found": [], "error": None}, "mx": {"status": "ok", "hosts": [{"preference": 10, "exchange": "mx"}]},
            "mta_sts": {"found": False}, "error": None}


def fake_collect(domain):
    if domain == "boom.test":
        raise RuntimeError("resolver crashed")
    if domain == "slow.test":
        time.sleep(1.2)          # longer than the batch timeout used below
        return make_scan("a.test")
    if domain == "dnsfail.test":
        return {"domain": domain, "error": "DNS servfail"}
    return make_scan(domain)


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB", str(tmp_path / "dash.db"))
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    db.init_db()


@pytest.fixture
def main_mod():
    import app.main as main
    return main


# ---------------------------------------------------------------- batch

def test_parse_domain_list(main_mod):
    text = "a.test\nb.test, c.test  d.test\n\n# comment\nA.test\na.test # dup"
    assert main_mod.parse_domain_list(text) == ["a.test", "b.test", "c.test", "d.test", "A.test"]
    assert main_mod.parse_domain_list(["a.test", "b.test\nc.test", 7]) == ["a.test", "b.test", "c.test"]
    assert main_mod.parse_domain_list(None) == []


def test_batch_partial_failure_is_rows_not_failed_batch(main_mod):
    entries = ["a.test", "b.test", "boom.test", "c.test", "slow.test", "not a domain!", "dnsfail.test", "d.test"]
    started = time.monotonic()
    r = asyncio.run(main_mod.batch_scan(entries, collect_fn=fake_collect, timeout=0.4, concurrency=3))
    elapsed = time.monotonic() - started
    assert r["error"] is None and r["total"] == 8
    rows = {row["input"]: row for row in r["rows"]}
    assert [row["input"] for row in r["rows"]] == entries                     # order preserved
    assert rows["a.test"]["verdict"] == "PROTECTED_REJECT" and rows["a.test"]["policy"] == "p=reject"
    assert rows["b.test"]["verdict"] == "SPOOFABLE"
    assert rows["c.test"]["verdict"] == "PROTECTED_QUARANTINE"
    assert rows["d.test"]["verdict"] == "MONITORING"
    assert "RuntimeError" in rows["boom.test"]["error"] and rows["boom.test"]["verdict"] is None
    assert "timed out" in rows["slow.test"]["error"]
    assert rows["not a domain!"]["error"] == "not a valid domain name"
    assert "servfail" in rows["dnsfail.test"]["error"]
    assert (r["ok"], r["failed"]) == (4, 4)
    assert r["counts"] == {
        "SPOOFABLE": 1,
        "MONITORING": 1,
        "WEAK_ENFORCEMENT": 0,
        "PROTECTED_QUARANTINE": 1,
        "PROTECTED_REJECT": 1,
    }
    assert elapsed < 1.2 + 1.0          # the slow domain did not hold the batch for its full duration

    saved = {d["domain"]: d for d in db.portfolio()}                         # every real attempt persisted
    assert {"a.test", "b.test", "c.test", "d.test", "boom.test", "slow.test", "dnsfail.test"} <= set(saved)
    assert "not a domain!" not in saved
    assert saved["boom.test"]["error"] and saved["a.test"]["verdict"] == "PROTECTED_REJECT"


def test_batch_respects_concurrency_limit(main_mod):
    live, peak = 0, 0
    import threading
    lock = threading.Lock()

    def counting(domain):
        nonlocal live, peak
        with lock:
            live += 1
            peak = max(peak, live)
        time.sleep(0.05)
        with lock:
            live -= 1
        return make_scan("a.test")

    entries = [f"d{i}.test" for i in range(12)]
    r = asyncio.run(main_mod.batch_scan(entries, collect_fn=counting, timeout=5, concurrency=4, save=False))
    assert r["ok"] == 12 and peak <= 4


# ---------------------------------------------------------------- offline demo mode

@pytest.fixture
def offline_cache(tmp_path, monkeypatch):
    cache = {
        "captured_at": "2026-11-20T16:20:00Z",
        "scans": {"a.test": dict(make_scan("a.test"), cached_at="2026-11-20T16:20:05Z"),
                  "b.test": make_scan("b.test")},
        "addresses": {"mail.a.test": ["192.0.2.10"]},
        "mx_addresses": {"a.test": ["192.0.2.25"]},
        "ptr": {"209.85.220.41": "mail-sor-f41.google.com"},
    }
    path = tmp_path / "cache.json"
    path.write_text(json.dumps(cache))
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setenv("FAILSAFE_CACHE", str(path))

    def no_network(*a, **k):
        raise AssertionError("offline mode touched the network")
    # Every DNS query goes through dnspython's resolver; any other outbound traffic through these two.
    # (socket.socket itself is left alone: asyncio's event loop uses a loopback socketpair on Windows.)
    import dns.resolver
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    return cache


def test_offline_returns_cached_results_with_marker(offline_cache):
    scan = collector.collect("https://www.a.test/")
    assert scan["error"] is None and scan["domain"] == "a.test"
    assert scan["offline"] is True and scan["cached_at"] == "2026-11-20T16:20:05Z"
    assert scan["dmarc"]["record"] == "v=DMARC1; p=reject; rua=mailto:d@a.test"
    assert evaluate(scan)["verdict"] == "PROTECTED_REJECT"
    b = collector.collect("b.test")
    assert b["cached_at"] == "2026-11-20T16:20:00Z"                          # falls back to file capture time
    info = collector.offline_info()
    assert info["captured_at"] == "2026-11-20T16:20:00Z" and info["domains"] == ["a.test", "b.test"]


def test_offline_uncached_domain_is_a_clear_error(offline_cache):
    r = collector.collect("unknown.test")
    assert r["offline"] is True and "not in the offline demo cache" in r["error"] and "a.test" in r["error"]


def test_offline_helper_lookups_use_cache_only(offline_cache):
    assert collector.get_ptr("209.85.220.41") == "mail-sor-f41.google.com"
    assert collector.get_ptr("203.0.113.9") is None
    assert collector.get_addresses("mail.a.test") == ["192.0.2.10"]
    assert collector.get_mx_addresses("a.test") == ["192.0.2.25"]
    assert collector.get_txt("a.test")[1].startswith("error: offline")
    assert collector.get_mx("a.test")["error"]


def test_offline_batch_and_marker_in_pages(offline_cache, main_mod):
    r = asyncio.run(main_mod.batch_scan(["a.test", "b.test", "nope.test"]))
    rows = {row["input"]: row for row in r["rows"]}
    assert rows["a.test"]["offline"] and rows["a.test"]["cached_at"] and rows["a.test"]["verdict"] == "PROTECTED_REJECT"
    assert "not in the offline demo cache" in rows["nope.test"]["error"]
    html = main_mod.templates.get_template("_offline.html").render()
    assert "Cached data" in html and "2026-11-20T16:20:00Z" in html and "not live" in html


def test_marker_absent_and_cdn_used_when_live(main_mod, monkeypatch):
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    assert collector.offline_info() is None
    assert "Cached data" not in main_mod.templates.get_template("_offline.html").render()
    assert main_mod.asset_url("tailwind").startswith("https://")


def test_local_assets_served_offline(offline_cache, main_mod):
    if not (main_mod.STATIC_DIR / "vendor" / "tailwind.js").exists():
        pytest.skip("vendored assets not downloaded")
    assert main_mod.asset_url("tailwind") == "/static/vendor/tailwind.js"
    assert main_mod.asset_url("chartjs") == "/static/vendor/chart.umd.min.js"


def test_missing_cache_file_is_reported(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setenv("FAILSAFE_CACHE", str(tmp_path / "absent.json"))
    r = collector.collect("a.test")
    assert "offline cache not found" in r["error"]
    assert "offline cache not found" in collector.offline_info()["error"]
