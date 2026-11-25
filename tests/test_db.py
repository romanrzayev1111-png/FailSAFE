import importlib
import sqlite3

import pytest

from app import db
from app.dmarc import analyze_dmarc
from app.spf import analyze_spf
from app.verdict import evaluate

DNS = {
    "good.test": ["v=spf1 ip4:192.0.2.0/24 -all"],
    "_dmarc.good.test": ["v=DMARC1; p=reject; rua=mailto:d@good.test"],
    "weak.test": ["v=spf1 ip4:192.0.2.0/24 ~all"],
    "_dmarc.weak.test": ["v=DMARC1; p=none"],
}


def lookup(name):
    return (DNS[name], "ok") if name in DNS else ([], "nxdomain")


def make_scan(domain):
    return {"domain": domain, "spf": analyze_spf(domain, lookup), "dmarc": analyze_dmarc(domain, lookup),
            "dkim": {"found": [{"selector": "s1", "revoked": False}], "error": None, "wildcard": False},
            "mx": {"status": "ok", "hosts": [{"preference": 10, "exchange": f"mx.{domain}"}], "null_mx": False},
            "mta_sts": {"found": False}, "error": None}


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB", str(tmp_path / "failsafe-test.db"))
    assert db.init_db()
    yield tmp_path / "failsafe-test.db"


def test_save_and_reload_scan():
    scan = make_scan("good.test")
    verdict = evaluate(scan)
    rid = db.save_scan("good.test", scan, verdict)
    assert rid
    got = db.latest_scan("good.test")
    assert got["verdict"] == "PROTECTED_REJECT" == verdict["verdict"]
    assert got["summary"] == verdict["summary"]
    assert got["findings"] == verdict["reason_chain"]
    assert got["scan"]["spf"]["record"] == "v=spf1 ip4:192.0.2.0/24 -all"
    assert got["scan"]["dmarc"]["record"] == scan["dmarc"]["record"]
    assert (got["policy"], got["spf_state"], got["dkim_state"]) == ("p=reject", "-all · 0 lookups", "1 selector (s1)")
    assert got["offline"] is False and got["error"] is None


def test_failed_scan_is_stored_but_not_returned_as_latest_success():
    db.save_scan("good.test", make_scan("good.test"), evaluate(make_scan("good.test")))
    bad = {"domain": "good.test", "error": "DNS timeout"}
    db.save_scan("good.test", bad, evaluate(bad))
    assert db.latest_scan("good.test")["verdict"] == "PROTECTED_REJECT"
    assert db.latest_scan("good.test", successful_only=False)["error"] == "DNS timeout"
    hist = db.scan_history("good.test")
    assert [h["error"] for h in hist] == ["DNS timeout", None]           # newest first


def test_portfolio_latest_per_domain_and_change_flag():
    for d in ("good.test", "weak.test"):
        db.save_scan(d, make_scan(d), evaluate(make_scan(d)))
    # weak.test improves: same domain, new posture
    DNS["_dmarc.weak.test"] = ["v=DMARC1; p=reject; rua=mailto:d@weak.test"]
    DNS["weak.test"] = ["v=spf1 ip4:192.0.2.0/24 -all"]
    try:
        db.save_scan("weak.test", make_scan("weak.test"), evaluate(make_scan("weak.test")))
    finally:
        DNS["_dmarc.weak.test"] = ["v=DMARC1; p=none"]
        DNS["weak.test"] = ["v=spf1 ip4:192.0.2.0/24 ~all"]
    rows = {r["domain"]: r for r in db.portfolio()}
    assert set(rows) == {"good.test", "weak.test"}
    assert rows["weak.test"]["verdict"] == "PROTECTED_REJECT" and rows["weak.test"]["changed"] is True
    assert [h["verdict"] for h in rows["weak.test"]["history"]] == ["PROTECTED_REJECT", "SPOOFABLE"]
    assert rows["good.test"]["changed"] is False and rows["good.test"]["scan_count"] == 1


def test_max_age_filter():
    db.save_scan("good.test", make_scan("good.test"), evaluate(make_scan("good.test")))
    assert db.latest_scan("good.test", max_age_seconds=600) is not None
    with sqlite3.connect(db.db_path()) as conn:
        conn.execute("UPDATE scans SET scanned_at = '2020-01-01T00:00:00Z'")
    assert db.latest_scan("good.test", max_age_seconds=600) is None


def test_inventory_survives_simulated_restart():
    inv = {"policy_domains": ["northwind.example"], "total_volume": 2785,
           "senders": [{"source_ip": "203.0.113.77", "bucket": "UNAUTHORIZED", "volume": 38}]}
    assert db.save_inventory("session-abc", inv)

    # "Restart": drop every module-level object and re-run startup against the same file.
    import app.main as main
    importlib.reload(db)
    main = importlib.reload(main)
    assert db.init_db()
    assert not hasattr(main, "_inventories")          # the old in-memory store is gone

    assert db.load_inventory("session-abc") == inv
    assert db.load_inventory("session-abc", max_age_seconds=3600) == inv
    assert db.load_inventory("other-session") is None and db.load_inventory("") is None


def test_inventory_upsert_and_expiry():
    db.save_inventory("s1", {"policy_domains": ["a.test"], "v": 1})
    db.save_inventory("s1", {"policy_domains": ["a.test"], "v": 2})
    assert db.load_inventory("s1")["v"] == 2
    with sqlite3.connect(db.db_path()) as conn:
        conn.execute("UPDATE inventories SET uploaded_at = '2020-01-01T00:00:00Z'")
    assert db.load_inventory("s1", max_age_seconds=3600) is None


def test_schema_created_on_demand(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB", str(tmp_path / "fresh.db"))   # no init_db() call
    assert db.save_scan("good.test", make_scan("good.test"), evaluate(make_scan("good.test")))
    assert db.latest_scan("good.test")["verdict"] == "PROTECTED_REJECT"


def test_database_errors_never_raise(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB", str(tmp_path))                 # a directory: cannot be opened
    assert db.save_scan("good.test", make_scan("good.test"), None) is None
    assert db.latest_scan("good.test") is None
    assert db.portfolio() == [] and db.load_inventory("x") is None
    assert db.save_inventory("x", {"a": 1}) is False


def test_describe_helpers():
    assert db.describe_policy({"found": False}) == "none (no record)"
    assert db.describe_policy({"found": True, "effective_policy": "quarantine", "pct": 25}) == "p=quarantine pct=25"
    assert db.describe_spf({"found": True, "exceeds_lookup_limit": True, "lookup_count": 12}) == "over limit (12 lookups)"
    assert db.describe_spf({"found": False}) == "missing"
    assert db.describe_dkim({"found": [], "wildcard": True}) == "wildcard (revoked)"
