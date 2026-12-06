"""Tests for Deep Blue UI redesign, /api/overview, range filtering, event ack, /api/rua/latest, and public fonts.

All offline (zero network calls). Uses temporary SQLite DB per test.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app import db, main
from app.rua import analyze_files
from app.verdict import evaluate
from tests.conftest import authenticate_client, ensure_test_user, verify_test_domains
from tests.test_monitor import make_scan

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "ui_overview.db"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setattr(main, "collect", lambda d: make_scan(domain=d))
    db.init_db()
    main.history.initialize()
    ensure_test_user()


def _iso_ago(**kwargs) -> str:
    return (datetime.now(timezone.utc) - timedelta(**kwargs)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run(coro):
    return asyncio.run(coro)


def test_overview_and_rua_latest_require_auth():
    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as c:
            assert (await c.get("/api/overview")).status_code == 401
            assert (await c.get("/api/overview?range=7d")).status_code == 401
            assert (await c.get("/api/rua/latest")).status_code == 401
            assert (await c.post("/api/events/1/ack")).status_code == 401
            # Vendored fonts for /login are public; Chart.js remains protected
            font = await c.get("/static/vendor/fonts/inter-latin-wght-normal.woff2")
            assert font.status_code == 200
            assert len(font.content) > 1000
            chart = await c.get("/static/vendor/chart.umd.min.js")
            assert chart.status_code == 401

    _run(go())


def test_overview_empty_db_state_and_invalid_range():
    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as c:
            authenticate_client(c)
            r = await c.get("/api/overview")
            assert r.status_code == 200
            assert r.headers.get("cache-control") == "no-store"
            data = r.json()
            assert data["error"] is None
            assert data["range"] == "24h"
            assert data["portfolio"]["total"] == 0
            assert data["portfolio"]["mean_score"] is None
            assert data["portfolio"]["worst_domain"] is None
            assert data["trend"] is None
            assert data["drift"]["unacknowledged"] == 0
            assert data["drift"]["events"] == []
            assert data["rua"] is None
            assert data["lookalikes"]["domains_checked"] == 0
            assert data["lookalikes"]["primary"] is None
            assert data["counts_nav"]["unack_drift"] == 0

            rua = await c.get("/api/rua/latest")
            assert rua.status_code == 200
            assert rua.json() == {"inventory": None, "error": None}

            for bad in ("99y", "all", "1h", "drop;table"):
                bad_r = await c.get("/api/overview", params={"range": bad})
                assert bad_r.status_code == 400
                assert "error" in bad_r.json()

    _run(go())


def test_overview_range_filtering_and_ack_persistence():
    dom = "drift.example"
    verify_test_domains(dom)
    db.add_watch(dom, "Core", 86400)

    # 3 historical scans across 15d, 3d, 2h ago (enforced -> partial -> spoofable)
    s_old = make_scan(
        dns={dom: ["v=spf1 ip4:203.0.113.10 -all"], f"_dmarc.{dom}": ["v=DMARC1; p=reject; rua=mailto:d@drift.example"]},
        domain=dom,
    )
    s_mid = make_scan(
        dns={dom: ["v=spf1 ip4:203.0.113.10 ~all"], f"_dmarc.{dom}": ["v=DMARC1; p=quarantine"]},
        domain=dom,
    )
    s_new = make_scan(
        dns={dom: ["v=spf1 ip4:203.0.113.10 ~all"], f"_dmarc.{dom}": ["v=DMARC1; p=none"]},
        domain=dom,
        dkim=(),
    )
    id1 = db.save_scan(dom, s_old, evaluate(s_old), seeded=True, scanned_at=_iso_ago(days=15))
    id2 = db.save_scan(dom, s_mid, evaluate(s_mid), seeded=False, scanned_at=_iso_ago(days=3))
    id3 = db.save_scan(dom, s_new, evaluate(s_new), seeded=False, scanned_at=_iso_ago(hours=2))

    db.save_events([
        {"domain": dom, "detected_at": _iso_ago(days=15), "type": "dmarc_p_changed", "severity": "medium",
         "description": "old 15d event", "scan_id": id1, "seeded": True},
        {"domain": dom, "detected_at": _iso_ago(days=3), "type": "dmarc_sp_changed", "severity": "high",
         "description": "3d event", "scan_id": id2, "seeded": False},
        {"domain": dom, "detected_at": _iso_ago(hours=2), "type": "verdict_changed", "severity": "critical",
         "description": "2h critical event", "scan_id": id3, "seeded": False},
    ])

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as c:
            csrf = authenticate_client(c)["csrf"]

            r24 = (await c.get("/api/overview?range=24h")).json()
            assert r24["trend"]["domain"] == dom
            assert r24["trend"]["count"] == 1
            assert r24["drift"]["total_in_range"] == 1
            assert r24["drift"]["unacknowledged"] == 1
            assert r24["drift"]["unacknowledged_total"] == 3

            r7 = (await c.get("/api/overview?range=7d")).json()
            assert r7["trend"]["count"] == 2
            assert r7["drift"]["total_in_range"] == 2
            assert r7["drift"]["unacknowledged"] == 2

            r30 = (await c.get("/api/overview?range=30d")).json()
            assert r30["trend"]["count"] == 3
            assert r30["trend"]["delta"] < 0
            assert r30["trend"]["seeded"] is True
            assert r30["drift"]["total_in_range"] == 3
            assert r30["drift"]["unacknowledged"] == 3

            # CSRF required for ack (override default header set by authenticate_client)
            ev_id = r24["drift"]["events"][0]["id"]
            assert (await c.post(f"/api/events/{ev_id}/ack", headers={"X-CSRF-Token": ""})).status_code == 403
            assert (await c.post("/api/events/999999/ack", headers={"X-CSRF-Token": csrf})).status_code == 404

            ack = await c.post(f"/api/events/{ev_id}/ack", headers={"X-CSRF-Token": csrf})
            assert ack.status_code == 200
            assert ack.json()["event"]["acknowledged_at"] is not None

            after = (await c.get("/api/overview?range=30d")).json()
            assert after["drift"]["unacknowledged"] == 2
            assert after["drift"]["unacknowledged_total"] == 2
            assert after["counts_nav"]["unack_drift"] == 2

    _run(go())


def test_rua_exact_pass_rate_and_global_hydration():
    paths = sorted(FIXTURES.glob("*northwind.example*"))
    assert len(paths) == 3
    inv = analyze_files([(p.name, p.read_bytes()) for p in paths], rdns=None)
    assert inv["error"] is None
    db.save_inventory("test-seed", inv)

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as c:
            authenticate_client(c)
            ov = (await c.get("/api/overview")).json()
            assert ov["rua"]["total_volume"] == 4972
            assert ov["rua"]["pass_volume"] == 4860
            # Exact division 4860/4972 = 97.747...% -> "97.7%" (no double-rounding to 97.8%)
            assert ov["rua"]["pass_rate_display"] == "97.7%"
            assert ov["rua"]["unauthorized_senders"] == 3
            assert ov["counts_nav"]["unauthorized_senders"] == 3

            latest = (await c.get("/api/rua/latest")).json()
            assert latest["error"] is None
            assert latest["inventory"]["total_volume"] == 4972
            assert round(latest["inventory"]["pass_rate_pct"], 1) == 97.7

    _run(go())


def test_pages_render_offline_with_security_headers_and_no_preauth_leak(monkeypatch):
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    verify_test_domains("secret-tenant.example")
    s = make_scan(
        dns={"secret-tenant.example": ["v=spf1 ip4:203.0.113.10 ~all"], "_dmarc.secret-tenant.example": ["v=DMARC1; p=none"]},
        domain="secret-tenant.example",
        dkim=(),
    )
    db.save_scan("secret-tenant.example", s, evaluate(s))

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as c:
            # Unauthenticated /login must NEVER leak scanned domain names or DB counts
            login_resp = await c.get("/login")
            assert login_resp.status_code == 200
            assert "secret-tenant.example" not in login_resp.text
            assert "cdn.tailwindcss.com" not in login_resp.text
            assert "fonts.googleapis.com" not in login_resp.text
            assert login_resp.headers.get("x-frame-options") == "DENY"
            assert login_resp.headers.get("cache-control") == "no-store"

            authenticate_client(c)
            for path in (
                "/",
                "/domains",
                "/domains/secret-tenant.example",
                "/senders",
                "/monitoring",
                "/reports",
                "/how-verdicts-work",
                "/planned/credential-leaks",
                "/settings",
                "/account",
                "/lookalike",
                "/report?domain=secret-tenant.example",
            ):
                r = await c.get(path)
                assert r.status_code == 200, path
                assert r.headers.get("x-frame-options") == "DENY", path
                assert "frame-ancestors 'none'" in (r.headers.get("content-security-policy") or ""), path
                assert r.headers.get("cache-control") == "no-store", path
                assert "fonts.googleapis.com" not in r.text, path
                assert "cdn.jsdelivr.net" not in r.text, path

            for legacy in ("/dashboard", "/scan", "/scan?domain=secret-tenant.example", "/planned/phishing"):
                rl = await c.get(legacy)
                assert rl.status_code == 302, legacy
                assert rl.headers.get("x-frame-options") == "DENY", legacy
                assert "frame-ancestors 'none'" in (rl.headers.get("content-security-policy") or ""), legacy

            # Direct PDF download returns valid PDF bytes
            pdf_r = await c.get("/api/report/pdf?domain=secret-tenant.example&inventory=any")
            assert pdf_r.status_code == 200
            assert pdf_r.headers.get("content-type") == "application/pdf"
            assert pdf_r.content.startswith(b"%PDF-")
            assert pdf_r.content.rstrip().endswith(b"%%EOF")
            assert len(pdf_r.content) > 1500

    _run(go())
