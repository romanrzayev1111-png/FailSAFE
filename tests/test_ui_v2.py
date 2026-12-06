"""Offline unit and integration tests for Unified UI v2 routes, verdict explanation, and APIs."""
from __future__ import annotations

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main, smtp_demo
from app.verdict import SCORE_BANDS, SCORE_PENALTY, evaluate, posture_score
from tests.appsettings import password
from tests.conftest import authenticate_client, ensure_test_user, verify_test_domains
from tests.test_lookalike import FORBIDDEN
from tests.test_monitor import make_scan


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "ui_v2.db"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    db.init_db()
    main._DEMO_CHALLENGES.clear()
    main._DEMO_VERIFIED.clear()


def _run(coro):
    return asyncio.run(coro)


def test_explain_verdict_decision_matches_verdict_engine_across_all_bands():
    cases = [
        # 1. SPOOFABLE via syntax error (missing DMARC)
        (
            "nodmarc.example",
            make_scan(dns={"nodmarc.example": ["v=spf1 ip4:203.0.113.10 -all"]}, domain="nodmarc.example", dkim=()),
            "SPOOFABLE",
        ),
        # 2. SPOOFABLE via baseline rule (p=none without rua=)
        (
            "pnone-norua.example",
            make_scan(
                dns={
                    "pnone-norua.example": ["v=spf1 ip4:203.0.113.10 ~all"],
                    "_dmarc.pnone-norua.example": ["v=DMARC1; p=none"],
                },
                domain="pnone-norua.example",
                dkim=(),
            ),
            "SPOOFABLE",
        ),
        # 3. MONITORING (p=none with rua=)
        (
            "monitored.example",
            make_scan(
                dns={
                    "monitored.example": ["v=spf1 ip4:203.0.113.10 ~all"],
                    "_dmarc.monitored.example": ["v=DMARC1; p=none; rua=mailto:dmarc@monitored.example"],
                },
                domain="monitored.example",
                dkim=(),
            ),
            "MONITORING",
        ),
        # 4. WEAK_ENFORCEMENT (p=reject with sp=none bypass gap)
        (
            "weaksp.example",
            make_scan(
                dns={
                    "weaksp.example": ["v=spf1 ip4:203.0.113.10 -all"],
                    "_dmarc.weaksp.example": ["v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@weaksp.example"],
                },
                domain="weaksp.example",
            ),
            "WEAK_ENFORCEMENT",
        ),
        # 5. PROTECTED_QUARANTINE (p=quarantine at pct=100, no bypass gaps)
        (
            "quar.example",
            make_scan(
                dns={
                    "quar.example": ["v=spf1 ip4:203.0.113.10 -all"],
                    "_dmarc.quar.example": ["v=DMARC1; p=quarantine; rua=mailto:dmarc@quar.example"],
                },
                domain="quar.example",
            ),
            "PROTECTED_QUARANTINE",
        ),
        # 6. PROTECTED_REJECT (p=reject + -all + DKIM + MTA-STS)
        (
            "enforced.example",
            make_scan(
                dns={
                    "enforced.example": ["v=spf1 ip4:203.0.113.10 -all"],
                    "_dmarc.enforced.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@enforced.example"],
                    "_mta-sts.enforced.example": ["v=STSv1; id=20261124"],
                },
                domain="enforced.example",
            ),
            "PROTECTED_REJECT",
        ),
    ]

    for dom, scan_obj, expected_verdict in cases:
        v_res = evaluate(scan_obj)
        assert v_res["verdict"] == expected_verdict, dom
        dec = main._explain_verdict_decision(dom, scan_obj, v_res)
        low_b, high_b = SCORE_BANDS[expected_verdict]
        assert dec["band_low"] == low_b and dec["band_high"] == high_b
        assert dec["score"] == posture_score(v_res)
        assert low_b <= dec["score"] <= high_b
        assert sum(1 for r in dec["rules"] if r["decided"]) == 1
        expected_pen = sum(SCORE_PENALTY.get(f.get("severity", "info"), 0) for f in v_res["reason_chain"])
        assert dec["total_penalty"] == expected_pen
        assert sum(p["penalty"] for p in dec["penalties"]) == expected_pen


def test_api_domains_and_domain_detail_tabs_and_invalid_input(monkeypatch):
    s_bad = make_scan(
        dns={"alpha.example": ["v=spf1 ~all"], "_dmarc.alpha.example": ["v=DMARC1; p=none"]},
        domain="alpha.example",
        dkim=(),
    )
    s_good = make_scan(
        dns={
            "zeta.example": ["v=spf1 ip4:198.51.100.5 -all"],
            "_dmarc.zeta.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@zeta.example"],
        },
        domain="zeta.example",
    )
    verify_test_domains("zeta.example", "alpha.example")
    db.save_scan("zeta.example", s_good, evaluate(s_good))
    db.save_scan("alpha.example", s_bad, evaluate(s_bad))
    db.add_watch("alpha.example", 300, "2026-11-24T12:00:00Z", lookalikes=True)

    async def go():
        ensure_test_user()
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            authenticate_client(c)

            doms = (await c.get("/api/domains")).json()
            assert doms["error"] is None and doms["total"] == 2
            # Worst posture first: SPOOFABLE alpha.example before ENFORCED zeta.example
            assert [d["domain"] for d in doms["domains"]] == ["alpha.example", "zeta.example"]
            alpha = doms["domains"][0]
            assert alpha["watched"] is True and alpha["has_rua"] is False
            assert alpha["spf_record"] == "v=spf1 ~all"
            assert doms["domains"][1]["has_rua"] is True

            for tab in ("posture", "spoof", "senders", "roadmap", "lookalikes", "history"):
                r = await c.get(f"/domains/alpha.example?tab={tab}")
                assert r.status_code == 200, tab
                assert "Anyone can send email as alpha.example" in r.text
                assert "How this verdict was decided" in r.text
                assert "Key facts" in r.text

            bad = await c.get("/domains/not a valid domain!!")
            assert bad.status_code == 400

    _run(go())


def test_smtp_demo_and_rua_demo_endpoints_and_csrf(monkeypatch):
    async def go():
        ensure_test_user()
        verify_test_domains("northwind.example")
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            info = authenticate_client(c)

            # CSRF required on all new POST APIs
            del c.headers["X-CSRF-Token"]
            assert (await c.post("/api/rua/demo")).status_code == 403
            assert (await c.post("/api/smtp-demo/challenge", json={"domain": "northwind.example"})).status_code == 403
            assert (await c.post("/api/smtp-demo/verify", json={"domain": "northwind.example"})).status_code == 403
            assert (await c.post("/api/smtp-demo/run", json={"policy": "reject"})).status_code == 403
            c.headers["X-CSRF-Token"] = info["csrf"]

            # Demo RUA load populates inventory
            r_rua = await c.post("/api/rua/demo")
            assert r_rua.status_code == 200
            assert r_rua.json()["total_volume"] > 0

            # Running SMTP demo with demo_bypass=False without verification is rejected (403)
            r_unver = await c.post(
                "/api/smtp-demo/run",
                json={"domain": "northwind.example", "policy": "reject", "demo_bypass": False},
            )
            assert r_unver.status_code == 403

            # Verify before challenge -> 400
            assert (await c.post("/api/smtp-demo/verify", json={"domain": "northwind.example"})).status_code == 400

            # Create challenge -> verify via mocked DNS TXT -> run loopback SMTP demo
            ch_res = await c.post("/api/smtp-demo/challenge", json={"domain": "northwind.example"})
            assert ch_res.status_code == 200
            ch_json = ch_res.json()
            assert ch_json["name"] == "_failsafe.northwind.example"
            assert ch_json["value"].startswith("failsafe-verify=")

            monkeypatch.setattr(
                smtp_demo,
                "verify_challenge",
                lambda ch: {"verified": True, "error": None},
            )
            v_res = await c.post("/api/smtp-demo/verify", json={"domain": "northwind.example"})
            assert v_res.status_code == 200 and v_res.json()["verified"] is True

            run_res = await c.post(
                "/api/smtp-demo/run",
                json={"domain": "northwind.example", "policy": "quarantine", "demo_bypass": False},
            )
            assert run_res.status_code == 200
            body = run_res.json()
            assert body["error"] is None
            assert body["captured"] is True
            assert body["envelope_from"] == "delivery@transport.example"

    _run(go())


def test_planned_pages_how_verdicts_work_reports_settings_and_first_login():
    async def go():
        # Create a first-login user to verify /settings is allowed under must_change_password
        pw = password("initial_temp")
        db.create_user("firstop", auth.hash_password(pw), must_change_password=True)

        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            lp = await c.get("/login")
            import re
            csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', lp.text).group(1)
            r_in = await c.post("/login", data={"username": "firstop", "password": pw, "csrf_token": csrf})
            assert r_in.status_code == 303
            # /settings is reachable during forced password change; /domains redirects
            assert (await c.get("/settings")).status_code == 200
            assert (await c.get("/domains")).status_code == 303

        # Standard authenticated user checks all v2 pages
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c2:
            authenticate_client(c2)

            # Empty /reports hub renders cleanly when no domains are scanned yet
            rep_empty = await c2.get("/reports")
            assert rep_empty.status_code == 200 and "No audited domains yet" in rep_empty.text

            how = await c2.get("/how-verdicts-work")
            assert how.status_code == 200
            assert "Why p=quarantine is Protected" in how.text
            assert "Ready for p=reject?" in how.text
            assert "What each page is for" in how.text and 'href="/hold-queue"' in how.text
            assert not FORBIDDEN.search(how.text)

            # Integrations is configuration: only users with settings.manage see it (admins); the rest need domain.view.
            me = db.get_user_by_username("testadmin")
            can_settings = "settings.manage" in db.user_permissions(me["id"])
            assert (await c2.get("/planned/integrations")).status_code == (200 if can_settings else 403)
            for slug in ("credential-leaks",) + (("integrations",) if can_settings else ()):
                rp = await c2.get(f"/planned/{slug}")
                assert rp.status_code == 200, slug
                assert "Planned" in rp.text and "Scheduled for a future milestone" in rp.text
                assert "<canvas" not in rp.text
                assert not FORBIDDEN.search(rp.text), slug

            for gone in ("phishing", "email-analysis", "inbox-triage", "attachments", "automation"):   # v14 A6
                assert (await c2.get(f"/planned/{gone}")).headers["location"] == "/automation/workflow", gone
            side = (await c2.get("/how-verdicts-work")).text
            assert ">Planned<" not in side and "Automation (SOAR)" not in side
            assert (await c2.get("/planned/nonexistent-module")).status_code == 404

    _run(go())


def test_three_layout_templates_monitoring_labels_and_offline_portfolio_purity(tmp_path, monkeypatch):
    import json

    cache_file = tmp_path / "mini_cache.json"
    s = make_scan(
        dns={"cached.example": ["v=spf1 ~all"], "_dmarc.cached.example": ["v=DMARC1; p=none"]},
        domain="cached.example",
        dkim=(),
    )
    cache_file.write_text(
        json.dumps({"captured_at": "2026-11-24T10:00:00Z", "scans": {"cached.example": s}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("FAILSAFE_CACHE", str(cache_file))
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setenv("FAILSAFE_MONITOR_INTERVAL", "10")
    verify_test_domains("cached.example")
    db.save_scan("cached.example", s | {"offline": True, "cached_at": "2026-11-24T10:00:00Z"}, evaluate(s))

    async def go():
        ensure_test_user()
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            authenticate_client(c)

            # Unowned domain returns 404 on /domains/{d}, and uncached quick-check returns 502; neither pollutes portfolio
            miss = await c.get("/domains/stray-uncached.example")
            assert miss.status_code == 404
            qc_miss = await c.post("/api/quick-check", json={"domain": "stray-uncached.example"})
            assert qc_miss.status_code == 502
            assert [d["domain"] for d in db.portfolio(verified_only=True)] == ["cached.example"]

            # 1. Dashboard template on /
            ov = (await c.get("/")).text
            assert "tpl-dashboard" in ov
            assert "unauthorized sending source" in ov
            assert "unacknowledged drift event" in ov

            # 2. Table template + >=1920 inspector on /domains, /senders, /monitoring
            for tpath, insp_id in (("/domains", "dom-inspector"), ("/senders", "snd-inspector"), ("/monitoring", "mon-inspector")):
                html = (await c.get(tpath)).text
                assert "tpl-table" in html and insp_id in html, tpath

            mon = (await c.get("/monitoring")).text
            assert "<th>Watch</th>" in mon and "<th>Status</th>" not in mon
            assert "Default (10 s)" in mon and "Every env default" not in mon
            assert "Healthy" not in mon

            # 3. Reading template + sticky rail (Key facts, Quick actions, On this page) on reading pages
            for rpath in ("/how-verdicts-work", "/reports?domain=cached.example", "/domains/cached.example", "/planned/credential-leaks", "/settings"):
                rhtml = (await c.get(rpath)).text
                assert "tpl-reading" in rhtml, rpath
                assert "Key facts" in rhtml and "Quick actions" in rhtml and "On this page" in rhtml, rpath

    _run(go())
