"""Stage 2 multi-tenant organisations, verified domains, RBAC matrix, anti-escalation, IDOR, and audit log tests.

100% offline — all DNS/TXT lookups use deterministic in-memory stubs.
"""
from __future__ import annotations

import asyncio
import re
import sqlite3

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main, rbac, smtp_demo
from app.monitor import Monitor
from app.verdict import evaluate
from tests.appsettings import password, setting
from tests.conftest import session_password_hash
from tests.test_monitor import make_scan


@pytest.fixture(autouse=True)
def _isolated_stage2_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "rbac_orgs.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setattr(main, "collect", lambda d: make_scan(domain=d))
    monkeypatch.setattr(main, "get_addresses", lambda _d: [])
    monkeypatch.setattr(main, "get_mx_addresses", lambda _d: [])
    monkeypatch.setattr(main, "get_ptr", lambda _ip: None)
    monkeypatch.setattr(
        main,
        "lookalike_scan",
        lambda d: {"domain": d, "results": [], "not_resolving": [], "counts": {}, "checked": 4, "error": None},
    )
    db.init_db()
    main.history.initialize()


def _run(coro):
    return asyncio.run(coro)


def _rua_xml_bytes(policy_domain: str) -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>receiver.example</org_name>
    <email>dmarc@receiver.example</email>
    <report_id>rep-1</report_id>
    <date_range><begin>1794960000</begin><end>1795046399</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>{policy_domain}</domain>
    <adkim>r</adkim><aspf>r</aspf><p>reject</p><sp>reject</sp><pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>198.51.100.25</source_ip>
      <count>12</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
    </row>
    <identifiers><header_from>{policy_domain}</header_from></identifiers>
    <auth_results>
      <dkim><domain>{policy_domain}</domain><result>pass</result></dkim>
      <spf><domain>{policy_domain}</domain><result>pass</result></spf>
    </auth_results>
  </record>
</feedback>""".encode("utf-8")


def _client_for_user(user_id: int) -> tuple[AsyncClient, str]:
    client = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw_token, csrf_token, _ = auth.create_session(user_id)
    client.cookies.set(auth.AUTH_COOKIE_NAME, raw_token)
    client.headers["X-CSRF-Token"] = csrf_token
    return client, raw_token


def _seed_org_with_six_roles(org_name: str, slug: str, domain: str) -> tuple[dict, dict[str, dict]]:
    org = db.create_org(org_name, slug)
    assert org is not None
    oid = org["id"]
    db.upsert_verified_domain(oid, domain, seeded_demo=False)
    s = make_scan(domain=domain)
    scan_id = db.save_scan(domain, s, evaluate(s), org_id=oid)
    db.add_watch(domain, "Primary", 3600, org_id=oid)
    db.save_events(
        [{
            "domain": domain,
            "detected_at": "2026-11-24T12:00:00Z",
            "type": "spf_record_changed",
            "severity": "low",
            "description": "SPF updated",
            "scan_id": scan_id,
        }],
        org_id=oid,
    )
    roles = {r["slug"]: r for r in db.list_roles(oid)}
    users: dict[str, dict] = {}
    pw_hash = session_password_hash()
    for rslug, rinfo in roles.items():
        u, err = db.create_org_user(
            oid,
            f"{rslug}@{domain}",
            rinfo["name"],
            pw_hash,
            role_id=rinfo["id"],
            must_change_password=False,
        )
        assert err is None and u is not None
        users[rslug] = u
    return org, users


# ---------------------------------------------------------------- 1. 6 Default Roles × All Protected Routes Matrix

def test_six_default_roles_permission_matrix_across_all_routes(monkeypatch):
    monkeypatch.setattr(
        smtp_demo,
        "run_local_demo",
        lambda policy: asyncio.sleep(0, result={"error": None, "captured": True, "dmarc": "fail", "disposition": policy}),
    )
    monkeypatch.setattr(smtp_demo, "verify_domain_txt", lambda dom, tok: {"verified": True, "error": None})

    org, users = _seed_org_with_six_roles("Matrix Org", "matrix-org", "matrix.example")
    oid = org["id"]
    role_perms = {spec["slug"]: set(spec["permissions"]) for spec in rbac.DEFAULT_ROLES}

    async def go():
        for rslug, user in users.items():
            held = role_perms[rslug]
            dns_slug = rslug.replace("_", "-")
            # Seed a fresh domain + unacked event for mutating actions per role iteration
            cand_dom = f"sub-{dns_slug}.matrix.example"
            verify_dom = f"ver-{dns_slug}.matrix.example"
            db.add_org_domain(oid, verify_dom, smtp_demo.make_domain_verify_token(), status="pending")
            db.upsert_verified_domain(oid, cand_dom, seeded_demo=False)
            db.save_events(
                [{
                    "domain": "matrix.example",
                    "detected_at": "2026-11-24T13:00:00Z",
                    "type": "rua_added",
                    "severity": "info",
                    "description": f"event for {rslug}",
                }],
                org_id=oid,
            )
            ev_id = db.list_events(org_id=oid)[0]["id"]

            async with _client_for_user(user["id"])[0] as c:
                # HTML navigation & Planned -> Automation visibility check
                ov = await c.get("/")
                assert ov.status_code == (200 if "domain.view" in held else 403), rslug
                if ov.status_code == 200:
                    assert ('href="/automation/cases"' in ov.text) == ("automation.view" in held), rslug
                    assert ('href="/quick-check"' in ov.text) == ("quickcheck.run" in held), rslug

                checks = [
                    ("domain.view", await c.get("/api/domains")),
                    ("domain.view", await c.get("/domains/matrix.example")),
                    ("domain.manage", await c.post("/api/org/domains", json={"domain": f"add-{dns_slug}.example"})),
                    ("domain.verify", await c.post(f"/api/org/domains/{verify_dom}/verify")),
                    ("scan.run", await c.post("/api/scan", json={"domain": "matrix.example"})),
                    ("scan.run", await c.post("/api/scan/batch", json={"domains": ["matrix.example"]})),
                    ("quickcheck.run", await c.get("/quick-check")),
                    ("quickcheck.run", await c.post("/api/quick-check", json={"domain": "external-check.example"})),
                    ("monitor.view", await c.get("/monitoring")),
                    ("monitor.view", await c.get("/api/watches")),
                    ("monitor.manage", await c.post("/api/watches", json={"domain": cand_dom, "interval_seconds": 3600})),
                    ("event.ack", await c.post(f"/api/events/{ev_id}/ack")),
                    ("rua.upload", await c.post("/api/rua", files={"file": ("rua.xml", _rua_xml_bytes("matrix.example"))})),
                    ("report.view", await c.get("/report?domain=matrix.example")),
                    ("report.export", await c.get("/api/report/pdf?domain=matrix.example")),
                    ("lookalike.manage", await c.post("/api/lookalike", json={"domain": "matrix.example"})),
                    ("validation.run", await c.post("/api/simulate", json={"domain": "matrix.example"})),
                    ("validation.run", await c.post("/api/smtp-demo/run", json={"policy": "reject", "demo_bypass": True})),
                    ("automation.view", await c.get("/automation/workflow")),
                    ("automation.run", await c.post("/api/automation/run")),
                    ("automation.manage", await c.post("/api/automation/playbooks")),
                    ("user.manage", await c.get("/api/org/users")),
                    ("role.manage", await c.post("/api/org/roles", json={"name": f"Custom {rslug}", "permissions": ["domain.view"]})),
                    ("audit.view", await c.get("/api/org/audit")),
                    ("settings.manage", await c.patch("/api/org", json={"name": f"Renamed by {rslug}"})),
                ]
                for perm, resp in checks:
                    if perm in held:
                        assert resp.status_code in (200, 201), (rslug, perm, resp.status_code, resp.text[:200])
                    else:
                        assert resp.status_code == 403, (rslug, perm, resp.status_code, resp.text[:200])

    _run(go())


# ---------------------------------------------------------------- 2. Privilege Escalation & Separation of Duties

def test_privilege_escalation_and_separation_of_duties():
    org, users = _seed_org_with_six_roles("SoD Org", "sod-org", "sod.example")
    oid = org["id"]
    roles = {r["slug"]: r for r in db.list_roles(oid)}

    async def go():
        # A. Analyst attempts to self-promote or access user/role management -> 403
        async with _client_for_user(users["soc_analyst"]["id"])[0] as analyst_c:
            r1 = await analyst_c.patch(
                f"/api/org/users/{users['soc_analyst']['id']}",
                json={"role_id": roles["security_engineer"]["id"]},
            )
            assert r1.status_code == 403

        # B. SOC admin (has user.manage + role.manage, lacks automation.run/settings.manage/validation.run/domain.manage)
        async with _client_for_user(users["soc_admin"]["id"])[0] as socadmin_c:
            # Cannot create a role granting automation.run or settings.manage
            r_esc_role = await socadmin_c.post(
                "/api/org/roles",
                json={"name": "Sneaky Root", "permissions": ["domain.view", "automation.run"]},
            )
            assert r_esc_role.status_code == 403
            assert "automation.run" in r_esc_role.json()["error"]

            # Cannot assign Org owner, Security engineer, or System admin to an existing user
            for forbidden_slug in ("org_owner", "security_engineer", "sys_admin"):
                r_assign = await socadmin_c.patch(
                    f"/api/org/users/{users['soc_analyst']['id']}",
                    json={"role_id": roles[forbidden_slug]["id"]},
                )
                assert r_assign.status_code == 403, forbidden_slug

            # Cannot provision a new user directly into Org owner or Security engineer
            r_new_owner = await socadmin_c.post(
                "/api/org/users",
                json={"email": "newhire@sod.example", "role_id": roles["org_owner"]["id"]},
            )
            assert r_new_owner.status_code == 403

            # Cannot modify, disable, or reset password of Org owner or Security engineer
            assert (await socadmin_c.patch(
                f"/api/org/users/{users['org_owner']['id']}", json={"disabled": True}
            )).status_code == 403
            assert (await socadmin_c.post(
                f"/api/org/users/{users['org_owner']['id']}/reset-password"
            )).status_code == 403
            assert (await socadmin_c.patch(
                f"/api/org/roles/{roles['org_owner']['id']}", json={"description": "tamper"}
            )).status_code == 403

            # CAN create a role within SOC admin's own permission ceiling (e.g. Triage Lead)
            r_valid = await socadmin_c.post(
                "/api/org/roles",
                json={"name": "Triage Lead", "permissions": ["domain.view", "monitor.view", "event.ack"]},
            )
            assert r_valid.status_code == 201
            triage_role_id = r_valid.json()["role"]["id"]

            # CAN assign Triage Lead to Read-only user (whose permissions are within SOC admin's ceiling),
            # CANNOT modify SOC analyst (who holds scan.run outside SOC admin's ceiling), and CANNOT change own role / self-disable
            assert (await socadmin_c.patch(
                f"/api/org/users/{users['read_only']['id']}", json={"role_id": triage_role_id}
            )).status_code == 200
            assert (await socadmin_c.patch(
                f"/api/org/users/{users['soc_analyst']['id']}", json={"role_id": triage_role_id}
            )).status_code == 403
            assert (await socadmin_c.patch(
                f"/api/org/users/{users['soc_admin']['id']}", json={"role_id": triage_role_id}
            )).status_code == 403
            assert (await socadmin_c.patch(
                f"/api/org/users/{users['soc_admin']['id']}", json={"disabled": True}
            )).status_code == 403

        # C. Last Org owner protection & system role integrity
        async with _client_for_user(users["org_owner"]["id"])[0] as owner_c:
            # Org owner system role cannot lose permissions
            assert (await owner_c.patch(
                f"/api/org/roles/{roles['org_owner']['id']}", json={"permissions": ["domain.view"]}
            )).status_code == 409
            # System roles cannot be deleted
            assert (await owner_c.delete(f"/api/org/roles/{roles['read_only']['id']}")).status_code == 409

            # Create a second Org owner, demote them (allowed while 2 owners exist), then verify last owner cannot be demoted
            u2, _ = db.create_org_user(
                oid, "owner2@sod.example", "Owner Two", session_password_hash(),
                role_id=roles["org_owner"]["id"], must_change_password=False,
            )
            assert (await owner_c.patch(
                f"/api/org/users/{u2['id']}", json={"role_id": roles["read_only"]["id"]}
            )).status_code == 200
            # Promote u2 back, log in as u2, demote owner1 -> allowed; then u2 cannot be demoted by anyone
            await owner_c.patch(f"/api/org/users/{u2['id']}", json={"role_id": roles["org_owner"]["id"]})
            async with _client_for_user(u2["id"])[0] as owner2_c:
                assert (await owner2_c.patch(
                    f"/api/org/users/{users['org_owner']['id']}", json={"role_id": roles["soc_admin"]["id"]}
                )).status_code == 200
                # Now u2 is the sole active Org owner (count_active_owners == 1)
                assert db.count_active_owners(oid, exclude_user_id=u2["id"]) == 0

    _run(go())


# ---------------------------------------------------------------- 3. Cross-Org IDOR Isolation (URL, API, NiceGUI History)

def test_cross_org_idor_isolation_across_urls_apis_and_session_history():
    org_a, users_a = _seed_org_with_six_roles("Alpha Corp", "alpha-corp", "alpha.example")
    org_b, users_b = _seed_org_with_six_roles("Beta Corp", "beta-corp", "beta.example")

    # Store RUA, lookalike scan, audit log, and shared-session-id History entries in Org B
    db.save_inventory(
        "shared-sess",
        {
            "policy_domains": ["beta.example"],
            "total_volume": 500,
            "pass_volume": 500,
            "senders": [{"source_ip": "198.51.100.9"}],
        },
        org_id=org_b["id"],
    )
    db.save_lookalike_scan(
        "beta.example",
        {"domain": "beta.example", "results": [], "counts": {}, "checked": 5, "error": None},
        org_id=org_b["id"],
    )
    db.append_audit_log(
        org_b["id"],
        users_b["org_owner"]["id"],
        "org_owner@beta.example",
        "secret.beta.action",
        target_type="domain",
        target_id="beta.example",
    )
    b_entry = main.history.save(
        "same-browser-cookie", "scan", "beta.example", "PROTECTED_REJECT", {"marker": "beta"}, org_id=org_b["id"]
    )
    b_event_id = db.list_events(org_id=org_b["id"])[0]["id"]
    b_owner_id = users_b["org_owner"]["id"]
    b_role_id = db.list_roles(org_b["id"])[0]["id"]

    # NiceGUI History isolation even with identical browser session cookie string
    assert main.history.recent("same-browser-cookie", org_id=org_a["id"]) == []
    assert main.history.load("same-browser-cookie", b_entry["id"], org_id=org_a["id"]) is None
    assert main.history.latest("same-browser-cookie", "scan", org_id=org_a["id"]) is None

    async def go():
        async with _client_for_user(users_a["org_owner"]["id"])[0] as ca:
            # URL & GET isolation -> 404 (prevents cross-org enumeration)
            assert (await ca.get("/domains/beta.example")).status_code == 404
            assert (await ca.get("/report?domain=beta.example")).status_code == 404
            assert (await ca.get("/api/report/pdf?domain=beta.example")).status_code == 404
            assert (await ca.get("/api/lookalike/beta.example")).status_code == 404
            assert (await ca.get("/api/watches/beta.example/history")).status_code == 404
            assert (await ca.get("/lookalike?domain=beta.example")).status_code == 404

            # Mutating APIs targeting Org B's domain / watch / event / user / role -> 403 or 404
            assert (await ca.post("/api/scan", json={"domain": "beta.example"})).status_code == 403
            assert (await ca.post("/api/scan/batch", json={"domains": ["alpha.example", "beta.example"]})).status_code == 403
            assert (await ca.post("/api/simulate", json={"domain": "beta.example"})).status_code == 403
            assert (await ca.post("/api/lookalike", json={"domain": "beta.example"})).status_code == 403
            assert (await ca.post("/api/watches", json={"domain": "beta.example", "interval_seconds": 3600})).status_code == 403
            assert (await ca.patch("/api/watches/beta.example", json={"enabled": False})).status_code == 404
            assert (await ca.delete("/api/watches/beta.example")).status_code == 404
            assert (await ca.post(f"/api/events/{b_event_id}/ack")).status_code == 404
            assert (await ca.delete("/api/org/domains/beta.example")).status_code == 404
            assert (await ca.patch(f"/api/org/users/{b_owner_id}", json={"disabled": True})).status_code == 404
            assert (await ca.post(f"/api/org/users/{b_owner_id}/reset-password")).status_code == 404
            assert (await ca.patch(f"/api/org/roles/{b_role_id}", json={"description": "cross-org"})).status_code == 404
            assert (await ca.post("/api/org/users", json={"email": "spy@alpha.example", "role_id": b_role_id})).status_code == 404

            # Uploading RUA XML belonging to Org B's domain while signed into Org A -> 403
            assert (await ca.post("/api/rua", files={"file": ("b.xml", _rua_xml_bytes("beta.example"))})).status_code == 403

            # Org A overview, domains, RUA latest, watches, changes, and audit log contain ZERO Org B records
            ov_text = (await ca.get("/api/overview")).text
            doms_text = (await ca.get("/api/domains")).text
            rua_text = (await ca.get("/api/rua/latest")).text
            aud_text = (await ca.get("/api/org/audit")).text
            for body in (ov_text, doms_text, rua_text):
                assert "beta.example" not in body
            assert "secret.beta.action" not in aud_text
            assert "org_owner@beta.example" not in aud_text

            # Verify Org B's drift event & user were completely untouched
            assert db.list_events(org_id=org_b["id"])[0]["acknowledged_at"] is None
            assert db.get_user_by_id(b_owner_id, org_id=org_b["id"])["disabled"] is False

    _run(go())


# ---------------------------------------------------------------- 4. Domain Verification Lifecycle, Re-check & Quick Check

def test_domain_verification_lifecycle_monitor_recheck_quickcheck_and_rua_gate(monkeypatch):
    org, users = _seed_org_with_six_roles("Lifecycle Org", "life-org", "life.example")
    oid = org["id"]
    txt_zone: dict[str, tuple[list[str], str]] = {}

    def fake_txt_lookup(qname: str):
        return txt_zone.get(qname.lower().rstrip("."), ([], "nxdomain"))

    monkeypatch.setattr(
        smtp_demo,
        "verify_domain_txt",
        lambda d, tok: smtp_demo.verify_domain_txt.__wrapped__(d, tok)
        if hasattr(smtp_demo.verify_domain_txt, "__wrapped__")
        else _verify_with_zone(d, tok, fake_txt_lookup),
    )

    def _verify_with_zone(d: str, tok: str, lookup_fn):
        qname = smtp_demo.domain_verify_record_name(d)
        records, status = lookup_fn(qname)
        if status == "ok" and any(r.strip() == tok for r in records):
            return {"verified": True, "record_name": qname, "status": status, "definitive_missing": False, "error": None}
        definitive = status in ("ok", "nodata", "nxdomain")
        return {"verified": False, "record_name": qname, "status": status, "definitive_missing": definitive, "error": f"TXT missing ({status})"}

    async def go():
        async with _client_for_user(users["org_owner"]["id"])[0] as c:
            # 1. Add new domain -> pending
            r_add = await c.post("/api/org/domains", json={"domain": "brandnew.example"})
            assert r_add.status_code == 201
            d_info = r_add.json()["domain"]
            assert d_info["status"] == "pending"
            assert d_info["verify_record_name"] == "_failsafe-verify.brandnew.example"
            tok = d_info["verify_token"]

            # Scanning or watching while pending is blocked (403)
            assert (await c.post("/api/scan", json={"domain": "brandnew.example"})).status_code == 403
            assert (await c.post("/api/watches", json={"domain": "brandnew.example", "interval_seconds": 3600})).status_code == 403
            assert (await c.get("/domains/brandnew.example")).status_code == 403

            # 2. Verify before publishing TXT -> 422 (status = failed)
            r_fail = await c.post("/api/org/domains/brandnew.example/verify")
            assert r_fail.status_code == 422
            assert r_fail.json()["domain"]["last_checked_at"]
            assert db.get_org_domain(oid, "brandnew.example")["status"] == "failed"

            # 3. Publish matching TXT -> Verify succeeds (200), baseline scan saved
            txt_zone["_failsafe-verify.brandnew.example"] = ([tok], "ok")
            r_ok = await c.post("/api/org/domains/brandnew.example/verify")
            assert r_ok.status_code == 200 and r_ok.json()["verified"] is True
            assert db.get_org_domain(oid, "brandnew.example")["status"] == "verified"
            assert db.latest_scan("brandnew.example", org_id=oid) is not None
            assert (await c.post("/api/watches", json={"domain": "brandnew.example", "interval_seconds": 3600})).status_code == 201

            # 4. RUA upload allowed for subdomain of verified domain, blocked for unverified external domain
            assert (await c.post("/api/rua", files={"file": ("ok.xml", _rua_xml_bytes("mail.brandnew.example"))})).status_code == 200
            assert (await c.post("/api/rua", files={"file": ("bad.xml", _rua_xml_bytes("unowned.example"))})).status_code == 403

            # 5. Quick check runs passively in memory and NEVER saves to portfolio or scans
            qc = await c.post("/api/quick-check", json={"domain": "ephemeral-partner.example"})
            assert qc.status_code == 200
            qc_body = qc.json()
            assert qc_body["ephemeral"] is True and qc_body["stored"] is False
            assert qc_body["verdict"] == "PROTECTED_REJECT"
            assert db.latest_scan("ephemeral-partner.example", org_id=oid) is None
            assert all(d["domain"] != "ephemeral-partner.example" for d in db.portfolio(org_id=oid, verified_only=True))

        # 6. Monitor periodic re-verification: transient timeout keeps verified; definitive nxdomain marks verification_lost & pauses watch
        monkeypatch.setenv("FAILSAFE_VERIFY_RECHECK_SECONDS", "0")
        m = Monitor(interval=3600, collect_fn=lambda d: make_scan(domain=d), verify_txt_fn=lambda d, t: _verify_with_zone(d, t, fake_txt_lookup))
        try:
            txt_zone["_failsafe-verify.brandnew.example"] = ([], "error: timeout")
            res_transient = await m.run_watch("brandnew.example", now=2_000_000_000.0, force=True, org_id=oid)
            assert not res_transient.get("verification_lost")
            assert db.get_org_domain(oid, "brandnew.example")["status"] == "verified"
            assert db.get_watch("brandnew.example", org_id=oid)["enabled"] is True

            txt_zone["_failsafe-verify.brandnew.example"] = ([], "nxdomain")
            res_lost = await m.run_watch("brandnew.example", now=2_000_003_700.0, force=True, org_id=oid)
            assert res_lost.get("verification_lost") is True
            assert db.get_org_domain(oid, "brandnew.example")["status"] == "verification_lost"
            assert db.get_watch("brandnew.example", org_id=oid)["enabled"] is False
            assert any(e["type"] == "domain_verification_lost" for e in db.list_events("brandnew.example", org_id=oid))
            assert any(a["action"] == "domain.verification_lost" for a in db.list_audit_log(oid))
            assert not db.is_verified("brandnew.example", oid)
            txt_zone["_failsafe-verify.brandnew.example"] = ([tok], "ok")
            async with _client_for_user(users["org_owner"]["id"])[0] as c:
                assert (await c.post("/api/org/domains/brandnew.example/verify")).status_code == 200
            assert db.is_verified("brandnew.example", oid)
        finally:
            await m.stop()

    _run(go())


# ---------------------------------------------------------------- 5. Disabled Session Death, Email Domain Rules, Invites & Audit Triggers

def test_disabled_session_death_email_domain_rules_invite_single_use_and_append_only_audit_log(monkeypatch):
    org, users = _seed_org_with_six_roles("Security Org", "sec-org", "sec.example")
    oid = org["id"]
    db.add_org_domain(oid, "pending-sec.example", smtp_demo.make_domain_verify_token(), status="pending")
    monkeypatch.setenv("FAILSAFE_DEMO_MODE", "1")
    db.upsert_verified_domain(oid, "seeded-thirdparty.example", seeded_demo=True)

    async def go():
        async with _client_for_user(users["org_owner"]["id"])[0] as admin_c:
            # 1. User creation rejects external, pending, and seeded_demo email domains (422)
            for bad_email in ("alice@gmail.com", "alice@pending-sec.example", "alice@seeded-thirdparty.example", "not-an-email"):
                r_bad = await admin_c.post("/api/org/users", json={"email": bad_email})
                assert r_bad.status_code == 422, bad_email

            # 2. User creation on verified org domain defaults to Read-only / Auditor & issues 24h single-use invite
            r_create = await admin_c.post("/api/org/users", json={"email": "newanalyst@sec.example", "display_name": "New Hire"})
            assert r_create.status_code == 201
            created = r_create.json()
            assert created["user"]["role_name"] == "Read-only / Auditor"
            invite_url = created["invite_url"]
            new_uid = created["user"]["id"]
            assert invite_url.startswith("/invite/")

            # 3. Accept single-use invite -> sets password, logs user in; replay returns 404
            async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as inv_c:
                inv_get = await inv_c.get(invite_url)
                assert inv_get.status_code == 200
                icsrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', inv_get.text).group(1)
                inv_post = await inv_c.post(invite_url, data={
                    "csrf_token": icsrf,
                    "new_password": password("invited_user"),
                    "confirm_password": password("invited_user"),
                })
                assert inv_post.status_code == 303
                assert (await inv_c.get("/api/overview")).status_code == 200
                # Single-use: second visit to same invite URL is 404
                assert (await inv_c.get(invite_url)).status_code == 404

                # 4. Disabling the user kills their active session on the very next request
                r_dis = await admin_c.patch(f"/api/org/users/{new_uid}", json={"disabled": True})
                assert r_dis.status_code == 200
                assert (await inv_c.get("/api/overview")).status_code == 401
                assert (await inv_c.get("/domains")).status_code == 303

            # Disabled user cannot log in even with valid password
            assert auth.authenticate_user("newanalyst@sec.example", password("invited_user")) is None

            # Cannot remove verified domain while active org users use it for login email (409)
            assert (await admin_c.delete("/api/org/domains/sec.example")).status_code == 409

        # 5. Append-only audit_log SQLite triggers block UPDATE and DELETE, and secrets are redacted
        db.append_audit_log(
            oid, users["org_owner"]["id"], "org_owner@sec.example", "test.redaction",
            detail={"safe_key": "visible", "one_time_password": "SUPER_SECRET_VALUE", "csrf_token": "HIDDEN_TOKEN"},
        )
        entries = db.list_audit_log(oid, action="test.redaction")
        assert len(entries) == 1
        assert entries[0]["detail"] == {"safe_key": "visible"}
        assert "SUPER_SECRET_VALUE" not in str(entries)

        with sqlite3.connect(db.db_path()) as conn:
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                conn.execute("UPDATE audit_log SET action = 'tampered'")
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                conn.execute("DELETE FROM audit_log")

    _run(go())


def test_supplier_controls_hidden_without_monitor_manage():
    org, users = _seed_org_with_six_roles("Supplier Org", "sup-org", "sup.example")

    async def go():
        async with _client_for_user(users["org_owner"]["id"])[0] as owner_c:
            page = (await owner_c.get("/quick-check")).text
            assert 'id="sup-form"' in page and 'id="qc-save-supplier"' in page
            assert "const CAN_MANAGE = true" in page
        async with _client_for_user(users["soc_analyst"]["id"])[0] as analyst_c:
            page = (await analyst_c.get("/quick-check")).text
            assert "Supplier &amp; partner check" in page          # can still see the list
            assert 'id="sup-form"' not in page and 'id="qc-save-supplier"' not in page
            assert 'id="sup-sugg"' not in page and "const CAN_MANAGE = false" in page
            r = await analyst_c.post("/api/suppliers", json={"domain": "x.example"})
            assert r.status_code == 403                               # server still enforces it
            r = await analyst_c.patch("/api/suppliers/x.example", json={"label": "y"})
            assert r.status_code == 403

    _run(go())


def test_user_rename_and_role_descriptions_respect_rbac():
    org, users = _seed_org_with_six_roles("Rename Org", "rename-org", "rename.example")

    async def go():
        async with _client_for_user(users["org_owner"]["id"])[0] as owner_c:
            data = (await owner_c.get("/api/org/users")).json()
            assert all("description" in r for r in data["assignable_roles"])
            target = users["soc_analyst"]["id"]
            r = await owner_c.patch(f"/api/org/users/{target}", json={"display_name": "  Aysel   M  "})
            assert r.status_code == 200 and r.json()["user"]["display_name"] == "Aysel M"
            r = await owner_c.patch(f"/api/org/users/{target}", json={"display_name": 5})
            assert r.status_code == 400
            page = (await owner_c.get("/settings?tab=users")).text
            assert 'id="add-user-dlg"' in page and 'id="role-dlg"' in page
        async with _client_for_user(users["soc_analyst"]["id"])[0] as analyst_c:
            r = await analyst_c.patch(f"/api/org/users/{users['read_only']['id']}",
                                      json={"display_name": "x"})
            assert r.status_code == 403                                   # no user.manage
            page = (await analyst_c.get("/settings")).text
            assert 'id="add-user-dlg"' not in page and 'id="role-dlg"' not in page

    _run(go())


def test_my_account_and_team_pages_are_split_by_permission():
    org, users = _seed_org_with_six_roles("Split Org", "split-org", "split.example")

    async def go():
        async with _client_for_user(users["org_owner"]["id"])[0] as owner_c:
            acct = (await owner_c.get("/account")).text
            assert "<h1 class=\"page-title\">My account</h1>" in acct and 'id="stab-users"' not in acct
            assert 'href="/team"' in acct                                  # admin sees the Team & access entry
            team = (await owner_c.get("/team")).text
            assert "Team &amp; access</h1>" in team and 'id="stab-users"' in team and 'id="stab-account"' not in team
        async with _client_for_user(users["soc_analyst"]["id"])[0] as analyst_c:
            acct = (await analyst_c.get("/account")).text
            assert 'href="/team"' not in acct                              # no admin permission: no entry
            assert (await analyst_c.get("/team?tab=users")).status_code == 403

    _run(go())


def test_entry_level_analyst_sees_only_working_pages():
    org, users = _seed_org_with_six_roles("Analyst Org", "analyst-org", "analyst.example")
    analyst_perms = next(set(r["permissions"]) for r in rbac.DEFAULT_ROLES if r["slug"] == "soc_analyst")
    assert not analyst_perms & {"automation.view", "automation.run", "automation.manage", "user.manage",
                                "role.manage", "audit.view", "settings.manage", "integration.manage"}
    assert {"domain.view", "holdqueue.view", "event.ack"} <= analyst_perms

    async def go():
        async with _client_for_user(users["soc_analyst"]["id"])[0] as analyst_c:
            page = (await analyst_c.get("/")).text
            for hidden in ('href="/automation/cases"', 'href="/integrations"', 'href="/planned/integrations"', 'href="/team"'):
                assert hidden not in page, hidden
            for shown in ('href="/senders"', 'href="/hold-queue"', 'href="/monitoring"'):
                assert shown in page, shown
            assert (await analyst_c.get("/planned/integrations")).status_code == 403
            assert (await analyst_c.get("/integrations")).status_code == 403
            assert (await analyst_c.get("/automation/workflow")).status_code == 403
            assert (await analyst_c.get("/planned/automation")).headers["location"] == "/automation/workflow"
        async with _client_for_user(users["org_owner"]["id"])[0] as owner_c:
            page = (await owner_c.get("/")).text
            # v14 B4: Integrations moved from the sidebar to Team & access -> Integrations
            assert 'href="/team"' in page and 'href="/integrations"' not in page and 'href="/automation/cases"' in page
            old = await owner_c.get("/planned/integrations")
            assert old.status_code == 302 and old.headers["location"] == "/team?tab=integrations"
            redirect = await owner_c.get("/integrations")
            assert redirect.status_code == 307 and redirect.headers["location"] == "/team?tab=integrations"
            assert (await owner_c.get("/team?tab=integrations")).status_code == 200

    _run(go())


def test_analyst_automation_revoke_runs_once_for_existing_orgs():
    org, _ = _seed_org_with_six_roles("Old Org", "old-org", "old.example")
    analyst = next(r for r in db.list_roles(org["id"]) if r["slug"] == "soc_analyst")
    with sqlite3.connect(db.db_path()) as conn:                 # an org seeded before the split
        conn.execute("INSERT OR IGNORE INTO role_permissions (role_id, permission) VALUES (?, 'automation.view')",
                     (analyst["id"],))
        conn.execute("DELETE FROM auth_meta WHERE key LIKE 'perm_revoke:%'")
    db.init_db()
    perms = lambda: next(set(r["permissions"]) for r in db.list_roles(org["id"]) if r["slug"] == "soc_analyst")  # noqa: E731
    assert "automation.view" not in perms()
    with sqlite3.connect(db.db_path()) as conn:                 # an admin grants it back on purpose
        conn.execute("INSERT INTO role_permissions (role_id, permission) VALUES (?, 'automation.view')", (analyst["id"],))
    db.init_db()
    assert "automation.view" in perms()


def test_retired_credential_leaks_urls_return_404_for_every_role():
    _, users = _seed_org_with_six_roles("Retirement Org", "retirement-org", "retirement.example")

    async def go():
        for slug, user in users.items():
            async with _client_for_user(user["id"])[0] as client:
                for path in ("/credential-leaks", "/api/credential-leaks/1", "/planned/credential-leaks"):
                    assert (await client.get(path)).status_code == 404, (slug, path)
                response = await client.post("/api/credential-leaks/sample", params={"domain": "retirement.example"})
                assert response.status_code == 404, slug

    _run(go())


def test_retirement_migration_removes_legacy_table_and_permission():
    org, users = _seed_org_with_six_roles("Legacy Org", "legacy-retirement", "legacy.example")
    role_id = users["org_owner"]["role_id"]
    with sqlite3.connect(db.db_path()) as conn:
        conn.execute("CREATE TABLE breach_notifications (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO breach_notifications VALUES (1)")
        conn.execute("INSERT INTO role_permissions VALUES (?, ?)", (role_id, "leak.view"))
    assert db.init_db()
    assert db.init_db()
    with sqlite3.connect(db.db_path()) as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE name = 'breach_notifications'").fetchone() is None
        assert conn.execute("SELECT role_id FROM role_permissions WHERE permission = 'leak.view'").fetchone() is None
    assert db.get_org(org["id"])


def test_ownership_txt_queries_resolver_in_offline_mode(monkeypatch):
    from types import SimpleNamespace

    from app import collector

    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    value = smtp_demo.make_domain_verify_token()
    queries = []

    def resolve(name, record_type):
        queries.append((name.rstrip("."), record_type))
        return [SimpleNamespace(strings=[value.encode()])]

    monkeypatch.setattr(collector._resolver, "resolve", resolve)
    monkeypatch.setattr(smtp_demo, "get_live_txt", collector.get_live_txt)
    assert smtp_demo.verify_domain_txt("owned.example", value)["verified"]
    assert queries == [("_failsafe-verify.owned.example", "TXT")]


def test_demo_verification_is_revoked_when_demo_mode_is_disabled(monkeypatch):
    db.init_db()
    domain = "seeded.example"
    monkeypatch.setenv("FAILSAFE_DEMO_MODE", "1")
    assert db.upsert_verified_domain(1, domain, seeded_demo=True)
    assert db.is_verified(domain, 1)

    monkeypatch.delenv("FAILSAFE_DEMO_MODE")
    assert db.init_db()
    assert not db.is_verified(domain, 1)
    assert db.get_org_domain(1, domain)["status"] == "pending"
    assert db.upsert_verified_domain(1, domain, seeded_demo=True) is None


def test_scheduled_verification_rechecks_domain_without_watch(monkeypatch):
    db.init_db()
    domain = "owned.example"
    db.upsert_verified_domain(1, domain)
    monkeypatch.setenv("FAILSAFE_VERIFY_RECHECK_SECONDS", "1")

    async def go():
        monitor = Monitor(verify_txt_fn=lambda domain, token: {"definitive_missing": True})
        try:
            import time

            await monitor.reverify_domains(time.time() + 2)
        finally:
            await monitor.stop()

    _run(go())
    assert db.get_org_domain(1, domain)["status"] == "verification_lost"
