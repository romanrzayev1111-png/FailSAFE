"""Reject hold queue: .eml parsing, hold decision, storage, retention, RBAC, audit trail and the no-delivery rule.

Offline: messages are built in memory or read from fixtures/holdqueue/. No DNS, no network.
"""
from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, holdqueue, main, rbac, smtp_demo
from tests.appsettings import setting
from tests.conftest import session_password_hash

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "holdqueue"


@pytest.fixture(autouse=True)
def _isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "holdqueue.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    db.init_db()


def _run(coro):
    return asyncio.run(coro)


def _eml(*, dmarc="fail", rcpt="finance@northwind.example", from_addr="billing@contoso-payroll.example",
         subject="Invoice", extra="") -> bytes:
    return (
        f"Delivered-To: {rcpt}\r\n"
        "Authentication-Results: mx1.northwind.example; spf=fail smtp.mailfrom=bulkblast.example; dkim=none; "
        f"dmarc={dmarc} (p=reject sp=reject dis=reject) header.from={from_addr.split('@')[1]}\r\n"
        f"From: Billing <{from_addr}>\r\n"
        f"To: {rcpt}\r\n"
        f"Subject: {subject}\r\n"
        "Message-ID: <x1@bulkblast.example>\r\n"
        f"{extra}"
        "Content-Type: text/plain; charset=utf-8\r\n\r\nSAMPLE DATA body\r\n"
    ).encode()


def _client(user_id: int) -> AsyncClient:
    c = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw, csrf, _ = auth.create_session(user_id)
    c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
    c.headers["X-CSRF-Token"] = csrf
    return c


def _org(slug: str = "hq-org", domain: str = "northwind.example") -> tuple[dict, dict[str, dict]]:
    org = db.create_org(f"{slug} name", slug)
    db.upsert_verified_domain(org["id"], domain, seeded_demo=False)
    users = {}
    for rslug, r in {r["slug"]: r for r in db.list_roles(org["id"])}.items():
        u, err = db.create_org_user(org["id"], f"{rslug}@{slug}.example", r["name"], session_password_hash(),
                                    role_id=r["id"], must_change_password=False)
        assert err is None
        users[rslug] = u
    return org, users


def _files(*items: tuple[str, bytes]):
    return [("file", (name, data, "message/rfc822")) for name, data in items]


# ---------------------------------------------------------------- parser (untrusted input never raises)

def test_parse_fixture_messages_fail_dmarc_and_are_held():
    paths = sorted(FIXTURES.glob("*.eml"))
    assert len(paths) == 3
    for p in paths:
        r = holdqueue.parse_message(p.read_bytes())
        assert r["error"] is None and r["dmarc"] == "fail" and r["dmarc_policy"] == "reject"
        assert r["rcpt_domain"] == "northwind.example"
        assert holdqueue.hold_decision(r) is None
    invoice = holdqueue.parse_message(paths[0].read_bytes())
    assert invoice["from_domain"] == "contoso-payroll.example"
    assert invoice["attachments"][0]["filename"] == "INV-20431.pdf" and len(invoice["attachments"][0]["sha256"]) == 64


@pytest.mark.parametrize("raw", [b"", b"   ", b"\x00\xff\xfe garbage", "Subject: \udcff".encode("utf-8", "surrogateescape"),
                                 b"From: a\r\n" + b"X: " + b"y" * 5000 + b"\r\n\r\n"])
def test_parse_bad_input_returns_error_field_and_never_raises(raw):
    r = holdqueue.parse_message(raw)
    assert "error" in r
    assert holdqueue.hold_decision(r) is not None          # nothing malformed is ever held


def test_parse_rejects_oversized_message():
    r = holdqueue.parse_message(b"Subject: x\r\n\r\n" + b"a" * (holdqueue.MAX_EML_BYTES + 1))
    assert r["error"] and "larger" in r["error"]


def test_only_dmarc_fail_is_held_and_top_auth_results_header_wins():
    assert "not 'fail'" in holdqueue.hold_decision(holdqueue.parse_message(_eml(dmarc="pass")))
    # A forged lower Authentication-Results header (added by the sender) must not override the gateway's own.
    forged = _eml(dmarc="fail", extra="Authentication-Results: evil.example; dmarc=pass\r\n")
    assert holdqueue.parse_message(forged)["dmarc"] == "fail"
    assert holdqueue.parse_message(_eml(rcpt="nobody"))["rcpt_domain"] == ""


def test_header_values_are_cleaned_of_control_characters():
    r = holdqueue.parse_message(_eml(subject="Hi\x07there\x1b[31m"))
    assert "\x07" not in r["subject"] and "\x1b" not in r["subject"]


# ---------------------------------------------------------------- RBAC defaults and backfill

def test_default_roles_and_backfill_for_existing_orgs(tmp_path, monkeypatch):
    assert {"holdqueue.view", "holdqueue.manage"} <= rbac.ALL_PERMISSIONS_SET
    by_slug = {r["slug"]: set(r["permissions"]) for r in rbac.DEFAULT_ROLES}
    assert "holdqueue.manage" in by_slug["org_owner"] and "holdqueue.manage" in by_slug["soc_admin"]
    assert "holdqueue.manage" not in by_slug["soc_analyst"] and "holdqueue.view" in by_slug["soc_analyst"]
    assert not {"holdqueue.view", "holdqueue.manage"} & by_slug["sys_admin"]

    # An org seeded before these permissions existed: strip them, drop the marker, re-run init_db.
    org, _ = _org("legacy-org", "legacy.example")
    with sqlite3.connect(db.db_path()) as conn:
        conn.execute("DELETE FROM role_permissions WHERE permission LIKE 'holdqueue.%'")
        conn.execute("DELETE FROM auth_meta WHERE key LIKE 'perm_backfill:%'")
    db.init_db()
    roles = {r["slug"]: set(r["permissions"]) for r in db.list_roles(org["id"])}
    assert rbac.is_full_owner_permissions(roles["org_owner"])
    assert "holdqueue.view" in roles["read_only"]
    # An admin removing it later is respected: the backfill runs once.
    with sqlite3.connect(db.db_path()) as conn:
        conn.execute("DELETE FROM role_permissions WHERE permission = 'holdqueue.view' AND role_id = "
                     "(SELECT id FROM roles WHERE org_id = ? AND slug = 'read_only')", (org["id"],))
    db.init_db()
    assert "holdqueue.view" not in {p for r in db.list_roles(org["id"]) if r["slug"] == "read_only" for p in r["permissions"]}


# ---------------------------------------------------------------- HTTP flow

def test_switch_off_by_default_then_hold_review_and_decide(monkeypatch):
    sent = []
    monkeypatch.setattr(smtp_demo, "run_local_demo", lambda *a, **k: sent.append(a))
    org, users = _org()

    async def go():
        async with _client(users["soc_admin"]["id"]) as admin:
            r = await admin.post("/api/holdqueue/ingest", files=_files(("a.eml", _eml())))
            assert r.status_code == 409                                    # off: plain rejection
            assert (await admin.put("/api/holdqueue/settings", json={"enabled": True})).status_code == 403
        async with _client(users["org_owner"]["id"]) as owner:
            assert (await owner.put("/api/holdqueue/settings", json={"retention_days": 0})).status_code == 400
            assert (await owner.put("/api/holdqueue/settings", json={"enabled": "yes"})).status_code == 400
            r = await owner.put("/api/holdqueue/settings", json={"enabled": True, "retention_days": 14})
            assert r.status_code == 200 and r.json()["settings"] == {**r.json()["settings"], "enabled": True, "retention_days": 14}
        async with _client(users["soc_admin"]["id"]) as admin:
            r = await admin.post("/api/holdqueue/ingest", files=_files(
                ("a.eml", _eml()), ("pass.eml", _eml(dmarc="pass", subject="ok")),
                ("other.eml", _eml(rcpt="x@not-ours.example", subject="other")), ("bad.eml", b"")))
            res = r.json()
            assert r.status_code == 200 and res["held"] == 1
            assert [x["status"] for x in res["results"]] == ["held", "rejected", "rejected", "rejected"]
            assert "not a verified domain" in res["results"][2]["error"]
            again = (await admin.post("/api/holdqueue/ingest", files=_files(("a.eml", _eml())))).json()
            assert again["results"][0]["status"] == "duplicate"
            mid = res["results"][0]["id"]

        async with _client(users["soc_analyst"]["id"]) as analyst:
            lst = (await analyst.get("/api/holdqueue")).json()
            assert lst["counts"]["held"] == 1 and lst["messages"][0]["subject"] == "Invoice"
            assert "raw" not in lst["messages"][0]
            det = (await analyst.get(f"/api/holdqueue/{mid}")).json()["message"]
            assert any(k == "Authentication-Results" for k, _ in det["headers"]) and det["preview"].startswith("SAMPLE")
            page = (await analyst.get("/hold-queue")).text
            assert 'href="/hold-queue"' in page and 'id="hqd-release"' not in page   # view only, no actions
            assert (await analyst.post(f"/api/holdqueue/{mid}/release", json={})).status_code == 403
            assert (await analyst.post("/api/holdqueue/ingest", files=_files(("a.eml", _eml())))).status_code == 403

        async with _client(users["soc_admin"]["id"]) as admin:
            r = await admin.post(f"/api/holdqueue/{mid}/release", json={"note": "known supplier"})
            body = r.json()
            assert r.status_code == 200 and body["message"]["status"] == "release_approved"
            assert "finance@northwind.example" in body["notice"] and "nothing was delivered" in body["notice"]
            assert (await admin.post(f"/api/holdqueue/{mid}/discard", json={})).status_code == 409   # already decided
            assert (await admin.post(f"/api/holdqueue/{mid}/release", json={"note": 5})).status_code == 400

        async with _client(users["sys_admin"]["id"]) as sysadm:
            assert (await sysadm.get("/api/holdqueue")).status_code == 403
            assert 'href="/hold-queue"' not in (await sysadm.get("/domains")).text

    _run(go())
    assert sent == []                                                     # nothing delivered, ever
    actions = [a["action"] for a in db.list_audit_log(org["id"], limit=200)]
    assert {"holdqueue.settings", "holdqueue.hold", "holdqueue.release_approved"} <= set(actions)


def test_discard_drops_raw_body_and_other_orgs_cannot_see_messages():
    org, users = _org()
    other, other_users = _org("other-org", "other.example")
    db.set_holdqueue_settings(org["id"], enabled=True, retention_days=30, user_id=None)
    parsed = holdqueue.parse_message(_eml())
    mid, err = db.add_held_message(org["id"], parsed, _eml(), source="test", retention_days=30)
    assert err is None

    async def go():
        async with _client(other_users["org_owner"]["id"]) as outsider:
            assert (await outsider.get(f"/api/holdqueue/{mid}")).status_code == 404
            assert (await outsider.post(f"/api/holdqueue/{mid}/discard", json={})).status_code == 404
            assert (await outsider.get("/api/holdqueue?status=all")).json()["messages"] == []
        async with _client(users["org_owner"]["id"]) as owner:
            assert (await owner.get("/api/holdqueue?status=bogus")).status_code == 400
            r = await owner.post(f"/api/holdqueue/{mid}/discard", json={"note": "  not   expected "})
            assert r.status_code == 200 and r.json()["message"]["decision_note"] == "not expected"
            det = (await owner.get(f"/api/holdqueue/{mid}")).json()["message"]
            assert det["has_raw"] is False and det["headers"] == [] and det["preview"] == ""
            assert det["sha256"] == parsed["sha256"]                     # metadata kept for the audit trail

    _run(go())


def test_retention_purges_expired_messages_and_is_audited():
    org, users = _org()
    db.set_holdqueue_settings(org["id"], enabled=True, retention_days=1, user_id=None)
    mid, _ = db.add_held_message(org["id"], holdqueue.parse_message(_eml()), _eml(), source="test", retention_days=1)
    with sqlite3.connect(db.db_path()) as conn:
        conn.execute("UPDATE held_messages SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?", (mid,))

    async def go():
        async with _client(users["org_owner"]["id"]) as owner:
            assert (await owner.get("/api/holdqueue?status=all")).json()["messages"] == []

    _run(go())
    assert any(a["action"] == "holdqueue.expired" for a in db.list_audit_log(org["id"], limit=50))


def test_demo_messages_load_for_verified_northwind():
    org, users = _org()
    db.set_holdqueue_settings(org["id"], enabled=True, retention_days=30, user_id=None)
    other, other_users = _org("no-demo", "contoso.example")
    db.set_holdqueue_settings(other["id"], enabled=True, retention_days=30, user_id=None)

    async def go():
        async with _client(users["soc_admin"]["id"]) as admin:
            r = await admin.post("/api/holdqueue/demo")
            assert r.status_code == 200 and r.json()["held"] == 3
        async with _client(other_users["org_owner"]["id"]) as owner:
            assert (await owner.post("/api/holdqueue/demo")).status_code == 403

    _run(go())


def test_no_delivery_path_exists():
    assert holdqueue.DELIVERY_ENABLED is False
    src = (Path(holdqueue.__file__)).read_text(encoding="utf-8")
    assert "smtplib" not in src and "aiosmtplib" not in src
