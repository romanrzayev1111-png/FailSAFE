"""T11 mail intake + Cases tab: intake rules, mocked quarantine mailbox, case lifecycle, hold-queue link,
permission matrix, IDOR across organisations, audit trail. Offline: no DNS, no IMAP server, no SMTP.
"""
from __future__ import annotations

import asyncio
import sqlite3

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main, rbac, smtp_demo
from app.automation import contract, intake
from tests.appsettings import setting
from tests.automation_fixtures import NAMES, load
from tests.conftest import session_password_hash

# Credentials come from tests/appsettings.test.json (git-ignored), never from the code.
FAKE_PW = setting("imap_password")
TEST_SECRET_KEY = setting("secret_key")



@pytest.fixture(autouse=True)
def _isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "automation.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    for k in ("HOST", "USER", "PASSWORD"):
        monkeypatch.delenv(f"FAILSAFE_INTAKE_IMAP_{k}", raising=False)
    db.init_db()


def _run(coro):
    return asyncio.run(coro)


def _client(user_id: int) -> AsyncClient:
    c = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw, csrf, _ = auth.create_session(user_id)
    c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
    c.headers["X-CSRF-Token"] = csrf
    return c


def _org(slug: str = "auto-org", domain: str = "northwind.example", intake_on: bool = True):
    org = db.create_org(f"{slug} name", slug)
    db.upsert_verified_domain(org["id"], domain, seeded_demo=False)
    users = {}
    for rslug, r in {r["slug"]: r for r in db.list_roles(org["id"])}.items():
        u, err = db.create_org_user(org["id"], f"{rslug}@{slug}.example", r["name"], session_password_hash(),
                                    role_id=r["id"], must_change_password=False)
        assert err is None
        users[rslug] = u
    if intake_on:
        db.set_automation_settings(org["id"], {"intake_enabled": True}, None)
    return org, users


def _files(*items):
    return [("file", (name, data, "message/rfc822")) for name, data in items]


def _passing_mail() -> bytes:
    return load("benign").replace(b"spf=fail", b"spf=pass").replace(b"dkim=fail", b"dkim=pass").replace(b"dmarc=fail", b"dmarc=pass")


# ---------------------------------------------------------------- intake rules

@pytest.mark.parametrize("name", NAMES)
def test_every_fixture_is_accepted_by_intake(name):
    assert intake.intake_decision(contract.parse_message(load(name))) is None


def test_passing_or_broken_mail_is_not_taken_in():
    assert "only mail that failed" in intake.intake_decision(contract.parse_message(_passing_mail()))
    assert intake.intake_decision(contract.parse_message(b"")) == "empty message"
    no_rcpt = load("display_name_spoof").replace(b"Delivered-To: finance@northwind.example\r\n", b"").replace(
        b"To: finance@northwind.example", b"To: undisclosed")
    assert "no recipient" in intake.intake_decision(contract.parse_message(no_rcpt))


def test_held_message_fields_match_the_hold_queue_store():
    f = intake.held_message_fields(contract.parse_message(load("benign_attachment")))
    assert f["rcpt"] == "finance@northwind.example" and f["dmarc"] == "fail"
    assert f["attachments"][0]["filename"] == "delivery-schedule.txt" and "data" not in f["attachments"][0]


# ---------------------------------------------------------------- quarantine mailbox (mocked IMAP)

class FakeImap:
    """Records every IMAP command; serves two messages. No socket is ever opened."""

    def __init__(self, store):
        self.store = store

    def login(self, user, pw):
        self.store["login"] = (user, pw)

    def select(self, folder):
        self.store.setdefault("selected", []).append(folder)
        return ("OK", [b"2"])

    def uid(self, cmd, *args):
        self.store.setdefault("cmds", []).append((cmd, args))
        if cmd == "SEARCH":
            return "OK", [b"7 8 x"]
        if cmd == "FETCH":
            raw = load("reply_to_mismatch") if args[0] == "7" else _passing_mail()
            return "OK", [(b"7 (BODY[] {123}", raw), b")"]
        return "OK", [b""]

    def expunge(self):
        self.store["expunged"] = True

    def logout(self):
        self.store["logout"] = self.store.get("logout", 0) + 1


def test_imap_config_only_from_env_and_never_shows_password():
    assert intake.ImapConfig.from_env({}) is None
    assert intake.ImapConfig.from_env({"FAILSAFE_INTAKE_IMAP_HOST": "imap.example", "FAILSAFE_INTAKE_IMAP_USER": "q"}) is None
    cfg = intake.ImapConfig.from_env({"FAILSAFE_INTAKE_IMAP_HOST": "imap.example", "FAILSAFE_INTAKE_IMAP_USER": "q@x.example",
                                      "FAILSAFE_INTAKE_IMAP_PASSWORD": FAKE_PW, "FAILSAFE_INTAKE_POLL_SECONDS": "1"})
    assert cfg.poll_seconds == 15 and cfg.port == 993
    assert FAKE_PW not in repr(cfg.describe())


def test_imap_mailbox_fetch_mark_and_release_use_the_mailbox_only():
    store = {}
    cfg = intake.ImapConfig(host="imap.example", user="q", password=FAKE_PW)
    mb = intake.ImapMailbox(cfg, factory=lambda: FakeImap(store))
    msgs = mb.fetch_new()
    assert [m.ref for m in msgs] == ["7", "8"]                      # "x" is not a valid UID and is skipped
    mb.mark_processed("7")
    assert ("STORE", ("7", "+FLAGS", "(\\Seen)")) in store["cmds"]
    assert mb.release("7") is None
    assert ("COPY", ("7", '"INBOX"')) in store["cmds"] and store["expunged"]
    assert mb.release("7; DROP") == "invalid mailbox reference"
    bad = intake.ImapMailbox(cfg, factory=lambda: (_ for _ in ()).throw(OSError("down")))
    assert intake.fetch_from(bad) == ([], "mailbox unavailable: OSError")


def test_poll_endpoint_opens_cases_from_mocked_mailbox(monkeypatch):
    org, users = _org()
    store = {}
    monkeypatch.setenv("FAILSAFE_INTAKE_IMAP_HOST", "imap.example")
    monkeypatch.setenv("FAILSAFE_INTAKE_IMAP_USER", "quarantine@northwind.example")
    monkeypatch.setenv("FAILSAFE_INTAKE_IMAP_PASSWORD", FAKE_PW)
    monkeypatch.setenv("FAILSAFE_INTAKE_ORG_ID", str(org["id"]))
    monkeypatch.setenv("FAILSAFE_INTAKE_READ_ONLY", "0")          # managed mode: flags taken mail as seen
    real = intake.ImapMailbox
    monkeypatch.setattr(intake, "ImapMailbox", lambda cfg: real(cfg, factory=lambda: FakeImap(store)))

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            r = await eng.post("/api/automation/intake/poll")
            body = r.json()
            assert r.status_code == 200 and body["fetched"] == 2 and body["created"] == 1
            assert [x["status"] for x in body["results"]] == ["created", "rejected"]
            page = (await eng.get("/automation/cases")).text
            assert "quarantine@northwind.example" in page and FAKE_PW not in page
        other, ou = _org("other-poll", "other.example")
        async with _client(ou["org_owner"]["id"]) as outsider:
            assert (await outsider.post("/api/automation/intake/poll")).status_code == 403

    _run(go())
    assert ("STORE", ("7", "+FLAGS", "(\\Seen)")) in store["cmds"]
    case = db.list_automation_cases(org["id"])[0]
    assert case["source"] == "imap" and case["mailbox_ref"] == "7"
    log = db.list_audit_log(org["id"], limit=50)
    assert any(a["action"] == "automation.case_created" for a in log)
    assert FAKE_PW not in repr(log)


# ---------------------------------------------------------------- HTTP flow

def test_intake_off_by_default_then_cases_open_and_are_decided(monkeypatch):
    sent = []
    monkeypatch.setattr(smtp_demo, "run_local_demo", lambda *a, **k: sent.append(a))
    org, users = _org(intake_on=False)

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            assert (await eng.post("/api/automation/cases/ingest", files=_files(("a.eml", load("benign"))))).status_code == 409
            assert (await eng.put("/api/automation/settings", json={"intake_enabled": True})).status_code == 200
            assert (await eng.put("/api/automation/settings", json={"imap_host": "x"})).status_code == 400
            assert (await eng.put("/api/automation/settings", json={"intake_enabled": "yes"})).status_code == 400
            r = await eng.post("/api/automation/cases/ingest", files=_files(
                ("a.eml", load("reply_to_mismatch")), ("pass.eml", _passing_mail()),
                ("other.eml", load("benign").replace(b"finance@northwind.example", b"x@not-ours.example")), ("bad.eml", b"")))
            res = r.json()
            assert r.status_code == 200 and res["created"] == 1
            assert [x["status"] for x in res["results"]] == ["created", "rejected", "rejected", "rejected"]
            assert "not a verified domain" in res["results"][2]["error"]
            again = (await eng.post("/api/automation/cases/ingest", files=_files(("a.eml", load("reply_to_mismatch"))))).json()
            assert again["results"][0]["status"] == "duplicate"
            cid = res["results"][0]["id"]
            demo = (await eng.post("/api/automation/cases/demo")).json()
            assert demo["created"] == len(NAMES) - 2               # reply_to already a case; EICAR is test-only

            lst = (await eng.get("/api/automation/cases?status=all")).json()
            assert lst["counts"]["review"] == len(NAMES) - 1 and "summary" not in lst["cases"][0]   # triaged on arrival (shadow)
            det = (await eng.get(f"/api/automation/cases/{cid}")).json()["case"]
            assert det["summary"]["reply_to"] == ["fabrikam.billing.team@freemail.example"]
            assert any(k == "Reply-To" for k, _ in det["headers"]) and det["events"][0]["kind"] == "created"
            assert (await eng.get("/api/automation/cases?status=bogus")).status_code == 400

            people = (await eng.get("/api/automation/assignees")).json()["users"]
            assert users["security_engineer"]["id"] in [u["id"] for u in people]
            assert users["soc_admin"]["id"] not in [u["id"] for u in people]      # no triage.decide
            r = await eng.post(f"/api/automation/cases/{cid}/assign", json={"user_id": users["soc_admin"]["id"]})
            assert r.status_code == 400
            r = await eng.post(f"/api/automation/cases/{cid}/assign", json={"user_id": users["security_engineer"]["id"]})
            assert r.status_code == 200 and r.json()["case"]["assigned_email"].startswith("security_engineer@")

            assert (await eng.post(f"/api/automation/cases/{cid}/decide", json={"decision": "deliver"})).status_code == 400
            r = await eng.post(f"/api/automation/cases/{cid}/decide", json={"decision": "release", "note": "known  supplier"})
            body = r.json()
            assert r.status_code == 200 and body["case"]["status"] == "released" and body["case"]["decision_note"] == "known supplier"
            assert "finance@northwind.example" in body["notice"] and body["outcome"]["delivered"] is False
            assert (await eng.post(f"/api/automation/cases/{cid}/decide", json={"decision": "block"})).status_code == 409

            held_id = det["held_message_id"]
            assert db.get_held_message(org["id"], held_id)["status"] == "release_approved"
            blk = next(c for c in lst["cases"] if c["id"] != cid)
            r = await eng.post(f"/api/automation/cases/{blk['id']}/decide", json={"decision": "block"})
            assert r.status_code == 200 and r.json()["outcome"]["evidence_days"] == 90

    _run(go())
    assert sent == []
    actions = {a["action"] for a in db.list_audit_log(org["id"], limit=300)}
    assert {"automation.settings", "automation.case_created", "automation.case_assigned",
            "automation.case_release", "automation.case_block"} <= actions


def test_hold_queue_messages_open_as_cases_and_hold_queue_defers_to_the_case():
    org, users = _org()
    db.set_holdqueue_settings(org["id"], enabled=True, retention_days=30, user_id=None)
    raw = load("display_name_spoof")
    from app import holdqueue
    mid, err = db.add_held_message(org["id"], holdqueue.parse_message(raw), raw, source="test", retention_days=30)
    assert err is None

    async def go():
        async with _client(users["org_owner"]["id"]) as owner:
            page = (await owner.get("/hold-queue")).text
            assert 'id="hqd-auto"' in page
            r = await owner.post(f"/api/automation/cases/from-held/{mid}")
            assert r.status_code == 200
            cid = r.json()["id"]
            assert (await owner.post(f"/api/automation/cases/from-held/{mid}")).status_code == 409
            r = await owner.post(f"/api/holdqueue/{mid}/release", json={})
            assert r.status_code == 409 and r.json()["case_id"] == cid
            assert (await owner.post("/api/automation/cases/from-held/99999")).status_code == 404
        async with _client(users["soc_analyst"]["id"]) as analyst:
            assert 'id="hqd-auto"' not in (await analyst.get("/hold-queue")).text

    _run(go())


# ---------------------------------------------------------------- permission matrix and IDOR

def test_permission_matrix_for_every_default_role():
    org, users = _org()
    raw = load("lookalike_sender")
    pm = contract.parse_message(raw)
    cid, _ = db.add_automation_case(org["id"], pm.summary(), source="test", held_message_id=None)

    async def go():
        for rslug, user in users.items():
            held = db.user_permissions(user["id"])
            async with _client(user["id"]) as c:
                overview = await c.get("/")
                if overview.status_code == 200:
                    assert ('href="/automation/cases"' in overview.text) == ("automation.view" in held), rslug
                checks = [
                    ("automation.view", await c.get("/automation/cases")),
                    ("automation.view", await c.get("/api/automation/cases")),
                    ("automation.view", await c.get(f"/api/automation/cases/{cid}")),
                    ("automation.view", await c.get("/api/automation/stats")),
                    ("automation.view", await c.get("/api/automation/settings")),
                    ("automation.run", await c.get("/api/automation/assignees")),
                    ("automation.run", await c.post("/api/automation/cases/ingest", files=_files((f"{rslug}.eml", raw)))),
                    ("automation.run", await c.post(f"/api/automation/cases/{cid}/assign", json={"user_id": None})),
                    ("automation.manage", await c.put("/api/automation/settings", json={"intake_enabled": True})),
                    ("triage.decide", await c.post(f"/api/automation/cases/{cid}/decide", json={"decision": "review"})),
                ]
                for perm, resp in checks:
                    if perm in held:
                        assert resp.status_code == 200, (rslug, perm, resp.status_code, resp.text[:200])
                    else:
                        assert resp.status_code == 403, (rslug, perm, resp.status_code)

    _run(go())
    denied = [a for a in db.list_audit_log(org["id"], limit=500) if a["action"] == "authz.denied"]
    assert denied


def test_other_organisation_cannot_see_or_touch_cases():
    org, users = _org()
    other, ou = _org("intruder-org", "intruder.example")
    cid, _ = db.add_automation_case(org["id"], contract.parse_message(load("benign")).summary(), source="test",
                                    held_message_id=None)

    async def go():
        async with _client(ou["org_owner"]["id"]) as outsider:
            assert (await outsider.get(f"/api/automation/cases/{cid}")).status_code == 404
            assert (await outsider.post(f"/api/automation/cases/{cid}/decide", json={"decision": "release"})).status_code == 404
            assert (await outsider.post(f"/api/automation/cases/{cid}/assign", json={"user_id": None})).status_code == 404
            assert (await outsider.get("/api/automation/cases?status=all")).json()["cases"] == []
            r = await outsider.post("/api/automation/cases/demo")
            assert r.status_code == 403                                   # northwind.example is not theirs
        async with _client(users["org_owner"]["id"]) as owner:
            r = await owner.post(f"/api/automation/cases/{cid}/assign", json={"user_id": ou["org_owner"]["id"]})
            assert r.status_code == 404                                   # cannot assign a user of another org

    _run(go())
    assert db.get_automation_case(org["id"], cid)["status"] == "new"


# ---------------------------------------------------------------- statistics for reports (Pair C)

def test_stats_count_engine_versus_human_disagreement():
    org, _ = _org()
    ids = []
    for name in ("benign", "reply_to_mismatch", "lookalike_sender", "url_mismatch"):
        cid, _ = db.add_automation_case(org["id"], contract.parse_message(load(name)).summary(), source="test",
                                        held_message_id=None)
        ids.append(cid)
    plan = [("block", "release", "released"), ("block", "block", "blocked"), ("release", "block", "blocked"), ("review", None, None)]
    for cid, (engine, human, status) in zip(ids, plan):
        db.update_automation_case(org["id"], cid, engine_action=engine, verdict="suspicious", score=50)
        if human:
            assert db.decide_automation_case(org["id"], cid, decision=human, status=status, actor_email="t", note="") is None
    s = db.automation_case_stats(org["id"])
    assert s["total"] == 4 and s["blocked"] == 2 and s["released"] == 1 and s["open"] == 1
    assert s["human_decided"] == 3 and s["false_positives"] == 1 and s["false_negatives"] == 1 and s["agreements"] == 1
    assert s["fp_rate"] == pytest.approx(0.333, abs=0.001)
    assert db.automation_case_stats(org["id"], "2999-01-01")["total"] == 0


def test_new_permissions_are_backfilled_once_for_existing_orgs():
    assert {"triage.decide", "analysis.submit"} <= rbac.ALL_PERMISSIONS_SET
    org, _ = _org("legacy-auto", "legacy-auto.example")
    with sqlite3.connect(db.db_path()) as conn:
        conn.execute("DELETE FROM role_permissions WHERE permission IN ('triage.decide', 'analysis.submit')")
        conn.execute("DELETE FROM auth_meta WHERE key LIKE 'perm_backfill:%'")
    db.init_db()
    roles = {r["slug"]: set(r["permissions"]) for r in db.list_roles(org["id"])}
    assert {"triage.decide", "analysis.submit"} <= roles["org_owner"] and "triage.decide" in roles["security_engineer"]
    assert "triage.decide" not in roles["soc_analyst"] and "triage.decide" not in roles["read_only"]


def test_cases_page_checkbox_labels_wrap_inside_the_side_panels():
    """Long settings and AI analyst labels must wrap; nowrap widened the whole Cases page at 1280 and 1440 px."""
    import re
    from pathlib import Path

    css = (Path(__file__).resolve().parent.parent / "app" / "static" / "failsafe.css").read_text(encoding="utf-8")
    rule = re.search(r"^([^{\n]*\.fs-check)\s*\{[^}]*white-space:\s*normal", css, re.M)
    assert rule and "#ac-settings .fs-check" in rule.group(1) and "#ac-ai .fs-check" in rule.group(1)
