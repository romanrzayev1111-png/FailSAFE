"""T15 workflow map: playbook view, per-case run view, the node data it draws from, permissions and IDOR. Offline."""
from __future__ import annotations

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main
from tests.appsettings import setting
from tests.conftest import session_password_hash

# Credentials come from tests/appsettings.test.json (git-ignored), never from the code.
FAKE_PW = setting("imap_password")
TEST_SECRET_KEY = setting("secret_key")



@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "workflow.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    db.init_db()


def _org(slug, domain):
    org = db.create_org(f"{slug} org", slug)
    db.upsert_verified_domain(org["id"], domain, seeded_demo=False)
    users = {}
    for r in db.list_roles(org["id"]):
        u, err = db.create_org_user(org["id"], f"{r['slug']}@{slug}.example", r["name"], session_password_hash(),
                                    role_id=r["id"], must_change_password=False)
        assert err is None
        users[r["slug"]] = u
    db.set_automation_settings(org["id"], {"intake_enabled": True}, None)
    return org, users


def _client(uid):
    c = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw, csrf, _ = auth.create_session(uid)
    c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
    c.headers["X-CSRF-Token"] = csrf
    return c


def test_workflow_map_playbook_and_case_views(env):
    org, users = _org("wf", "northwind.example")
    other, ou = _org("wf-other", "other.example")

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            await eng.post("/api/automation/cases/demo")
            cid = db.list_automation_cases(org["id"])[0]["id"]
            page = await eng.get("/automation/workflow")
            assert page.status_code == 200 and 'id="wf-map"' in page.text and 'data-case=""' in page.text
            assert '"default-workflow"' in page.text and 'href="/automation/workflow"' in page.text   # A4: the graph
            case_page = await eng.get(f"/automation/workflow?case={cid}")
            assert case_page.status_code == 200 and f'data-case="{cid}"' in case_page.text
            assert (await eng.get("/automation/workflow?case=abc")).status_code == 200          # ignored, playbook view
            assert (await eng.get("/automation/workflow?case=999999")).status_code == 404
            runs = (await eng.get(f"/api/automation/cases/{cid}/runs")).json()["runs"]
            nodes = runs[0]["run"]["nodes"]
            assert [n["analyser"] for n in nodes] == ["header", "content", "url", "sender_domain", "attachment", "ai"]
            for n in nodes:                                             # what each map node shows (T15 / Pair B support)
                assert {"status", "duration_ms", "findings", "points", "attempts"} <= set(n)
            assert {s["id"] for s in runs[0]["run"]["steps"]} == {"parse", "analyse", "score", "decide", "act"}
        async with _client(ou["org_owner"]["id"]) as outsider:
            assert (await outsider.get(f"/automation/workflow?case={cid}")).status_code == 404
        async with _client(users["soc_analyst"]["id"]) as analyst:
            assert (await analyst.get("/automation/workflow")).status_code == 403
            assert 'href="/automation/workflow"' not in (await analyst.get("/")).text
        async with _client(users["read_only"]["id"]) as ro:
            assert (await ro.get(f"/automation/workflow?case={cid}")).status_code == 200

    asyncio.run(go())


def test_cases_page_links_to_the_workflow_map_and_analyser_anchors():
    html = (main.APP_DIR / "templates" / "automation_cases.html").read_text(encoding="utf-8")
    assert "/automation/workflow?case=" in html and "analyser-${name}" in html and "#analyser-" in html
