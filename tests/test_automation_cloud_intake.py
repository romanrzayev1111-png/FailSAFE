"""T28: quarantine intake from Microsoft 365 (Graph) and Gmail. Fake provider APIs, no network."""
from __future__ import annotations

import asyncio
import base64
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main
from app.automation import cloud_intake, intake
from tests.appsettings import password, setting
from tests.automation_fixtures import load
from tests.conftest import session_password_hash

RAW = load("display_name_spoof")          # failed DMARC, addressed to northwind.example


def graph_env():
    return {"FAILSAFE_INTAKE_GRAPH_TENANT_ID": "contoso-tenant.example", "FAILSAFE_INTAKE_GRAPH_CLIENT_ID": "app-1",
            "FAILSAFE_INTAKE_GRAPH_CLIENT_SECRET": password("graph_secret"),
            "FAILSAFE_INTAKE_GRAPH_MAILBOX": "quarantine@northwind.example",
            "FAILSAFE_INTAKE_READ_ONLY": "0"}       # these tests cover the managed mode; read-only: test_automation_mailbox_intake


def gmail_env():
    return {"FAILSAFE_INTAKE_GMAIL_CLIENT_ID": "gmail-app", "FAILSAFE_INTAKE_GMAIL_CLIENT_SECRET": password("gmail_secret"),
            "FAILSAFE_INTAKE_GMAIL_REFRESH_TOKEN": password("gmail_refresh"), "FAILSAFE_INTAKE_READ_ONLY": "0"}


class FakeGraph:
    def __init__(self):
        self.calls, self.token_calls, self.read, self.moved = [], 0, set(), []
        self.refuse = False

    def __call__(self, method, url, headers, body, timeout):
        assert timeout == cloud_intake.HTTP_TIMEOUT_SECONDS
        host = urlsplit(url).netloc
        assert host in ("login.microsoftonline.com", "graph.microsoft.com"), host
        self.calls.append((method, url, body))
        if "/oauth2/v2.0/token" in url:
            self.token_calls += 1
            if self.refuse:
                return 401, b""
            return 200, json.dumps({"access_token": password("graph_access"), "expires_in": 3600}).encode()
        assert headers["Authorization"] == "Bearer " + password("graph_access")
        path = urlsplit(url).path
        if path.endswith("/mailFolders"):
            return 200, json.dumps({"value": [{"id": "AAMkFolder1"}]}).encode()
        if path.endswith("/mailFolders/AAMkFolder1/messages"):
            items = [] if "AAMkMsg1" in self.read else [{"id": "AAMkMsg1"}, {"id": "bad id!"}]
            return 200, json.dumps({"value": items}).encode()
        if path.endswith("/messages/AAMkMsg1/$value"):
            return 200, RAW
        if method == "PATCH" and path.endswith("/messages/AAMkMsg1"):
            self.read.add("AAMkMsg1")
            return 200, b"{}"
        if method == "POST" and path.endswith("/messages/AAMkMsg1/move"):
            self.moved.append(json.loads(body))
            return 201, b'{"id": "AAMkMsg1-moved"}'
        return 404, b"{}"


class FakeGmail:
    def __init__(self):
        self.calls, self.modified = [], []

    def __call__(self, method, url, headers, body, timeout):
        host = urlsplit(url).netloc
        assert host in ("oauth2.googleapis.com", "gmail.googleapis.com"), host
        self.calls.append((method, url, body))
        if host == "oauth2.googleapis.com":
            form = parse_qs(body.decode())
            assert form["grant_type"] == ["refresh_token"]
            return 200, json.dumps({"access_token": password("gmail_access"), "expires_in": 3600}).encode()
        path = urlsplit(url).path
        if path.endswith("/labels"):
            return 200, json.dumps({"labels": [{"id": "INBOX", "name": "INBOX"},
                                               {"id": "Label_7", "name": "FailSafe-Quarantine"}]}).encode()
        if path.endswith("/messages") and method == "GET":
            assert parse_qs(urlsplit(url).query)["labelIds"] == ["Label_7"]
            return 200, json.dumps({"messages": [{"id": "18c0abc"}, {"id": "../../x"}]}).encode()
        if path.endswith("/messages/18c0abc"):
            return 200, json.dumps({"raw": base64.urlsafe_b64encode(RAW).decode().rstrip("=")}).encode()
        if path.endswith("/messages/18c0abc/modify"):
            self.modified.append(json.loads(body))
            return 200, b"{}"
        return 404, b"{}"


# ---------------------------------------------------------------- configuration

def test_sources_are_off_unless_fully_configured_and_never_show_secrets():
    assert intake.intake_config({}) is None
    partial = dict(graph_env())
    del partial["FAILSAFE_INTAKE_GRAPH_CLIENT_SECRET"]
    assert cloud_intake.GraphConfig.from_env(partial) is None
    assert cloud_intake.GraphConfig.from_env({**graph_env(), "FAILSAFE_INTAKE_GRAPH_MAILBOX": "not an address"}) is None
    assert cloud_intake.GraphConfig.from_env({**graph_env(), "FAILSAFE_INTAKE_GRAPH_TENANT_ID": "a/b?c"}) is None
    g = cloud_intake.GraphConfig.from_env(graph_env())
    m = cloud_intake.GmailConfig.from_env(gmail_env())
    for cfg, secrets in ((g, [password("graph_secret")]), (m, [password("gmail_secret"), password("gmail_refresh")])):
        shown = json.dumps(cfg.describe()) + repr(cfg)
        assert not any(s in shown for s in secrets)


def test_one_source_at_a_time_imap_then_graph_then_gmail():
    imap = {"FAILSAFE_INTAKE_IMAP_HOST": "imap.northwind.example", "FAILSAFE_INTAKE_IMAP_USER": "q",
            "FAILSAFE_INTAKE_IMAP_PASSWORD": setting("imap_password")}
    assert isinstance(intake.intake_config({**imap, **graph_env(), **gmail_env()}), intake.ImapConfig)
    assert isinstance(intake.intake_config({**graph_env(), **gmail_env()}), cloud_intake.GraphConfig)
    assert isinstance(intake.intake_config(gmail_env()), cloud_intake.GmailConfig)
    assert intake.mailbox_for(cloud_intake.GraphConfig.from_env(graph_env())).name == "graph"
    assert intake.mailbox_for(cloud_intake.GmailConfig.from_env(gmail_env())).name == "gmail"


# ---------------------------------------------------------------- Microsoft 365

def test_graph_fetch_mark_and_release_move_the_original():
    fake = FakeGraph()
    box = cloud_intake.GraphMailbox(cloud_intake.GraphConfig.from_env(graph_env()), transport=fake)
    msgs = box.fetch_new()
    assert [m.ref for m in msgs] == ["AAMkMsg1"] and msgs[0].raw == RAW           # the malformed id is skipped
    box.mark_processed("AAMkMsg1")
    assert box.fetch_new() == []                                                  # read mail is not taken again
    assert box.release("AAMkMsg1") is None and fake.moved == [{"destinationId": "inbox"}]
    assert box.release("../other") == "invalid mailbox reference"
    assert fake.token_calls == 1                                                  # the token is cached
    assert not any(m in ("PUT", "DELETE") or "sendMail" in u for m, u, _ in fake.calls)   # never sends mail


def test_graph_refused_credentials_raise_without_the_secret_and_fetch_from_reports_it():
    fake = FakeGraph()
    fake.refuse = True
    box = cloud_intake.GraphMailbox(cloud_intake.GraphConfig.from_env(graph_env()), transport=fake)
    with pytest.raises(cloud_intake.CloudMailboxError) as err:
        box.fetch_new()
    assert password("graph_secret") not in str(err.value)
    msgs, error = intake.fetch_from(box)
    assert msgs == [] and error.startswith("mailbox unavailable: Microsoft") and "refused the credentials" in error
    assert password("graph_secret") not in error
    assert box.release("AAMkMsg1").startswith("release failed")


# ---------------------------------------------------------------- Gmail

def test_gmail_fetch_mark_and_release_relabel_the_original():
    fake = FakeGmail()
    box = cloud_intake.GmailMailbox(cloud_intake.GmailConfig.from_env(gmail_env()), transport=fake)
    msgs = box.fetch_new()
    assert [m.ref for m in msgs] == ["18c0abc"] and msgs[0].raw == RAW           # the path-like id is skipped
    box.mark_processed("18c0abc")
    assert box.release("18c0abc") is None
    assert fake.modified == [{"removeLabelIds": ["UNREAD"]},
                             {"addLabelIds": ["INBOX"], "removeLabelIds": ["Label_7"]}]
    assert box.release("x/y") == "invalid mailbox reference"
    assert not any("send" in u for _, u, _ in fake.calls)


# ---------------------------------------------------------------- the app: poll, case, live release, scoping

@pytest.fixture
def orgs(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "cloud.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    for k in ("HOST", "USER", "PASSWORD"):
        monkeypatch.delenv(f"FAILSAFE_INTAKE_IMAP_{k}", raising=False)
    db.init_db()
    out = {}
    for slug in ("cloud-a", "cloud-b"):
        org = db.create_org(slug, slug)
        db.upsert_verified_domain(org["id"], "northwind.example" if slug == "cloud-a" else "contoso.example",
                                  seeded_demo=False)
        users = {}
        for r in db.list_roles(org["id"]):
            u, err = db.create_org_user(org["id"], f"{r['slug']}@{slug}.example", r["name"], session_password_hash(),
                                        role_id=r["id"], must_change_password=False)
            assert err is None
            users[r["slug"]] = u
        out[slug] = (org, users)
    for k, v in graph_env().items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("FAILSAFE_INTAKE_ORG_ID", str(out["cloud-a"][0]["id"]))
    fake = FakeGraph()
    monkeypatch.setattr(cloud_intake, "urllib_transport", fake)
    return out, fake


def _client(uid):
    c = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw, csrf, _ = auth.create_session(uid)
    c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
    c.headers["X-CSRF-Token"] = csrf
    return c


def test_graph_poll_opens_a_case_and_live_release_moves_the_message(orgs):
    out, fake = orgs
    org, users = out["cloud-a"]
    _, other = out["cloud-b"]
    db.set_automation_settings(org["id"], {"intake_enabled": True, "shadow_mode": False}, None)

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            info = (await eng.get("/api/automation/settings")).json()["intake"]["mailbox"]
            assert info["source"] == "graph" and password("graph_secret") not in json.dumps(info)
            r = (await eng.post("/api/automation/intake/poll")).json()
            assert r["created"] == 1 and r["error"] is None
            again = (await eng.post("/api/automation/intake/poll")).json()
            assert again["fetched"] == 0                                         # marked read, not taken twice
            case = (await eng.get("/api/automation/cases?status=all")).json()["cases"][0]
            assert case["source"] == "graph" and case["mailbox_ref"] == "AAMkMsg1"
            if case["status"] != "released":                                     # engine may block in live mode
                d = await eng.post(f"/api/automation/cases/{case['id']}/decide", json={"decision": "release"})
                assert d.status_code == 200 and d.json()["outcome"]["delivered"] is True
            assert fake.moved == [{"destinationId": "inbox"}]
        async with _client(users["read_only"]["id"]) as ro:
            assert (await ro.post("/api/automation/intake/poll")).status_code == 403
        async with _client(other["org_owner"]["id"]) as foreign:
            db.set_automation_settings(out["cloud-b"][0]["id"], {"intake_enabled": True}, None)
            r = await foreign.post("/api/automation/intake/poll")
            assert r.status_code == 403 and "another organisation" in r.json()["error"]

    asyncio.run(go())
    created = [a for a in db.list_audit_log(org["id"], limit=100) if a["action"] == "automation.case_created"]
    assert created and created[0]["detail"]["source"] == "graph"


def test_cases_page_names_the_configured_source(orgs):
    out, _ = orgs
    org, users = out["cloud-a"]

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            page = (await eng.get("/automation/cases")).text
            assert "Microsoft 365 · quarantine@northwind.example · FailSafe-Quarantine" in page
            assert password("graph_secret") not in page

    asyncio.run(go())
