"""v14 A1 mailbox intake: read-only access by default (nothing flagged, moved or deleted in the mailbox), FailSafe
remembers which messages it took, dedupe by Message-ID for mailbox sources, connection test, permissions, audit.
Offline: mocked IMAP / Graph / Gmail, no socket is opened.
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from app import db
from app.automation import cloud_intake, intake
from tests.automation_fixtures import load
from tests.test_automation_cases import FAKE_PW, FakeImap, _client, _isolated_env, _org, _passing_mail, _run  # noqa: F401
from tests.test_automation_cloud_intake import FakeGmail, FakeGraph, gmail_env, graph_env

_RealImap = intake.ImapMailbox
IMAP_ENV = {"FAILSAFE_INTAKE_IMAP_HOST": "imap.example", "FAILSAFE_INTAKE_IMAP_USER": "junk@northwind.example",
            "FAILSAFE_INTAKE_IMAP_PASSWORD": FAKE_PW, "FAILSAFE_INTAKE_IMAP_FOLDER": "Junk"}


class ReadOnlyImap(FakeImap):
    """FakeImap that also accepts a read-only SELECT and serves a configurable set of messages."""

    def __init__(self, store, messages=None):
        super().__init__(store)
        self.messages = messages

    def select(self, folder, readonly=False):
        self.store.setdefault("selected", []).append((folder, readonly))
        return ("OK", [b"3"])

    def uid(self, cmd, *args):
        if self.messages is None:
            return super().uid(cmd, *args)
        self.store.setdefault("cmds", []).append((cmd, args))
        if cmd == "SEARCH":
            return "OK", [" ".join(self.messages).encode()]
        if cmd == "FETCH":
            return "OK", [(b"x (BODY[] {1}", self.messages[args[0]]), b")"]
        return "OK", [b""]


def _no_writes(store):
    return [c for c in store.get("cmds", []) if c[0] in ("STORE", "COPY", "MOVE", "EXPUNGE")]


# ---------------------------------------------------------------- configuration

def test_read_only_is_the_default_and_only_an_explicit_value_turns_it_off():
    assert intake.env_read_only({}) is True
    for off in ("0", "false", "No", " off "):
        assert intake.env_read_only({"FAILSAFE_INTAKE_READ_ONLY": off}) is False
    assert intake.env_read_only({"FAILSAFE_INTAKE_READ_ONLY": "yes"}) is True
    assert intake.env_lookback_days({}) == 7
    assert intake.env_lookback_days({"FAILSAFE_INTAKE_LOOKBACK_DAYS": "500"}) == 90
    assert intake.env_lookback_days({"FAILSAFE_INTAKE_LOOKBACK_DAYS": "x"}) == 7
    cfg = intake.ImapConfig.from_env(IMAP_ENV)
    assert cfg.read_only and cfg.folder == "Junk"
    d = cfg.describe()
    assert d["read_only"] is True and d["lookback_days"] == 7 and FAKE_PW not in repr(d)
    managed = {k: v for k, v in graph_env().items() if k != "FAILSAFE_INTAKE_READ_ONLY"}
    assert cloud_intake.GraphConfig.from_env(managed).read_only is True
    gm = {k: v for k, v in gmail_env().items() if k != "FAILSAFE_INTAKE_READ_ONLY"}
    assert cloud_intake.GmailConfig.from_env(gm).describe()["read_only"] is True


# ---------------------------------------------------------------- read-only mailboxes never change the mailbox

def test_imap_read_only_searches_recent_mail_skips_known_and_changes_nothing():
    store = {}
    mb = intake.ImapMailbox(intake.ImapConfig.from_env(IMAP_ENV), factory=lambda: ReadOnlyImap(store))
    msgs = mb.fetch_new(skip=lambda ref: ref == "7")
    assert [m.ref for m in msgs] == ["8"]
    search = next(a for c, a in store["cmds"] if c == "SEARCH")
    assert search[1] == "SINCE" and "UNSEEN" not in search
    assert [a[0] for c, a in store["cmds"] if c == "FETCH"] == ["8"]          # the known message is not downloaded
    assert all("PEEK" in a[1] for c, a in store["cmds"] if c == "FETCH")
    mb.mark_processed("8")
    assert mb.release("8") == intake.READ_ONLY_RELEASE
    assert _no_writes(store) == [] and "expunged" not in store


def test_imap_connection_check_opens_the_folder_read_only_and_reads_no_message():
    store = {}
    mb = intake.ImapMailbox(intake.ImapConfig.from_env(IMAP_ENV), factory=lambda: ReadOnlyImap(store))
    info, err = intake.check_mailbox(mb)
    assert err is None and info == {"folder": "Junk", "messages": 3}
    assert store["selected"] == [('"Junk"', True)] and "cmds" not in store
    bad = intake.ImapMailbox(intake.ImapConfig.from_env(IMAP_ENV), factory=lambda: (_ for _ in ()).throw(OSError("x")))
    assert intake.check_mailbox(bad) == (None, "mailbox unavailable: OSError")


def test_graph_read_only_lists_recent_mail_and_never_marks_or_moves():
    fake = FakeGraph()
    env = {**graph_env(), "FAILSAFE_INTAKE_READ_ONLY": "1"}
    box = cloud_intake.GraphMailbox(cloud_intake.GraphConfig.from_env(env), transport=fake)
    assert [m.ref for m in box.fetch_new()] == ["AAMkMsg1"]
    listing = next(u for m, u, _ in fake.calls if urlsplit(u).path.endswith("/messages") and m == "GET")
    flt = parse_qs(urlsplit(listing).query)["$filter"][0]
    assert flt.startswith("receivedDateTime ge ") and "isRead" not in flt
    assert box.fetch_new(skip=lambda ref: True) == []
    box.mark_processed("AAMkMsg1")
    assert box.release("AAMkMsg1") == intake.READ_ONLY_RELEASE
    assert not [m for m, u, _ in fake.calls if m in ("PATCH", "POST", "PUT", "DELETE") and "oauth2" not in u]
    assert fake.moved == [] and fake.read == set()
    assert intake.check_mailbox(box) == ({"folder": "FailSafe-Quarantine", "mailbox": "quarantine@northwind.example"}, None)


def test_gmail_read_only_lists_recent_mail_and_never_relabels():
    fake = FakeGmail()
    env = {**gmail_env(), "FAILSAFE_INTAKE_READ_ONLY": "1", "FAILSAFE_INTAKE_LOOKBACK_DAYS": "3"}
    box = cloud_intake.GmailMailbox(cloud_intake.GmailConfig.from_env(env), transport=fake)
    assert [m.ref for m in box.fetch_new()] == ["18c0abc"]
    listing = next(u for m, u, _ in fake.calls if urlsplit(u).path.endswith("/messages") and m == "GET")
    assert parse_qs(urlsplit(listing).query)["q"] == ["newer_than:3d"]
    box.mark_processed("18c0abc")
    assert box.release("18c0abc") == intake.READ_ONLY_RELEASE and fake.modified == []


def test_graph_refused_sign_in_gives_a_safe_reason():
    fake = FakeGraph()
    fake.refuse = True
    box = cloud_intake.GraphMailbox(cloud_intake.GraphConfig.from_env(graph_env()), transport=fake)
    info, err = intake.check_mailbox(box)
    assert info is None and "refused the credentials" in err and password_free(err)


def password_free(text: str) -> bool:
    return all(v not in text for v in graph_env().values() if len(v) > 12)


# ---------------------------------------------------------------- the app: read-only polling

@pytest.fixture
def imap_org(monkeypatch):
    org, users = _org()
    for k, v in IMAP_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("FAILSAFE_INTAKE_ORG_ID", str(org["id"]))
    monkeypatch.delenv("FAILSAFE_INTAKE_READ_ONLY", raising=False)
    store = {"messages": {"7": load("reply_to_mismatch"), "8": _passing_mail()}}
    real = intake.ImapMailbox
    monkeypatch.setattr(intake, "ImapMailbox",
                        lambda cfg: real(cfg, factory=lambda: ReadOnlyImap(store, store["messages"])))
    return org, users, store


def test_read_only_poll_takes_each_message_once_and_never_touches_the_mailbox(imap_org):
    org, users, store = imap_org

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            first = (await eng.post("/api/automation/intake/poll")).json()
            assert first["fetched"] == 2 and first["created"] == 1
            second = (await eng.post("/api/automation/intake/poll")).json()
            assert second["fetched"] == 0 and second["created"] == 0         # remembered, not flagged in the mailbox
            cid = first["results"][0]["id"]
            d = (await eng.post(f"/api/automation/cases/{cid}/decide", json={"decision": "release"})).json()
            assert d["outcome"]["delivered"] is False and "read-only" in d["outcome"]["done"]
            page = (await eng.get("/automation/cases")).text
            assert "Read-only (nothing is flagged, moved or deleted)" in page and "Test connection" in page
            assert FAKE_PW not in page

    _run(go())
    assert _no_writes(store) == []
    assert [a[0] for c, a in store["cmds"] if c == "FETCH"] == ["7", "8"]       # each message downloaded once
    assert db.known_mailbox_refs(org["id"], "imap", ["7", "8", "9"]) == {"7", "8"}
    assert db.list_automation_cases(org["id"])[0]["mailbox_ref"] == "7"


def test_same_message_with_rewritten_headers_is_a_duplicate_from_the_mailbox_but_not_on_upload(imap_org):
    org, users, store = imap_org
    original = load("reply_to_mismatch")
    store["messages"].clear()
    store["messages"].update({"7": original, "9": b"X-Spam-Score: 7.1\r\n" + original})

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            res = (await eng.post("/api/automation/intake/poll")).json()
            assert [r["status"] for r in res["results"]] == ["created", "duplicate"]
            files = [("file", ("again.eml", b"X-Copy: 1\r\n" + original, "message/rfc822"))]
            up = (await eng.post("/api/automation/cases/ingest", files=files)).json()
            assert up["results"][0]["status"] == "created"                      # an analyst upload is always a new case

    _run(go())
    assert db.known_mailbox_refs(org["id"], "imap", ["7", "9"]) == {"7", "9"}


def test_mail_to_an_unverified_domain_is_rejected_and_remembered(imap_org):
    org, users, store = imap_org
    store["messages"].clear()
    store["messages"]["5"] = load("reply_to_mismatch").replace(b"northwind.example", b"elsewhere.example")

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            res = (await eng.post("/api/automation/intake/poll")).json()
            assert res["created"] == 0 and "not a verified domain" in res["results"][0]["error"]
            assert (await eng.post("/api/automation/intake/poll")).json()["fetched"] == 0

    _run(go())
    assert db.list_automation_cases(org["id"]) == []


# ---------------------------------------------------------------- connection test: permissions, scoping, audit

def test_connection_test_permissions_scope_and_audit(imap_org, monkeypatch):
    org, users, store = imap_org

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            r = await eng.post("/api/automation/intake/test")
            body = r.json()
            assert r.status_code == 200 and body["ok"] and body["folder"] == "Junk" and body["messages"] == 3
            assert body["mailbox"]["read_only"] is True and FAKE_PW not in r.text
        for role, code in (("org_owner", 200), ("soc_admin", 403), ("soc_analyst", 403), ("read_only", 403),
                           ("sys_admin", 403)):
            async with _client(users[role]["id"]) as c:
                assert (await c.post("/api/automation/intake/test")).status_code == code, role
        _, ou = _org("other-mb", "contoso.example")
        async with _client(ou["org_owner"]["id"]) as outsider:
            r = await outsider.post("/api/automation/intake/test")
            assert r.status_code == 403 and "another organisation" in r.json()["error"]

    _run(go())
    assert "cmds" not in store                                                   # no message read or changed
    log = [a for a in db.list_audit_log(org["id"], limit=50) if a["action"] == "automation.mailbox_test"]
    assert log and FAKE_PW not in repr(log)
    assert {"source": "imap", "ok": True, "error": None}.items() <= log[-1]["detail"].items()


def test_connection_test_reports_failures_and_missing_configuration(imap_org, monkeypatch):
    org, users, store = imap_org
    monkeypatch.setattr(intake, "ImapMailbox", lambda cfg: _RealImap(
        cfg, factory=lambda: (_ for _ in ()).throw(ConnectionRefusedError())))

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            r = await eng.post("/api/automation/intake/test")
            assert r.status_code == 502 and r.json()["ok"] is False and FAKE_PW not in r.text
            for k in IMAP_ENV:
                monkeypatch.delenv(k)
            r = await eng.post("/api/automation/intake/test")
            assert r.status_code == 409 and "FAILSAFE_INTAKE_IMAP_" in r.json()["error"]
            assert "No mailbox is connected" in (await eng.get("/automation/cases")).text

    _run(go())

