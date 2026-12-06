import asyncio
import json
import socket

import pytest

from app import db
from app.automation import contract, url
from tests.appsettings import setting
from tests.automation_fixtures import load
from tests.test_automation_sandbox import _audits, _client
from tests.test_automation_sandbox import orgs as orgs


def analyse(raw, *, offline=True):
    msg = contract.parse_message(raw)
    return url.make_analyzer().analyze(msg, contract.AnalysisContext(org_domains=["northwind.example"], offline=offline))


def test_mismatch_no_network_and_defanged(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    signals = analyse(load("url_mismatch"))
    mismatch = next(s for s in signals if s.name == "link_mismatch")
    assert mismatch.severity == "high" and "portal[.]northwind[.]example" in mismatch.evidence
    assert all("http://" not in s.evidence and "https://" not in s.evidence for s in signals)


def _html(body):
    return ("From: a@partner.example\r\nTo: finance@northwind.example\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
            "Content-Type: text/html; charset=utf-8\r\n\r\n" + body).encode()


def test_mailto_links_are_skipped_not_unanalysed():
    # review fix: an e-mail link (signatures, "contact us") must not force every message to review
    signals = analyse(_html('<a href="mailto:help@partner.example">help@partner.example</a>'))
    assert not any(s.not_analysed for s in signals)


@pytest.mark.parametrize("href,text,flagged", [
    ("https://www.example.com/x", "example.com", False),                      # www. of the same site
    ("https://portal.northwind.example/a", "northwind.example", False),       # subdomain of the same organisation
    ("https://evil.example/login", "northwind.example", True),                # a different site
])
def test_link_mismatch_compares_the_organisation_not_the_exact_host(href, text, flagged):
    signals = analyse(_html(f'<a href="{href}">{text}</a>'))
    assert any(s.name == "link_mismatch" for s in signals) is flagged


@pytest.mark.parametrize("value,expected", [
    ("https://tinyurl.com/doc", "url_shortener"), ("https://192.0.2.1/path", "ip_link"),
    ("https://nоrthwind.example/", "mixed_script_label"), ("https://northwlnd.example", "org_lookalike"),
])
def test_indicators(value, expected):
    raw, error = url.url_to_eml(value)
    assert not error and expected in {s.name for s in analyse(raw)}


def test_normalization_age_and_invalid_input(monkeypatch):
    assert url.normalize("HTTPS://Portal.Example.:443/path#section") == ("https://portal.example/path", "portal.example")
    for value in ["https://a.example:bad/", "ftp://file.example", "https://[bad", "https://a.example b"]:
        assert url.url_to_eml(value)[1]
    monkeypatch.setattr(url.reputation, "_eval_domain_age", lambda *a, **kw: {"status": "AT_RISK"})
    assert "young_domain" in {s.name for s in analyse(url.url_to_eml("host.example")[0])}


@pytest.mark.parametrize("status,body,expected", [
    (200, {"query_status": "ok", "url": "http://127.0.0.1/private"}, "feed_match"),
    (200, {"query_status": "no_results"}, "feed_no_record"), (503, {}, "not_analysed"),
    (302, {}, "not_analysed"), (200, {"query_status": "ok"}, "not_analysed"),
])
def test_feed_transport_cannot_follow_mail_url(monkeypatch, status, body, expected):
    targets = []

    class Connection:
        def __init__(self, host, *, timeout):
            targets.append(host)
            assert timeout == 3

        def request(self, method, path, data, headers):
            assert (method, path) == ("POST", "/v1/url/")
            assert "127.0.0.1" in data

        def getresponse(self):
            return self

        def read(self, limit):
            return json.dumps(body).encode()

        def close(self):
            pass

    Connection.status = status
    monkeypatch.setenv("FAILSAFE_URLHAUS_KEY", setting("sandbox_token"))
    monkeypatch.setattr(url, "_next_lookup", 0)
    monkeypatch.setattr(url.http.client, "HTTPSConnection", Connection)
    raw, _ = url.url_to_eml("http://127.0.0.1/private")
    signals = analyse(raw, offline=False)
    assert expected in {s.name for s in signals}
    assert targets == ["urlhaus-api.abuse.ch"]


def test_feed_lookup_never_sends_the_query_string(monkeypatch):
    # review follow-up: a query string can carry personal tokens (password-reset links); only scheme, host and path go out
    sent = []

    class Connection:
        status = 200

        def __init__(self, host, *, timeout):
            pass

        def request(self, method, path, data, headers):
            sent.append(data)

        def getresponse(self):
            return self

        def read(self, limit):
            return json.dumps({"query_status": "ok", "url": "https://files.example/reset?token=other"}).encode()

        def close(self):
            pass

    monkeypatch.setenv("FAILSAFE_URLHAUS_KEY", setting("sandbox_token"))
    monkeypatch.setattr(url, "_next_lookup", 0)
    monkeypatch.setattr(url.http.client, "HTTPSConnection", Connection)
    raw, _ = url.url_to_eml("https://files.example/reset?token=private-value&user=finance%40northwind.example")
    signals = analyse(raw, offline=False)
    assert len(sent) == 1 and "token" not in sent[0] and "northwind" not in sent[0] and "files.example" in sent[0]
    assert "feed_match" in {s.name for s in signals}           # matched on scheme, host and path


def test_url_roles_audit_and_foreign_case(orgs):
    a, b, users, owner_b, _ = orgs
    cid, _ = db.add_automation_case(a["id"], contract.parse_message(load("url_mismatch")).summary(), source="test", held_message_id=None)

    async def go():
        for role, user in users.items():
            expected = 200 if "analysis.submit" in db.user_permissions(user["id"]) else 403
            async with _client(user["id"]) as c:
                old_tab = await c.get("/automation/analyse/url")                   # v14 A6: a workflow node now
                assert old_tab.status_code == 302 and old_tab.headers["location"] == "/automation/workflow", role
                assert (await c.post("/api/automation/analyse/url", json={"text": "192.0.2.1"})).status_code == expected
        async with _client(owner_b["id"]) as c:
            assert (await c.get(f"/api/automation/cases/{cid}/runs")).status_code == 404
        assert _audits(a["id"], "analysis.url") and not _audits(b["id"], "analysis.url")

    asyncio.run(go())
