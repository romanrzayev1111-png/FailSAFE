"""T24 sender domain analysis: fixture tests for each signal, failure handling, the playbook plug-in and the tab.

Offline: DNS collection, the verdict, reputation and lookalike scoring are injected fakes, or the real helpers with
FAILSAFE_OFFLINE=1. No DNS, no RDAP, no network.
"""
from __future__ import annotations

import asyncio
import time

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, collector, db, main, verdict
from app.automation import contract, playbook, sender_domain
from app.automation.sender_domain import SenderDomainAnalyzer, domain_to_eml, make_analyzer
from tests.appsettings import setting
from tests.automation_fixtures import BRAND_NAMES, INTERNAL_NAMES, ORG_DOMAINS, load
from tests.conftest import session_password_hash

# From tests/appsettings.test.json (git-ignored), never from the code.
TEST_SECRET_KEY = setting("secret_key")
CTX = contract.AnalysisContext(org_id=1, org_domains=list(ORG_DOMAINS), brand_names=list(BRAND_NAMES),
                               internal_names=list(INTERNAL_NAMES), known_sender_domains={"partner.example"})


# ---------------------------------------------------------------- fakes

def _scan(domain):
    return {"domain": domain, "error": None}


def _verdict(code):
    return lambda scan: {"domain": scan.get("domain"), "verdict": code, "error": None}


def _rep(age="GOOD", tld="UNKNOWN", bl="UNKNOWN", error=None):
    def assess(domain, scan, **kw):
        if error:
            return {"domain": domain, "signals": [], "error": error}
        return {"domain": domain, "error": None, "signals": [
            {"key": "domain_age", "status": age, "summary": f"age status {age}"},
            {"key": "tld_risk", "status": tld, "summary": f"tld status {tld}", "source": "Sample feed"},
            {"key": "blocklists", "status": bl, "summary": "Disabled by default" if bl == "UNKNOWN" else f"blocklists {bl}"},
        ]}
    return assess


def _no_lookalike(domain, org_id, *, org_domains=None):
    return {"score": 0, "closest": "", "reasons": [], "error": None}


def _analyzer(code=verdict.PROTECTED_REJECT, rep=None, collect=_scan, lookalike=_no_lookalike):
    return SenderDomainAnalyzer(collect=collect, evaluate=_verdict(code), assess=rep or _rep(), lookalike=lookalike)


def _msg(from_addr: str, dmarc: str = "") -> contract.ParsedMessage:
    ar = f"Authentication-Results: mx.northwind.example; dmarc={dmarc} header.from={from_addr.split('@')[-1]}\r\n" if dmarc else ""
    raw = f"{ar}From: Sender <{from_addr}>\r\nTo: ap@northwind.example\r\nSubject: hello\r\n\r\nbody\r\n"
    return contract.parse_message(raw.encode())


def _run(analyzer, msg, ctx=CTX) -> dict[str, contract.Signal]:
    run = contract.run_analyzer(analyzer, msg, ctx)
    assert run.status == "ok", run.error
    return {s.name: s for s in run.signals}


# ---------------------------------------------------------------- acceptance cases

def test_young_domain_on_a_spoofable_domain():
    sigs = _run(_analyzer(verdict.SPOOFABLE, _rep(age="AT_RISK")), _msg("ceo@fresh-invoices.example"))
    assert sigs["young_domain"].severity == "high" and sigs["young_domain"].score_delta == 25
    assert sigs["posture_spoofable"].score_delta > 0 and "anyone can send" in sigs["posture_spoofable"].explanation
    assert sigs["first_seen"].score_delta == 0                      # counted once, in header analysis


def test_recent_domain_is_medium():
    sigs = _run(_analyzer(rep=_rep(age="FAIR")), _msg("a@fresh-invoices.example"))
    assert sigs["recent_domain"].severity == "medium" and sigs["recent_domain"].score_delta == 10


def test_uncommon_tld_and_tld_risk_feed():
    sigs = _run(_analyzer(rep=_rep(tld="FAIR")), _msg("billing@northwind-invoices.top"))
    assert sigs["uncommon_tld"].severity == "low" and sigs["uncommon_tld"].evidence == ".top"
    assert sigs["tld_elevated"].score_delta == 10 and "Sample feed" in sigs["tld_elevated"].explanation
    common = _run(_analyzer(), _msg("billing@northwind-invoices.com"))
    reserved = _run(_analyzer(), _msg("billing@northwind-invoices.example"))
    assert "uncommon_tld" not in common and "uncommon_tld" not in reserved


def test_lookalike_uses_lookalike_score_without_double_counting():
    pm = contract.parse_message(load("lookalike_sender"))
    assert pm.from_domain == "northwlnd.example"
    sigs = _run(SenderDomainAnalyzer(collect=_scan, evaluate=_verdict(verdict.SPOOFABLE), assess=_rep()), pm)
    look = sigs["sender_lookalike"]
    assert look.severity == "high" and look.score_delta == 0 and "northwind.example" in look.evidence
    assert "resembles your domain" in look.explanation and "phishing" not in look.explanation.lower()
    assert "known_sender" not in sigs


def test_clean_domain_is_reassuring():
    sigs = _run(_analyzer(verdict.PROTECTED_REJECT, _rep(age="GOOD", tld="GOOD", bl="GOOD")), _msg("ops@partner.example"))
    assert set(sigs) == {"posture_protected", "established_domain", "known_sender"}
    assert all(s.score_delta <= 0 for s in sigs.values()) and sigs["known_sender"].score_delta == 0


def test_unknown_data_is_reported_as_not_checked_never_as_safe():
    def no_dns(domain):
        return {"domain": domain, "error": "partner.example is not in the offline demo cache"}
    sigs = _run(_analyzer(collect=no_dns), _msg("ops@unknown-sender.example"))
    nc = sigs["not_checked"]
    assert nc.score_delta == 0 and "DMARC posture" in nc.evidence and "domain age" in nc.evidence
    assert not any(n.startswith("posture") or n == "established_domain" for n in sigs)
    assert "first_seen" in sigs                                      # the parts that need no DNS still run


def test_unknown_domain_age_and_disabled_blocklists_are_listed():
    sigs = _run(_analyzer(rep=_rep(age="UNKNOWN", bl="UNKNOWN")), _msg("ops@partner.example"))
    assert "domain age" in sigs["not_checked"].evidence and "blocklists" in sigs["not_checked"].evidence


def test_reputation_error_is_not_checked():
    sigs = _run(_analyzer(rep=_rep(error="RDAP unavailable")), _msg("ops@partner.example"))
    assert "reputation (RDAP unavailable)" in sigs["not_checked"].evidence


def test_blocklisted_domain_is_high_but_not_critical():
    sigs = _run(_analyzer(rep=_rep(bl="AT_RISK")), _msg("ops@partner.example"))
    assert sigs["blocklisted"].severity == "high" and sigs["blocklisted"].score_delta == 35


def test_enforcing_domain_whose_mail_failed_dmarc():
    sigs = _run(_analyzer(verdict.PROTECTED_REJECT), _msg("ceo@partner.example", dmarc="fail"))
    assert sigs["enforced_domain_failed"].severity == "high" and "posture_protected" not in sigs
    assert _run(_analyzer(verdict.MONITORING), _msg("a@partner.example"))["posture_monitoring"].score_delta == 5
    assert _run(_analyzer(verdict.WEAK_ENFORCEMENT), _msg("a@partner.example"))["posture_weak"].score_delta == 3


def test_own_domain_skips_reputation_lookalike_and_first_seen():
    calls = []
    sigs = _run(_analyzer(verdict.SPOOFABLE, rep=lambda *a, **k: calls.append(a)), _msg("dana@northwind.example"))
    assert set(sigs) == {"own_domain", "posture_spoofable"} and calls == []


def test_lookalike_error_is_not_checked():
    def broken(domain, org_id, *, org_domains=None):
        return {"score": 0, "error": "lookalike_score failed: KeyError"}
    sigs = _run(_analyzer(lookalike=broken), _msg("ops@partner.example"))
    assert "lookalike comparison" in sigs["not_checked"].evidence


# ---------------------------------------------------------------- failures never pass silently

def test_message_without_sender_domain_is_not_analysed():
    run = contract.run_analyzer(_analyzer(), contract.parse_message(b"Subject: x\r\n\r\nbody\r\n"), CTX)
    assert [s.name for s in run.signals] == ["not_analysed"]


def test_crash_and_timeout_become_not_analysed():
    def crash(domain):
        raise RuntimeError("resolver exploded")

    def slow(domain):
        time.sleep(2)
        return _scan(domain)

    msg = _msg("ops@partner.example")
    failed = contract.run_analyzer(_analyzer(collect=crash), msg, CTX)
    timed = contract.run_analyzer(_analyzer(collect=slow), msg, CTX, timeout=0.2)
    assert failed.status == "failed" and failed.signals[0].not_analysed
    assert timed.status == "timeout" and timed.signals[0].not_analysed


def test_real_helpers_run_offline_without_network(monkeypatch):
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setattr(sender_domain, "_default_collect", collector.collect)   # the real one, offline cache only
    run = contract.run_analyzer(make_analyzer(), contract.parse_message(load("lookalike_sender")), CTX)
    names = {s.name for s in run.signals}
    assert run.status == "ok" and {"sender_lookalike", "not_checked"} <= names


# ---------------------------------------------------------------- playbook plug-in and domain input

def test_playbook_finds_the_analyser_and_runs_it():
    assert playbook.analyser_status()["sender_domain"] is True
    pb = playbook.load_default()
    pb["steps"][1]["analysers"] = ["header", "content", "sender_domain"]
    pb, err = playbook.validate_playbook(pb)
    assert err is None
    factories = {"header": playbook.builtin_factory("header"), "content": playbook.builtin_factory("content"),
                 "sender_domain": lambda: _analyzer(verdict.SPOOFABLE, _rep(age="AT_RISK"))}
    run = playbook.run_playbook(pb, contract.parse_message(load("lookalike_sender")), CTX, factories=factories)
    node = next(n for n in run.nodes if n.analyser == "sender_domain")
    assert node.status == "ok" and node.findings >= 2 and run.breakdown["per_analyser"]["sender_domain"] >= 35


def test_domain_to_eml():
    raw, err = domain_to_eml("  Billing@Partner.Example  ")
    assert err is None and contract.parse_message(raw).from_domain == "partner.example"
    assert domain_to_eml("https://www.partner.example/login")[0] is not None
    for bad in ("", "   ", "not a domain", "localhost", "a@b"):
        raw, err = domain_to_eml(bad)
        assert raw is None and err


# ---------------------------------------------------------------- standalone tab (HTTP)

@pytest.fixture
def orgs(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "sender.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    db.init_db()
    a = db.create_org("Northwind Traders", "northwind-org")
    db.upsert_verified_domain(a["id"], "northwind.example", seeded_demo=False)
    b = db.create_org("Contoso Ltd", "contoso-org")
    db.upsert_verified_domain(b["id"], "contoso.example", seeded_demo=False)
    users = {}
    for r in db.list_roles(a["id"]):
        u, err = db.create_org_user(a["id"], f"{r['slug']}@northwind.example", r["name"], session_password_hash(),
                                    role_id=r["id"], must_change_password=False)
        assert err is None
        users[r["slug"]] = u
    owner_b = next(r for r in db.list_roles(b["id"]) if r["slug"] == "org_owner")
    ub, err = db.create_org_user(b["id"], "owner@contoso.example", "Contoso Owner", session_password_hash(),
                                 role_id=owner_b["id"], must_change_password=False)
    assert err is None
    return a, b, users, ub


def _client(uid):
    c = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw, csrf, _ = auth.create_session(uid)
    c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
    c.headers["X-CSRF-Token"] = csrf
    return c


def _names(resp) -> set[str]:
    return {s["name"] for s in resp.json()["run"]["signals"]}


def test_sender_domain_tab_permissions_input_and_audit(orgs):
    a, _, users, _ = orgs
    url = "/api/automation/analyse/sender_domain"

    async def go():
        for slug, user in users.items():
            perms = db.user_permissions(user["id"])
            async with _client(user["id"]) as c:
                page = await c.get("/automation/analyse/sender_domain")
                api = await c.post(url, json={"text": "partner.example"})
                want = 200 if "analysis.submit" in perms else 403
                assert page.status_code == want and api.status_code == want, slug
                if page.status_code == 200:
                    assert 'href="/automation/analyse/sender_domain"' in page.text
        async with _client(users["org_owner"]["id"]) as owner:
            r = await owner.post(url, json={"text": "billing@northwlnd.example"})
            assert r.status_code == 200 and "sender_lookalike" in _names(r)
            assert r.json()["message"]["from_domain"] == "northwlnd.example"
            up = await owner.post(url, files={"file": ("m.eml", load("lookalike_sender"), "message/rfc822")})
            assert up.status_code == 200 and "sender_lookalike" in _names(up)
            for bad in ("", "not a domain"):
                assert (await owner.post(url, json={"text": bad})).status_code == 400
            no_csrf = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
            no_csrf.cookies = owner.cookies
            async with no_csrf:
                assert (await no_csrf.post(url, json={"text": "partner.example"})).status_code in (400, 403)

    asyncio.run(go())
    entries = [e for e in db.list_audit_log(a["id"], limit=100) if e["action"] == "analysis.sender_domain"]
    assert entries and all("northwlnd" not in repr(e.get("detail")) for e in entries)   # hash and counts only
    assert db.list_automation_cases(a["id"]) == []                                    # standalone: nothing stored


def test_sender_domain_tab_compares_only_with_the_callers_own_org(orgs):
    _, _, users, owner_b = orgs

    async def go():
        async with _client(users["org_owner"]["id"]) as ca, _client(owner_b["id"]) as cb:
            ra = await ca.post("/api/automation/analyse/sender_domain", json={"text": "c0ntoso.example"})
            rb = await cb.post("/api/automation/analyse/sender_domain", json={"text": "c0ntoso.example"})
            own_b = await cb.post("/api/automation/analyse/sender_domain", json={"text": "northwind.example"})
        assert "sender_lookalike" not in _names(ra)     # org A has no contoso domain
        assert "sender_lookalike" in _names(rb)         # org B does
        assert "own_domain" not in _names(own_b)        # org A's domain is not org B's

    asyncio.run(go())


def test_tool_badge_follows_the_most_serious_finding_not_only_the_total():
    """A high finding worth 0 points here (scored once, in header analysis) must not show a green 'safe' badge."""
    html = (main.APP_DIR / "templates" / "automation_tool.html").read_text(encoding="utf-8")
    assert "highest finding" in html and "worst >= 3" in html
