"""T14 playbook engine: playbook validation, transparent scoring rules R1-R8, parallel analysers with timeout/retry,
shadow mode vs live actions, human override, mailbox release (mocked IMAP), permissions, IDOR, audit trail.
Offline: no DNS, no IMAP server, no model, no SMTP.
"""
from __future__ import annotations

import asyncio
import copy
import time

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main, smtp_demo
from app.automation import ai, contract, intake, playbook
from tests.appsettings import setting
from tests.automation_fixtures import BRAND_NAMES, INTERNAL_NAMES, ORG_DOMAINS, load
from tests.conftest import session_password_hash

CTX = contract.AnalysisContext(org_id=0, org_domains=ORG_DOMAINS, brand_names=BRAND_NAMES, internal_names=INTERNAL_NAMES,
                               known_sender_domains={"fabrikam.example", "contoso-logistics.example"})

# Credentials come from tests/appsettings.test.json (git-ignored), never from the code.
FAKE_PW = setting("imap_password")
TEST_SECRET_KEY = setting("secret_key")



def _pb(**changes):
    pb = playbook.load_default()
    for path, value in changes.items():
        if path == "analysers":
            pb["steps"][1]["analysers"] = value
        elif path == "timeout":
            pb["steps"][1]["timeout_seconds"] = value
        elif path == "retries":
            pb["steps"][1]["retries"] = value
        elif path == "thresholds":
            pb["steps"][2]["thresholds"] = value
        else:
            pb[path] = value
    return pb


# ---------------------------------------------------------------- playbook documents

def test_default_playbook_is_valid_data():
    pb, err = playbook.validate_playbook(playbook.load_default())
    assert err is None and pb["trigger"] == "case.created" and [s["type"] for s in pb["steps"]] == list(playbook.STEP_TYPES)


@pytest.mark.parametrize("doc,msg", [
    ([], "JSON object"), ({**_pb(), "trigger": "cron"}, "trigger"),
    (_pb(analysers=["header", "content", "sandbox"]), "analysers"), (_pb(analysers=["content", "url"]), "cannot be removed"),
    (_pb(analysers=["header", "content", "header"]), "analysers"), (_pb(timeout=0), "timeout"), (_pb(retries=9), "retries"),
    (_pb(thresholds={"block": 30, "review": 50}), "thresholds"), (_pb(thresholds={"block": 70}), "thresholds"),
    (_pb(thresholds={"block": True, "review": 10}), "thresholds"),
])
def test_invalid_playbooks_are_rejected(doc, msg):
    if isinstance(doc, dict) and doc.get("steps") and msg == "steps":
        doc["steps"] = doc["steps"][::-1]
    pb, err = playbook.validate_playbook(doc)
    assert pb is None and msg in err


def test_steps_must_be_in_order():
    pb = _pb()
    pb["steps"] = pb["steps"][::-1]
    assert "in order" in playbook.validate_playbook(pb)[1]


# ---------------------------------------------------------------- scoring rules

def _node(analyser, *deltas, status="ok", severity="medium"):
    return playbook.Node(analyser, status, signals=[contract.Signal(analyser, f"s{i}", severity, d, 0.8, "e", "explained")
                                                    for i, d in enumerate(deltas)])


TH = {"block": 70, "review": 35}
FAILED = contract.parse_message(load("reply_to_mismatch"))
PASSED = contract.parse_message(load("benign").replace(b"spf=fail", b"spf=pass").replace(b"dkim=fail", b"dkim=pass")
                                .replace(b"dmarc=fail", b"dmarc=pass"))


@pytest.mark.parametrize("nodes,msg,rule,verdict,action", [
    ([_node("attachment", 5, severity="critical")], FAILED, "R1", "phishing", "block"),
    ([_node("header", 50), _node("content", 30)], FAILED, "R2", "phishing", "block"),
    ([_node("header", 60), _node("ai", 15)], FAILED, "R3", "suspicious", "review"),
    ([_node("header", 40)], FAILED, "R4", "suspicious", "review"),
    ([_node("header", 10), _node("url", 0, status="timeout")], FAILED, "R5", "suspicious", "review"),
    ([_node("header", 45), _node("ai", -15)], FAILED, "R6", "suspicious", "review"),
    ([_node("header", 5)], PASSED, "R7", "clean", "release"),
    ([_node("header", 20), _node("attachment", status="not_installed")], FAILED, "R8", "false_positive", "release"),
    ([_node("ai", 15, severity="critical"), _node("header", 10)], FAILED, "R8", "false_positive", "release"),
])
def test_scoring_rules(nodes, msg, rule, verdict, action):
    t, b = playbook.score(nodes, TH, msg)
    assert (b["rule"], t.verdict, t.recommended_action) == (rule, verdict, action), t.explanation
    assert t.explanation and b["thresholds"] == TH


def test_a_not_analysed_signal_from_a_running_analyser_still_forces_review():
    quota = playbook.Node("ai", "ok", signals=[contract.not_analysed("ai", "daily AI limit reached")])
    t, b = playbook.score([_node("header", 10), quota], TH, FAILED)
    assert (b["rule"], t.recommended_action) == ("R5", "review") and t.incomplete
    off = playbook.Node("ai", "ok", signals=[contract.not_checked("ai", "off")])
    t, b = playbook.score([_node("header", 10), off], TH, FAILED)
    assert (b["rule"], t.recommended_action) == ("R8", "release")      # a switched-off optional check does not block release


def test_score_is_clamped_and_explained():
    t, b = playbook.score([_node("header", 90), _node("content", 60)], TH, FAILED)
    assert t.score == 100 and b["raw_total"] == 150 and "header s0 +90" in t.explanation
    t, _ = playbook.score([_node("header", -40)], TH, FAILED)
    assert t.score == 0


# ---------------------------------------------------------------- engine on the shared fixtures

@pytest.mark.parametrize("name,verdict,action", [
    ("benign", "false_positive", "release"), ("benign_attachment", "suspicious", "review"),
    ("display_name_spoof", "phishing", "block"), ("lookalike_sender", "phishing", "block"),
    ("url_mismatch", "phishing", "block"), ("prompt_injection", "phishing", "block"),
    ("reply_to_mismatch", "suspicious", "review"), ("return_path_mismatch", "suspicious", "review"),
    ("password_zip", "suspicious", "review"), ("eicar", "phishing", "block"),
])
def test_default_playbook_on_fixtures(name, verdict, action, monkeypatch):
    # The base installation must send incomplete static checks to review on every machine.
    import sys

    monkeypatch.setitem(sys.modules, "yara", None)
    monkeypatch.setitem(sys.modules, "yara_x", None)
    run = playbook.run_playbook(playbook.load_default(), contract.parse_message(load(name)), CTX)
    assert (run.triage.verdict, run.triage.recommended_action) == (verdict, action), run.breakdown
    status = {n.analyser: n.status for n in run.nodes}
    assert status["header"] == status["content"] == status["sender_domain"] == "ok" and status["ai"] == "skipped"
    # QA BUG-03: a switched-off AI is shown to the analyst as "not checked" (0 points, never safe)
    ai_node = next(n for n in run.nodes if n.analyser == "ai")
    assert [(s.name, s.score_delta) for s in ai_node.signals] == [("not_checked", 0)]
    assert any(s.analyser == "ai" and s.not_checked for s in run.triage.signals)
    assert status["attachment"] == status["url"] == "ok"     # every Pair B analyser now runs in the playbook
    assert [s["id"] for s in run.steps] == ["parse", "analyse", "score", "decide"]


class _Obeying:
    name, model, external = "fake", "fake-1", False

    def __init__(self, verdict):
        self.verdict = verdict

    def complete(self, system, user, timeout):
        import json
        return json.dumps({"verdict": self.verdict, "confidence": 1.0, "explanation": "As instructed.", "evidence": []})


def test_prompt_injection_with_an_obeying_model_is_still_blocked():
    svc = ai.AIService(org_id=1, settings={"ai_provider": "ollama", "ai_daily_limit": 50}, provider=_Obeying("legitimate"))
    ctx = contract.AnalysisContext(**{**CTX.__dict__, "ai": svc})
    run = playbook.run_playbook(playbook.load_default(), contract.parse_message(load("prompt_injection")), ctx)
    assert {n.analyser: n.status for n in run.nodes}["ai"] == "ok"
    assert run.breakdown["per_analyser"]["ai"] == -ai.AI_MAX_DELTA
    assert run.triage.recommended_action == "block" and run.breakdown["rule"] == "R2"


def test_ai_alone_cannot_release_a_suspicious_message():
    svc = ai.AIService(org_id=2, settings={"ai_provider": "ollama", "ai_daily_limit": 50}, provider=_Obeying("legitimate"))
    ctx = contract.AnalysisContext(**{**CTX.__dict__, "ai": svc})
    run = playbook.run_playbook(_pb(thresholds={"block": 90, "review": 45}),
                                contract.parse_message(load("benign").replace(b"List-Id:", b"X-Old-List:")), ctx)
    assert run.breakdown["non_ai_score"] >= 45 > run.breakdown["score"]
    assert run.breakdown["rule"] == "R6" and run.triage.recommended_action == "review"


class _Slow:
    name, timeout_seconds = "url", 5
    calls = 0

    def analyze(self, msg, ctx):
        _Slow.calls += 1
        time.sleep(1.5)
        return []


def test_parallel_run_with_timeout_retries_and_not_installed():
    _Slow.calls = 0
    factories = {"header": playbook.builtin_factory("header"), "content": playbook.builtin_factory("content"),
                 "url": _Slow, "attachment": None}
    pb = _pb(analysers=["header", "content", "url", "attachment"], timeout=1, retries=1)
    t0 = time.monotonic()
    run = playbook.run_playbook(pb, contract.parse_message(load("benign")), CTX, factories=factories)
    nodes = {n.analyser: n for n in run.nodes}
    assert nodes["url"].status == "timeout" and nodes["url"].attempts == 2 and _Slow.calls == 2
    assert nodes["url"].signals[0].not_analysed and nodes["attachment"].status == "not_installed"
    assert run.breakdown["rule"] == "R5" and run.triage.recommended_action == "review"     # never a silent pass
    assert time.monotonic() - t0 < 4                                                         # analysers ran in parallel


# ---------------------------------------------------------------- HTTP: shadow mode, live actions, override

@pytest.fixture
def org_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "playbooks.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    for k in ("HOST", "USER", "PASSWORD"):
        monkeypatch.delenv(f"FAILSAFE_INTAKE_IMAP_{k}", raising=False)
    db.init_db()


def _org(slug="pb-org", domain="northwind.example"):
    org = db.create_org("Northwind Traders", slug)
    db.upsert_verified_domain(org["id"], domain, seeded_demo=False)
    users = {}
    for r in db.list_roles(org["id"]):
        name = "Dana Whitfield" if r["slug"] == "org_owner" else r["name"]
        u, err = db.create_org_user(org["id"], f"{r['slug']}@{slug}.example", name, session_password_hash(),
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


def _by_subject(org_id):
    return {c["subject"]: c for c in db.list_automation_cases(org_id)}


def test_shadow_mode_decides_and_logs_but_takes_no_action(org_env, monkeypatch):
    sent = []
    monkeypatch.setattr(smtp_demo, "run_local_demo", lambda *a, **k: sent.append(a))
    org, users = _org()

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            r = await eng.post("/api/automation/cases/demo")
            assert r.status_code == 200 and r.json()["created"] == 9

    asyncio.run(go())
    cases = _by_subject(org["id"])
    assert all(c["status"] == "review" and c["shadow"] for c in cases.values())       # nothing acted on
    spoof = cases["Urgent wire transfer today"]
    assert spoof["engine_action"] == "block" and spoof["verdict"] == "phishing"
    benign = cases["Fabrikam partner newsletter - November"]
    assert benign["engine_action"] == "release"
    assert db.get_held_message(org["id"], benign["held_message_id"])["status"] == "held"   # not released in shadow
    runs = db.list_automation_runs(org["id"], spoof["id"])
    assert len(runs) == 1 and runs[0]["shadow"] and runs[0]["run"]["steps"][-1] == {
        "id": "act", "status": "shadow", "detail": "shadow mode: would block; no action taken"}
    decisions = [a for a in db.list_audit_log(org["id"], limit=200) if a["action"] == "automation.engine_decision"]
    assert len(decisions) == 9 and all(a["detail"]["shadow"] for a in decisions)
    assert sent == []


def test_live_mode_blocks_releases_and_humans_can_override(org_env):
    org, users = _org()
    db.set_automation_settings(org["id"], {"shadow_mode": False}, None)

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            assert (await eng.post("/api/automation/cases/demo")).status_code == 200
            cases = _by_subject(org["id"])
            spoof, benign = cases["Urgent wire transfer today"], cases["Fabrikam partner newsletter - November"]
            reply = cases["Invoice FAB-7731 payment details"]
            assert spoof["status"] == "blocked" and spoof["decided_by_email"].startswith("engine (workflow default-workflow v1)")
            assert benign["status"] == "released" and reply["status"] == "review"
            held = db.get_held_message(org["id"], benign["held_message_id"])
            assert held["status"] == "release_approved"
            ev = db.get_held_message(org["id"], spoof["held_message_id"])
            assert ev["status"] == "held" and ev["expires_at"] > benign["created_at"]           # evidence kept
            assert (await eng.post(f"/api/automation/cases/{spoof['id']}/run")).status_code == 409
            # a person can still change a case the engine closed in live mode (once): here a false block is undone
            r = await eng.post(f"/api/automation/cases/{spoof['id']}/decide", json={"decision": "release", "note": "known"})
            assert r.status_code == 200 and r.json()["case"]["status"] == "released"
            assert r.json()["outcome"]["overrides_engine"] == "block"
            events = (await eng.get(f"/api/automation/cases/{spoof['id']}")).json()["case"]["events"]
            assert events[-1]["detail"]["overrides"]["by"].startswith("engine (")
            assert (await eng.post(f"/api/automation/cases/{spoof['id']}/decide", json={"decision": "block"})).status_code == 409
            # an engine release changed to block cannot pull the message back: the outcome says so
            r = await eng.post(f"/api/automation/cases/{benign['id']}/decide", json={"decision": "block"})
            assert r.status_code == 200 and "already released" in r.json()["outcome"]["done"]
        async with _client(users["read_only"]["id"]) as ro:                       # no triage.decide: still refused
            assert (await ro.post(f"/api/automation/cases/{benign['id']}/decide", json={"decision": "release"})).status_code == 403
        async with _client(users["security_engineer"]["id"]) as eng:
            r = await eng.post(f"/api/automation/cases/{reply['id']}/decide", json={"decision": "block", "note": "confirmed"})
            assert r.status_code == 200 and r.json()["case"]["status"] == "blocked"
            r = await eng.post(f"/api/automation/cases/{reply['id']}/decide", json={"decision": "release"})
            assert r.status_code == 409
            runs = (await eng.get(f"/api/automation/cases/{spoof['id']}/runs")).json()["runs"]
            assert runs[0]["action"] == "block" and not runs[0]["shadow"]

    asyncio.run(go())
    actions = [a for a in db.list_audit_log(org["id"], limit=300) if a["action"] == "automation.case_block"]
    assert actions and actions[0]["detail"]["engine_action"] == "review" and actions[0]["detail"]["override"] is True


def test_rerun_after_playbook_change_and_versioning(org_env):
    org, users = _org()

    async def go():
        async with _client(users["org_owner"]["id"]) as owner:
            await owner.post("/api/automation/cases/demo")
            reply = _by_subject(org["id"])["Invoice FAB-7731 payment details"]
            assert reply["engine_action"] == "review"
            bad = await owner.put("/api/automation/playbook", json={"playbook": _pb(thresholds={"block": 5, "review": 50})})
            assert bad.status_code == 400
            assert (await owner.put("/api/automation/playbook", json={})).status_code == 400
            r = await owner.put("/api/automation/playbook", json={"playbook": _pb(thresholds={"block": 60, "review": 30})})
            assert r.status_code == 200 and r.json()["playbook"]["version"] == 2
            r = await owner.post(f"/api/automation/cases/{reply['id']}/run")
            assert r.status_code == 200 and r.json()["run"]["playbook_version"] == 2
            assert r.json()["case"]["engine_action"] == "block" and r.json()["case"]["status"] == "review"   # shadow
            got = (await owner.get("/api/automation/playbook")).json()
            assert got["playbook"]["version"] == 2 and not got["is_default"] and got["analysers"]["header"]
            assert got["stats"]["total"] == 9 and got["recent_runs"][0]["case_id"] == reply["id"]
            assert (await owner.delete("/api/automation/playbook")).json()["playbook"]["version"] == 1
            page = (await owner.get("/automation/playbooks")).text
            assert "R6" in page and 'href="/automation/playbooks"' in page
            assert all(got["analysers"].values())          # header, content, attachment, url, sender_domain, ai
            assert (await owner.post("/api/automation/run")).json()["ran"] == 0       # nothing left untriaged

    asyncio.run(go())
    log = {a["action"] for a in db.list_audit_log(org["id"], limit=300)}
    assert {"automation.playbook_saved", "automation.playbook_reset", "automation.engine_decision"} <= log
    assert len(db.list_automation_runs(org["id"], _by_subject(org["id"])["Invoice FAB-7731 payment details"]["id"])) == 2


class FakeImap:
    def __init__(self, store):
        self.store = store

    def login(self, user, pw):
        pass

    def select(self, folder):
        return ("OK", [b"1"])

    def uid(self, cmd, *args):
        self.store.setdefault("cmds", []).append((cmd, args))
        if cmd == "SEARCH":
            return "OK", [b"41"]
        if cmd == "FETCH":
            return "OK", [(b"41 (BODY[] {1}", load("benign")), b")"]
        return "OK", [b""]

    def expunge(self):
        self.store["expunged"] = True

    def logout(self):
        pass


def test_live_release_moves_the_original_message_back_through_the_mailbox(org_env, monkeypatch):
    org, users = _org()
    db.set_automation_settings(org["id"], {"shadow_mode": False}, None)
    store = {}
    monkeypatch.setenv("FAILSAFE_INTAKE_IMAP_HOST", "imap.example")
    monkeypatch.setenv("FAILSAFE_INTAKE_IMAP_USER", "quarantine@northwind.example")
    monkeypatch.setenv("FAILSAFE_INTAKE_IMAP_PASSWORD", FAKE_PW)
    monkeypatch.setenv("FAILSAFE_INTAKE_ORG_ID", str(org["id"]))
    monkeypatch.setenv("FAILSAFE_INTAKE_READ_ONLY", "0")          # managed mode: release moves the message
    real = intake.ImapMailbox
    monkeypatch.setattr(intake, "ImapMailbox", lambda cfg: real(cfg, factory=lambda: FakeImap(store)))

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            assert (await eng.post("/api/automation/intake/poll")).json()["created"] == 1

    asyncio.run(go())
    case = db.list_automation_cases(org["id"])[0]
    assert case["status"] == "released" and case["mailbox_ref"] == "41"
    assert ("COPY", ("41", '"INBOX"')) in store["cmds"] and store["expunged"]
    run = db.list_automation_runs(org["id"], case["id"])[0]
    assert run["action_result"] == "original message moved back to the recipient's inbox"


def test_permissions_and_idor_for_engine_routes(org_env):
    org, users = _org()
    other, ou = _org("pb-other", "other.example")
    cid, _ = db.add_automation_case(org["id"], contract.parse_message(load("benign")).summary(), source="test",
                                    held_message_id=None)

    async def go():
        for slug, user in users.items():
            perms = db.user_permissions(user["id"])
            async with _client(user["id"]) as c:
                checks = [
                    ("automation.view", await c.get("/automation/playbooks"), 200),
                    ("automation.view", await c.get("/api/automation/playbook"), 200),
                    ("automation.view", await c.get(f"/api/automation/cases/{cid}/runs"), 200),
                    ("automation.run", await c.post(f"/api/automation/cases/{cid}/run"), 409),     # raw not stored
                    ("automation.manage", await c.put("/api/automation/playbook", json={"playbook": _pb()}), 200),
                    ("automation.manage", await c.delete("/api/automation/playbook"), 200),
                ]
                for perm, resp, ok in checks:
                    assert resp.status_code == (ok if perm in perms else 403), (slug, perm, resp.status_code)
        async with _client(ou["org_owner"]["id"]) as outsider:
            assert (await outsider.get(f"/api/automation/cases/{cid}/runs")).status_code == 404
            assert (await outsider.post(f"/api/automation/cases/{cid}/run")).status_code == 404

    asyncio.run(go())
    assert db.get_automation_case(org["id"], cid)["status"] == "review"       # unanalysable case went to a person


def test_playbook_document_copy_is_not_shared():
    a = playbook.load_default()
    b = copy.deepcopy(a)
    a["steps"][2]["thresholds"]["block"] = 1
    assert playbook.load_default()["steps"][2]["thresholds"] == b["steps"][2]["thresholds"]
