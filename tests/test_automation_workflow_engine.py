"""v14 A2: workflow engine (graph, node registry, IF YES/NO, parallel executor, steps, TP/FP/REVIEW, fail-closed)."""
from __future__ import annotations

import asyncio
import copy
import time

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main
from app.automation import contract, playbook, workflow
from tests.appsettings import setting
from tests.automation_fixtures import BRAND_NAMES, INTERNAL_NAMES, NAMES, ORG_DOMAINS, load
from tests.conftest import session_password_hash

CTX = contract.AnalysisContext(org_id=0, org_domains=ORG_DOMAINS, brand_names=BRAND_NAMES,
                               internal_names=INTERNAL_NAMES, known_sender_domains=set())


def _wf(nodes, edges, **settings):
    doc = {"id": "t", "name": "test", "nodes": nodes, "edges": edges}
    if settings:
        doc["settings"] = {"timeout_seconds": 20, "retries": 0, "thresholds": {"block": 70, "review": 35}, **settings}
    return doc


def _n(nid, ntype, **cfg):
    return {"id": nid, "type": ntype, "config": cfg}


def _e(a, b, branch=None):
    return {"from": a, "to": b, **({"branch": branch} if branch else {})}


class _Slow:
    name = "header"
    timeout_seconds = 5

    def __init__(self, delay, signals=()):
        self.delay, self.signals = delay, list(signals)

    def analyze(self, msg, ctx):
        time.sleep(self.delay)
        return self.signals


# ---------------------------------------------------------------- validation

def test_default_workflow_is_valid_and_every_node_type_is_registered():
    wf, err = workflow.validate_workflow(workflow.load_default())
    assert err is None and wf["trigger"] == "case.created"
    types = {t["type"] for t in workflow.node_types()}
    assert {"trigger", "parse", "header", "content", "url", "attachment", "sender_domain", "ai", "if", "verdict"} <= types
    with pytest.raises(ValueError):
        workflow.register_node_type(workflow.NodeType("if", "x", "condition", "duplicate"))


BASE = [_n("start", "trigger"), _n("parse", "parse"), _n("verdict", "verdict")]


@pytest.mark.parametrize("nodes,edges,why", [
    (BASE + [_n("x", "nope")], [_e("start", "parse"), _e("parse", "verdict"), _e("parse", "x")], "unknown type"),
    (BASE + [_n("start2", "trigger")], [_e("start", "parse"), _e("parse", "verdict"), _e("start2", "parse")], "exactly one"),
    ([_n("start", "trigger"), _n("parse", "parse")], [_e("start", "parse")], "verdict node"),
    (BASE + [_n("h", "header")], [_e("start", "parse"), _e("parse", "verdict"), _e("parse", "h"), _e("h", "parse")], "loop"),
    (BASE + [_n("h", "header")], [_e("start", "parse"), _e("parse", "verdict"), _e("h", "verdict")], "cannot be reached"),
    (BASE + [_n("h", "header")], [_e("start", "parse"), _e("parse", "verdict"), _e("parse", "h")], "dead end"),
    (BASE, [_e("start", "parse"), _e("parse", "verdict", "yes")], "only edges leaving an IF"),
    (BASE + [_n("i", "if", left="message.url_count", op=">", right=0)],
     [_e("start", "parse"), _e("parse", "i"), _e("i", "verdict", "yes")], "one YES and one NO"),
    (BASE + [_n("i", "if", left="message.url_count", op="~", right=0)],
     [_e("start", "parse"), _e("parse", "i"), _e("i", "verdict", "yes"), _e("i", "verdict", "no")], "op must be"),
    (BASE + [_n("i", "if", left="nodot", op=">", right=0)],
     [_e("start", "parse"), _e("parse", "i"), _e("i", "verdict", "yes"), _e("i", "verdict", "no")], "left"),
    (BASE, [_e("start", "parse"), _e("parse", "verdict"), _e("parse", "parse")], "itself"),
    (BASE + [_n("v2", "verdict")], [_e("start", "parse"), _e("parse", "verdict"), _e("verdict", "v2")], "cannot connect onwards"),
])
def test_invalid_workflows_are_refused_with_a_clear_reason(nodes, edges, why):
    wf, err = workflow.validate_workflow(_wf(copy.deepcopy(nodes), edges))
    assert wf is None and why in err


def test_settings_are_checked():
    nodes, edges = copy.deepcopy(BASE), [_e("start", "parse"), _e("parse", "verdict")]
    assert "thresholds" in workflow.validate_workflow({**_wf(nodes, edges), "settings": {
        "thresholds": {"block": 30, "review": 50}}})[1]
    assert "timeout" in workflow.validate_workflow({**_wf(nodes, edges), "settings": {"timeout_seconds": 999}})[1]


# ---------------------------------------------------------------- execution

@pytest.mark.parametrize("name", NAMES)
def test_default_workflow_matches_the_playbook_on_every_fixture_and_stores_every_step(name):
    wf, _ = workflow.validate_workflow(workflow.load_default())
    pm = contract.parse_message(load(name))
    old = playbook.run_playbook(playbook.load_default(), pm, CTX)
    events = []
    run = workflow.run_workflow(wf, pm, CTX, on_step=lambda s: events.append((s.node_id, s.status)))
    assert (run.triage.verdict, run.triage.recommended_action, run.triage.score) == (
        old.triage.verdict, old.triage.recommended_action, old.triage.score)
    assert run.outcome == workflow.OUTCOMES[old.triage.verdict]
    assert {s.node_id for s in run.steps} == {n["id"] for n in wf["nodes"]}                 # every node has a step
    finished = {nid for nid, st in events if st != "running"}
    assert finished == {s.node_id for s in run.steps}                                         # and was reported
    att = next(s for s in run.steps if s.node_id == "attachment")
    assert (att.status == "skipped") == (not pm.attachments)                                  # IF took the right side
    assert all(s.ended_at for s in run.steps)


def test_if_follows_yes_or_no_and_skips_the_other_side():
    nodes = BASE + [_n("i", "if", left="message.url_count", op=">", right=0), _n("url", "url"), _n("content", "content")]
    edges = [_e("start", "parse"), _e("parse", "i"), _e("i", "url", "yes"), _e("i", "content", "no"),
             _e("url", "verdict"), _e("content", "verdict")]
    wf, err = workflow.validate_workflow(_wf(nodes, edges))
    assert err is None
    with_links = workflow.run_workflow(wf, contract.parse_message(load("url_mismatch")), CTX)
    st = {s.node_id: s for s in with_links.steps}
    assert st["i"].branch == "yes" and st["url"].status == "ok" and st["content"].status == "skipped"
    no_links = workflow.run_workflow(wf, contract.parse_message(
        b"From: a@b.example\r\nTo: x@northwind.example\r\nSubject: s\r\n\r\nplain text only"), CTX)
    st = {s.node_id: s for s in no_links.steps}
    assert st["i"].branch == "no" and st["url"].status == "skipped" and st["content"].status == "ok"


def test_independent_nodes_run_in_parallel():
    nodes = BASE + [_n("a", "header"), _n("b", "content"), _n("c", "url")]
    edges = [_e("start", "parse")] + [_e("parse", x) for x in "abc"] + [_e(x, "verdict") for x in "abc"]
    wf, _ = workflow.validate_workflow(_wf(nodes, edges, timeout_seconds=5))
    slow = {t: (lambda: _Slow(0.6)) for t in ("header", "content", "url")}
    t0 = time.monotonic()
    run = workflow.run_workflow(wf, contract.parse_message(load("benign")), CTX, factories=slow)
    assert time.monotonic() - t0 < 1.5 and all(s.status == "ok" for s in run.steps if s.type != "trigger")


def test_timeout_and_failure_never_lead_to_fp():
    nodes = BASE + [_n("h", "header", timeout_seconds=1), _n("c", "content")]
    edges = [_e("start", "parse"), _e("parse", "h"), _e("parse", "c"), _e("h", "verdict"), _e("c", "verdict")]
    wf, _ = workflow.validate_workflow(_wf(nodes, edges, retries=0))
    pm = contract.parse_message(load("benign"))
    slow = workflow.run_workflow(wf, pm, CTX, factories={"header": lambda: _Slow(3), "content": lambda: _Slow(0)})
    assert {s.node_id: s.status for s in slow.steps}["h"] == "timeout"
    assert slow.outcome == "REVIEW" and slow.breakdown["rule"] == "R5"

    def broken():
        raise RuntimeError("cannot start")
    failed = workflow.run_workflow(wf, pm, CTX, factories={"header": broken, "content": lambda: _Slow(0)})
    assert {s.node_id: s.status for s in failed.steps}["h"] == "failed" and failed.outcome != "FP"


def test_an_if_that_cannot_be_evaluated_fails_closed():
    nodes = BASE + [_n("i", "if", left="ghost.points", op=">", right=0)]
    edges = [_e("start", "parse"), _e("parse", "i"), _e("i", "verdict", "yes"), _e("i", "verdict", "no")]
    wf, _ = workflow.validate_workflow(_wf(nodes, edges))
    run = workflow.run_workflow(wf, contract.parse_message(load("benign")), CTX)
    st = {s.node_id: s for s in run.steps}
    assert st["i"].status == "failed" and st["i"].branch == "no" and run.outcome == "REVIEW"


def test_conditions_on_node_outputs():
    outputs = {"header": {"points": 30, "signals": ["auth_dmarc"]}}
    facts = {"attachment_count": 0}
    assert workflow.evaluate_condition({"left": "header.points", "op": ">=", "right": 30}, outputs, facts)
    assert workflow.evaluate_condition({"left": "header.signals", "op": "contains", "right": "auth_dmarc"}, outputs, facts)
    assert workflow.evaluate_condition({"left": "vt.malicious", "op": "not_exists"}, outputs, facts)
    with pytest.raises(TypeError):
        workflow.evaluate_condition({"left": "header.signals", "op": ">", "right": 1}, outputs, facts)


def test_a_run_without_a_verdict_is_review():
    wf = _wf(BASE + [_n("i", "if", left="message.url_count", op=">", right=99), _n("h", "header")],
             [_e("start", "parse"), _e("parse", "i"), _e("i", "verdict", "yes"), _e("i", "h", "no")])
    run = workflow.run_workflow(wf, contract.parse_message(load("benign")), CTX)       # not validated on purpose
    assert run.outcome == "REVIEW" and run.breakdown["rule"] == "W1"


# ---------------------------------------------------------------- HTTP: workflow versions, steps, permissions

@pytest.fixture
def orgs(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "wf.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    db.init_db()
    out = {}
    for slug, domain in (("wf-a", "northwind.example"), ("wf-b", "contoso.example")):
        org = db.create_org(slug, slug)
        db.upsert_verified_domain(org["id"], domain, seeded_demo=False)
        users = {}
        for r in db.list_roles(org["id"]):
            u, err = db.create_org_user(org["id"], f"{r['slug']}@{slug}.example", r["name"], session_password_hash(),
                                        role_id=r["id"], must_change_password=False)
            assert err is None
            users[r["slug"]] = u
        out[slug] = (org, users)
    return out


def _client(uid, csrf=True):
    c = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw, token, _ = auth.create_session(uid)
    c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
    if csrf:
        c.headers["X-CSRF-Token"] = token
    return c


def test_workflow_versions_steps_permissions_and_isolation(orgs):
    org, users = orgs["wf-a"]
    other_org, other = orgs["wf-b"]
    db.set_automation_settings(org["id"], {"intake_enabled": True}, None)

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            got = (await eng.get("/api/automation/workflow")).json()
            assert got["is_default"] and got["workflow"]["id"] == "default-workflow" and got["node_types"]
            wf = got["workflow"]
            wf["settings"]["thresholds"] = {"block": 50, "review": 20}
            saved = await eng.put("/api/automation/workflow", json={"workflow": wf})
            assert saved.status_code == 200 and saved.json()["workflow"]["version"] == 2
            bad = copy.deepcopy(wf)
            bad["edges"].append({"from": "verdict", "to": "parse"})
            r = await eng.put("/api/automation/workflow", json={"workflow": bad})
            assert r.status_code == 400 and "verdict" in r.json()["error"]
            assert (await eng.put("/api/automation/workflow", json={"x": 1})).status_code == 400
            assert (await eng.post("/api/automation/cases/demo")).status_code == 200
            case = db.list_automation_cases(org["id"])[0]
            runs = (await eng.get(f"/api/automation/cases/{case['id']}/runs")).json()["runs"]
            assert runs[0]["run"]["workflow_version"] == 2 and runs[0]["run"]["outcome"] in ("TP", "FP", "REVIEW")
            steps = (await eng.get(f"/api/automation/cases/{case['id']}/steps")).json()
            assert steps["run_token"] == runs[0]["run"]["run_token"] and not steps["running"]
            assert {s["node_id"] for s in steps["steps"]} == {n["id"] for n in wf["nodes"]}
            assert (await eng.get("/api/automation/cases/999999/steps")).status_code == 404
            reset = (await eng.delete("/api/automation/workflow")).json()
            assert reset["workflow"]["version"] == 3 and reset["workflow"]["settings"]["thresholds"]["block"] == 70
            versions = (await eng.get("/api/automation/workflow")).json()["versions"]
            assert [v["version"] for v in versions] == [3, 2]
        async with _client(users["read_only"]["id"]) as ro:                       # view yes, edit no
            assert (await ro.get("/api/automation/workflow")).status_code == 200
            assert (await ro.put("/api/automation/workflow", json={"workflow": wf})).status_code == 403
            assert (await ro.delete("/api/automation/workflow")).status_code == 403
        async with _client(users["soc_analyst"]["id"]) as an:
            assert (await an.get("/api/automation/workflow")).status_code == 403
            assert (await an.get(f"/api/automation/cases/{case['id']}/steps")).status_code == 403
        async with _client(other["org_owner"]["id"]) as foreign:                  # another organisation
            assert (await foreign.get(f"/api/automation/cases/{case['id']}/steps")).status_code == 404
            assert (await foreign.get("/api/automation/workflow")).json()["is_default"] is True
        async with _client(users["security_engineer"]["id"], csrf=False) as nocsrf:
            assert (await nocsrf.put("/api/automation/workflow", json={"workflow": wf})).status_code == 403
        return case

    case = asyncio.run(go())
    acts = [a["action"] for a in db.list_audit_log(org["id"], limit=300)]
    assert "automation.workflow_saved" in acts and "automation.workflow_reset" in acts
    decision = next(a for a in db.list_audit_log(org["id"], limit=300) if a["action"] == "automation.engine_decision")
    assert decision["detail"]["outcome"] in ("TP", "FP", "REVIEW") and decision["detail"]["workflow"]
    assert not db.list_workflow_versions(other_org["id"])
    assert db.get_automation_case(org["id"], case["id"])["triage"]["outcome"] in ("TP", "FP", "REVIEW")
