"""v14 A4 workflow map: the graph page, viewing saved versions, an engineer adding a node that runs on the next case,
test runs on bundled fixtures (offline: no external call, no case), permissions, isolation and audit. Offline."""
from __future__ import annotations

import asyncio
import copy
from pathlib import Path

import pytest

from app import db
from app.automation import virustotal
from tests.appsettings import password
from tests.test_automation_workflow_engine import _client, orgs  # noqa: F401  (orgs is a fixture)


def _with_vt_domain(wf: dict) -> dict:
    """The default workflow plus an extra VirusTotal domain check between Parse and IOC extract."""
    wf = copy.deepcopy(wf)
    wf["nodes"].append({"id": "vt_domain", "type": "virustotal", "config": {"lookup": "domain"},
                        "position": {"x": 600, "y": 660}})
    wf["edges"] += [{"from": "parse", "to": "vt_domain"}, {"from": "vt_domain", "to": "ioc"}]
    return wf


def test_map_page_shows_the_graph_and_edit_controls_only_to_engineers(orgs):  # noqa: F811
    org, users = orgs["wf-a"]

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            page = (await eng.get("/automation/workflow")).text
            assert 'id="wf-map"' in page and '"default-workflow"' in page and 'data-edit="1"' in page
            assert 'id="wf-edit"' in page and 'id="wf-test"' in page and "05_lookalike_sender.eml" in page
            assert '"virustotal"' in page and '"hybrid_analysis"' in page and '"ioc"' in page      # the node registry
        async with _client(users["read_only"]["id"]) as ro:
            page = (await ro.get("/automation/workflow")).text
            assert 'data-edit="0"' in page and 'id="wf-edit"' not in page and 'id="wf-test"' not in page
        async with _client(users["soc_analyst"]["id"]) as an:
            assert (await an.get("/automation/workflow")).status_code == 403

    asyncio.run(go())


def test_an_engineer_adds_a_node_and_it_runs_on_the_next_case(orgs, monkeypatch):  # noqa: F811
    org, users = orgs["wf-a"]
    db.set_automation_settings(org["id"], {"intake_enabled": True}, None)
    monkeypatch.setenv("FAILSAFE_VIRUSTOTAL_API_KEY", password("vt_key"))
    monkeypatch.setattr(virustotal, "urllib_transport", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            wf = (await eng.get("/api/automation/workflow")).json()["workflow"]
            saved = await eng.put("/api/automation/workflow", json={"workflow": _with_vt_domain(wf)})
            assert saved.status_code == 200 and saved.json()["workflow"]["version"] == 2
            assert (await eng.post("/api/automation/cases/demo")).status_code == 200
            case = db.list_automation_cases(org["id"])[0]
            steps = (await eng.get(f"/api/automation/cases/{case['id']}/steps")).json()["steps"]
            vt = next(s for s in steps if s["node_id"] == "vt_domain")
            assert vt["type"] == "virustotal" and vt["status"] == "not_checked"          # offline mode: never called
            runs = (await eng.get(f"/api/automation/cases/{case['id']}/runs")).json()["runs"]
            assert runs[0]["run"]["workflow_version"] == 2
            assert any(s["node_id"] == "vt_domain" for s in runs[0]["run"]["graph_steps"])
            page = (await eng.get(f"/automation/workflow?case={case['id']}")).text
            assert f'data-case="{case["id"]}"' in page and '"vt_domain"' in page

    asyncio.run(go())


def test_saved_versions_can_be_viewed_and_stay_in_their_organisation(orgs):  # noqa: F811
    org, users = orgs["wf-a"]
    other_org, other = orgs["wf-b"]

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            first = (await eng.get("/api/automation/workflow?version=1")).json()          # no saved version: default
            assert first["is_default"] and first["workflow"]["id"] == "default-workflow"
            wf = first["workflow"]
            assert (await eng.put("/api/automation/workflow", json={"workflow": _with_vt_domain(wf)})).status_code == 200
            assert (await eng.delete("/api/automation/workflow")).status_code == 200      # v3 = default again
            v2 = (await eng.get("/api/automation/workflow?version=2")).json()["workflow"]
            assert v2["version"] == 2 and any(n["id"] == "vt_domain" for n in v2["nodes"])
            v3 = (await eng.get("/api/automation/workflow")).json()["workflow"]
            assert v3["version"] == 3 and not any(n["id"] == "vt_domain" for n in v3["nodes"])
            assert (await eng.get("/api/automation/workflow?version=9")).status_code == 404
            assert (await eng.get("/api/automation/workflow?version=x")).status_code == 400
            page = (await eng.get("/automation/workflow")).text
            assert '<option value="2">v2' in page and '<option value="3">v3' in page
        async with _client(other["org_owner"]["id"]) as foreign:
            got = (await foreign.get("/api/automation/workflow?version=2")).json()
            assert got["is_default"] and not any(n["id"] == "vt_domain" for n in got["workflow"]["nodes"])

    asyncio.run(go())


def test_test_run_on_a_fixture_is_offline_opens_no_case_and_is_audited(orgs, monkeypatch):  # noqa: F811
    org, users = orgs["wf-a"]
    monkeypatch.setenv("FAILSAFE_VIRUSTOTAL_API_KEY", password("vt_key"))
    monkeypatch.setenv("FAILSAFE_HYBRID_ANALYSIS_API_KEY", password("ha_key"))
    monkeypatch.setattr(virustotal, "urllib_transport", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            r = await eng.post("/api/automation/workflow/test-run", json={"fixture": "08_password_zip.eml"})
            body = r.json()
            assert r.status_code == 200 and body["offline"] and not body["draft"]
            steps = {s["node_id"]: s for s in body["run"]["graph_steps"]}
            assert body["run"]["outcome"] in ("TP", "FP", "REVIEW") and steps["verdict"]["status"] == "ok"
            assert steps["has_attachment"]["branch"] == "yes" and steps["vt_hash"]["status"] == "not_checked"
            assert steps["ai"]["status"] == "not_checked"
            wf = (await eng.get("/api/automation/workflow")).json()["workflow"]
            draft = await eng.post("/api/automation/workflow/test-run",
                                   json={"fixture": "09_url_mismatch.eml", "workflow": _with_vt_domain(wf)})
            assert draft.status_code == 200 and draft.json()["draft"]
            assert any(s["node_id"] == "vt_domain" for s in draft.json()["run"]["graph_steps"])
            broken = _with_vt_domain(wf)
            broken["edges"] = [e for e in broken["edges"] if e["from"] != "vt_domain"]
            r = await eng.post("/api/automation/workflow/test-run", json={"fixture": "01_benign.eml", "workflow": broken})
            assert r.status_code == 400 and "dead end" in r.json()["error"]
            for bad in ("../../app/main.py", "missing.eml", 7, None):
                r = await eng.post("/api/automation/workflow/test-run", json={"fixture": bad})
                assert r.status_code == 400 and "fixture must be one of" in r.json()["error"]
            assert (await eng.post("/api/automation/workflow/test-run", json=[1])).status_code == 400
        for role in ("read_only", "soc_admin", "soc_analyst", "sys_admin"):
            async with _client(users[role]["id"]) as c:
                r = await c.post("/api/automation/workflow/test-run", json={"fixture": "01_benign.eml"})
                assert r.status_code == 403, role
        async with _client(users["security_engineer"]["id"], csrf=False) as nocsrf:
            assert (await nocsrf.post("/api/automation/workflow/test-run",
                                      json={"fixture": "01_benign.eml"})).status_code == 403

    asyncio.run(go())
    assert db.list_automation_cases(org["id"]) == []                        # a test run never opens a case
    runs = [a for a in db.list_audit_log(org["id"], limit=50) if a["action"] == "automation.workflow_test_run"]
    assert len(runs) == 2 and {a["detail"]["fixture"] for a in runs} == {"08_password_zip.eml", "09_url_mismatch.eml"}
    assert not [a for a in db.list_audit_log(org["id"], limit=200) if a["action"] == "automation.external_call"]


@pytest.mark.parametrize("name", ["01_benign.eml", "02_display_name_spoof.eml", "10_prompt_injection.eml"])
def test_test_run_matches_a_real_case_outcome(orgs, name):  # noqa: F811
    """The offline test run scores a fixture like the case pipeline does (same workflow, same rules)."""
    org, users = orgs["wf-a"]
    db.set_automation_settings(org["id"], {"intake_enabled": True}, None)

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            test = (await eng.post("/api/automation/workflow/test-run", json={"fixture": name})).json()["run"]
            files = [("file", (name, (Path(__file__).parent.parent / "fixtures" / "automation" / name).read_bytes(),
                               "message/rfc822"))]
            assert (await eng.post("/api/automation/cases/ingest", files=files)).json()["created"] == 1
            case = db.list_automation_cases(org["id"])[0]
            real = (await eng.get(f"/api/automation/cases/{case['id']}/runs")).json()["runs"][0]["run"]
            return test, real

    test, real = asyncio.run(go())
    assert test["outcome"] == real["outcome"]
    assert {s["node_id"]: s["status"] for s in test["graph_steps"]} == {
        s["node_id"]: s["status"] for s in real["graph_steps"]}
