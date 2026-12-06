"""v14 A5 case reports: report builder, IOC table (defanged), timeline and findings per node, Reports page with
filters, PDF and JSON export (report.export, audited), permission matrix and IDOR. Offline."""
from __future__ import annotations

import asyncio
import json

import pytest

from app import db
from app.automation import contract, ioc
from app.automation import report as rpt
from tests.automation_fixtures import load
from tests.test_automation_workflow_engine import _client, orgs  # noqa: F401  (orgs is a fixture)

FIXTURES = {"url_mismatch": "09_url_mismatch.eml", "lookalike_sender": "05_lookalike_sender.eml",
            "benign_attachment": "06_benign_attachment.eml", "benign": "01_benign.eml"}


def _ingest(eng, *names):
    files = [("file", (FIXTURES[n], load(n), "message/rfc822")) for n in names]
    return eng.post("/api/automation/cases/ingest", files=files)


def _case_id(org_id, subject_part):
    return next(c["id"] for c in db.list_automation_cases(org_id) if subject_part.lower() in (c["subject"] or "").lower())


@pytest.fixture
def org_a(orgs):  # noqa: F811
    org, users = orgs["wf-a"]
    db.set_automation_settings(org["id"], {"intake_enabled": True}, None)
    return org, users, orgs["wf-b"]


# ---------------------------------------------------------------- the report content

def test_tp_report_lists_every_ioc_and_every_node_finding(org_a):
    org, users, _ = org_a

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            assert (await _ingest(eng, "url_mismatch", "lookalike_sender")).json()["created"] == 2
            out = []
            for c in db.list_automation_cases(org["id"]):
                r = (await eng.get(f"/api/automation/cases/{c['id']}/report")).json()["report"]
                runs = (await eng.get(f"/api/automation/cases/{c['id']}/runs")).json()["runs"]
                out.append((c, r, runs[0]["run"]))
            return out

    reports = asyncio.run(go())
    tp = [(c, r, run) for c, r, run in reports if r["summary"]["outcome"] == "TP"]
    assert tp, [r["summary"]["outcome"] for _, r, _ in reports]
    for case, r, run in tp:
        name = next(n for n, f in FIXTURES.items() if load(n) and contract.parse_message(load(n)).sha256 == case["sha256"])
        expected = ioc.extract(contract.parse_message(load(name)))
        assert {(i["type"], i["value"]) for i in r["iocs"]} == {(i["type"], i["value"]) for i in expected}
        assert all(i["defanged"] != i["value"] for i in r["iocs"] if i["type"] in ("url", "domain", "email"))
        assert all(i["reputation"] == "not checked" for i in r["iocs"])            # offline: nothing looked up
        with_signals = {s["node_id"] for s in run["graph_steps"] if s["signals"]}
        assert {f["node_id"] for f in r["findings"]} == with_signals
        assert sum(len(f["signals"]) for f in r["findings"]) == sum(len(s["signals"]) for s in run["graph_steps"])
        assert [t["node_id"] for t in r["timeline"]] == [s["node_id"] for s in run["graph_steps"]]
        assert r["summary"]["score"] >= 70 and r["summary"]["explanation"] and r["summary"]["shadow"]
        assert any("Keep the message as evidence" in a for a in r["recommended_actions"])
        assert r["case"]["auth"]["dmarc"] == "fail" and r["error"] is None


def test_builder_without_a_run_uses_the_message_iocs_and_says_not_analysed():
    pm = contract.parse_message(load("url_mismatch"))
    case = {"id": 7, "subject": pm.subject, "header_from": pm.from_header, "from_domain": pm.from_domain, "rcpt": pm.rcpt,
            "sha256": pm.sha256, "spf": "fail", "created_at": "2026-12-06T10:00:00Z", "source": "upload", "status": "new"}
    r = rpt.build_case_report(case, None, iocs_fallback=ioc.extract(pm), generated_at="2026-12-06T10:00:00Z")
    assert r["summary"]["outcome"] is None and r["summary"]["outcome_label"] == "not analysed yet"
    assert r["timeline"] == [] and r["findings"] == [] and r["iocs"]
    assert r["recommended_actions"] == ["Run the workflow on this case to get a verdict."]
    assert r["case"]["auth"] == {"spf": "fail", "dkim": "none", "dmarc": "none"}
    pdf = rpt.render_pdf(r)
    assert pdf.startswith(b"%PDF") and len(pdf) > 1000


def test_reputation_lines():
    assert rpt.reputation({}) == "not checked"
    assert rpt.reputation({"intel": [{"found": True, "malicious": 4, "suspicious": 1}]}) == \
        "VirusTotal: 4 malicious, 1 suspicious"
    assert rpt.reputation({"intel": [{"found": False, "malicious": 0, "suspicious": 0}]}) == "VirusTotal: not known"
    assert rpt.reputation({"intel": [{"found": True, "verdict": "malicious", "threat_score": 90}]}) == \
        "sandbox report: malicious (threat score 90)"
    flagged = rpt.build_case_report({"id": 1, "triage": {"outcome": "TP"}}, {"run": {"outcome": "TP", "graph_steps": [
        {"node_id": "ioc", "type": "ioc", "status": "ok", "output": {"iocs": [
            {"type": "domain", "value": "bad.example", "defanged": "bad[.]example", "source": "body",
             "intel": [{"found": True, "malicious": 5, "suspicious": 0}]}]}}]}})
    assert any("bad[.]example" in a for a in flagged["recommended_actions"])


def test_pdf_survives_text_the_core_fonts_cannot_print():
    r = rpt.build_case_report({"id": 3, "subject": "Rechnung ✓ 中文 \x00 \U0001f600", "header_from": "x"}, None)
    assert rpt.render_pdf(r).startswith(b"%PDF")


# ---------------------------------------------------------------- pages, filters, exports, permissions

def test_reports_page_filters_and_report_page(org_a):
    org, users, _ = org_a

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            assert (await _ingest(eng, "url_mismatch", "benign", "lookalike_sender")).json()["created"] == 3
            all_ = (await eng.get("/api/automation/reports")).json()
            assert len(all_["reports"]) == 3 and sum(all_["counts"].values()) == 3
            for o in ("TP", "FP", "REVIEW"):
                got = (await eng.get(f"/api/automation/reports?outcome={o}")).json()["reports"]
                assert all(r["outcome"] == o for r in got) and len(got) == all_["counts"][o]
            dom = all_["reports"][0]["from_domain"]
            by_dom = (await eng.get(f"/api/automation/reports?domain={dom.upper()}")).json()["reports"]
            assert by_dom and all(r["from_domain"] == dom for r in by_dom)
            parent = dom.split(".", 1)[1]
            assert (await eng.get(f"/api/automation/reports?domain={parent}")).json()["reports"]   # subdomains count
            assert (await eng.get("/api/automation/reports?domain=%25")).status_code == 400
            assert (await eng.get("/api/automation/reports?domain=nothing.example")).json()["reports"] == []
            today = all_["reports"][0]["created_at"][:10]
            assert len((await eng.get(f"/api/automation/reports?since={today}&until={today}")).json()["reports"]) == 3
            assert (await eng.get("/api/automation/reports?until=2000-01-01")).json()["reports"] == []
            for bad in ("outcome=bad", "since=yesterday", "until=2026-1-1"):
                assert (await eng.get(f"/api/automation/reports?{bad}")).status_code == 400, bad
            page = (await eng.get("/automation/reports?outcome=TP")).text
            assert "Case reports" in page and "Open report" in page and "format=pdf" in page
            assert "outcome must be" in (await eng.get("/automation/reports?outcome=x")).text
            cid = _case_id(org["id"], "")
            tp = (await eng.get("/api/automation/reports?outcome=TP")).json()["reports"][0]["id"]
            html = (await eng.get(f"/automation/reports/{tp}")).text
            assert "Indicators of compromise" in html and "Timeline of the run" in html and "Findings per step" in html
            assert "hxxp" in html and 'id="rp-pdf"' in html
            rep = (await eng.get(f"/api/automation/cases/{tp}/report")).json()["report"]
            for i in rep["iocs"]:
                if i["type"] == "url":
                    assert i["value"] not in html and i["defanged"] in html            # never a clickable link
            assert (await eng.get("/automation/reports/999999")).status_code == 404
            return cid

    asyncio.run(go())


def test_exports_need_report_export_are_audited_and_stay_in_the_organisation(org_a):
    org, users, (other_org, other) = org_a

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            assert (await _ingest(eng, "url_mismatch")).json()["created"] == 1
            cid = db.list_automation_cases(org["id"])[0]["id"]
            pdf = await eng.get(f"/api/automation/cases/{cid}/report?format=pdf")
            assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
            assert pdf.headers["content-type"] == "application/pdf"
            assert f'filename="failsafe-case-{cid}-report.pdf"' in pdf.headers["content-disposition"]
            js = await eng.get(f"/api/automation/cases/{cid}/report?format=json")
            assert js.status_code == 200 and "attachment" in js.headers["content-disposition"]
            doc = json.loads(js.content)
            assert doc["report"] == "failsafe.case_report" and doc["case"]["id"] == cid and doc["iocs"]
            assert (await eng.get(f"/api/automation/cases/{cid}/report?format=xml")).status_code == 400
        for role, view, export in (("org_owner", 200, 200), ("soc_admin", 200, 200), ("read_only", 200, 403),
                                   ("soc_analyst", 403, 403), ("sys_admin", 403, 403)):
            async with _client(users[role]["id"]) as c:
                assert (await c.get(f"/automation/reports/{cid}")).status_code == view, role
                assert (await c.get("/automation/reports")).status_code == view, role
                r = await c.get(f"/api/automation/cases/{cid}/report?format=pdf")
                assert r.status_code == (export if view == 200 else 403), role
                if view == 200:
                    page = (await c.get(f"/automation/reports/{cid}")).text
                    assert ('id="rp-pdf"' in page) == (export == 200), role
        async with _client(other["org_owner"]["id"]) as foreign:
            assert (await foreign.get(f"/automation/reports/{cid}")).status_code == 404
            assert (await foreign.get(f"/api/automation/cases/{cid}/report")).status_code == 404
            assert (await foreign.get(f"/api/automation/cases/{cid}/report?format=pdf")).status_code == 404
            assert (await foreign.get("/api/automation/reports")).json()["reports"] == []
        return cid

    cid = asyncio.run(go())
    exports = [a for a in db.list_audit_log(org["id"], limit=100) if a["action"] == "automation.report_export"]
    assert {a["detail"]["format"] for a in exports} == {"pdf", "json"} and all(a["target_id"] == str(cid) for a in exports)
    assert not [a for a in db.list_audit_log(other_org["id"], limit=100) if a["action"] == "automation.report_export"]


def test_report_falls_back_to_message_iocs_when_the_workflow_has_no_ioc_node(org_a):
    org, users, _ = org_a

    async def go():
        async with _client(users["security_engineer"]["id"]) as eng:
            wf = (await eng.get("/api/automation/workflow")).json()["workflow"]
            wf["nodes"] = [n for n in wf["nodes"] if n["id"] != "ioc"]
            wf["edges"] = [{**e, "to": "ai"} if e["to"] == "ioc" else e for e in wf["edges"] if e["from"] != "ioc"]
            seen, edges = set(), []
            for e in wf["edges"]:
                key = (e["from"], e["to"], e.get("branch"))
                if key not in seen:
                    seen.add(key)
                    edges.append(e)
            wf["edges"] = edges
            assert (await eng.put("/api/automation/workflow", json={"workflow": wf})).status_code == 200
            assert (await _ingest(eng, "url_mismatch")).json()["created"] == 1
            cid = db.list_automation_cases(org["id"])[0]["id"]
            return (await eng.get(f"/api/automation/cases/{cid}/report")).json()["report"]

    r = asyncio.run(go())
    assert not any(t["type"] == "ioc" for t in r["timeline"])
    expected = ioc.extract(contract.parse_message(load("url_mismatch")))
    assert {(i["type"], i["value"]) for i in r["iocs"]} == {(i["type"], i["value"]) for i in expected}
