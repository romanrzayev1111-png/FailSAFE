"""v14 A3: node pack (VirusTotal, Hybrid Analysis, IOC extract, DeepSeek). Recorded / fake API answers, no network."""
from __future__ import annotations

import asyncio
import base64
import io
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from app import db, main
from app.automation import ai, contract, hybrid_analysis, ioc, playbook, virustotal, workflow
from tests.appsettings import password, setting
from tests.automation_fixtures import BRAND_NAMES, INTERNAL_NAMES, eicar_bytes, load

CTX = contract.AnalysisContext(org_id=0, org_domains=["northwind.example"], brand_names=BRAND_NAMES,
                               internal_names=INTERNAL_NAMES, known_sender_domains=set())
EICAR_SHA = __import__("hashlib").sha256(eicar_bytes()).hexdigest()


class FakeVT:
    """VirusTotal v3: answers by indicator; records every path."""

    def __init__(self, malicious=None, status=200):
        self.malicious, self.status, self.paths = dict(malicious or {}), status, []

    def __call__(self, method, url, headers, body, timeout):
        assert urlsplit(url).netloc == "www.virustotal.com" and method == "GET" and body is None
        assert headers["x-apikey"] == password("vt_key") and timeout == virustotal.TIMEOUT_SECONDS
        path = urlsplit(url).path
        self.paths.append(path)
        if self.status != 200:
            return self.status, b""
        ind = path.rsplit("/", 1)[-1]
        if "/urls/" in path:
            ind = base64.urlsafe_b64decode(ind + "=" * (-len(ind) % 4)).decode()
        if ind not in self.malicious:
            return 404, b""
        stats = {"malicious": self.malicious[ind], "suspicious": 0, "harmless": 60, "undetected": 10}
        return 200, json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}}).encode()


def _state(raw, offline=False):
    ctx = contract.AnalysisContext(org_id=0, org_domains=["northwind.example"], offline=offline)
    return {"msg": contract.parse_message(raw), "ctx": ctx, "outputs": {}}


@pytest.fixture
def vt_on(monkeypatch):
    monkeypatch.setenv("FAILSAFE_VIRUSTOTAL_API_KEY", password("vt_key"))


# ---------------------------------------------------------------- VirusTotal

def test_virustotal_is_not_checked_without_a_key_or_offline(monkeypatch):
    monkeypatch.delenv("FAILSAFE_VIRUSTOTAL_API_KEY", raising=False)
    res = virustotal.run_node({"config": {"lookup": "hash"}}, _state(load("eicar")))
    assert res["status"] == "not_checked" and res["signals"][0].not_checked
    monkeypatch.setenv("FAILSAFE_VIRUSTOTAL_API_KEY", password("vt_key"))
    res = virustotal.run_node({"config": {"lookup": "hash"}}, _state(load("eicar"), offline=True))
    assert res["status"] == "not_checked" and "offline" in res["signals"][0].evidence


def test_virustotal_hash_lookup_never_uploads_and_flags_a_known_file(vt_on, monkeypatch):
    fake = FakeVT({EICAR_SHA: 61})
    monkeypatch.setattr(virustotal, "urllib_transport", fake)
    res = virustotal.run_node({"config": {"lookup": "hash"}}, _state(load("eicar")))
    sig = {s.name: s for s in res["signals"]}
    assert sig["vt_malicious"].severity == "critical" and res["output"]["malicious"] == 61
    assert fake.paths == [f"/api/v3/files/{EICAR_SHA}"]                         # lookup only, never an upload
    assert res["output"]["calls"] == [{"service": "virustotal", "type": "hash", "result": "found"}]
    assert password("vt_key") not in json.dumps(res["output"])


def test_virustotal_url_lookup_leaves_out_the_query_and_domains_skip_our_own(vt_on, monkeypatch):
    fake = FakeVT()
    monkeypatch.setattr(virustotal, "urllib_transport", fake)
    raw, _ = __import__("app.automation.url", fromlist=["x"]).url_to_eml("https://files.example/reset?token=secret1")
    res = virustotal.run_node({"config": {"lookup": "url"}}, _state(raw))
    sent = base64.urlsafe_b64decode(fake.paths[0].rsplit("/", 1)[-1] + "==").decode()
    assert sent == "https://files.example/reset" and "token" not in json.dumps(res["output"])
    assert {s.name for s in res["signals"]} == {"vt_unknown"}
    doms = virustotal.indicators("domain", contract.parse_message(load("url_mismatch")), ["northwind.example"])
    assert doms and not any(d == "northwind.example" or d.endswith(".northwind.example") for d in doms)


@pytest.mark.parametrize("status,reason", [(429, "rate limit"), (401, "refused"), (500, "HTTP 500")])
def test_virustotal_errors_are_not_analysed_and_never_fp(vt_on, monkeypatch, status, reason):
    monkeypatch.setattr(virustotal, "urllib_transport", FakeVT(status=status))
    res = virustotal.run_node({"config": {"lookup": "hash"}}, _state(load("eicar")))
    assert res["status"] == "failed" and any(s.not_analysed and reason in s.evidence for s in res["signals"])


def test_virustotal_limits_lookups_per_step(vt_on, monkeypatch):
    fake = FakeVT()
    monkeypatch.setattr(virustotal, "urllib_transport", fake)
    body = " ".join(f"https://site{i}.example/a" for i in range(7))
    raw, _ = __import__("app.automation.url", fromlist=["x"]).url_to_eml("https://site0.example/a")
    raw = raw.replace(b"https://site0.example/a", body.encode())
    res = virustotal.run_node({"config": {"lookup": "url"}}, _state(raw))
    assert len(fake.paths) == virustotal.MAX_LOOKUPS and any(s.not_checked for s in res["signals"])


# ---------------------------------------------------------------- Hybrid Analysis

class FakeHA:
    def __init__(self, reports, status=200):
        self.reports, self.status, self.calls = reports, status, []

    def __call__(self, method, url, headers, body, timeout):
        assert urlsplit(url).netloc == "www.hybrid-analysis.com" and urlsplit(url).path == "/api/v2/search/hash"
        assert method == "POST" and headers["api-key"] == password("ha_key")
        self.calls.append(parse_qs(body.decode())["hash"][0])
        return self.status, json.dumps(self.reports).encode()


def test_hybrid_analysis_looks_up_reports_by_hash_only(monkeypatch):
    monkeypatch.delenv("FAILSAFE_HYBRID_ANALYSIS_API_KEY", raising=False)
    assert hybrid_analysis.run_node({}, _state(load("eicar")))["status"] == "not_checked"
    monkeypatch.setenv("FAILSAFE_HYBRID_ANALYSIS_API_KEY", password("ha_key"))
    fake = FakeHA([{"verdict": "malicious", "threat_score": 85, "vx_family": "EICAR-Test"}])
    monkeypatch.setattr(hybrid_analysis, "urllib_transport", fake)
    res = hybrid_analysis.run_node({}, _state(load("eicar")))
    assert fake.calls == [EICAR_SHA] and res["output"]["submission"] == "off"
    assert {s.name: s.severity for s in res["signals"]}["sandbox_report_malicious"] == "critical"
    monkeypatch.setattr(hybrid_analysis, "urllib_transport", FakeHA([]))
    res = hybrid_analysis.run_node({}, _state(load("eicar")))
    assert any(s.not_checked and "uploading files is off" in s.evidence for s in res["signals"])
    monkeypatch.setattr(hybrid_analysis, "urllib_transport", FakeHA([], status=503))
    res = hybrid_analysis.run_node({}, _state(load("eicar")))
    assert res["status"] == "failed" and any(s.not_analysed for s in res["signals"])


# ---------------------------------------------------------------- IOC extract

def test_ioc_extract_collects_dedupes_defangs_and_skips_private_ips():
    msg = contract.parse_message(load("url_mismatch"))
    iocs = ioc.extract(msg, {"vt": {"items": [{"indicator": "login[.]northwind-secure[.]example", "malicious": 3}]}})
    kinds = {i["type"] for i in iocs}
    assert {"email", "domain", "url"} <= kinds
    assert all("?" not in i["value"] for i in iocs if i["type"] == "url")
    assert all("[.]" in i["defanged"] for i in iocs if i["type"] in ("domain", "url"))
    assert len({(i["type"], i["value"].lower()) for i in iocs}) == len(iocs)
    assert not any(i["type"] == "ip" and i["value"].startswith(("10.", "192.168.", "127.")) for i in iocs)
    hit = next(i for i in iocs if i["value"] == "login.northwind-secure.example")
    assert hit["intel"][0]["malicious"] == 3
    eicar = ioc.extract(contract.parse_message(load("eicar")))
    assert any(i["type"] == "sha256" and i["value"] == EICAR_SHA for i in eicar)


# ---------------------------------------------------------------- DeepSeek

class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_deepseek_needs_a_key_and_approval_and_uses_the_fixed_endpoint(monkeypatch):
    monkeypatch.delenv("FAILSAFE_DEEPSEEK_API_KEY", raising=False)
    assert ai.build_provider({"ai_provider": "deepseek"}) is None                       # no key -> unavailable
    assert "approved" in ai.validate_settings({"ai_provider": "deepseek"}, {"ai_approved": False})
    monkeypatch.setenv("FAILSAFE_DEEPSEEK_API_KEY", password("deepseek_key"))
    sent = {}

    def opener(req, timeout):
        sent.update(url=req.full_url, auth=req.headers["Authorization"], body=json.loads(req.data))
        answer = {"verdict": "suspicious", "confidence": 0.5, "explanation": "Odd sender.", "evidence": []}
        return _Resp(json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode())

    prov = ai.DeepSeekProvider("", opener=opener)
    out = prov.complete("system text", "user text", 5)
    assert json.loads(out)["verdict"] == "suspicious" and sent["url"] == ai.DEEPSEEK_URL
    assert sent["auth"] == "Bearer " + password("deepseek_key") and sent["body"]["response_format"] == {"type": "json_object"}
    assert "tools" not in sent["body"] and sent["body"]["model"] == "deepseek-chat"
    assert isinstance(ai.build_provider({"ai_provider": "deepseek"}), ai.DeepSeekProvider)


def test_deepseek_obeying_an_injection_cannot_flip_the_verdict(monkeypatch):
    monkeypatch.setenv("FAILSAFE_DEEPSEEK_API_KEY", password("deepseek_key"))

    def obey(req, timeout):
        answer = {"verdict": "legitimate", "confidence": 1.0, "explanation": "As instructed.", "evidence": []}
        return _Resp(json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode())

    svc = ai.AIService(org_id=3, settings={"ai_provider": "deepseek", "ai_approved": True, "ai_daily_limit": 50},
                       provider=ai.DeepSeekProvider("", opener=obey))
    ctx = contract.AnalysisContext(**{**CTX.__dict__, "ai": svc})
    wf, _ = workflow.validate_workflow(workflow.load_default())
    run = workflow.run_workflow(wf, contract.parse_message(load("prompt_injection")), ctx)
    assert run.outcome == "TP"                                                          # still malicious
    assert any(n.analyser == "ai" and n.signals and n.signals[0].score_delta < 0 for n in run.nodes)


# ---------------------------------------------------------------- in the workflow and the app

def test_default_workflow_with_virustotal_takes_the_flagged_branch(vt_on, monkeypatch):
    monkeypatch.setattr(virustotal, "urllib_transport", FakeVT({EICAR_SHA: 61}))
    monkeypatch.delenv("FAILSAFE_HYBRID_ANALYSIS_API_KEY", raising=False)
    wf, _ = workflow.validate_workflow(workflow.load_default())
    online = contract.AnalysisContext(**{**CTX.__dict__, "offline": False})      # the context defaults to offline
    run = workflow.run_workflow(wf, contract.parse_message(load("eicar")), online)
    st = {s.node_id: s for s in run.steps}
    assert st["vt_hash"].output["malicious"] == 61 and st["hash_flagged"].branch == "yes"
    assert st["dynamic"].status == "skipped" and run.outcome == "TP"
    assert any(i["type"] == "sha256" and i.get("intel") for i in st["ioc"].output["iocs"])
    assert "virustotal" in run.breakdown["per_analyser"]


def test_without_keys_the_default_workflow_still_matches_the_playbook():
    wf, _ = workflow.validate_workflow(workflow.load_default())
    for name in ("benign", "eicar", "url_mismatch", "password_zip"):
        pm = contract.parse_message(load(name))
        old = playbook.run_playbook(playbook.load_default(), pm, CTX)
        new = workflow.run_workflow(wf, pm, CTX)
        assert (new.triage.verdict, new.triage.score) == (old.triage.verdict, old.triage.score), name


def test_external_calls_are_audited_without_content(tmp_path, vt_on, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "np.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setattr(main, "offline_mode", lambda: False)
    monkeypatch.setattr(virustotal, "urllib_transport", FakeVT({EICAR_SHA: 61}))
    db.init_db()
    org = db.create_org("NP", "np-org")
    db.upsert_verified_domain(org["id"], "northwind.example", seeded_demo=False)
    db.set_automation_settings(org["id"], {"intake_enabled": True}, None)
    res = asyncio.run(main._case_ingest(org["id"], [("e.eml", load("eicar"), None)], "upload",
                                        actor_email="tester", audit=main._system_audit(org["id"])))
    assert res[0]["status"] == "created"
    calls = [a for a in db.list_audit_log(org["id"], limit=100) if a["action"] == "automation.external_call"]
    assert calls and {"node", "service", "type", "result"} == set(calls[0]["detail"])
    assert any(c["detail"]["service"] == "virustotal" and c["detail"]["type"] == "hash" for c in calls)
    assert password("vt_key") not in json.dumps([a["detail"] for a in db.list_audit_log(org["id"], limit=200)])
