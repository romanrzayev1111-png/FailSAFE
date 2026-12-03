"""T22 dynamic attachment analysis: CAPEv2 adapter, report mapping and failure handling.

Fully offline: a fake CAPE API answers from recorded synthetic reports (fixtures/automation/sandbox/, benign and
EICAR only). No sandbox, no network. The API token comes from the git-ignored tests/appsettings.test.json.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main, rbac
from app.automation import contract, sandbox
from app.automation.sandbox import SandboxAnalyzer, SandboxConfig, SandboxUnavailable, map_report
from tests.appsettings import setting
from tests.automation_fixtures import eicar_bytes, load
from tests.conftest import session_password_hash

REPORTS = Path(__file__).resolve().parent.parent / "fixtures" / "automation" / "sandbox"
CTX = contract.AnalysisContext(org_id=1, org_domains=["northwind.example"])
URL = "http://192.0.2.10:8000"


def report(name: str) -> dict:
    return json.loads((REPORTS / f"cape_report_{name}.json").read_text(encoding="utf-8"))


class FakeCape:
    """Answers the four CAPE v2 calls. `known` maps sha256 -> report of an earlier finished analysis;
    `statuses` is the sequence the status endpoint returns for a new submission."""

    def __init__(self, *, known=None, new_report=None, statuses=("pending", "running", "reported"),
                 overrides=None, unreachable=False):
        self.known = dict(known or {})
        self.new_report = new_report
        self.statuses = list(statuses)
        self.overrides = dict(overrides or {})      # path fragment -> (status, body bytes)
        self.unreachable = unreachable
        self.calls: list[tuple[str, str, dict, bytes | None]] = []
        self._tasks: dict[int, dict] = {}
        self._next = 500

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, headers, body))
        if self.unreachable:
            raise SandboxUnavailable("ConnectionRefusedError")
        assert url.startswith(URL)
        path = url[len(URL):]
        for frag, answer in self.overrides.items():
            if frag in path:
                return answer
        if path.startswith("/apiv2/tasks/search/sha256/"):
            sha = path.rstrip("/").rsplit("/", 1)[-1]
            data = []
            if sha in self.known:
                tid = 900 + len(self._tasks)
                self._tasks[tid] = self.known[sha]
                data = [{"id": tid, "status": "reported"}]
            return 200, json.dumps({"error": False, "data": data}).encode()
        if path == "/apiv2/tasks/create/file/":
            self._next += 1
            self._tasks[self._next] = self.new_report
            return 200, json.dumps({"error": False, "data": {"task_ids": [self._next]}}).encode()
        if path.startswith("/apiv2/tasks/status/"):
            state = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
            return 200, json.dumps({"error": False, "data": state}).encode()
        if path.startswith("/apiv2/tasks/get/report/"):
            tid = int(path.split("/")[5])
            return 200, json.dumps(self._tasks[tid]).encode()
        return 404, b"{}"

    def paths(self) -> list[str]:
        return [url[len(URL):] for _, url, _, _ in self.calls]


def _cfg(**kw) -> SandboxConfig:
    base = dict(url=URL, token=setting("sandbox_token"), wait_seconds=30, http_timeout=5)
    base.update(kw)
    return SandboxConfig(**base)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def _analyzer(fake, **cfg) -> SandboxAnalyzer:
    clock = Clock()
    return SandboxAnalyzer(_cfg(**cfg), transport=fake, sleep=clock.sleep, clock=clock)


def _eicar_msg() -> contract.ParsedMessage:
    return contract.parse_message(load("eicar"))


def _benign_msg() -> contract.ParsedMessage:
    return contract.parse_message(load("benign_attachment"))


def _by_name(signals) -> dict[str, contract.Signal]:
    return {s.name: s for s in signals}


# ---------------------------------------------------------------- configuration

def test_off_by_default_is_not_checked_and_sends_nothing(monkeypatch):
    for k in ("URL", "TOKEN"):
        monkeypatch.delenv(f"FAILSAFE_SANDBOX_{k}", raising=False)
    fake = FakeCape()
    a = SandboxAnalyzer(transport=fake)
    run = contract.run_analyzer(a, _eicar_msg(), CTX)
    assert run.status == "ok" and [s.name for s in run.signals] == ["not_checked"]
    assert "FAILSAFE_SANDBOX_URL" in run.signals[0].evidence and fake.calls == []


@pytest.mark.parametrize("url", ["ftp://192.0.2.10/", "http://user:pw@192.0.2.10:8000", "http://192.0.2.10/?x=1",
                                 "file:///etc/passwd", "192.0.2.10:8000"])
def test_bad_sandbox_url_is_refused(monkeypatch, url):
    monkeypatch.setenv("FAILSAFE_SANDBOX_URL", url)
    cfg = SandboxConfig.from_env()
    assert cfg.error and not cfg.enabled
    fake = FakeCape()
    sigs = SandboxAnalyzer(cfg, transport=fake).analyze(_eicar_msg(), CTX)
    assert [s.name for s in sigs] == ["not_checked"] and fake.calls == []


def test_config_from_env_clamps_numbers(monkeypatch):
    monkeypatch.setenv("FAILSAFE_SANDBOX_URL", URL + "/")
    monkeypatch.setenv("FAILSAFE_SANDBOX_WAIT_SECONDS", "9999")
    monkeypatch.setenv("FAILSAFE_SANDBOX_MAX_FILES", "abc")
    cfg = SandboxConfig.from_env()
    assert cfg.enabled and cfg.url == URL and cfg.wait_seconds == 110 and cfg.max_files == 5
    assert SandboxAnalyzer(cfg).timeout_seconds <= contract.MAX_TIMEOUT_SECONDS


# ---------------------------------------------------------------- report mapping

def test_eicar_report_is_critical_and_names_the_driving_signatures():
    sigs = _by_name(map_report(report("eicar"), "remittance.com", "ab" * 32, 202))
    top = sigs["sandbox_malicious"]
    assert top.severity == "critical" and top.score_delta == 60
    assert "isolated sandbox ran remittance.com and observed" in top.explanation
    assert "antivirus_detection" in top.evidence and "drops_executable" in top.evidence
    assert "process_started" not in top.evidence                 # severity 1 did not drive the score
    assert "task 202" in top.evidence and "10/10" in top.evidence
    net = sigs["sandbox_network"]
    assert "update[.]payload-test[.]example" in net.evidence and "198[.]51[.]100[.]23" in net.evidence
    assert "hxxp://" in net.evidence and "http://" not in net.evidence
    assert "stage2.tmp" in sigs["sandbox_dropped"].evidence and "cmd.exe" in sigs["sandbox_processes"].evidence
    assert all(s.score_delta == 0 for n, s in sigs.items() if n != "sandbox_malicious")   # no double counting


def test_benign_report_gives_no_points_and_says_it_is_not_proof():
    sigs = _by_name(map_report(report("benign"), "delivery-schedule.txt", "cd" * 32, 101))
    clean = sigs["sandbox_no_detections"]
    assert clean.score_delta == 0 and "does not prove" in clean.explanation
    assert "sandbox_network" not in sigs and "sandbox_dropped" not in sigs


@pytest.mark.parametrize("score,name,severity,points", [(5, "sandbox_suspicious", "high", 35),
                                                        (2.5, "sandbox_suspicious", "medium", 15),
                                                        (8, "sandbox_malicious", "critical", 60)])
def test_score_bands(score, name, severity, points):
    s = map_report({"malscore": score}, "f.bin", "ef" * 32, 1)[0]
    assert (s.name, s.severity, s.score_delta) == (name, severity, points)


def test_report_without_score_or_wrong_shape_is_not_analysed():
    assert map_report({"signatures": []}, "f.bin", "00" * 32, 1)[0].not_analysed
    assert map_report([], "f.bin", "00" * 32, 1)[0].not_analysed
    assert map_report({"malscore": "high"}, "f.bin", "00" * 32, 1)[0].not_analysed
    odd = map_report({"malscore": 3, "signatures": "x", "network": [], "dropped": {"a": 1},
                      "behavior": {"processes": None}}, "f.bin", "00" * 32, 1)
    assert [s.name for s in odd] == ["sandbox_suspicious"]       # broken sections are ignored, never raise


# ---------------------------------------------------------------- the API flow

def test_known_file_is_found_by_hash_and_not_sent_again():
    msg = _eicar_msg()
    att = msg.attachments[0]
    fake = FakeCape(known={att.sha256: report("eicar")})
    a = _analyzer(fake)
    sigs = _by_name(contract.run_analyzer(a, msg, CTX).signals)
    assert sigs["sandbox_malicious"].severity == "critical"
    assert not any("create/file" in p for p in fake.paths()) and a.submissions == []
    assert all(h.get("Authorization") == f"Token {setting('sandbox_token')}" for _, _, h, _ in fake.calls)


def test_new_file_is_submitted_polled_and_mapped():
    msg = _benign_msg()
    fake = FakeCape(new_report=report("benign"))
    a = _analyzer(fake)
    run = contract.run_analyzer(a, msg, CTX)
    assert run.status == "ok" and "sandbox_no_detections" in _by_name(run.signals)
    att = msg.attachments[0]
    assert [(s.sha256, s.size) for s in a.submissions] == [(att.sha256, att.size)] and a.submissions[0].task_id == 501
    submit = next(c for c in fake.calls if c[1].endswith("/apiv2/tasks/create/file/"))
    assert submit[0] == "POST" and submit[2]["Content-Type"].startswith("multipart/form-data; boundary=")
    assert f'filename="{att.filename}"'.encode() in submit[3] and att.data in submit[3]
    assert sum("tasks/status" in p for p in fake.paths()) == 3


def test_eicar_bytes_never_reach_evidence():
    msg = _eicar_msg()
    fake = FakeCape(new_report=report("eicar"))
    sigs = contract.run_analyzer(_analyzer(fake), msg, CTX).signals
    text = json.dumps([s.to_dict() for s in sigs])
    assert eicar_bytes().decode()[:20] not in text and "EICAR-STANDARD" not in text
    assert any(s.name == "sandbox_malicious" for s in sigs)


def test_report_not_ready_in_time_is_not_analysed():
    fake = FakeCape(new_report=report("benign"), statuses=["running"])
    run = contract.run_analyzer(_analyzer(fake, wait_seconds=10), _benign_msg(), CTX)
    na = run.signals[0]
    assert na.not_analysed and "not ready yet (task 501, running)" in na.evidence


@pytest.mark.parametrize("state", sandbox.FAILED_STATUSES)
def test_failed_task_is_not_analysed(state):
    fake = FakeCape(new_report=report("benign"), statuses=["running", state])
    sigs = contract.run_analyzer(_analyzer(fake), _benign_msg(), CTX).signals
    assert sigs[0].not_analysed and state in sigs[0].evidence


@pytest.mark.parametrize("answer,why", [((401, b""), "refused the API token"), ((500, b""), "HTTP 500"),
                                        ((200, b"<html>"), "not JSON"), ((200, b"[1]"), "unexpected shape"),
                                        ((200, b'{"error": true, "error_value": "disk full"}'), "disk full")])
def test_bad_answers_are_not_analysed(answer, why):
    fake = FakeCape(overrides={"/search/": answer})
    sigs = contract.run_analyzer(_analyzer(fake), _benign_msg(), CTX).signals
    assert sigs[0].not_analysed and why in sigs[0].evidence


def test_oversized_answer_is_not_analysed():
    fake = FakeCape(overrides={"/search/": (200, b" " * (sandbox.MAX_RESPONSE_BYTES + 1))})
    assert contract.run_analyzer(_analyzer(fake), _benign_msg(), CTX).signals[0].not_analysed


def test_unreachable_sandbox_is_not_checked():
    fake = FakeCape(unreachable=True)
    run = contract.run_analyzer(_analyzer(fake), _benign_msg(), CTX)
    assert run.status == "ok" and run.signals[0].name == "not_checked"
    assert "could not be reached" in run.signals[0].evidence


def test_hanging_sandbox_becomes_timeout():
    def hang(*a):
        time.sleep(2)
        return 200, b"{}"
    run = contract.run_analyzer(SandboxAnalyzer(_cfg(), transport=hang), _benign_msg(), CTX, timeout=0.2)
    assert run.status == "timeout" and run.signals[0].not_analysed


def test_request_timeout_is_not_analysed_not_not_checked(monkeypatch):
    # review fix (task card: "timeouts -> not analysed"): a configured sandbox that stops answering is never "not checked"
    def timing_out(*a):
        raise TimeoutError("timed out")
    run = contract.run_analyzer(_analyzer(timing_out), _benign_msg(), CTX)
    assert run.signals[0].not_analysed and "did not answer" in run.signals[0].evidence

    import urllib.error
    import urllib.request

    from app.automation import sandbox

    def urlopen(req, timeout):
        raise urllib.error.URLError(TimeoutError("timed out"))
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    with pytest.raises(sandbox.SandboxError):
        sandbox.urllib_transport("GET", URL + "/apiv2/tasks/status/1/", {}, None, 5)

    def refused(req, timeout):
        raise urllib.error.URLError(ConnectionRefusedError())
    monkeypatch.setattr(urllib.request, "urlopen", refused)
    with pytest.raises(sandbox.SandboxUnavailable):
        sandbox.urllib_transport("GET", URL + "/apiv2/tasks/status/1/", {}, None, 5)


def test_size_and_count_limits_are_reported():
    big = contract.Attachment("big.bin", "application/octet-stream", 3 * 1024 * 1024, "11" * 32, b"x")
    small = [contract.Attachment(f"f{i}.bin", "application/octet-stream", 4, f"{i:02d}" * 32, b"data")
             for i in range(3)]
    fake = FakeCape(new_report=report("benign"))
    a = _analyzer(fake, max_bytes=1024 * 1024, max_files=3)
    sigs = a.analyse_attachments([big] + small, CTX)
    nc = [s for s in sigs if s.name == "not_checked"][0]
    assert "big.bin (larger than 1 MB)" in nc.evidence and "f2.bin (more than 3 attachments)" in nc.evidence
    assert len(a.submissions) == 2


def test_message_without_attachments():
    sigs = _analyzer(FakeCape()).analyze(contract.parse_message(load("benign")), CTX)
    assert [s.name for s in sigs] == ["sandbox_no_attachments"]


# ---------------------------------------------------------------- interface for T21 and the AI hook

def test_module_level_entry_point_for_other_analysers():
    fake = FakeCape(new_report=report("eicar"))
    a = _analyzer(fake)
    sigs = sandbox.analyse_attachments(_eicar_msg().attachments, CTX, analyzer=a)
    assert any(s.name == "sandbox_malicious" for s in sigs) and len(a.submissions) == 1


def test_ai_hook_hands_over_text_findings_only():
    sigs = map_report(report("eicar"), "remittance.com", "ab" * 32, 202)
    data = sandbox.analyst_summary_input(sigs)
    assert data["analyser"] == "sandbox" and {f["name"] for f in data["findings"]} >= {"sandbox_malicious"}
    assert all(set(f) == {"name", "severity", "evidence", "explanation"} for f in data["findings"])


def test_file_to_eml_wraps_a_plain_file_and_keeps_an_eml():
    pm = contract.parse_message(sandbox.file_to_eml("invoice.pdf", b"%PDF-1.4 synthetic"))
    assert [a.filename for a in pm.attachments] == ["invoice.pdf"] and pm.attachments[0].data == b"%PDF-1.4 synthetic"
    raw = load("eicar")
    assert sandbox.file_to_eml("held.EML", raw) is raw


# ---------------------------------------------------------------- standalone tab (HTTP): permissions, audit, org scope

TAB, API = "/automation/analyse/sandbox", "/api/automation/analyse/sandbox"


@pytest.fixture
def orgs(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "sandbox.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setenv("FAILSAFE_SANDBOX_URL", URL)
    monkeypatch.setenv("FAILSAFE_SANDBOX_TOKEN", setting("sandbox_token"))
    fake = FakeCape(new_report=report("benign"), statuses=["reported"])
    monkeypatch.setattr(sandbox, "urllib_transport", fake)
    db.init_db()
    a = db.create_org("Northwind Traders", "northwind-org")
    db.upsert_verified_domain(a["id"], "northwind.example", seeded_demo=False)
    users = {}
    for r in db.list_roles(a["id"]):
        u, err = db.create_org_user(a["id"], f"{r['slug']}@northwind.example", r["name"], session_password_hash(),
                                    role_id=r["id"], must_change_password=False)
        assert err is None
        users[r["slug"]] = u
    role, err = db.create_role(a["id"], "Analyser only", "analyser_only", "analysis.submit without sandbox",
                               ("automation.view", "analysis.submit"))
    assert err is None
    users["analyser_only"], err = db.create_org_user(a["id"], "analyser.only@northwind.example", "Analyser Only",
                                                     session_password_hash(), role_id=role["id"],
                                                     must_change_password=False)
    assert err is None
    b = db.create_org("Contoso Ltd", "contoso-org")
    owner_b = next(r for r in db.list_roles(b["id"]) if r["slug"] == "org_owner")
    ub, err = db.create_org_user(b["id"], "owner@contoso.example", "Contoso Owner", session_password_hash(),
                                 role_id=owner_b["id"], must_change_password=False)
    assert err is None
    return a, b, users, ub, fake


def _client(uid):
    c = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw, csrf, _ = auth.create_session(uid)
    c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
    c.headers["X-CSRF-Token"] = csrf
    return c


def _upload(name: str, data: bytes) -> dict:
    return {"files": {"file": (name, data, "application/octet-stream")}}


def _audits(org_id: int, action: str) -> list[dict]:
    return [e for e in db.list_audit_log(org_id, limit=200) if e["action"] == action]


def test_new_permission_is_known_and_granted_by_default():
    assert "sandbox.submit" in rbac.ALL_PERMISSIONS and "sandbox.submit" in rbac.BACKFILL_PERMISSIONS
    by_slug = {r["slug"]: set(r["permissions"]) for r in rbac.DEFAULT_ROLES}
    assert {s for s, p in by_slug.items() if "sandbox.submit" in p} == {"org_owner", "security_engineer"}


def test_tab_needs_analysis_submit_and_sandbox_submit(orgs):
    _, _, users, _, _ = orgs

    async def go():
        for slug, user in users.items():
            perms = db.user_permissions(user["id"])
            want = 200 if {"analysis.submit", "sandbox.submit"} <= perms else 403
            async with _client(user["id"]) as c:
                page = await c.get(TAB)
                api = await c.post(API, **_upload("schedule.txt", b"delivery at 09:00"))
                assert page.status_code == want and api.status_code == want, slug
                nav = await c.get("/automation/analyse/header") if "analysis.submit" in perms else None
                if nav is not None:
                    assert ('href="/automation/analyse/sandbox"' in nav.text) == ("sandbox.submit" in perms), slug
        assert "sandbox.submit" not in db.user_permissions(users["analyser_only"]["id"])

    asyncio.run(go())


def test_upload_runs_the_sandbox_and_audits_the_hash_only(orgs):
    a, b, users, _, fake = orgs
    data = b"delivery schedule: Monday 09:00\n"

    async def go():
        async with _client(users["org_owner"]["id"]) as c:
            r = await c.post(API, **_upload("delivery-schedule.txt", data))
            assert r.status_code == 200, r.text
            names = {s["name"] for s in r.json()["run"]["signals"]}
            assert names == {"sandbox_no_detections", "sandbox_processes"}
            assert (await c.post(API, json={"text": "x"})).status_code == 400
            big = b"0" * (main.MAX_TOOL_FILE_BYTES + 1)
            assert (await c.post(API, **_upload("big.bin", big))).status_code == 400

    asyncio.run(go())
    entries = _audits(a["id"], "sandbox.submit")
    assert len(entries) == 1 and entries[0]["detail"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert set(entries[0]["detail"]) == {"sha256", "size", "task_id"}
    assert "delivery" not in json.dumps(entries)                                   # no file name, no content
    assert _audits(a["id"], "analysis.sandbox") and _audits(b["id"], "sandbox.submit") == []
    assert db.list_automation_cases(a["id"]) == []                                 # standalone: nothing stored
    assert sum("create/file" in p for p in fake.paths()) == 1


def test_eicar_eml_upload_is_critical(orgs, monkeypatch):
    a, _, users, _, _ = orgs
    msg = _eicar_msg()
    monkeypatch.setattr(sandbox, "urllib_transport", FakeCape(known={msg.attachments[0].sha256: report("eicar")}))

    async def go():
        async with _client(users["security_engineer"]["id"]) as c:
            r = await c.post(API, **_upload("held.eml", load("eicar")))
        sig = {s["name"]: s for s in r.json()["run"]["signals"]}["sandbox_malicious"]
        assert sig["severity"] == "critical" and "antivirus_detection" in sig["evidence"]
        assert "EICAR-STANDARD" not in r.text

    asyncio.run(go())
    assert _audits(a["id"], "sandbox.submit") == []                               # found by hash: nothing sent


def test_sandbox_off_is_not_checked_and_nothing_is_sent(orgs, monkeypatch):
    a, _, users, _, fake = orgs
    monkeypatch.setenv("FAILSAFE_SANDBOX_URL", "")

    async def go():
        async with _client(users["org_owner"]["id"]) as c:
            r = await c.post(API, **_upload("schedule.txt", b"plain text"))
        assert r.status_code == 200 and [s["name"] for s in r.json()["run"]["signals"]] == ["not_checked"]

    asyncio.run(go())
    assert fake.calls == [] and _audits(a["id"], "sandbox.submit") == []


def test_submissions_are_audited_in_the_submitters_org_only(orgs):
    a, b, _, owner_b, _ = orgs

    async def go():
        async with _client(owner_b["id"]) as c:
            assert (await c.post(API, **_upload("notes.txt", b"contoso notes"))).status_code == 200

    asyncio.run(go())
    assert len(_audits(b["id"], "sandbox.submit")) == 1 and _audits(a["id"], "sandbox.submit") == []
