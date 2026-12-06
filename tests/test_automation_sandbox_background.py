"""T27: slow sandbox reports are checked in the background and the case is re-run when the report arrives.
A stateful fake CAPE API (no network); the late report is the recorded EICAR fixture (score 10, critical)."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import db, main
from app.automation import sandbox
from tests.appsettings import setting
from tests.automation_fixtures import load

URL = "http://192.0.2.10:8000"
REPORT = json.loads((Path(__file__).resolve().parent.parent / "fixtures/automation/sandbox/cape_report_eicar.json")
                    .read_text(encoding="utf-8"))


class SlowCape:
    """New submissions stay 'running' until ready() is called; then the search by hash finds the finished task."""

    def __init__(self):
        self.tasks: dict[int, dict] = {}        # id -> {"sha": ..., "state": ...}
        self.next_id = 700
        self.unreachable = False
        self.submissions = 0

    def ready(self, state="reported"):
        for t in self.tasks.values():
            t["state"] = state

    def __call__(self, method, url, headers, body, timeout):
        if self.unreachable:
            raise sandbox.SandboxUnavailable("ConnectionRefusedError")
        path = url[len(URL):]
        if path.startswith("/apiv2/tasks/search/sha256/"):
            sha = path.rstrip("/").rsplit("/", 1)[-1]
            data = [{"id": i, "status": t["state"]} for i, t in self.tasks.items() if t["sha"] == sha]
            return 200, json.dumps({"error": False, "data": data}).encode()
        if path == "/apiv2/tasks/create/file/":
            self.next_id += 1
            self.submissions += 1
            import hashlib
            sha = hashlib.sha256(body.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]).hexdigest()
            self.tasks[self.next_id] = {"sha": sha, "state": "running"}
            return 200, json.dumps({"error": False, "data": {"task_ids": [self.next_id]}}).encode()
        if path.startswith("/apiv2/tasks/status/"):
            tid = int(path.rstrip("/").rsplit("/", 1)[-1])
            return 200, json.dumps({"error": False, "data": self.tasks[tid]["state"]}).encode()
        if path.startswith("/apiv2/tasks/get/report/"):
            return 200, json.dumps(REPORT).encode()
        return 404, b"{}"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "sandbox-bg.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setenv("FAILSAFE_SANDBOX_URL", URL)
    monkeypatch.setenv("FAILSAFE_SANDBOX_TOKEN", setting("sandbox_token"))
    monkeypatch.setenv("FAILSAFE_SANDBOX_WAIT_SECONDS", "110")     # the playbook still caps its own wait
    fake = SlowCape()
    monkeypatch.setattr(sandbox, "urllib_transport", fake)
    monkeypatch.setattr(main, "PLAYBOOK_SANDBOX_WAIT_SECONDS", 1)   # no real sleep in tests (one poll is 3 s)
    db.init_db()
    org = db.create_org("Sandbox BG", "sandbox-bg")
    db.upsert_verified_domain(org["id"], "northwind.example", seeded_demo=False)
    db.set_automation_settings(org["id"], {"intake_enabled": True}, None)
    return org, fake


def _ingest(org_id):
    res = asyncio.run(main._case_ingest(org_id, [("benign.eml", load("benign_attachment"), None)], "upload",
                                        actor_email="tester", audit=main._system_audit(org_id)))
    assert res[0]["status"] == "created", res
    return res[0]["id"]


def _events(org_id, case_id):
    return [e["kind"] for e in db.list_case_events(org_id, case_id)]


def test_playbook_waits_briefly_then_remembers_the_task(env):
    org, fake = env
    case_id = _ingest(org["id"])
    pending = db.list_sandbox_pending(org["id"])
    assert len(pending) == 1 and pending[0]["case_id"] == case_id and fake.submissions == 1
    assert "sandbox_waiting" in _events(org["id"], case_id)
    assert db.get_automation_case(org["id"], case_id)["status"] == "review"


def test_report_arrives_later_and_the_case_is_rerun(env):
    org, fake = env
    case_id = _ingest(org["id"])
    first = db.get_automation_case(org["id"], case_id)
    counts = asyncio.run(main._sandbox_check_once())
    assert counts["waiting"] == 1 and counts["rerun"] == 0
    assert db.list_sandbox_pending(org["id"])[0]["attempts"] == 1
    fake.ready()
    counts = asyncio.run(main._sandbox_check_once())
    assert counts["rerun"] == 1 and db.list_sandbox_pending(org["id"]) == []
    assert fake.submissions == 1                                   # found by hash, not sent again
    runs = db.list_automation_runs(org["id"], case_id)
    assert [r["trigger"] for r in runs][:2] == ["sandbox.report", "case.created"]
    case = db.get_automation_case(org["id"], case_id)
    assert case["engine_action"] == "block" and first["engine_action"] != "block"   # the critical report counts
    assert case["status"] == "review"                              # shadow mode: still no action
    assert "sandbox_report" in _events(org["id"], case_id)
    audit = [a for a in db.list_audit_log(org["id"], limit=100) if a["action"] == "automation.sandbox_report"]
    assert audit and audit[0]["detail"]["rerun"] is True and audit[0]["actor_email"] == "system:sandbox"


def test_report_for_a_closed_case_is_only_noted(env):
    org, fake = env
    case_id = _ingest(org["id"])
    assert db.decide_automation_case(org["id"], case_id, decision="release", status="released",
                                     actor_email="analyst@northwind.example", note="known") is None
    fake.ready()
    counts = asyncio.run(main._sandbox_check_once())
    assert counts["closed"] == 1 and counts["rerun"] == 0
    assert db.get_automation_case(org["id"], case_id)["status"] == "released"
    assert len(db.list_automation_runs(org["id"], case_id)) == 1


@pytest.mark.parametrize("state", ["failed_analysis", "failed_processing"])
def test_failed_analysis_is_recorded_and_not_checked_again(env, state):
    org, fake = env
    case_id = _ingest(org["id"])
    fake.ready(state)
    counts = asyncio.run(main._sandbox_check_once())
    assert counts["failed"] == 1 and db.list_sandbox_pending(org["id"]) == []
    assert "sandbox_failed" in _events(org["id"], case_id)


def test_unreachable_sandbox_keeps_waiting_and_old_tasks_expire(env):
    org, fake = env
    case_id = _ingest(org["id"])
    fake.unreachable = True
    counts = asyncio.run(main._sandbox_check_once())
    assert counts["error"] and len(db.list_sandbox_pending(org["id"])) == 1
    later = datetime.now(timezone.utc) + timedelta(hours=main.SANDBOX_MAX_WAIT_HOURS, minutes=1)
    counts = asyncio.run(main._sandbox_check_once(now=later))
    assert counts["expired"] == 1 and db.list_sandbox_pending(org["id"]) == []
    assert "sandbox_expired" in _events(org["id"], case_id)
    assert db.get_automation_case(org["id"], case_id)["status"] == "review"      # never treated as safe


def test_no_sandbox_configured_changes_nothing(env, monkeypatch):
    org, _ = env
    _ingest(org["id"])
    monkeypatch.delenv("FAILSAFE_SANDBOX_URL")
    counts = asyncio.run(main._sandbox_check_once())
    assert counts["error"] == "no sandbox is configured" and len(db.list_sandbox_pending(org["id"])) == 1


def test_pending_tasks_stay_with_their_organisation(env):
    org, fake = env
    _ingest(org["id"])
    other = db.create_org("Other", "other-bg")
    assert db.list_sandbox_pending(other["id"]) == []
    assert all(r["org_id"] == org["id"] for r in db.list_sandbox_pending())


def test_playbook_sandbox_wait_fits_the_analyser_budget():
    from app.automation import playbook
    budget = playbook.load_default()["steps"][1]["timeout_seconds"]
    # the sandbox wait inside a run uses at most half of the attachment analyser's time budget, so the static
    # findings are never lost to a timeout while a slow sandbox is still working
    assert main.PLAYBOOK_SANDBOX_WAIT_SECONDS * 2 <= budget
