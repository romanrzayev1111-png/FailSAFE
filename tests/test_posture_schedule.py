import asyncio
from datetime import datetime, timezone

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main, posture_schedule
from tests.conftest import session_password_hash, verify_test_domains

NOW = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)


@pytest.fixture
def orgs(monkeypatch, tmp_path):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "reports.db"))
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    assert db.init_db()
    other = db.create_org("Other", "other")["id"]
    verify_test_domains("northwind.example")
    verify_test_domains("other.example", org_id=other)
    return 1, other


def test_periods_alert_rules_and_at_most_once_delivery(orgs, monkeypatch):
    org, other = orgs
    assert posture_schedule.report_period(NOW, "weekly") == ("2026-11-30T00:00:00Z", "2026-12-07T00:00:00Z")
    assert posture_schedule.report_period(NOW, "monthly") == ("2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z")
    assert db.save_integration_options(org, dict(telegram=True, webhook=True, weekly=True, monthly=True))
    ts = posture_schedule.timestamp(NOW)
    for event_type, old, new in (
        ("verdict_changed", "PROTECTED_REJECT", "SPOOFABLE"),
        ("verdict_changed", "SPOOFABLE", "PROTECTED_REJECT"),
        ("LOOKALIKE_NEW", None, {"ascii": "northwidn.example"}),
    ):
        db.save_events([{"type": event_type, "old_value": old, "new_value": new, "domain": "northwind.example",
                         "detected_at": ts, "description": "Synthetic observation", "severity": "high"}], org_id=org)
    def counts(org_id, start, end):
        return 6 if org_id == org and end.startswith("2026-12-07") else 2

    monkeypatch.setattr(db, "phishing_case_count", counts)
    mock_notice = {"id": 1, "domain": "northwind.example", "received_at": ts, "affected_accounts": 3}
    monkeypatch.setattr(posture_schedule.leak_monitor, "notifications",
                        lambda org_id, **kwargs: [mock_notice] if org_id == org else [])
    delivered = []

    def transport(org_id, channel, message):
        delivered.append((org_id, channel, message["type"]))
        if channel == "webhook":
            raise RuntimeError("mock delivery failed")

    for _ in range(2):
        posture_schedule.run_schedule(clock=lambda: NOW, deliver=transport)
    assert len(delivered) == 8
    assert {entry[0] for entry in delivered} == {org}
    assert {entry[2] for entry in delivered} == {"verdict_regression", "active_lookalike", "phishing_spike", "breach_notification"}
    reports = db.list_posture_pdfs(org)
    assert {report["cadence"] for report in reports} == {"weekly", "monthly"}
    assert all(db.get_posture_pdf(org, report["id"]).startswith(b"%PDF-") for report in reports)
    assert db.list_posture_pdfs(other) == []
    rows = db.list_audit_log(org, action="integration.outcome")
    assert len(rows) == 8


def test_opt_in_posture_pdf_delivery_is_deduplicated(orgs):
    org, _ = orgs
    assert db.save_integration_options(org, dict(telegram=True, webhook=False, weekly=True, monthly=False, report_delivery=True))
    messages = []

    def deliver(org_id, channel, message):
        assert (org_id, channel, message["type"]) == (org, "telegram", "posture_report")
        messages.append(message["pdf"])

    posture_schedule.run_schedule(clock=lambda: NOW, deliver=deliver)
    posture_schedule.run_schedule(clock=lambda: NOW, deliver=deliver)
    assert len(messages) == 1 and messages[0].startswith(b"%PDF-")


@pytest.mark.parametrize(("role", "export"), [
    ("org_owner", True), ("security_engineer", True), ("soc_admin", True),
    ("soc_analyst", True), ("sys_admin", False), ("read_only", False),
])
def test_periodic_pdf_idor_and_channel_permission(orgs, role, export):
    org, other = orgs
    db.save_integration_options(org, dict(telegram=True, webhook=False, weekly=True, monthly=False))
    posture_schedule.run_schedule(clock=lambda: NOW)
    pdf_id = db.list_posture_pdfs(org)[0]["id"]
    user, error = db.create_org_user(
        other, "test@other.example", "Synthetic user", session_password_hash(),
        role_id=db.get_role_by_slug(other, role)["id"], must_change_password=False,
    )
    assert error is None

    async def exercise():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
            token, csrf, _ = auth.create_session(user["id"])
            client.cookies.set(auth.AUTH_COOKIE_NAME, token)
            client.headers["X-CSRF-Token"] = csrf
            legacy_report = await client.get("/reports/periodic")
            assert legacy_report.status_code == 307 and legacy_report.headers["location"] == "/reports?tab=periodic"
            report_page = await client.get("/reports?tab=periodic")
            assert report_page.status_code == 200 and f"/reports/periodic/{pdf_id}.pdf" not in report_page.text
            assert ('name="weekly"' in report_page.text) == (role == "org_owner")
            assert (await client.get(f"/reports/periodic/{pdf_id}.pdf")).status_code == (404 if export else 403)
            status = 200 if role == "org_owner" else 403
            legacy_integration = await client.get("/integrations")
            assert legacy_integration.status_code == (307 if status == 200 else 403)
            if status == 200:
                assert legacy_integration.headers["location"] == "/team?tab=integrations"
            channel_page = await client.get("/team?tab=integrations")
            assert channel_page.status_code == status
            if status == 200:
                assert 'name="telegram"' in channel_page.text and 'name="weekly"' not in channel_page.text
            settings = dict(telegram=False, webhook=True, weekly=False, monthly=False)
            assert (await client.put("/api/integrations", json=settings)).status_code == status
            assert (await client.patch("/api/integrations", json={"weekly": True})).status_code == status
            response = await client.post("/api/integrations/test/webhook")
            assert response.status_code == status
            if status == 200:
                assert response.json() == {"outcome": "not_checked"}
                assert db.integration_options(other)["webhook"] and db.integration_options(other)["weekly"]
                assert (await client.patch("/api/integrations", json={"weekly": "yes"})).status_code == 400
                posture_schedule.run_schedule(clock=lambda: NOW)
                own_report = db.list_posture_pdfs(other)[0]["id"]
                own_download = await client.get(f"/reports/periodic/{own_report}.pdf")
                assert own_download.status_code == 200
                assert own_download.content.startswith(b"%PDF-")
                assert len(db.list_audit_log(other, action="integration.configure")) == 2
                assert len(db.list_audit_log(other, action="posture.download")) == 1
            assert db.integration_options(org)["telegram"] is True

    asyncio.run(exercise())
