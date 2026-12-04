from datetime import datetime, timedelta, timezone

from app import db, leak_monitor, lookalike, monitor, posture_schedule
from app.automation.contract import lookalike_score
from tests.conftest import verify_test_domains
from tests.test_lookalike import fake_resolver


def test_recorded_brand_and_breach_observations_reach_org_alerts_and_reports(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "pair-c.db"))
    monkeypatch.setenv("FAILSAFE_LEAK_MONITOR", "1")
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    assert db.init_db()
    other = db.create_org("Other", "other")["id"]
    brand, variant = "northwind.example", "northwidn.example"
    verify_test_domains(brand)
    verify_test_domains("other.example", org_id=other)
    assert lookalike_score(variant, 1)["score"] >= 65
    assert lookalike_score(variant, other)["score"] == 0

    now = datetime.now(timezone.utc)
    monday = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    observation = posture_schedule.timestamp(monday - timedelta(hours=1))
    monkeypatch.setattr(db, "_now", lambda: observation)
    monkeypatch.setattr(monitor, "_now_iso", lambda: observation)
    base = {brand: {"NS": ["dns.northwind.example."]}}
    active = {**base, variant: {"A": ["192.0.2.10"], "NS": ["dns.variant.example."]}}
    for zone in (base, active):
        result = monitor.rescan_lookalikes(brand, lambda domain: lookalike.scan(
            domain, resolver=fake_resolver(zone=zone), concurrency=8,
        ), org_id=1)
        assert result["error"] is None
    assert leak_monitor.import_sample(1, brand)["imported"] == 1

    for org in (1, other):
        assert db.save_integration_options(org, dict(telegram=False, webhook=True, weekly=True, monthly=False))
    sent = []
    def deliver(org, channel, message):
        sent.append((org, channel, message["type"]))

    for _ in range(2):
        posture_schedule.run_schedule(clock=lambda: monday + timedelta(hours=2), deliver=deliver)
    assert sorted(sent) == [(1, "webhook", "active_lookalike"), (1, "webhook", "breach_notification")]
    (report,) = db.list_posture_pdfs(1)
    assert db.get_posture_pdf(1, report["id"]).startswith(b"%PDF-")
    assert db.get_posture_pdf(other, report["id"]) is None
