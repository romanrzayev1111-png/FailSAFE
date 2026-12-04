import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, leak_monitor, main
from tests.conftest import session_password_hash, verify_test_domains


@pytest.mark.parametrize("slug", ["org_owner", "security_engineer", "soc_admin", "soc_analyst", "sys_admin", "read_only"])
def test_sample_notifications_permission_and_isolation(monkeypatch, tmp_path, slug):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "leaks.db"))
    monkeypatch.delenv("FAILSAFE_LEAK_MONITOR", raising=False)
    assert db.init_db()
    other = db.create_org("Other org", "other")["id"]
    verify_test_domains("northwind.example")
    for org, role in ((1, "org_owner"), (other, slug)):
        user, error = db.create_org_user(
            org, f"user-{org}@tenant.example", "Synthetic user", session_password_hash(),
            role_id=db.get_role_by_slug(org, role)["id"], must_change_password=False,
        )
        assert error is None
        if org == 1:
            owner = user

    async def exercise():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
            def sign_in(account):
                token, csrf, _ = auth.create_session(account["id"])
                client.cookies.set(auth.AUTH_COOKIE_NAME, token)
                client.headers["X-CSRF-Token"] = csrf

            sign_in(owner)
            path = "/api/credential-leaks/sample?domain=northwind.example"
            assert (await client.post(path)).status_code == 409
            assert "monitoring is disabled" in (await client.get("/credential-leaks")).text
            monkeypatch.setenv("FAILSAFE_LEAK_MONITOR", "1")
            assert (await client.post(path)).json() == {"imported": 1, "error": None}
            assert (await client.post(path)).json() == {"imported": 0, "error": None}
            notice, = leak_monitor.notifications(1)
            detail = f"/api/credential-leaks/{notice['id']}"
            assert (await client.get(detail)).status_code == 200
            assert "Synthetic notification" in (await client.get("/credential-leaks")).text
            sign_in(user)
            assert (await client.get(detail)).status_code == (404 if slug == "org_owner" else 403)
            assert (await client.post(path)).status_code == (404 if slug == "org_owner" else 403)

    asyncio.run(exercise())


def test_provider_schema_accepts_aggregate_metadata_only():
    notice = {"notice": "Synthetic event", "breach_date": "2026-01-15",
              "data_classes": ["Passwords"], "affected_accounts": 3}
    assert leak_monitor.parse_notice(notice) == notice
    assert leak_monitor.parse_notice({**notice, "account": "someone@tenant.example"}) is None
    assert leak_monitor.parse_notice({**notice, "affected_accounts": -1}) is None
