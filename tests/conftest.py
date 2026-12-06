"""Shared test fixtures and authenticated-client helper.

The test user's OWASP scrypt (N=2**17, r=8, p=1) hash is computed ONCE per pytest session and reused
across tests so production password-hashing cost stays untouched while the test suite remains fast.
There is NO production "auth off" switch: every HTTP test goes through the real AuthMiddleware,
server-side session lookup, and CSRF token check.
"""
from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, smtp_demo
from tests.appsettings import setting


@pytest.fixture(autouse=True)
def mock_live_ownership_dns(monkeypatch):
    monkeypatch.setattr(smtp_demo, "get_live_txt", lambda name: ([], "timeout"))


TEST_USERNAME = "testadmin"
# From tests/appsettings.test.json (git-ignored), never from the code.
TEST_PASSWORD = setting("admin_password")

_SESSION_HASH: str | None = None


def session_password_hash() -> str:
    """Compute the OWASP scrypt hash once per pytest process and reuse it."""
    global _SESSION_HASH
    if _SESSION_HASH is None:
        _SESSION_HASH = auth.hash_password(TEST_PASSWORD)
    return _SESSION_HASH


def ensure_test_user(*, must_change_password: bool = False) -> dict:
    """Insert the shared session-hashed test user into the active test SQLite DB."""
    db.init_db()
    existing = db.get_user_by_username(TEST_USERNAME)
    if existing:
        return existing
    user = db.create_user(TEST_USERNAME, session_password_hash(), must_change_password=must_change_password)
    assert user is not None
    return user


def verify_test_domains(*domains: str, org_id: int = 1, seeded_demo: bool = False) -> None:
    """Register fixture domains as verified in `org_id` for HTTP route tests gated by domain ownership."""
    db.init_db()
    for d in domains:
        db.upsert_verified_domain(org_id, d, seeded_demo=seeded_demo)


def authenticate_client(client: AsyncClient, *, must_change_password: bool = False) -> dict:
    """Attach a real server-side session cookie and CSRF header to an AsyncClient."""
    user = ensure_test_user(must_change_password=must_change_password)
    raw_token, csrf_token, _max_age = auth.create_session(user["id"])
    client.cookies.set(auth.AUTH_COOKIE_NAME, raw_token)
    client.headers["X-CSRF-Token"] = csrf_token
    return {"user": user, "token": raw_token, "csrf": csrf_token}


@pytest.fixture(autouse=True)
def _sender_domain_no_dns(monkeypatch):
    """The sender domain analyser (T24) runs FailSafe's live DNS audit inside every playbook run. Tests never touch
    the network: unless a test injects its own helpers, the analyser sees 'DNS data unavailable' (not_checked)."""
    from app.automation import sender_domain

    monkeypatch.setattr(sender_domain, "_default_collect",
                        lambda domain: {"domain": domain, "error": "tests run without DNS"})


@pytest.fixture(scope="session")
def test_user_credentials() -> dict:
    return {
        "username": TEST_USERNAME,
        "password": TEST_PASSWORD,
        "password_hash": session_password_hash(),
    }


@pytest.fixture
def make_auth_client():
    from app import main

    def _factory(base_url: str = "http://127.0.0.1:8765"):
        client = AsyncClient(transport=ASGITransport(app=main.app), base_url=base_url)
        authenticate_client(client)
        return client

    return _factory
