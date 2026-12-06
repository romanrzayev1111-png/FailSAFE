"""Authentication, CSRF, rate-limit lockout, Origin/CSWSH, security headers, and XSS tests. No network."""
from __future__ import annotations

import asyncio
import logging
import re

import pytest
from httpx import ASGITransport, AsyncClient
from markupsafe import Markup
from test_roadmap import scan as roadmap_scan

from app import auth, db, main
from app.dashboard import DEMO_XML
from tests.appsettings import password, setting
from tests.conftest import TEST_PASSWORD, TEST_USERNAME, authenticate_client, ensure_test_user, verify_test_domains


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.delenv("FAILSAFE_LOGIN_MAX_ATTEMPTS", raising=False)
    monkeypatch.delenv("FAILSAFE_LOGIN_LOCKOUT_SECONDS", raising=False)
    db.init_db()
    main.history.initialize()


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "csrf_token hidden input missing"
    return m.group(1)


async def _ws_probe(headers: list[tuple[bytes, bytes]], path: str = "/_nicegui_ws/socket.io/",
                    server: tuple[str, int] = ("127.0.0.1", 8765)) -> list[dict]:
    """Send a raw ASGI websocket scope directly through main.app and capture outbound ASGI events."""
    sent: list[dict] = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(msg):
        sent.append(msg)

    scope = {
        "type": "websocket",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "scheme": "ws",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"EIO=4&transport=websocket",
        "headers": headers,
        "client": ("127.0.0.1", 54321),
        "server": server,
    }
    await main.app(scope, receive, send)
    return sent


# ---------------------------------------------------------------- OWASP scrypt parameters

def test_scrypt_uses_owasp_parameters_and_unique_salts(test_user_credentials):
    h1 = test_user_credentials["password_hash"]
    parts = h1.split("$")
    assert parts[0] == "scrypt"
    assert int(parts[1]) == 2 ** 17
    assert int(parts[2]) == 8
    assert int(parts[3]) == 1
    assert len(bytes.fromhex(parts[4])) == 16
    assert len(bytes.fromhex(parts[5])) == 32
    assert auth.verify_password(TEST_PASSWORD, h1) is True
    assert auth.verify_password(password("wrong_verify"), h1) is False
    assert auth.verify_password(TEST_PASSWORD, "not-a-valid-hash") is False
    # Second hash has a different per-user salt
    h2 = auth.hash_password(TEST_PASSWORD)
    assert h2.split("$")[4] != parts[4]


# ---------------------------------------------------------------- unauthenticated gating across every route type

def test_unauthenticated_access_blocked_for_all_route_types(monkeypatch):
    ensure_test_user()
    monkeypatch.setattr(main, "collect", roadmap_scan)

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            # Public allowlist works without session
            assert (await c.get("/login")).status_code == 200
            assert (await c.get("/static/failsafe.css")).status_code == 200
            assert (await c.get("/static/brand/FAILSAFE_logo.png")).status_code == 200
            # Non-login static assets (vendor JS) are not public
            assert (await c.get("/static/vendor/chart.umd.min.js")).status_code == 401

            # Classic pages + NiceGUI / + /report + /account redirect to /login
            for path in ("/", "/scan", "/dashboard", "/senders", "/report?domain=pnone.test", "/lookalike", "/account"):
                r = await c.get(path)
                assert r.status_code == 303, path
                assert r.headers["location"].startswith("/login"), (path, r.headers["location"])

            # API routes, RUA upload, PDF export, NiceGUI internal assets & Socket.IO polling return 401
            for method, path, kwargs in (
                ("GET", "/api/dashboard", {}),
                ("POST", "/api/scan", {"json": {"domain": "pnone.test"}}),
                ("POST", "/api/scan/batch", {"json": {"domains": ["pnone.test"]}}),
                ("POST", "/api/simulate", {"json": {"domain": "pnone.test"}}),
                ("POST", "/api/rua", {"files": {"file": (DEMO_XML.name, DEMO_XML.read_bytes())}}),
                ("GET", "/api/report/pdf?domain=pnone.test", {}),
                ("GET", "/api/changes", {}),
                ("GET", "/api/monitor", {}),
                ("GET", "/api/posture", {}),
                ("GET", "/api/watches", {}),
                ("POST", "/api/lookalike", {"json": {"domain": "pnone.test"}}),
                ("GET", "/_nicegui/test/static/app.js", {}),
                ("GET", "/_nicegui_ws/socket.io/?EIO=4&transport=polling", {"headers": {"Origin": "http://127.0.0.1:8765"}}),
                ("POST", "/_nicegui_ws/socket.io/?EIO=4&transport=polling", {"headers": {"Origin": "http://127.0.0.1:8765"}}),
            ):
                r = await c.request(method, path, **kwargs)
                assert r.status_code == 401, (method, path, r.status_code)

        # Unauthenticated WebSocket with valid Origin is closed with 4401
        ws_events = await _ws_probe([
            (b"host", b"127.0.0.1:8765"),
            (b"origin", b"http://127.0.0.1:8765"),
        ])
        assert ws_events == [{"type": "websocket.close", "code": 4401}]

    asyncio.run(go())


def test_authenticated_pdf_export_returns_pdf(monkeypatch):
    monkeypatch.setattr(main, "collect", roadmap_scan)
    verify_test_domains("pnone.test")

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            authenticate_client(c)
            r = await c.get("/api/report/pdf", params={"domain": "pnone.test"})
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("application/pdf")
            assert r.content.startswith(b"%PDF-")
            assert r.content.rstrip().endswith(b"%%EOF")
            assert "no-store" in r.headers.get("cache-control", "")

    asyncio.run(go())


# ---------------------------------------------------------------- NiceGUI Origin / CSWSH checks

def test_nicegui_websocket_and_polling_origin_validation():
    user = ensure_test_user()
    raw_token, _csrf, _ = auth.create_session(user["id"])
    cookie_hdr = f"{auth.AUTH_COOKIE_NAME}={raw_token}".encode("ascii")

    async def go():
        # Bad Origin host on WebSocket -> 4403
        bad_host = await _ws_probe([
            (b"host", b"127.0.0.1:8765"),
            (b"origin", b"http://evil.example:8765"),
            (b"cookie", cookie_hdr),
        ])
        assert bad_host == [{"type": "websocket.close", "code": 4403}]

        # Wrong port on WebSocket -> 4403
        bad_port = await _ws_probe([
            (b"host", b"127.0.0.1:8765"),
            (b"origin", b"http://127.0.0.1:9999"),
            (b"cookie", cookie_hdr),
        ])
        assert bad_port == [{"type": "websocket.close", "code": 4403}]

        # Missing Origin on WebSocket -> 4403
        no_origin = await _ws_probe([
            (b"host", b"127.0.0.1:8765"),
            (b"cookie", cookie_hdr),
        ])
        assert no_origin == [{"type": "websocket.close", "code": 4403}]

        # HTTP long-polling under /_nicegui_ws/
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            c.cookies.set(auth.AUTH_COOKIE_NAME, raw_token)
            # Bad host Origin -> 403
            r1 = await c.post("/_nicegui_ws/socket.io/?EIO=4&transport=polling",
                              headers={"Origin": "http://evil.example:8765"})
            assert r1.status_code == 403
            # Wrong port Origin -> 403
            r2 = await c.post("/_nicegui_ws/socket.io/?EIO=4&transport=polling",
                              headers={"Origin": "http://127.0.0.1:9999"})
            assert r2.status_code == 403
            # Missing Origin on POST polling -> 403
            r3 = await c.post("/_nicegui_ws/socket.io/?EIO=4&transport=polling")
            assert r3.status_code == 403
            # Cross-site Sec-Fetch-Site -> 403
            r4 = await c.get("/_nicegui_ws/socket.io/?EIO=4&transport=polling",
                             headers={"Origin": "http://127.0.0.1:8765", "Sec-Fetch-Site": "cross-site"})
            assert r4.status_code == 403
            # Valid loopback Origin WITHOUT X-CSRF-Token passes AuthMiddleware (not 401/403)
            r5 = await c.post("/_nicegui_ws/socket.io/?EIO=4&transport=polling",
                              headers={"Origin": "http://localhost:8765"})
            assert r5.status_code not in (401, 403)

    asyncio.run(go())


# ---------------------------------------------------------------- first-run flow, login, lockout, CSRF

def test_first_run_generates_random_password_and_forces_change(capsys, caplog):
    caplog.set_level(logging.DEBUG)
    info = auth.ensure_initial_admin()
    assert info["created"] is True
    assert info["username"] == "admin"
    generated = info["password"]
    assert len(generated) >= 18
    out = capsys.readouterr().out
    assert generated in out
    # Never logged to logging handlers
    assert generated not in caplog.text
    # Second call does not recreate or reprint
    assert auth.ensure_initial_admin()["created"] is False
    assert capsys.readouterr().out == ""

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            login_page = await c.get("/login")
            lcsrf = _extract_csrf(login_page.text)
            res = await c.post("/login", data={"username": "admin", "password": generated, "csrf_token": lcsrf})
            assert res.status_code == 303
            assert res.headers["location"] == "/account?first_login=1"
            set_cookie = res.headers["set-cookie"]
            assert "HttpOnly" in set_cookie and "SameSite=strict" in set_cookie.lower().replace("samesite=strict", "SameSite=strict")

            # Blocked from app pages, APIs, and WebSockets until password is changed
            assert (await c.get("/")).headers["location"] == "/account?first_login=1"
            assert (await c.get("/scan")).headers["location"] == "/account?first_login=1"
            assert (await c.get("/api/dashboard")).status_code == 403
            old_cookie = c.cookies[auth.AUTH_COOKIE_NAME]
            ws_blocked = await _ws_probe([
                (b"host", b"127.0.0.1:8765"),
                (b"origin", b"http://127.0.0.1:8765"),
                (b"cookie", f"{auth.AUTH_COOKIE_NAME}={old_cookie}".encode("ascii")),
            ])
            assert ws_blocked == [{"type": "websocket.close", "code": 4401}]

            # Complete forced password change
            acct = await c.get("/account?first_login=1")
            assert acct.status_code == 200 and "Password change required" in acct.text
            ac_csrf = _extract_csrf(acct.text)
            new_pw = password("brand_new")
            changed = await c.post("/account/password", data={
                "csrf_token": ac_csrf,
                "current_password": generated,
                "new_password": new_pw,
                "confirm_password": new_pw,
            })
            assert changed.status_code == 303
            assert changed.headers["location"] == "/account?saved=password"
            rotated_cookie = c.cookies[auth.AUTH_COOKIE_NAME]
            assert rotated_cookie != old_cookie
            assert auth.lookup_session(old_cookie) is None
            # App is now unlocked
            assert (await c.get("/domains")).status_code == 200
            assert (await c.get("/scan")).status_code == 302

    asyncio.run(go())
    assert generated not in caplog.text


def test_wrong_password_lockout_and_open_redirect_protection(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("FAILSAFE_LOGIN_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("FAILSAFE_LOGIN_LOCKOUT_SECONDS", "60")
    ensure_test_user()

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            # Missing / invalid CSRF on login -> 403
            r_nocsrf = await c.post("/login", data={"username": TEST_USERNAME, "password": TEST_PASSWORD})
            assert r_nocsrf.status_code == 403

            # Wrong password and unknown user yield identical generic message
            p1 = await c.get("/login")
            r1 = await c.post("/login", data={
                "username": TEST_USERNAME, "password": password("wrong_login_1"), "csrf_token": _extract_csrf(p1.text),
            })
            assert r1.status_code == 401 and "Invalid credentials" in r1.text

            p2 = await c.get("/login")
            r2 = await c.post("/login", data={
                "username": "nonexistent_user", "password": password("wrong_login_2"), "csrf_token": _extract_csrf(p2.text),
            })
            assert r2.status_code == 401 and "Invalid credentials" in r2.text

            # 3rd failure triggers lockout (429)
            p3 = await c.get("/login")
            r3 = await c.post("/login", data={
                "username": TEST_USERNAME, "password": password("wrong_login_3"), "csrf_token": _extract_csrf(p3.text),
            })
            assert r3.status_code == 429 and "Too many failed login attempts" in r3.text

            # Even correct password is blocked while locked out
            p4 = await c.get("/login")
            r4 = await c.post("/login", data={
                "username": TEST_USERNAME, "password": TEST_PASSWORD, "csrf_token": _extract_csrf(p4.text),
            })
            assert r4.status_code == 429

        # Clear lockout and verify open-redirect ?next=https://evil.example is sanitized to /
        auth.clear_login_failures("127.0.0.1", TEST_USERNAME)
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c2:
            p = await c2.get("/login")
            ok = await c2.post("/login", data={
                "username": TEST_USERNAME, "password": TEST_PASSWORD,
                "csrf_token": _extract_csrf(p.text), "next": "https://evil.example/steal",
            })
            assert ok.status_code == 303 and ok.headers["location"] == "/"

    asyncio.run(go())
    assert TEST_PASSWORD not in caplog.text


# ---------------------------------------------------------------- CSRF, account management & session revocation

def test_csrf_rejection_on_forms_and_apis():
    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            info = authenticate_client(c)
            # Remove X-CSRF-Token header
            del c.headers["X-CSRF-Token"]
            assert (await c.post("/api/scan", json={"domain": "pnone.test"})).status_code == 403
            assert (await c.post("/api/rua", files={"file": (DEMO_XML.name, DEMO_XML.read_bytes())})).status_code == 403
            assert (await c.post("/api/watches", json={"domain": "a.test"})).status_code == 403
            assert (await c.post("/lookalike/results?domain=northwind.example")).status_code == 403
            assert (await c.post("/logout", data={"csrf_token": "bad"})).status_code == 403
            assert (await c.post("/account/password", data={"csrf_token": "bad"})).status_code == 403
            assert (await c.post("/account/username", data={"csrf_token": "bad"})).status_code == 403
            # Wrong token also fails
            c.headers["X-CSRF-Token"] = info["csrf"] + "x"
            assert (await c.post("/api/scan", json={"domain": "pnone.test"})).status_code == 403

    asyncio.run(go())


@pytest.mark.parametrize("hdrs,ok", [
    ({}, True),                                                              # scripts without Origin: CSRF token decides
    ({"origin": "http://127.0.0.1:8765", "host": "127.0.0.1:8765"}, True),
    ({"origin": "https://failsafe.corp.example", "host": "127.0.0.1:8765",
      "x-forwarded-host": "failsafe.corp.example"}, True),                    # behind a TLS proxy
    ({"origin": "https://failsafe.corp.example", "host": "failsafe.corp.example"}, True),
    ({"origin": "http://evil.example", "host": "127.0.0.1:8765"}, False),
    ({"origin": "http://127.0.0.1:9999", "host": "127.0.0.1:8765"}, False),   # another local service
    ({"origin": "null", "host": "127.0.0.1:8765"}, False),
    ({"origin": "file://x", "host": "127.0.0.1:8765"}, False),
    ({"sec-fetch-site": "cross-site", "host": "127.0.0.1:8765"}, False),
    ({"sec-fetch-site": "same-origin", "origin": "http://127.0.0.1:8765", "host": "127.0.0.1:8765"}, True),
])
def test_same_origin_rule(hdrs, ok):
    assert auth.is_same_origin_request(hdrs) is ok


def test_cross_site_writes_are_refused_even_with_a_valid_csrf_token():
    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            authenticate_client(c)
            for extra in ({"Origin": "http://evil.example"}, {"Sec-Fetch-Site": "cross-site"}, {"Origin": "null"}):
                r = await c.post("/api/watches", json={"domain": "a.test"}, headers=extra)
                assert r.status_code == 403 and r.json()["error"] == "cross-site request refused", extra
                r = await c.put("/api/automation/settings", json={}, headers=extra)
                assert r.status_code == 403, extra
            r = await c.put("/api/automation/settings", json={}, headers={"Origin": "http://127.0.0.1:8765"})
            assert r.status_code != 403                                       # the app's own pages still work
            assert (await c.get("/api/automation/settings", headers={"Origin": "http://evil.example"})).status_code == 200

    asyncio.run(go())


def test_account_username_password_change_and_session_invalidation():
    other_hash = auth.hash_password(password("other_user"))
    db.create_user("existing_op", other_hash, must_change_password=False)

    async def go():
        async with (
            AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c1,
            AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c2,
        ):
            s1 = authenticate_client(c1)
            s2 = authenticate_client(c2)

            # Username validation: wrong password, invalid chars, duplicate taken (case-insensitive)
            r_bad_pw = await c1.post("/account/username", data={
                "csrf_token": s1["csrf"], "current_password": password("wrong_current"), "new_username": "analyst01",
            })
            assert r_bad_pw.status_code == 400
            r_bad_name = await c1.post("/account/username", data={
                "csrf_token": s1["csrf"], "current_password": TEST_PASSWORD, "new_username": "ab",
            })
            assert r_bad_name.status_code == 400
            r_dup = await c1.post("/account/username", data={
                "csrf_token": s1["csrf"], "current_password": TEST_PASSWORD, "new_username": "EXISTING_OP",
            })
            assert r_dup.status_code == 409

            # Valid username change succeeds
            r_ok_u = await c1.post("/account/username", data={
                "csrf_token": s1["csrf"], "current_password": TEST_PASSWORD, "new_username": "soc_lead",
            })
            assert r_ok_u.status_code == 303 and r_ok_u.headers["location"] == "/account?saved=username"
            assert db.get_user_by_username("soc_lead") is not None

            # Password validation: short, mismatch, wrong current
            assert (await c1.post("/account/password", data={
                "csrf_token": s1["csrf"], "current_password": TEST_PASSWORD,
                "new_password": password("too_short")[:6], "confirm_password": password("too_short")[:6],
            })).status_code == 400
            assert (await c1.post("/account/password", data={
                "csrf_token": s1["csrf"], "current_password": TEST_PASSWORD,
                "new_password": password("mismatch_a"), "confirm_password": password("mismatch_b"),
            })).status_code == 400

            # Valid password change rotates c1 session AND invalidates c2 session + old c1 token
            new_pw = password("rotated")
            r_pw = await c1.post("/account/password", data={
                "csrf_token": s1["csrf"], "current_password": TEST_PASSWORD,
                "new_password": new_pw, "confirm_password": new_pw,
            })
            assert r_pw.status_code == 303
            rotated_tok = r_pw.cookies[auth.AUTH_COOKIE_NAME]
            assert rotated_tok != s1["token"]
            assert auth.lookup_session(s1["token"]) is None
            assert auth.lookup_session(s2["token"]) is None
            # c2 can no longer access protected APIs
            assert (await c2.get("/api/dashboard")).status_code == 401

            # Logout invalidates c1's rotated session (form CSRF works without stale X-CSRF-Token header)
            c1.cookies.clear()
            c1.headers.pop("X-CSRF-Token", None)
            c1.cookies.set(auth.AUTH_COOKIE_NAME, rotated_tok)
            new_acct = await c1.get("/account")
            new_csrf = _extract_csrf(new_acct.text)
            out = await c1.post("/logout", data={"csrf_token": new_csrf})
            assert out.status_code == 303 and out.headers["location"] == "/login"
            assert auth.lookup_session(rotated_tok) is None
            # Replaying old cookie after logout fails
            c1.cookies.clear()
            c1.cookies.set(auth.AUTH_COOKIE_NAME, rotated_tok)
            assert (await c1.get("/api/dashboard")).status_code == 401

    asyncio.run(go())


# ---------------------------------------------------------------- security headers

def test_security_headers_on_all_responses():
    ensure_test_user()

    async def go():
        async with main.app.router.lifespan_context(main.app), AsyncClient(
            transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765"
        ) as c:
            # Public /login
            r_login = await c.get("/login")
            assert r_login.headers["x-frame-options"] == "DENY"
            assert "frame-ancestors 'none'" in r_login.headers["content-security-policy"]
            assert r_login.headers["x-content-type-options"] == "nosniff"
            assert r_login.headers["referrer-policy"] == "same-origin"
            assert "no-store" in r_login.headers["cache-control"]

            # Public static CSS still has security headers
            r_css = await c.get("/static/failsafe.css")
            assert r_css.headers["x-frame-options"] == "DENY"
            assert r_css.headers["x-content-type-options"] == "nosniff"
            assert r_css.headers["referrer-policy"] == "same-origin"

            # Authenticated pages, APIs, and legacy redirects
            authenticate_client(c)
            for path in ("/", "/domains", "/senders", "/monitoring", "/reports", "/how-verdicts-work", "/lookalike", "/settings", "/account", "/api/dashboard"):
                r = await c.get(path)
                assert r.status_code == 200, path
                assert r.headers["x-frame-options"] == "DENY", path
                assert "frame-ancestors 'none'" in r.headers["content-security-policy"], path
                assert r.headers["x-content-type-options"] == "nosniff", path
                assert r.headers["referrer-policy"] == "same-origin", path
                assert "no-store" in r.headers["cache-control"], path
            for legacy in ("/scan", "/dashboard"):
                rl = await c.get(legacy)
                assert rl.status_code == 302, legacy
                assert rl.headers["x-frame-options"] == "DENY", legacy
                assert "frame-ancestors 'none'" in rl.headers["content-security-policy"], legacy

            # Embedded lookalike iframe allows SAMEORIGIN only
            r_embed = await c.get("/lookalike?embed=1")
            assert r_embed.status_code == 200
            assert r_embed.headers["x-frame-options"] == "SAMEORIGIN"
            assert "frame-ancestors 'self'" in r_embed.headers["content-security-policy"]

    asyncio.run(go())


# ---------------------------------------------------------------- Bandit B704 (_wbr) XSS tests

def test_wbr_escapes_malicious_dns_txt_and_markup_inputs():
    payloads = [
        'v=spf1 <script>alert(1)</script> ~all',
        'v=DMARC1; p=none; rua=mailto:a@b.test" onmouseover="alert(1); <img src=x onerror=alert(1)>',
        '-all"><script>alert(1)</script>',
        Markup('<svg onload=alert(1)>'),
    ]
    for raw in payloads:
        rendered = str(main._wbr(raw))
        assert "<script" not in rendered.lower()
        assert "<img" not in rendered.lower()
        assert "<svg" not in rendered.lower()
        assert "onerror=" not in rendered.lower() or "&lt;img" in rendered.lower()
        assert "&lt;<wbr>" not in rendered
        assert "&gt;<wbr>" not in rendered
        assert "&#34;<wbr>" not in rendered
    # Legitimate qualifier token still gets wrapped in fs-tok
    safe = str(main._wbr("v=spf1 include:_spf.example.com -all"))
    assert '<span class="fs-tok">-all</span>' in safe


def test_report_escapes_malicious_txt_record_in_rendered_html(monkeypatch):
    malicious_txt = 'v=spf1 <img src=x onerror=alert(1)> <script>alert(2)</script> +all'

    def evil_collect(domain):
        base = roadmap_scan("pnone.test")
        base["domain"] = domain
        base["spf"]["found"] = True
        base["spf"]["record"] = malicious_txt
        base["spf"]["all_qualifier"] = "+all"
        return base

    monkeypatch.setattr(main, "collect", evil_collect)
    verify_test_domains("xss.test")

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            authenticate_client(c)
            r = await c.get("/report", params={"domain": "xss.test"})
            assert r.status_code == 200
            assert "<img src=x onerror=alert(1)>" not in r.text
            assert "<script>alert(2)</script>" not in r.text
            assert "&lt;img src=x onerror=alert(1)&gt;" in r.text
            assert "&lt;script&gt;alert(2)&lt;/script&gt;" in r.text

    asyncio.run(go())


# ---------------------------------------------------------------- persistent credentials & sessions across restarts

def test_secret_key_persists_in_sqlite_across_process_restarts(monkeypatch):
    monkeypatch.delenv("FAILSAFE_SECRET_KEY", raising=False)
    auth._DB_SECRET_CACHE.clear()
    user = ensure_test_user()
    raw_token, _csrf, _ = auth.create_session(user["id"])
    lcsrf = auth.make_login_csrf()

    # Simulate a fresh Python process restart (in-memory cache & fallback key wiped)
    auth._DB_SECRET_CACHE.clear()
    monkeypatch.setattr(auth, "_EPHEMERAL_KEY", b"different-ephemeral-fallback-key")

    session_after = auth.lookup_session(raw_token)
    assert session_after is not None
    assert session_after["username"] == TEST_USERNAME
    assert auth.verify_login_csrf(lcsrf, lcsrf) is True


def test_reset_demo_data_preserves_operator_credentials_and_sessions(monkeypatch):
    monkeypatch.delenv("FAILSAFE_SECRET_KEY", raising=False)
    auth._DB_SECRET_CACHE.clear()

    chosen_pw = password("operator_chosen")
    u1, p1, pres1 = auth.ensure_demo_user("admin", chosen_pw)
    assert (u1, p1, pres1) == ("admin", chosen_pw, False)

    user = auth.authenticate_user("admin", chosen_pw)
    assert user is not None
    raw_token, _csrf, _ = auth.create_session(user["id"])

    # Populate demo domain data + lockout state
    db.save_scan("example.com", {"domain": "example.com"}, {"verdict": "PROTECTED_REJECT", "score": 99, "findings": []})
    db.add_monitored("example.com")
    auth.record_login_failure("127.0.0.1", "admin")
    assert len(db.portfolio()) == 1
    assert auth.check_login_lockout("127.0.0.1", "admin") == 0

    # Simulate re-running scripts/demo.ps1 without -ResetAuth
    assert db.reset_demo_data() is True
    second = auth.ensure_demo_user("admin", None)
    assert second == ("admin", None, True)
    assert db.portfolio() == []
    assert db.list_watches() == []
    assert db.get_login_attempt("ip:127.0.0.1") is None

    # Saved password AND active browser session still work
    assert auth.authenticate_user("admin", chosen_pw) is not None
    assert auth.lookup_session(raw_token) is not None

    # Explicit -ResetAuth rotates password and revokes old session
    rot_u, rot_pw, rot_pres = auth.ensure_demo_user("admin", None, reset=True)
    assert rot_u == "admin" and rot_pres is False
    assert rot_pw and rot_pw != chosen_pw
    assert auth.authenticate_user("admin", chosen_pw) is None
    assert auth.authenticate_user("admin", rot_pw) is not None
    assert auth.lookup_session(raw_token) is None


def test_sync_auth_from_propagates_newest_credentials_across_demo_dbs(tmp_path, monkeypatch):
    monkeypatch.delenv("FAILSAFE_SECRET_KEY", raising=False)
    db_a = tmp_path / "demo.db"
    db_b = tmp_path / "demo-8766.db"

    monkeypatch.setenv("FAILSAFE_DB_PATH", str(db_a))
    auth._DB_SECRET_CACHE.clear()
    pw_v1 = password("initial_operator")
    auth.ensure_demo_user("admin", pw_v1)
    key_a = auth.secret_key()

    # Brand-new port DB inherits credentials and signing key from demo.db
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(db_b))
    auth._DB_SECRET_CACHE.clear()
    synced = auth.ensure_demo_user("admin", None, fallback_dbs=(str(db_a),))
    assert synced == ("admin", None, True)
    assert auth.authenticate_user("admin", pw_v1) is not None
    assert auth.secret_key() == key_a

    # Password updated on db_b with a newer timestamp propagates back to db_a on next startup
    u_b = db.get_user_by_username("admin")
    assert u_b is not None
    pw_v2 = password("updated_operator")
    db._execute(
        "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
        (auth.hash_password(pw_v2), "2099-01-01T00:00:00Z", u_b["id"]),
    )

    monkeypatch.setenv("FAILSAFE_DB_PATH", str(db_a))
    auth._DB_SECRET_CACHE.clear()
    _u, _p, pres_back = auth.ensure_demo_user("admin", None, fallback_dbs=(str(db_b),))
    assert pres_back is True
    assert auth.authenticate_user("admin", pw_v2) is not None


def test_login_page_has_no_internal_or_demo_details():
    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
            page = (await c.get("/login")).text
            for leaked in ("127.0.0.1", "loopback", "operator", "demo.failsafe.example"):
                assert leaked not in page, leaked
            assert 'action="/login"' in page and "FAILSAFE_logo.png" in page

    asyncio.run(go())
