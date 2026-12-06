"""v14 B2: the shared file upload control (templates/_upload.html + static/fs-upload.js + failsafe.css).

Renders the macro directly and checks the static assets. Offline, no browser: behaviour in the browser is checked
by hand (see reports/B2-nuray.md).
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path

from httpx import ASGITransport, AsyncClient

from app import auth, db, main
from tests.appsettings import setting
from tests.conftest import session_password_hash

APP = Path(__file__).resolve().parent.parent / "app"


def _render(**kw) -> str:
    tpl = main.templates.env.from_string('{% from "_upload.html" import upload_field %}{{ upload_field(**kw) }}')
    return tpl.render(kw=kw)


def test_macro_renders_an_accessible_drop_zone_around_the_real_input():
    html = _render(id="hq-file", accept=".eml,message/rfc822", types_label=".eml", max_label="256 KB each",
                   multiple=True, required=True, label="Messages to hold")
    inputs = re.findall(r"<input[^>]*>", html)
    assert len(inputs) == 1
    tag = inputs[0]
    for part in ('id="hq-file"', 'type="file"', 'name="file"', 'accept=".eml,message/rfc822"', " multiple",
                 " required", 'class="fs-upload-input"', 'aria-describedby="hq-file-hint"'):
        assert part in tag, part
    assert '<label for="hq-file" class="fs-upload-zone">' in html            # click and keyboard open the picker
    assert "Drop files here or" in html and "browse" in html
    assert 'id="hq-file-hint"' in html and "Accepted:" in html and ".eml" in html and "Max 256 KB each" in html
    assert 'class="fs-upload-list" id="hq-file-list" aria-live="polite"' in html
    assert 'data-fs-upload data-target="hq-file"' in html
    assert "Messages to hold" in html and "fs-upload-auto" not in html


def test_macro_defaults_single_file_no_caption_and_auto_mode():
    html = _render(id="one")
    tag = re.findall(r"<input[^>]*>", html)[0]
    assert " multiple" not in tag and " required" not in tag and "accept=" not in tag
    assert "Drop a file here or" in html and "fs-upload-caption" not in html
    assert "fs-upload-auto" in _render(id="rua", auto=True)


def test_macro_escapes_its_arguments():
    html = _render(id="x", types_label='<script>alert(1)</script>', label='"><img src=x>')
    assert "<script>alert" not in html and "<img src=x>" not in html


def test_script_is_served_to_signed_in_users_and_loaded_by_the_shell(tmp_path, monkeypatch, make_auth_client):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "upload.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as anon:
            closed = await anon.get("/static/fs-upload.js")
        async with make_auth_client() as c:
            return closed, await c.get("/static/fs-upload.js")
    closed, r = asyncio.run(go())
    assert closed.status_code == 401                                   # static files stay behind the login
    assert r.status_code == 200 and "window.fsUpload" in r.text
    assert "http" not in re.sub(r"//.*|/\*[\s\S]*?\*/", "", r.text)       # no remote resource, works offline
    assert '<script src="/static/fs-upload.js' in (APP / "templates" / "_shell_close.html").read_text(encoding="utf-8")


def test_component_styles_exist():
    css = (APP / "static" / "failsafe.css").read_text(encoding="utf-8")
    for sel in (".fs-upload {", ".fs-upload-input {", ".fs-upload-zone {", ".fs-upload-input:focus-visible + .fs-upload-zone",
                ".fs-upload-list {", ".fs-upload-item {", ".fs-upload-name {"):
        assert sel in css, sel


# ---------------------------------------------------------------- every upload area uses the component

def test_no_raw_file_input_outside_the_component():
    """Guard: a new page must use upload_field() instead of its own <input type="file">."""
    raw = re.compile(r"""type\s*=\s*["']?file\b""", re.I)
    offenders = [p.name for p in (APP / "templates").glob("*.html") if p.name != "_upload.html"
                 and raw.search(p.read_text(encoding="utf-8"))]
    assert offenders == []


# page -> (upload input id, permission that shows the upload)
UPLOAD_PAGES = {
    "/hold-queue": ("hq-file", "holdqueue.manage"),
    "/automation/cases": ("ac-file", "automation.run"),
    "/senders": ("rua-file-input", "rua.upload"),
}


def test_each_upload_page_shows_the_component_only_with_its_permission(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "pages.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    db.init_db()
    org = db.create_org("Northwind Traders", "northwind-org")
    db.upsert_verified_domain(org["id"], "northwind.example", seeded_demo=False)
    users = []
    for r in db.list_roles(org["id"]):
        u, err = db.create_org_user(org["id"], f"{r['slug']}@northwind.example", r["name"], session_password_hash(),
                                    role_id=r["id"], must_change_password=False)
        assert err is None
        users.append(u)

    async def go():
        seen_with_upload = set()
        for u in users:
            perms = db.user_permissions(u["id"])
            raw, csrf, _ = auth.create_session(u["id"])
            async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765") as c:
                c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
                for path, (input_id, perm) in UPLOAD_PAGES.items():
                    r = await c.get(path)
                    if r.status_code != 200:
                        continue
                    has = f'data-fs-upload data-target="{input_id}"' in r.text
                    assert has == (perm in perms), (path, u["email"])
                    if has:
                        seen_with_upload.add(path)
                        tag = re.search(rf'<input id="{input_id}"[^>]*>', r.text).group(0)
                        assert 'type="file"' in tag and 'class="fs-upload-input"' in tag and " multiple" in tag
                        assert '/static/fs-upload.js' in r.text and "Drop files here or" in r.text
        return seen_with_upload

    assert asyncio.run(go()) == set(UPLOAD_PAGES)     # every upload page was checked with the control shown
