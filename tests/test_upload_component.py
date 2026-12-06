"""v14 B2: the shared file upload control (templates/_upload.html + static/fs-upload.js + failsafe.css).

Renders the macro directly and checks the static assets. Offline, no browser: behaviour in the browser is checked
by hand (see reports/B2-nuray.md).
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path

from httpx import ASGITransport, AsyncClient

from app import main
from tests.appsettings import setting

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
