"""v14 B4: sidebar and naming cleanup.

Crawls every sidebar link for every default role (no dead links), checks that every item has an icon for the
collapsed sidebar, the group names (Automation, Lookalike domains), and that Integrations and Periodic posture
reports are reachable from their new places (Team & access, Reports). Offline, isolated database.
"""
from __future__ import annotations

import asyncio
import re

import pytest

from app import db, rbac
from tests.appsettings import setting
from tests.test_rbac_orgs import _client_for_user, _seed_org_with_six_roles

SIDEBAR_RE = re.compile(r'<aside class="fs-sidebar[^"]*"[^>]*>(.*?)</aside>', re.S)
NAV_ITEM_RE = re.compile(r'<a [^>]*class="fs-nav-item[^"]*"[^>]*>(.*?)</a>', re.S)


@pytest.fixture
def org(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "sidebar.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    db.init_db()
    return _seed_org_with_six_roles("Sidebar Org", "sidebar-org", "example.com")   # in the offline DNS cache


def _sidebar(html: str) -> str:
    m = SIDEBAR_RE.search(html)
    assert m, "page has no sidebar"
    return m.group(1)


def _perms(slug: str) -> set[str]:
    return next(set(r["permissions"]) for r in rbac.DEFAULT_ROLES if r["slug"] == slug)


def test_every_sidebar_link_works_for_every_default_role(org):
    _, users = org
    assert set(users) == {r["slug"] for r in rbac.DEFAULT_ROLES}

    async def go():
        checked = 0
        for slug, user in users.items():
            client, _ = _client_for_user(user["id"])
            async with client as c:
                home = await c.get("/")
                assert home.status_code == 200, slug
                links = sorted(set(re.findall(r'href="([^"#]+)"', _sidebar(home.text))))
                assert links, slug
                for href in links:
                    r = await c.get(href, follow_redirects=True)
                    # a link the sidebar shows must open: no 404/500 and no 403 for a page the role may see
                    assert r.status_code == 200, (slug, href, r.status_code)
                    checked += 1
        return checked

    assert asyncio.run(go()) > 30


def test_every_sidebar_item_has_an_icon_for_the_collapsed_sidebar(org):
    _, users = org

    async def go():
        client, _ = _client_for_user(users["org_owner"]["id"])     # the owner sees every item
        async with client as c:
            return _sidebar((await c.get("/")).text)

    items = NAV_ITEM_RE.findall(asyncio.run(go()))
    assert len(items) >= 12
    for body in items:
        assert '<svg class="fs-ico"' in body and 'class="fs-nav-lbl"' in body, body[-120:]


def test_group_names_and_moved_links(org):
    _, users = org

    async def go():
        for slug, user in users.items():
            perms = _perms(slug)
            client, _ = _client_for_user(user["id"])
            async with client as c:
                side = _sidebar((await c.get("/")).text)
                for gone in ("Brand protection", "Automation (SOAR)", ">Planned<", 'href="/integrations"',
                             'href="/reports/periodic"', "Periodic posture reports"):
                    assert gone not in side, (slug, gone)
                assert ('fs-sb-head">Automation<' in side) == ("automation.view" in perms), slug
                if "domain.view" in perms:
                    assert re.search(r'href="/lookalike"[^>]*>.*?fs-nav-lbl">Lookalike domains<', side, re.S), slug
                # the old group (Credential leaks, Integrations, Periodic reports) is gone after B3 and B4
                assert 'fs-sb-head">Lookalike domains<' not in side and "credential-leaks" not in side, slug

                # new homes of the two moved pages are reachable from the menu
                if "report.view" in perms:
                    assert 'href="/reports"' in side
                    reports = await c.get("/reports")
                    assert 'href="/reports?tab=periodic"' in reports.text, slug
                    assert (await c.get("/reports?tab=periodic")).status_code == 200, slug
                    old = await c.get("/reports/periodic")
                    assert old.status_code == 307 and old.headers["location"] == "/reports?tab=periodic"
                if "integration.manage" in perms:
                    assert 'href="/team"' in side
                    team = await c.get("/team")
                    assert 'href="/team?tab=integrations"' in team.text, slug
                    assert (await c.get("/team?tab=integrations")).status_code == 200, slug
                else:
                    assert (await c.get("/team?tab=integrations")).status_code in (302, 303, 403), slug

    asyncio.run(go())



def test_how_verdicts_work_page_table_uses_the_new_names(org):
    _, users = org

    async def go():
        client, _ = _client_for_user(users["org_owner"]["id"])
        async with client as c:
            return (await c.get("/how-verdicts-work")).text

    html = asyncio.run(go())
    table = html.split("What each page is for", 1)[1].split("</table>", 1)[0]
    assert "Brand protection" not in table and "Automation (SOAR)" not in table
    assert '<a href="/lookalike" class="link"><strong>Lookalike domains</strong></a>' in table
    order = [t for t in re.findall(r"<strong>([^<]+)</strong>", table)]
    # sidebar order: Reports is followed by its Periodic tab, Team & access by its Integrations tab
    assert order.index("Periodic posture reports") == order.index("Reports") + 1
    assert order.index("Integrations") == order.index("Team &amp; access") + 1
    assert order[-1] == "My account"


def test_roles_panel_group_is_called_automation():
    labels = [label for label, _ in rbac.PERMISSION_GROUPS]
    assert "Automation" in labels and not any("SOAR" in label or "Brand protection" in label for label in labels)
