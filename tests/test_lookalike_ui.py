"""Lookalike UI: /lookalike page and fragment, marks, /report section, PDF section, wording. No network."""
import asyncio
import csv
import io
import json
import re
import sqlite3
import zlib
from datetime import date
from html import unescape
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, lookalike, main
from app.lookalike import scan
from tests.conftest import authenticate_client, ensure_test_user, session_password_hash, verify_test_domains
from tests.test_lookalike import FORBIDDEN, fake_resolver
from tests.test_monitor import make_scan

DOMAIN = "northwind.example"


@pytest.mark.parametrize(("slug", "can_manage"), [
    ("org_owner", True), ("security_engineer", True), ("soc_admin", False),
    ("soc_analyst", False), ("sys_admin", False), ("read_only", False),
])
def test_brand_protection_role_matrix_and_isolation(slug, can_manage):
    other_org = db.create_org("Other", "other")["id"]
    verify_test_domains("other-brand.example", org_id=other_org)
    stored_scan()
    user, error = db.create_org_user(
        other_org, "role@other.example", "Role test", session_password_hash(),
        role_id=db.get_role_by_slug(other_org, slug)["id"], must_change_password=False,
    )
    assert error is None

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
            token, csrf, _ = auth.create_session(user["id"])
            client.cookies.set(auth.AUTH_COOKIE_NAME, token)
            client.headers["X-CSRF-Token"] = csrf
            page = await client.get("/lookalike")
            assert page.status_code == 200
            assert "other-brand.example" in page.text and DOMAIN not in page.text
            assert (await client.get("/lookalike/results", params={"domain": DOMAIN})).status_code == 404
            assert (await client.get(f"/api/lookalike/{DOMAIN}")).status_code == 404
            mark = {"domain": "other-brand.example", "candidate": "other-brnd.example", "mark": "ignore"}
            assert (await client.post("/api/lookalike/mark", json=mark)).status_code == (200 if can_manage else 403)
            mark["domain"] = DOMAIN
            assert (await client.post("/api/lookalike/mark", json=mark)).status_code == 403
            assert db.lookalike_marks(DOMAIN, org_id=1) == {}
            cadence = {"cadence": "weekly"}
            assert (await client.put("/api/lookalike/schedules/other-brand.example", json=cadence)).status_code == (
                200 if can_manage else 403)
            assert (await client.put(f"/api/lookalike/schedules/{DOMAIN}", json=cadence)).status_code == (
                404 if can_manage else 403)
            can_export = slug in {"org_owner", "security_engineer", "soc_admin", "soc_analyst"}
            for fmt in ("csv", "pdf"):                    # same data, same permission (report.export)
                r = await client.get(f"/lookalike/export/{fmt}?domain={DOMAIN}")
                assert r.status_code == (404 if can_export else 403), (slug, fmt)
            r = await client.get("/lookalike/export/csv?domain=other-brand.example")
            assert r.status_code == (404 if can_export else 403), slug          # own domain, no stored scan yet
            assert ('data-la-export' in page.text) is False
            assert db.lookalike_schedule(1, DOMAIN) is None

    asyncio.run(go())


def test_verified_score_and_trend_use_the_current_organisation():
    other_org = db.create_org("Other", "other")["id"]
    verify_test_domains("other-brand.example", org_id=other_org)
    stored_scan()
    score = lookalike.lookalike_score("northwidn.example", 1)
    assert score == {
        "score": 88, "closest": DOMAIN, "reasons": [f"two adjacent characters are swapped in {DOMAIN}"], "error": None,
    }
    assert lookalike.lookalike_score("northwidn.example", other_org)["score"] == 0
    assert lookalike.lookalike_score("northwidn.example", 1, org_domains=[])["score"] == 0
    assert len(db.lookalike_trend(DOMAIN, org_id=1)) == 1
    assert db.lookalike_trend(DOMAIN, org_id=other_org) == []


def test_recorded_discovery_is_rendered_with_provenance(monkeypatch):
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "automation" / "lookalike-discovery.json"
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_DISCOVERY_FILE", str(fixture))
    result = stored_scan()
    observations = {item["ascii"]: item for item in result["discovery"]["results"]}
    assert set(observations) == {"northwidn.example", "northwind-support.example"}
    assert observations["northwidn.example"]["sources"] == ["certificate_transparency", "domain_activity"]
    assert observations["northwidn.example"]["web_available"] is True
    (status, html), = call(("GET", f"/lookalike?domain={DOMAIN}", None))
    assert status == 200
    assert "Certificate Transparency" in html
    assert "Candidate history" in html
    assert "Observed available" in html and "Observed unavailable" in html


def test_candidate_history_shows_observations_in_order():
    first = stored_scan()
    candidate = first["results"][0]["ascii"]
    later = next(row for row in first["results"] if row["ascii"] == candidate)
    later.update(web_available=True)
    assert db.save_lookalike_scan(DOMAIN, first)
    points = db.lookalike_trend(DOMAIN, org_id=1, candidates=frozenset({candidate}))
    assert [point["variants"][candidate]["web_available"] for point in points] == [None, True]
    assert db.lookalike_trend(DOMAIN, org_id=2, candidates=frozenset({candidate})) == []


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "ui.db"))
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CACHE", str(tmp_path / "missing.json"))
    monkeypatch.setattr(main, "lookalike_scan", lambda d: scan(d, resolver=fake_resolver(), concurrency=8))
    monkeypatch.setattr(main, "collect", lambda d: make_scan(domain=d))      # /report scans without DNS
    db.init_db()
    verify_test_domains(DOMAIN, "nothing-stored.example", "github.com")
    main.history.initialize()                                                # done by the lifespan in the app


def call(*reqs):
    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as c:
            authenticate_client(c)
            out = []
            for method, path, body in reqs:
                r = await c.request(method, path, json=body) if body is not None else await c.request(method, path)
                out.append((r.status_code, r.text))
            return out
    return asyncio.run(go())


def stored_scan(**kw):
    result = scan(DOMAIN, resolver=fake_resolver(**kw), concurrency=8)
    assert result["error"] is None
    db.save_lookalike_scan(DOMAIN, result)
    return result


# ---------------------------------------------------------------- page

def test_page_without_a_domain_and_nav_link_on_every_classic_page():
    (code, html), = call(("GET", "/lookalike", None))
    assert code == 200 and 'id="la-domain"' in html and "Choose a verified domain" in html
    assert 'name="domain"' in html and "Candidate results" not in html
    for path in ("/", "/domains", "/senders", "/monitoring", "/lookalike"):
        (pcode, page), = call(("GET", path, None))
        assert pcode == 200, path
        for href in ('href="/domains"', 'href="/senders"', 'href="/monitoring"', 'href="/reports"'):
            assert href in page, (path, href)


def test_page_without_a_stored_scan_offers_the_check_and_does_not_run_it(monkeypatch):
    monkeypatch.setattr(main, "lookalike_scan", lambda d: pytest.fail("the page must not run a check on its own"))
    (code, html), = call(("GET", f"/lookalike?domain=www.{DOMAIN}", None))
    assert code == 200 and "Scan now" in html and 'data-domain="northwind.example"' in html
    assert "No stored scan" in html and "Candidate results" not in html


def test_page_with_a_stored_scan():
    result = stored_scan()
    (code, html), = call(("GET", f"/lookalike?domain={DOMAIN}", None))
    assert code == 200
    for text in ("Candidate", "Technique", "Resolves", "MX", "Mail capability", "Website", "Certificate", "Risk",
                 "First seen (UTC)", "Last change (UTC)", "Status", "Scan now", "Export CSV", "Export PDF",
                 "All candidates", "Does not resolve", "Check unavailable"):
        assert text in html, text
    assert "1 DNS check unavailable" in html                        # northvvind.example timed out
    assert "nоrthwind.example" in html and "xn--nrthwind-" in html  # Unicode with punycode underneath
    assert html.count('<tr class="la-row"') == len(result["results"]) + len(result["not_resolving"])


def test_defensive_rows_carry_the_tag_and_the_evidence_risk():
    stored_scan()
    (_, html), = call(("GET", f"/lookalike/results?domain={DOMAIN}", None))
    rows = {m.group(1): m.group(0) for m in re.finditer(r'<template data-la-evidence="\d+">\s*<h3>([^<]+)</h3>.*?</template>', html, re.S)}
    for name in ("northwind.info", "northwnd.example"):
        assert "Defensive indicators observed" in rows[name]
        assert "Risk before disposition or defensive adjustment: high." in rows[name]
    assert "Defensive indicators observed" not in rows["n0rthwind.example"]


def test_marks_round_trip_and_counters_change():
    stored_scan()
    res = call(("POST", "/api/lookalike/mark", {"domain": DOMAIN, "candidate": "n0rthwind.example", "mark": "known"}),
               ("GET", f"/lookalike/results?domain={DOMAIN}", None),
               ("DELETE", "/api/lookalike/mark", {"domain": DOMAIN, "candidate": "n0rthwind.example"}),
               ("GET", f"/lookalike/results?domain={DOMAIN}", None))
    (c1, _), (_, marked), (c3, _), (_, unmarked) = res
    assert c1 == 200 and c3 == 200
    row = re.search(r'data-ascii="n0rthwind.example">.*?</tr>', marked, re.S).group(0)
    assert '<span class="fs-tag la-mark">Known</span>' in row
    assert 'data-la-mark="" data-ascii="n0rthwind.example">Unmark' in marked
    assert "Risk before disposition or defensive adjustment: high." in marked
    assert 'data-la-mark="owned" data-ascii="n0rthwind.example">Mark as ours' in unmarked


def test_run_from_the_page_stores_and_renders():
    (code, html), = call(("POST", f"/lookalike/results?domain={DOMAIN}", None))
    assert code == 200 and "Candidate results" in html and "n0rthwind.example" in html
    assert db.latest_lookalike_scan(DOMAIN)["counts"]["high"] == 5


def test_empty_state_is_a_good_result():
    result = scan(DOMAIN, resolver=fake_resolver(zone={DOMAIN: {"NS": ["ns1.dnshost.example."]}}, timeouts=[]),
                  concurrency=8)
    db.save_lookalike_scan(DOMAIN, result)
    (_, html), = call(("GET", f"/lookalike/results?domain={DOMAIN}&category=resolves", None))
    assert f"0 of {result['checked']} candidates" in html
    assert "No candidates match these filters." in html and "fs-error" not in html


def _offline(tmp_path, monkeypatch, scans):
    path = tmp_path / "lookalike_cache.json"
    path.write_text(json.dumps({"captured_at": "2026-11-21T08:00:00Z", "scans": scans}), encoding="utf-8")
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CACHE", str(path))
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setattr(main, "lookalike_scan", lookalike.scan)                  # the real offline path


def test_offline_banner_and_cached_marker(tmp_path, monkeypatch):
    cached = scan(DOMAIN, resolver=fake_resolver(), concurrency=8)
    cached["cached_at"] = "2026-11-21T08:00:05Z"
    _offline(tmp_path, monkeypatch, {DOMAIN: cached})
    (c1, run), (c2, page) = call(("POST", f"/lookalike/results?domain={DOMAIN}", None),
                                 ("GET", f"/lookalike?domain={DOMAIN}", None))
    assert c1 == 200 and "Cached snapshot · 2026-11-21T08:00:05Z" in run
    assert c2 == 200 and "offline-marker" in page and "Cached snapshot · 2026-11-21T08:00:05Z" in page


def test_offline_uncached_domain_shows_the_message_not_an_empty_table(tmp_path, monkeypatch):
    _offline(tmp_path, monkeypatch, {})
    (code, html), = call(("POST", "/lookalike/results?domain=github.com", None))
    assert code == 404
    assert "github.com is not in the offline lookalike cache" in html and "fs-error" in html
    assert "la-counters" not in html and "la-table" not in html and "resolve today" not in html


# ---------------------------------------------------------------- report + PDF

def _age_stored(days):
    with sqlite3.connect(db.db_path()) as conn:
        conn.execute("UPDATE lookalike_scans SET scanned_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?)",
                     (f"-{days} days",))


def test_report_section_only_with_a_fresh_scan():
    (_, none), = call(("GET", f"/report?domain={DOMAIN}", None))
    assert "Lookalike exposure" not in none
    stored_scan()
    (code, fresh), = call(("GET", f"/report?domain={DOMAIN}", None))
    assert code == 200 and "Lookalike exposure" in fresh and "Defensive or yours" in fresh
    assert "2 defensive" in fresh and "top 5 of 5" not in fresh
    section = fresh[fresh.index("Lookalike exposure"):fresh.index('<div class="fs-foot">')]
    assert section.count("<tr class=\"avoid-break\">") == 5 and "Resembles northwind.example" in section
    _age_stored(8)
    (_, stale), = call(("GET", f"/report?domain={DOMAIN}", None))
    assert "Lookalike exposure" not in stale


def _pdf_text(blob: bytes) -> str:
    out = []
    # Keep every byte up to "endstream": compressed data can itself end in \r, and trimming that byte
    # made decompression fail now and then. decompressobj ignores the trailing end-of-line.
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", blob, re.S):
        try:
            out.append(zlib.decompressobj().decompress(m.group(1)).decode("latin-1"))
        except zlib.error:
            out.append(m.group(1).decode("latin-1"))
    return "".join(out)


def test_pdf_has_the_section_only_with_a_fresh_scan():
    from app.pdf_report import build_pdf
    from app.roadmap import build_roadmap
    from app.verdict import evaluate
    s = make_scan(domain=DOMAIN)
    verdict = evaluate(s) | {"records": {k: s.get(k) for k in ("spf", "dkim", "dmarc", "mx", "mta_sts")}}
    plan = build_roadmap(verdict)
    assert "Lookalike exposure" not in _pdf_text(build_pdf(verdict, plan, date(2026, 11, 21)))
    stored_scan()
    text = _pdf_text(build_pdf(verdict, plan, date(2026, 11, 21)))
    assert "Lookalike exposure" in text and "Mail-ready: 5" in text and "n0rthwind.example" in text


def test_filtered_sorted_exports_match_the_page_and_reject_a_stale_view():
    stored_scan()

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
            authenticate_client(client)
            result = await client.get("/lookalike/results", params={
                "domain": DOMAIN, "q": "northwind.", "category": "resolves", "sort": "candidate", "direction": "desc",
            })
            assert result.status_code == 200
            expected = re.findall(r'<tr class="la-row[^"]*" data-ascii="([^"]+)">', result.text)
            assert len(expected) > 1 and expected == sorted(expected, reverse=True)
            assert all("northwind." in name for name in expected)
            assert 'aria-sort="descending"' in result.text
            csv_url, pdf_url = (unescape(url) for url in re.findall(r'data-la-export href="([^"]+)"', result.text))
            exported = await client.get(csv_url)
            assert exported.status_code == 200 and exported.content.startswith(b"\xef\xbb\xbf")
            rows = list(csv.reader(io.StringIO(exported.content.decode("utf-8-sig"))))
            assert rows[0][0] == "Candidate" and [row[0] for row in rows[1:]] == expected
            pdf = await client.get(pdf_url)
            assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
            pdf_text = _pdf_text(pdf.content)
            positions = [pdf_text.index(f"({name})") for name in expected]
            assert positions == sorted(positions) and "(n0rthwind.example)" not in pdf_text
            assert (await client.post("/api/lookalike/mark", json={
                "domain": DOMAIN, "candidate": expected[0], "mark": "ignore",
            })).status_code == 200
            assert (await client.get(csv_url)).status_code == 409

    asyncio.run(go())


def test_schedule_validates_and_audits_changes():
    path = f"/api/lookalike/schedules/{DOMAIN}"
    results = call(("PUT", path, {"cadence": "fortnightly"}), ("PUT", path, {"cadence": "daily"}),
                   ("GET", f"/lookalike?domain={DOMAIN}", None), ("PUT", path, {"cadence": "off"}))
    assert [code for code, _ in results] == [400, 200, 200, 200]
    assert "Next scheduled run" in results[2][1] and 'value="daily" selected' in results[2][1]
    assert db.lookalike_schedule(1, DOMAIN) == {"cadence": "off", "next_run_at": None, "last_error": None}
    assert len(db.list_audit_log(1, action="lookalike.schedule")) == 2


# ---------------------------------------------------------------- wording

def test_wording_rule_on_the_rendered_html_and_the_report():
    stored_scan()
    res = call(("GET", "/lookalike", None), ("GET", f"/lookalike?domain={DOMAIN}", None),
               ("GET", f"/lookalike/results?domain={DOMAIN}", None), ("GET", f"/report?domain={DOMAIN}", None),
               ("GET", "/lookalike?domain=nothing-stored.example", None))
    for code, html in res:
        assert code == 200
        hit = FORBIDDEN.search(html)
        assert not hit, html[max(0, hit.start() - 80):hit.end() + 80]


# ---------------------------------------------------------------- unified domain detail tab

def test_nicegui_tab_embeds_the_page_for_the_scanned_domain(monkeypatch):
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    s = make_scan(domain=DOMAIN)
    from app.verdict import evaluate
    db.save_scan(DOMAIN, s, evaluate(s))

    async def go():
        ensure_test_user()
        async with main.app.router.lifespan_context(main.app), AsyncClient(
                transport=ASGITransport(app=main.app), base_url="http://test") as c:
            authenticate_client(c)
            before = (await c.get(f"/domains/{DOMAIN}?tab=lookalikes")).text
            stored_scan()
            after = (await c.get(f"/domains/{DOMAIN}?tab=lookalikes")).text
            return before, after
    before, after = asyncio.run(go())
    assert "Scan now" in before and f'data-domain="{DOMAIN}"' in before
    assert "Candidate results" in after and "n0rthwind.example" in after


def test_embed_mode_hides_the_page_frame():
    (_, html), = call(("GET", f"/lookalike?embed=1&domain={DOMAIN}", None))
    assert "la-embed" in html and '<header class="fs-top' not in html and 'id="la-form"' not in html
    assert "Scan now" in html

def test_junk_mx_is_shown_as_unusable_in_the_table(monkeypatch):
    from tests.test_lookalike import JUNK_ZONE
    monkeypatch.setattr(lookalike, "generate", lambda d, limit=300: {
        "domain": d, "org_domain": DOMAIN, "generated": 2, "error": None,
        "candidates": [{"domain": n, "ascii": n, "technique": "omission", "detail": "test", "rank": i}
                       for i, n in enumerate(["northwlnd.example", "northwind.org"])]})
    result = scan(DOMAIN, resolver=fake_resolver(zone=JUNK_ZONE, timeouts=[]), concurrency=4)
    db.save_lookalike_scan(DOMAIN, result)
    (_, html), = call(("GET", f"/lookalike/results?domain={DOMAIN}", None))
    row = re.search(r'data-ascii="northwlnd.example">.*?</tr>', html, re.S).group(0)
    assert "<td>Unusable</td>" in row and "localhost (unusable:" in html
    assert "Receiving evidence" in html
