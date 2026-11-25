import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import date

from httpx import ASGITransport, AsyncClient
from test_roadmap import scan

from app import main
from app.dashboard import DEMO_XML
from app.db import History
from app.pdf_report import build_pdf
from app.roadmap import build_roadmap, dated_roadmap
from app.rua import analyze_file
from app.verdict import evaluate


def test_sqlite_history_persists_and_isolates_sessions(tmp_path):
    path = str(tmp_path / "audit.db")
    history = History(path)
    history.initialize()

    def save(index):
        return history.save("browser-a", "scan", f"test-{index}.example", "PROTECTED_REJECT", {"details": "sınaq"})

    with ThreadPoolExecutor(max_workers=4) as pool:
        saved = list(pool.map(save, range(8)))
    second = History(path)
    latest = second.latest("browser-a", "scan")
    assert latest["id"] == max(entry["id"] for entry in saved)
    assert latest["payload"] == {"details": "sınaq"}
    assert len(second.recent("browser-a", limit=3)) == 3
    assert second.recent("browser-b") == []
    assert second.load("browser-b", latest["id"]) is None


def test_app_keeps_existing_endpoints_and_restores_history(tmp_path, monkeypatch):
    history = History(str(tmp_path / "audit.db"))
    monkeypatch.setenv("FAILSAFE_DB_PATH", history.path)
    monkeypatch.setattr(main, "collect", scan)
    monkeypatch.setattr(main, "get_addresses", lambda _domain: [])
    monkeypatch.setattr(main, "get_mx_addresses", lambda _domain: [])
    monkeypatch.setattr(main, "get_ptr", lambda _ip: None)
    async def exercise():
        from tests.conftest import authenticate_client, ensure_test_user, verify_test_domains
        ensure_test_user()
        verify_test_domains("pnone.test", "northwind.example")
        async with main.app.router.lifespan_context(main.app), AsyncClient(
            transport=ASGITransport(app=main.app), base_url="http://test",
        ) as client:
            authenticate_client(client)
            dashboard = await client.get("/")
            assert dashboard.status_code == 200
            assert "Spoofable domains" in dashboard.text
            assert "Posture score over time" in dashboard.text
            assert "Needs attention" in dashboard.text
            assert "HttpOnly" in dashboard.headers["set-cookie"]

            response = await client.post("/api/scan", json={"domain": "pnone.test"})
            assert response.status_code == 200
            assert response.json()["verdict"] == "SPOOFABLE"
            assert response.json()["records"]["spf"]["lookup_count"] == 1
            assert (await client.post("/api/scan", json={"domain": ""})).status_code == 400
            simulation = await client.post("/api/simulate", json={"domain": "pnone.test"})
            assert simulation.status_code == 200
            assert simulation.json()["sends_email"] is False
            assert simulation.json()["outcomes"]["reject"]["action"] == "reject"

            upload = await client.post("/api/rua", files={"file": (DEMO_XML.name, DEMO_XML.read_bytes())})
            assert upload.status_code == 200
            assert upload.json()["total_volume"] == 800
            invalid = await client.post("/api/rua", files={"file": ("bad.xml", b"<bad>")})
            assert invalid.status_code == 422
            assert (await client.get("/domains")).status_code == 200
            assert (await client.get("/scan")).headers["location"] == "/domains"
            assert (await client.get("/?domain=pnone.test")).headers["location"] == "/domains/pnone.test"
            assert (await client.get("/scan?domain=pnone.test")).headers["location"] == "/domains/pnone.test"
            assert (await client.get("/dashboard")).headers["location"] == "/"
            assert (await client.get("/api/dashboard")).json()["domains"][0]["domain"] == "pnone.test"
            assert (await client.get("/senders")).status_code == 200
            assert (await client.get("/report", params={"domain": "pnone.test"})).status_code == 200

            detail = await client.get("/domains/pnone.test")
            assert detail.status_code == 200
            assert "pnone.test" in detail.text and "How this verdict was decided" in detail.text
            assert "Days 22+" in detail.text and "Download PDF" in detail.text
            session = client.cookies[main.SESSION_COOKIE]
            assert [entry["kind"] for entry in history.recent(session)] == ["scan", "rua", "scan"]
            client.cookies.clear()
            assert "800 messages" not in (await client.get("/login")).text

    asyncio.run(exercise())


def test_roadmap_dates_and_pdf_export():
    raw_scan = scan("pnone.test")
    verdict = evaluate(raw_scan) | {"records": raw_scan}
    inventory = analyze_file(DEMO_XML.read_bytes(), DEMO_XML.name)
    start = date(2026, 11, 20)
    plan = build_roadmap(verdict, inventory, force_inventory=True)
    phases = dated_roadmap(plan, start)

    assert [(phase["first_day"], phase["last_day"]) for phase in phases] == [(1, 7), (8, 14), (15, 21), (22, None)]
    assert [phase["start"].isoformat() for phase in phases] == ["2026-11-20", "2026-11-27", "2026-12-04", "2026-12-11"]
    assert [step["kind"] for step in phases[2]["steps"]] == ["quarantine"]
    assert [step["kind"] for step in phases[3]["steps"]] == ["quarantine", "reject"]
    assert any("203.0.113.77" in blocker["text"] for blocker in phases[2]["steps"][0]["blockers"])

    verdict["summary"] = "Məktub sınağı"
    verdict["reason_chain"][0]["evidence"] = "Məktub sınağı, “café” " + "x" * 800
    pdf = build_pdf(verdict, plan, start, inventory)
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")


def _pdf_text(pdf: bytes) -> str:
    import re
    import zlib
    chunks = []
    for stream in re.findall(rb"stream\r?\n(.*?)\r?\nendstream", pdf, re.S):
        try:
            chunks.append(zlib.decompress(stream))
        except zlib.error:
            chunks.append(stream)
    return b" ".join(chunks).decode("latin-1")


def test_pdf_marks_cached_offline_data():
    raw_scan = scan("pnone.test")
    live = evaluate(raw_scan) | {"records": raw_scan}
    plan = build_roadmap(live)
    assert "offline demo mode" not in _pdf_text(build_pdf(live, plan, date(2026, 11, 20)))

    cached = live | {"offline": True, "cached_at": "2026-11-20T16:22:56Z"}
    text = _pdf_text(build_pdf(cached, plan, date(2026, 11, 20)))
    assert "Cached DNS data captured 2026-11-20T16:22:56Z" in text
    assert "not a live scan" in text


def test_small_buttons_are_not_hidden_by_the_quasar_sm_breakpoint_class():
    # "sm" doubles as Quasar's breakpoint helper, which hides the element outside 600-1023 px.
    import re
    from pathlib import Path

    from app import dashboard
    root = Path(__file__).resolve().parent.parent / "app"
    for css in (root / "dashboard.css", root / "static" / "failsafe.css"):
        assert not re.search(r"\.q-btn\.fs-btn\.sm", css.read_text(encoding="utf-8"))
    assert '" fs-sm" if small' in Path(dashboard.__file__).read_text(encoding="utf-8")
