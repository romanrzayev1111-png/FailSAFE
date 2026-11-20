"""FastAPI routes.

GET  /               scan page (?domain=... runs a scan on load)
POST /api/scan       {"domain": "..."} -> verdict JSON + raw records
POST /api/scan/batch {"domains": [...]} or {"text": "one per line"} -> one row per domain
GET  /dashboard      portfolio view of every scanned domain
GET  /api/dashboard  latest scan + history per domain
GET  /senders        RUA upload / sender inventory page
POST /api/rua        multipart upload (field "file", repeatable) -> sender inventory JSON
GET  /report         ?domain=...[&inventory=any] printable executive report (+ this session's inventory)
POST /api/simulate   {"domain": "..."} -> spoofing simulation (in memory only; sends no email)

Every scan is saved to SQLite (app/db.py). FAILSAFE_OFFLINE=1 serves cached DNS data
(see app/collector.py) and every page shows a "cached data" marker.
"""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from starlette.concurrency import run_in_threadpool

from app import db
from app.collector import (collect, get_addresses, get_mx_addresses, get_ptr, normalize_domain, offline_info,
                           offline_mode)
from app.roadmap import build_roadmap, executive_summary, inventory_matches
from app.rua import MAX_UPLOAD_BYTES, analyze_files
from app.simulator import simulate
from app.verdict import VERDICTS, evaluate

log = logging.getLogger("failsafe")

MAX_DOMAIN_INPUT = 300
MAX_UPLOAD_FILES = 20
SESSION_COOKIE = "fs_session"
SESSION_MAX_AGE = 8 * 3600
SIMULATOR_SCAN_MAX_AGE = 600          # reuse a scan this recent instead of querying DNS again
BATCH_MAX_DOMAINS = 50
BATCH_CONCURRENCY = 6
BATCH_TIMEOUT_SECONDS = 25.0          # per domain; one dead domain cannot stall the batch
RAW_SECTIONS = ("spf", "dkim", "dmarc", "mx", "mta_sts")

APP_DIR = Path(__file__).parent
STATIC_DIR = APP_DIR / "static"
VENDOR_ASSETS = {  # name -> (local copy under /static, CDN URL)
    "tailwind": ("vendor/tailwind.js", "https://cdn.tailwindcss.com"),
    "chartjs": ("vendor/chart.umd.min.js", "https://cdn.jsdelivr.net/npm/chart.js@4.4.6/dist/chart.umd.min.js"),
}


@asynccontextmanager
async def lifespan(_app):
    db.init_db()
    yield


app = FastAPI(title="FailSafe", docs_url=None, redoc_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR), check_dir=False), name="static")
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


def _wbr(value) -> Markup:
    """Escape DNS text and allow line breaks after ; , : so records wrap between tokens, not mid-word.
    <wbr> is not copied with the text, so a copied record stays exact."""
    out = str(escape("" if value is None else value))
    for ch in (";", ",", ":"):
        out = out.replace(ch, ch + "<wbr>")
    return Markup(out)


def asset_url(name: str) -> str:
    """CDN normally (fixed stack); the local copy in offline mode so pages render with no network."""
    local, cdn = VENDOR_ASSETS[name]
    if offline_mode() and (STATIC_DIR / local).exists():
        return f"/static/{local}"
    return cdn


def offline_banner() -> dict | None:
    info = offline_info()
    if info is not None:
        missing = [n for n, (local, _) in VENDOR_ASSETS.items() if not (STATIC_DIR / local).exists()]
        info["missing_assets"] = missing
    return info


templates.env.filters["wbr"] = _wbr
templates.env.globals["asset_url"] = asset_url
templates.env.globals["offline_banner"] = offline_banner


def _page(request, name, ctx=None, status_code=200):
    return templates.TemplateResponse(request, name, {"product": "FailSafe", **(ctx or {})}, status_code=status_code)


def _offline_fields(scan: dict) -> dict:
    return {"offline": bool(scan.get("offline")), "cached_at": scan.get("cached_at")}


async def _scan_and_save(domain: str) -> tuple[dict, dict]:
    """Collect + evaluate + persist. Returns (scan, verdict)."""
    scan = await run_in_threadpool(collect, domain)
    verdict = evaluate(scan)
    await run_in_threadpool(db.save_scan, domain, scan, verdict)
    return scan, verdict


async def _json_domain(request: Request, what: str):
    """Parse {"domain": "..."} -> (domain, raw, error_response)."""
    try:
        body = await request.json()
    except Exception:
        return None, None, JSONResponse({"error": 'request body must be JSON like {"domain": "example.com"}'},
                                        status_code=400)
    raw = body.get("domain") if isinstance(body, dict) else None
    if not isinstance(raw, str) or not raw.strip():
        return None, None, JSONResponse({"error": f"enter a domain to {what}"}, status_code=400)
    if len(raw) > MAX_DOMAIN_INPUT:
        return None, None, JSONResponse({"error": "domain is too long"}, status_code=400)
    domain, err = normalize_domain(raw)
    if err:
        return None, None, JSONResponse({"error": f"'{raw.strip()[:80]}' is not a valid domain name"},
                                        status_code=400)
    return domain, raw, None


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error on %s", request.url.path)
    return JSONResponse({"error": "internal error; please try again"}, status_code=500)


# ---------------------------------------------------------------- single scan

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return _page(request, "scan.html")


@app.post("/api/scan")
async def api_scan(request: Request):
    domain, raw, bad = await _json_domain(request, "scan")
    if bad:
        return bad
    started = time.monotonic()
    scan, result = await _scan_and_save(domain)
    result["scan_ms"] = int((time.monotonic() - started) * 1000)
    result["scanned_domain"] = domain
    result["input"] = raw.strip()[:MAX_DOMAIN_INPUT]
    result["records"] = {k: scan.get(k) for k in RAW_SECTIONS}
    result.update(_offline_fields(scan))
    if result["error"]:
        return JSONResponse(result, status_code=502)
    return result


# ---------------------------------------------------------------- batch + dashboard

def parse_domain_list(value) -> list[str]:
    """A list, or pasted text (one per line; commas/spaces also split). Dedupes, keeps order, skips # comments."""
    items = value if isinstance(value, list) else [value] if isinstance(value, str) else []
    out = []
    for item in items:
        if not isinstance(item, str):
            continue
        for line in item.splitlines():
            line = line.split("#", 1)[0]
            for tok in re.split(r"[\s,;]+", line):
                tok = tok.strip()
                if tok and tok not in out:
                    out.append(tok)
    return out


async def batch_scan(entries: list[str], collect_fn=None, timeout: float = BATCH_TIMEOUT_SECONDS,
                     concurrency: int = BATCH_CONCURRENCY, save: bool = True) -> dict:
    """Scan many domains concurrently. A failing or slow domain becomes an error row; the batch never fails."""
    collect_fn = collect_fn or collect
    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(raw: str) -> dict:
        domain, err = normalize_domain(raw)
        row = {"input": raw, "domain": domain or raw, "verdict": None, "summary": None, "policy": None,
               "spf_state": None, "dkim_state": None, "scan_ms": None, "offline": False, "cached_at": None,
               "error": None}
        if err:
            row["error"] = "not a valid domain name"
            return row
        started = time.monotonic()
        async with sem:
            try:
                scan = await asyncio.wait_for(run_in_threadpool(collect_fn, domain), timeout)
            except asyncio.TimeoutError:
                scan = {"domain": domain, "error": f"timed out after {timeout:g}s"}
            except Exception as exc:
                scan = {"domain": domain, "error": f"scan failed ({exc.__class__.__name__})"}
        if not isinstance(scan, dict):
            scan = {"domain": domain, "error": "scan returned no data"}
        verdict = evaluate(scan)
        if save:
            await run_in_threadpool(db.save_scan, domain, scan, verdict)
        row.update(verdict=verdict.get("verdict"), summary=verdict.get("summary"),
                   policy=db.describe_policy(scan.get("dmarc")), spf_state=db.describe_spf(scan.get("spf")),
                   dkim_state=db.describe_dkim(scan.get("dkim")),
                   scan_ms=int((time.monotonic() - started) * 1000),
                   error=scan.get("error") or verdict.get("error"), **_offline_fields(scan))
        if row["error"]:
            row.update(verdict=None, policy=None, spf_state=None, dkim_state=None)
        return row

    rows = await asyncio.gather(*(one(e) for e in entries))
    counts = {v: sum(1 for r in rows if r["verdict"] == v) for v in VERDICTS}
    failed = sum(1 for r in rows if r["error"])
    return {"rows": rows, "counts": counts, "total": len(rows), "ok": len(rows) - failed, "failed": failed,
            "error": None}


@app.post("/api/scan/batch")
async def api_scan_batch(request: Request):
    ctype = request.headers.get("content-type", "")
    try:
        if ctype.startswith("text/plain"):
            entries = parse_domain_list((await request.body()).decode("utf-8", "replace"))
        else:
            body = await request.json()
            entries = parse_domain_list(body.get("domains", body.get("text")) if isinstance(body, dict) else body)
    except Exception:
        return JSONResponse({"error": 'send JSON like {"domains": ["a.com", "b.com"]} or {"text": "a.com\\nb.com"}'},
                            status_code=400)
    if not entries:
        return JSONResponse({"error": "paste at least one domain"}, status_code=400)
    if len(entries) > BATCH_MAX_DOMAINS:
        return JSONResponse({"error": f"at most {BATCH_MAX_DOMAINS} domains per batch ({len(entries)} given)"},
                            status_code=400)
    started = time.monotonic()
    result = await batch_scan(entries)
    result["batch_ms"] = int((time.monotonic() - started) * 1000)
    return result


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    return _page(request, "dashboard.html", {"verdicts": VERDICTS})


@app.get("/api/dashboard")
async def api_dashboard():
    domains = await run_in_threadpool(db.portfolio)
    counts = {v: sum(1 for d in domains if d["verdict"] == v) for v in VERDICTS}
    return {"domains": domains, "counts": counts, "errors": sum(1 for d in domains if d["error"]),
            "offline": offline_info()}


# ---------------------------------------------------------------- senders

@app.get("/senders", response_class=HTMLResponse)
async def senders(request: Request):
    return _page(request, "senders.html")


@app.post("/api/rua")
async def api_rua(request: Request):
    try:
        form = await request.form(max_files=MAX_UPLOAD_FILES)
    except Exception:
        return JSONResponse({"error": "upload must be multipart/form-data with a 'file' field"}, status_code=400)
    uploads = [u for u in form.getlist("file") if hasattr(u, "read")]
    if not uploads:
        return JSONResponse({"error": "choose a DMARC aggregate report (.xml, .xml.gz or .zip)"}, status_code=400)
    files = []
    for up in uploads:
        data = await up.read(MAX_UPLOAD_BYTES + 1)
        name = (up.filename or "upload")[-200:]
        if len(data) > MAX_UPLOAD_BYTES:
            return JSONResponse({"error": f"{name}: file larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB"},
                                status_code=413)
        files.append((name, data))
    started = time.monotonic()
    result = await run_in_threadpool(analyze_files, files, get_ptr)
    result["analysis_ms"] = int((time.monotonic() - started) * 1000)
    result["offline"] = offline_mode()
    if result["error"]:
        return JSONResponse(result, status_code=422)
    sid = request.cookies.get(SESSION_COOKIE) or secrets.token_urlsafe(24)
    await run_in_threadpool(db.save_inventory, sid, result)
    resp = JSONResponse(result)
    resp.set_cookie(SESSION_COOKIE, sid, max_age=SESSION_MAX_AGE, httponly=True, samesite="lax")
    return resp


# ---------------------------------------------------------------- report + simulator

@app.get("/report", response_class=HTMLResponse)
async def report(request: Request, domain: str = "", inventory: str = ""):
    ctx = {"input": domain.strip()[:MAX_DOMAIN_INPUT], "error": None,
           "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    name, err = normalize_domain(domain) if domain.strip() else (None, "no domain given")
    if err or len(domain) > MAX_DOMAIN_INPUT:
        ctx["error"] = (f"'{ctx['input'][:80]}' is not a valid domain name" if domain.strip() else
                        "Add ?domain=example.com to the address, or use Generate report on the scan page.")
        return _page(request, "report.html", ctx, status_code=400)
    scan, verdict = await _scan_and_save(name)
    if verdict["error"]:
        ctx.update(domain=name, error=f"The scan of {name} failed: {verdict['error']}")
        return _page(request, "report.html", ctx, status_code=502)
    inv = await run_in_threadpool(db.load_inventory, request.cookies.get(SESSION_COOKIE), SESSION_MAX_AGE)
    plan = build_roadmap(verdict, inventory=inv, scan=scan, force_inventory=(inventory == "any"))
    used = inv if plan["inventory_used"] else None
    ctx.update(domain=name, verdict=verdict, roadmap=plan, inventory=used,
               summary=executive_summary(verdict, plan, used),
               mismatch=bool(used) and not inventory_matches(name, used), **_offline_fields(scan))
    return _page(request, "report.html", ctx)


@app.post("/api/simulate")
async def api_simulate(request: Request):
    """Builds and evaluates a forged message in memory. Sends no email and opens no SMTP connection."""
    domain, _raw, bad = await _json_domain(request, "simulate")
    if bad:
        return bad
    recent = await run_in_threadpool(db.latest_scan, domain, SIMULATOR_SCAN_MAX_AGE)
    if recent and recent["offline"] == offline_mode():
        scan = recent["scan"]
    else:
        scan, _ = await _scan_and_save(domain)
    result = await run_in_threadpool(simulate, scan, get_addresses, get_mx_addresses)
    result.update(_offline_fields(scan))
    if result["error"]:
        return JSONResponse(result, status_code=502)
    return result
