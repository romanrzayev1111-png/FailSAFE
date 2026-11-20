"""FastAPI routes.

GET  /          scan page
POST /api/scan  {"domain": "..."} -> verdict JSON + raw records
GET  /senders   RUA upload / sender inventory page
POST /api/rua   multipart upload (field "file", repeatable) -> sender inventory JSON
GET  /report    ?domain=...[&inventory=any] printable executive report (+ this session's inventory)
POST /api/simulate {"domain": "..."} -> spoofing simulation (in memory only; sends no email)
"""
from __future__ import annotations

import logging
import secrets
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from starlette.concurrency import run_in_threadpool

from app.collector import collect, get_addresses, get_mx_addresses, get_ptr, normalize_domain
from app.roadmap import build_roadmap, executive_summary, inventory_matches
from app.rua import MAX_UPLOAD_BYTES, analyze_files
from app.simulator import simulate
from app.verdict import evaluate

log = logging.getLogger("failsafe")

app = FastAPI(title="FailSafe", docs_url=None, redoc_url=None)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def _wbr(value) -> Markup:
    """Escape DNS text and allow line breaks after ; , : so records wrap between tokens, not mid-word.
    <wbr> is not copied with the text, so a copied record stays exact."""
    out = str(escape("" if value is None else value))
    for ch in (";", ",", ":"):
        out = out.replace(ch, ch + "<wbr>")
    return Markup(out)


templates.env.filters["wbr"] = _wbr

MAX_DOMAIN_INPUT = 300
MAX_UPLOAD_FILES = 20

# Recent scans, so the simulator can reuse the scan the page just ran.
SCAN_CACHE_SECONDS = 600
_scan_cache: "OrderedDict[str, tuple[float, dict]]" = OrderedDict()
_scan_lock = threading.Lock()


def _cache_scan(domain: str, scan: dict) -> None:
    with _scan_lock:
        _scan_cache[domain] = (time.time(), scan)
        _scan_cache.move_to_end(domain)
        while len(_scan_cache) > 100:
            _scan_cache.popitem(last=False)


async def _get_scan(domain: str) -> dict:
    with _scan_lock:
        hit = _scan_cache.get(domain)
    if hit and time.time() - hit[0] < SCAN_CACHE_SECONDS:
        return hit[1]
    scan = await run_in_threadpool(collect, domain)
    if not scan.get("error"):
        _cache_scan(domain, scan)
    return scan

# Last uploaded sender inventory per browser session (cookie), in memory only.
SESSION_COOKIE = "fs_session"
SESSION_MAX_AGE = 8 * 3600
MAX_SESSIONS = 200
_inventories: "OrderedDict[str, tuple[float, dict]]" = OrderedDict()
_inv_lock = threading.Lock()


def _store_inventory(sid: str, inventory: dict) -> None:
    with _inv_lock:
        _inventories[sid] = (time.time(), inventory)
        _inventories.move_to_end(sid)
        while len(_inventories) > MAX_SESSIONS:
            _inventories.popitem(last=False)


def _session_inventory(request: Request):
    sid = request.cookies.get(SESSION_COOKIE)
    if not sid:
        return None
    with _inv_lock:
        hit = _inventories.get(sid)
        if not hit or time.time() - hit[0] > SESSION_MAX_AGE:
            _inventories.pop(sid, None)
            return None
        return hit[1]
RAW_SECTIONS = ("spf", "dkim", "dmarc", "mx", "mta_sts")


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error on %s", request.url.path)
    return JSONResponse({"error": "internal error; please try again"}, status_code=500)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "scan.html", {"product": "FailSafe"})


@app.post("/api/scan")
async def api_scan(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": 'request body must be JSON like {"domain": "example.com"}'}, status_code=400)
    raw = body.get("domain") if isinstance(body, dict) else None
    if not isinstance(raw, str) or not raw.strip():
        return JSONResponse({"error": "enter a domain to scan"}, status_code=400)
    if len(raw) > MAX_DOMAIN_INPUT:
        return JSONResponse({"error": "domain is too long"}, status_code=400)
    domain, err = normalize_domain(raw)
    if err:
        return JSONResponse({"error": f"'{raw.strip()[:80]}' is not a valid domain name"}, status_code=400)

    started = time.monotonic()
    scan = await run_in_threadpool(collect, domain)
    if not scan.get("error"):
        _cache_scan(domain, scan)
    result = evaluate(scan)
    result["scan_ms"] = int((time.monotonic() - started) * 1000)
    result["scanned_domain"] = domain
    result["input"] = raw.strip()[:MAX_DOMAIN_INPUT]
    result["records"] = {k: scan.get(k) for k in RAW_SECTIONS}
    if result["error"]:
        return JSONResponse(result, status_code=502)
    return result


@app.get("/senders", response_class=HTMLResponse)
async def senders(request: Request):
    return templates.TemplateResponse(request, "senders.html", {"product": "FailSafe"})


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
    if result["error"]:
        return JSONResponse(result, status_code=422)
    sid = request.cookies.get(SESSION_COOKIE) or secrets.token_urlsafe(24)
    _store_inventory(sid, result)
    resp = JSONResponse(result)
    resp.set_cookie(SESSION_COOKIE, sid, max_age=SESSION_MAX_AGE, httponly=True, samesite="lax")
    return resp


@app.get("/report", response_class=HTMLResponse)
async def report(request: Request, domain: str = "", inventory: str = ""):
    ctx = {"product": "FailSafe", "input": domain.strip()[:MAX_DOMAIN_INPUT], "error": None,
           "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    name, err = normalize_domain(domain) if domain.strip() else (None, "no domain given")
    if err or len(domain) > MAX_DOMAIN_INPUT:
        ctx["error"] = f"'{ctx['input'][:80]}' is not a valid domain name" if domain.strip() else             "Add ?domain=example.com to the address, or use Generate report on the scan page."
        return templates.TemplateResponse(request, "report.html", ctx, status_code=400)
    scan = await run_in_threadpool(collect, name)
    verdict = evaluate(scan)
    if verdict["error"]:
        ctx.update(domain=name, error=f"The scan of {name} failed: {verdict['error']}")
        return templates.TemplateResponse(request, "report.html", ctx, status_code=502)
    inv = _session_inventory(request)
    plan = build_roadmap(verdict, inventory=inv, scan=scan, force_inventory=(inventory == "any"))
    used = inv if plan["inventory_used"] else None
    ctx.update(domain=name, verdict=verdict, roadmap=plan, inventory=used,
               summary=executive_summary(verdict, plan, used),
               mismatch=bool(used) and not inventory_matches(name, used))
    return templates.TemplateResponse(request, "report.html", ctx)


@app.post("/api/simulate")
async def api_simulate(request: Request):
    """Builds and evaluates a forged message in memory. Sends no email and opens no SMTP connection."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": 'request body must be JSON like {"domain": "example.com"}'}, status_code=400)
    raw = body.get("domain") if isinstance(body, dict) else None
    if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_DOMAIN_INPUT:
        return JSONResponse({"error": "enter a domain to simulate"}, status_code=400)
    domain, err = normalize_domain(raw)
    if err:
        return JSONResponse({"error": f"'{raw.strip()[:80]}' is not a valid domain name"}, status_code=400)
    scan = await _get_scan(domain)
    result = await run_in_threadpool(simulate, scan, get_addresses, get_mx_addresses)
    if result["error"]:
        return JSONResponse(result, status_code=502)
    return result
