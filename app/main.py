"""FastAPI routes.

GET  /          NiceGUI dashboard
GET  /scan      original scan page
POST /api/scan  {"domain": "..."} -> verdict JSON + raw records
GET  /senders   RUA upload / sender inventory page
POST /api/rua   multipart upload (field "file", repeatable) -> sender inventory JSON
GET  /report    ?domain=...[&inventory=any] printable executive report (+ this session's inventory)
POST /api/simulate {"domain": "..."} -> spoofing simulation (in memory only; sends no email)
"""
from __future__ import annotations

import logging
import re
import secrets
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from starlette.concurrency import run_in_threadpool

from app.collector import collect, get_addresses, get_mx_addresses, get_ptr, normalize_domain
from app.dashboard import mount_dashboard
from app.db import History
from app.roadmap import build_roadmap, executive_summary, inventory_matches
from app.rua import MAX_UPLOAD_BYTES, analyze_files
from app.simulator import simulate
from app.verdict import evaluate

log = logging.getLogger("failsafe")

history = History()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await run_in_threadpool(history.initialize)
    yield


app = FastAPI(title="FailSafe", docs_url=None, redoc_url=None, lifespan=lifespan)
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
SCAN_CACHE_SECONDS = 600
SESSION_COOKIE = "fs_session"
SESSION_MAX_AGE = 8 * 3600
SESSION_ROUTES = {"/", "/api/scan", "/api/rua", "/report"}
SESSION_PATTERN = re.compile(r"[\w-]{32}", flags=re.ASCII)
RAW_SECTIONS = ("spf", "dkim", "dmarc", "mx", "mta_sts")

# Recent scans, so the simulator can reuse the scan the page just ran.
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

@app.middleware("http")
async def audit_session(request: Request, call_next):
    if request.url.path not in SESSION_ROUTES:
        return await call_next(request)
    existing = request.cookies.get(SESSION_COOKIE, "")
    valid = SESSION_PATTERN.fullmatch(existing)
    request.state.audit_session = existing if valid else secrets.token_urlsafe(24)
    response = await call_next(request)
    if not valid or request.url.path == "/api/rua":
        response.set_cookie(SESSION_COOKIE, request.state.audit_session, max_age=SESSION_MAX_AGE,
                            httponly=True, secure=request.url.scheme == "https", samesite="lax")
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error on %s", request.url.path)
    return JSONResponse({"error": "internal error; please try again"}, status_code=500)


@app.get("/scan", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "scan.html", {"product": "FailSafe"})


@app.post("/api/scan")
async def api_scan(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": 'request body must be JSON like {"domain": "example.com"}'}, status_code=400)
    raw = body.get("domain") if isinstance(body, dict) else None
    result, status, _entry = await scan_domain(raw, request.state.audit_session)
    return JSONResponse(result, status_code=status)


async def scan_domain(raw, session_id: str):
    if not isinstance(raw, str) or not raw.strip():
        return {"error": "enter a domain to scan"}, 400, None
    if len(raw) > MAX_DOMAIN_INPUT:
        return {"error": "domain is too long"}, 400, None
    domain, err = normalize_domain(raw)
    if err:
        return {"error": f"'{raw.strip()[:80]}' is not a valid domain name"}, 400, None

    started = time.monotonic()
    scan = await run_in_threadpool(collect, domain)
    if not scan.get("error"):
        _cache_scan(domain, scan)
    result = evaluate(scan)
    result["scan_ms"] = int((time.monotonic() - started) * 1000)
    result["scanned_domain"] = domain
    result["input"] = raw.strip()[:MAX_DOMAIN_INPUT]
    result["records"] = {k: scan.get(k) for k in RAW_SECTIONS}
    entry = await run_in_threadpool(history.save, session_id, "scan", domain, result["verdict"] or "ERROR", result)
    return result, 502 if result["error"] else 200, entry


@app.get("/senders", response_class=HTMLResponse)
async def senders(request: Request):
    return templates.TemplateResponse(request, "senders.html", {"product": "FailSafe"})


@app.post("/api/rua")
async def api_rua(request: Request):
    try:
        async with request.form(max_files=MAX_UPLOAD_FILES) as form:
            uploads = [u for u in form.getlist("file") if hasattr(u, "read")]
            files = []
            for upload in uploads:
                data = await upload.read(MAX_UPLOAD_BYTES + 1)
                files.append(((upload.filename or "upload")[-200:], data))
                if len(data) > MAX_UPLOAD_BYTES:
                    break
    except Exception:
        return JSONResponse({"error": "upload must be multipart/form-data with a 'file' field"}, status_code=400)
    result, status, _entry = await analyze_rua(files, request.state.audit_session)
    return JSONResponse(result, status_code=status)


async def analyze_rua(files: list[tuple[str, bytes]], session_id: str, *, demo: bool = False):
    if not files:
        return {"error": "choose a DMARC aggregate report (.xml, .xml.gz or .zip)"}, 400, None
    for name, data in files:
        if len(data) > MAX_UPLOAD_BYTES:
            return {"error": f"{name}: file larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB"}, 413, None
    started = time.monotonic()
    result = await run_in_threadpool(analyze_files, files, None if demo else get_ptr)
    result["analysis_ms"] = int((time.monotonic() - started) * 1000)
    if result["error"]:
        return result, 422, None
    subject = ", ".join(result["policy_domains"]) or "RUA"
    entry = await run_in_threadpool(history.save, session_id, "rua", subject, f"{result['total_volume']:,} messages", result)
    return result, 200, entry


@app.get("/report", response_class=HTMLResponse)
async def report(request: Request, domain: str = "", inventory: str = ""):
    ctx = {"product": "FailSafe", "input": domain.strip()[:MAX_DOMAIN_INPUT], "error": None,
           "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    name, err = normalize_domain(domain) if domain.strip() else (None, "no domain given")
    if err or len(domain) > MAX_DOMAIN_INPUT:
        ctx["error"] = f"'{ctx['input'][:80]}' is not a valid domain name" if domain.strip() else             "Add ?domain=example.com to the address, or use Generate report on the scan page."
        return templates.TemplateResponse(request, "report.html", ctx, status_code=400)
    verdict, _status, _entry = await scan_domain(name, request.state.audit_session)
    if verdict["error"]:
        ctx.update(domain=name, error=f"The scan of {name} failed: {verdict['error']}")
        return templates.TemplateResponse(request, "report.html", ctx, status_code=502)
    entry = await run_in_threadpool(history.latest, request.state.audit_session, "rua")
    inv = entry["payload"] if entry else None
    plan = build_roadmap(verdict, inventory=inv, force_inventory=(inventory == "any"))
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


mount_dashboard(app, history, scan_domain, analyze_rua)
