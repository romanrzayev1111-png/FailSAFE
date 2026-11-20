"""FastAPI routes.

GET  /          scan page
POST /api/scan  {"domain": "..."} -> verdict JSON + raw records
GET  /senders   RUA upload / sender inventory page
POST /api/rua   multipart upload (field "file", repeatable) -> sender inventory JSON
"""
from __future__ import annotations

import logging
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from app.collector import collect, get_ptr, normalize_domain
from app.rua import MAX_UPLOAD_BYTES, analyze_files
from app.verdict import evaluate

log = logging.getLogger("failsafe")

app = FastAPI(title="FailSafe", docs_url=None, redoc_url=None)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

MAX_DOMAIN_INPUT = 300
MAX_UPLOAD_FILES = 20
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
    return result
