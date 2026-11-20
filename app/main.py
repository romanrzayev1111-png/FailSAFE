"""FastAPI routes.

GET  /          scan page
POST /api/scan  {"domain": "..."} -> verdict JSON + raw records
"""
from __future__ import annotations

import logging
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from app.collector import collect, normalize_domain
from app.verdict import evaluate

log = logging.getLogger("failsafe")

app = FastAPI(title="FailSafe", docs_url=None, redoc_url=None)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

MAX_DOMAIN_INPUT = 300
RAW_SECTIONS = ("spf", "dkim", "dmarc", "mx", "mta_sts")


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error on %s", request.url.path)
    return JSONResponse({"error": "internal error while scanning; please try again"}, status_code=500)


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
