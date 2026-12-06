"""FastAPI routes.

GET  /               NiceGUI dashboard
GET  /scan           classic scan page (?domain=... runs a scan on load)
POST /api/scan       {"domain": "..."} -> verdict JSON + raw records
POST /api/scan/batch {"domains": [...]} or {"text": "one per line"} -> one row per domain
GET  /dashboard      portfolio view of every scanned domain
GET  /api/dashboard  latest scan + history per domain (+ MAIL-READY lookalike count)
GET  /senders        RUA upload / sender inventory page
POST /api/rua        multipart upload (field "file", repeatable) -> sender inventory JSON
GET  /report         ?domain=...[&inventory=any] printable executive report (+ this session's inventory)
POST /api/simulate   {"domain": "..."} -> spoofing simulation (in memory only; sends no email)
GET  /api/changes    change events (drift) ?domain=&severity=critical,high&since=ISO&until=ISO&limit=&changed_within=s
GET  /api/monitor    monitored domains + scheduler status
POST /api/monitor    {"domain": "...", "action": "add" | "remove"}
GET  /api/posture    periodic posture report ?period=<seconds, default 86400>
POST /api/lookalike  {"domain": "..."} -> lookalike domains that resolve, with risk (cache only in offline mode)
GET  /api/lookalike/{domain}   latest stored lookalike scan, with current marks
POST /api/lookalike/mark       {"domain", "candidate", "mark": "owned" | "known", "note"}
DELETE /api/lookalike/mark     {"domain", "candidate"}
GET  /api/watches    scheduled watches (domain + interval + label) with verdict, score, last/next run, status
POST /api/watches    {"domain", "label", "interval_seconds", "lookalikes_enabled"} -> new watch (interval null = env default)
PATCH  /api/watches/{domain}          any of label, interval_seconds, enabled, lookalikes_enabled
DELETE /api/watches/{domain}          stop watching (scan history is kept)
POST /api/watches/{domain}/run        run now, through the same claim as scheduled runs
GET  /api/watches/{domain}/history    scans (time, verdict, score, policy) + that domain's change events
POST /api/events/{id}/ack             acknowledge a change event

Every scan is saved to SQLite (app/db.py). FAILSAFE_OFFLINE=1 serves cached DNS data
(see app/collector.py) and every page shows a "cached data" marker.
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from starlette.concurrency import run_in_threadpool

from app import auth, db, holdqueue, leak_monitor, posture_schedule, rbac, smtp_demo
from app import collector as _collector_mod
from app.automation import ai as auto_ai
from app.automation import attachment as auto_attachment
from app.automation import content as auto_content
from app.automation import contract as auto_contract
from app.automation import header as auto_header
from app.automation import intake as auto_intake
from app.automation import playbook as auto_playbook
from app.automation import report as auto_report
from app.automation import sandbox as auto_sandbox
from app.automation import sender_domain as auto_sender
from app.automation import summary as auto_summary
from app.automation import url as auto_url
from app.automation import workflow as auto_workflow
from app.collector import collect, get_addresses, get_mx_addresses, get_ptr, normalize_domain, offline_info, offline_mode
from app.dmarc import organizational_domain
from app.lookalike import MARKS as LOOKALIKE_MARKS
from app.lookalike import TECHNIQUE_LABELS
from app.lookalike import apply_marks as apply_lookalike_marks
from app.lookalike import bucket as lookalike_bucket
from app.lookalike import panel_counts as lookalike_panel_counts
from app.lookalike import scan as lookalike_scan
from app.lookalike_view import results_view
from app.monitor import (
    ALLOWED_INTERVALS,
    SUPPLIER_RISK,
    Monitor,
    check_supplier,
    interval_label,
    interval_options,
    monitor_enabled,
    monitor_interval,
    posture_report,
    supplier_interval,
)
from app.pdf_report import build_lookalike_pdf, build_pdf
from app.reputation import RATING_LABELS as REPUTATION_LABELS
from app.reputation import assess_reputation
from app.roadmap import build_roadmap, dated_roadmap, executive_summary, inventory_matches
from app.rua import MAX_UPLOAD_BYTES, analyze_files
from app.simulator import simulate
from app.vendors import dkim_selector_hint, spf_includes
from app.verdict import SCORE_BANDS, SCORE_PENALTY, VERDICT_LABELS, VERDICTS, evaluate, posture_score, reject_readiness

log = logging.getLogger("failsafe")

MAX_DOMAIN_INPUT = 300
MAX_UPLOAD_FILES = 20
SESSION_COOKIE = "fs_session"
SESSION_MAX_AGE = 8 * 3600
SESSION_PATTERN = re.compile(r"[\w-]{32}", flags=re.ASCII)
SESSION_ROUTES = {"/", "/domains", "/reports", "/api/scan", "/api/rua", "/api/rua/demo", "/report", "/api/report/pdf"}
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
history = db.History()
monitor: Monitor | None = None


@asynccontextmanager
async def lifespan(_app):
    global monitor
    await run_in_threadpool(db.init_db)
    await run_in_threadpool(history.initialize)
    await run_in_threadpool(auth.ensure_initial_admin)
    if monitor_enabled():
        try:
            monitor = Monitor()
            monitor.start()
        except Exception:  # the web app must come up even if the scheduler cannot
            log.exception("could not start the monitor; continuing without it")
            monitor = None
    intake_task = asyncio.create_task(_intake_loop()) if auto_intake.intake_config() else None
    sandbox_task = asyncio.create_task(_sandbox_loop()) if auto_sandbox.SandboxConfig.from_env().enabled else None
    try:
        yield
    finally:
        if intake_task:
            intake_task.cancel()
        if sandbox_task:
            sandbox_task.cancel()
        if monitor:
            await monitor.stop()
            monitor = None


app = FastAPI(title="FailSafe", docs_url=None, redoc_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR), check_dir=False), name="static")
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


@app.middleware("http")
async def audit_session(request: Request, call_next):
    path = request.url.path
    if path == "/" and request.method == "GET" and "domain" in request.query_params:
        raw_dom = request.query_params.get("domain", "").strip()
        dest = f"/domains/{quote(raw_dom, safe='')}" if raw_dom else "/domains"
        return RedirectResponse(dest, status_code=302)
    needs_session = path in SESSION_ROUTES or path.startswith(("/domains/", "/api/smtp-demo/"))
    if not needs_session:
        return await call_next(request)
    existing = request.cookies.get(SESSION_COOKIE, "")
    valid = SESSION_PATTERN.fullmatch(existing)
    request.state.audit_session = existing if valid else secrets.token_urlsafe(24)
    response = await call_next(request)
    if not valid or path in ("/api/rua", "/api/rua/demo"):
        response.set_cookie(SESSION_COOKIE, request.state.audit_session, max_age=SESSION_MAX_AGE,
                            httponly=True, secure=request.url.scheme == "https", samesite="strict")
    return response


_ENTITY_OR_BREAK = re.compile(r"(&(?:#\d+|#x[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]+);)|([;,:])")


def _wbr(value) -> Markup:
    """Escape DNS text and allow line breaks after ; , : so records wrap between tokens, not mid-word.
    Coerces to plain str before escaping so Markup inputs cannot bypass escaping, and preserves HTML
    entities intact when inserting <wbr>. <wbr> is not copied with text, so copied records stay exact."""
    escaped = str(escape(str("" if value is None else value)))
    out = _ENTITY_OR_BREAK.sub(lambda m: m.group(1) if m.group(1) else m.group(2) + "<wbr>", escaped)
    # Keep short qualifier tokens such as -all / ~all whole: browsers otherwise break after the hyphen.
    out = re.sub(r"(?<![^\s>])([+\-~?][A-Za-z0-9.]{1,10})(?=\s|$|<)", r'<span class="fs-tok">\1</span>', out)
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
templates.env.globals["la_bucket"] = lookalike_bucket
templates.env.globals["la_technique"] = TECHNIQUE_LABELS
templates.env.globals["verdict_labels"] = VERDICT_LABELS

_PORTFOLIO_RISK_ORDER = {v: idx for idx, v in enumerate(VERDICTS)}


def _pick_quick_domains(scored: list[dict], limit: int = 5) -> list[dict]:
    """Select up to `limit` representative domains spanning verdict bands (worst posture first)."""
    if len(scored) <= limit:
        return [{"domain": d["domain"], "verdict": d["verdict"], "score": d.get("score")} for d in scored]
    picked: list[dict] = []
    seen: set[str] = set()
    for band in VERDICTS:
        for d in scored:
            if d["verdict"] == band and d["domain"] not in seen:
                picked.append({"domain": d["domain"], "verdict": d["verdict"], "score": d.get("score")})
                seen.add(d["domain"])
                break
    for d in scored:
        if len(picked) >= limit:
            break
        if d["domain"] not in seen:
            picked.append({"domain": d["domain"], "verdict": d["verdict"], "score": d.get("score")})
            seen.add(d["domain"])
    picked.sort(key=lambda d: (_PORTFOLIO_RISK_ORDER.get(d["verdict"], 9), d["score"] if d["score"] is not None else 999, d["domain"]))
    return picked


def _actor(request: Request) -> tuple[int, dict | None, frozenset[str]]:
    user = getattr(request.state, "user", None)
    org_id = int(user["org_id"]) if (user and user.get("org_id")) else 1
    perms = getattr(request.state, "permissions", None) or frozenset()
    return org_id, user, perms


def _client_ip_early(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "unknown"


async def _audit(
    request: Request,
    action: str,
    *,
    target_type: str | None = None,
    target_id: str | None = None,
    detail: dict | None = None,
    org_id: int | None = None,
    actor_user_id: int | None = None,
    actor_email: str | None = None,
) -> None:
    req_oid, user, _ = _actor(request)
    oid = org_id if org_id is not None else (req_oid if user else None)
    uid = actor_user_id if actor_user_id is not None else (user["id"] if user else None)
    em = actor_email if actor_email is not None else ((user.get("email") or user.get("username")) if user else None)
    await run_in_threadpool(
        lambda: db.append_audit_log(
            oid,
            uid,
            em,
            action,
            target_type=target_type,
            target_id=target_id,
            ip_address=_client_ip_early(request),
            detail=detail,
        )
    )


async def _require_perm(request: Request, permission: str) -> Response | None:
    """Enforce a permission string strictly via request.state.permissions (never role names)."""
    if auth.has_permission(request, permission):
        return None
    await _audit(
        request,
        "authz.denied",
        target_type="route",
        target_id=request.url.path,
        detail={"permission": permission, "method": request.method},
    )
    hdrs = {k.lower(): v for k, v in request.headers.items()}
    if auth._wants_json(request.url.path, hdrs) or request.method != "GET":
        return JSONResponse({"error": f"permission '{permission}' required"}, status_code=403)
    return _page(
        request,
        "forbidden.html",
        {"required_permission": permission, "path": request.url.path},
        status_code=403,
    )


def _domain_access_state(org_id: int, domain: str) -> str:
    """Return 'verified', 'pending', 'failed', 'verification_lost', or 'not_in_org'."""
    if db.is_verified_org_domain_or_subdomain(org_id, domain):
        return "verified"
    row = db.get_org_domain(org_id, domain) or db.get_org_domain(org_id, organizational_domain(domain))
    return row["status"] if row else "not_in_org"


def _nav_context(org_id: int = 1) -> dict:
    """Real sidebar badge counters & quick domain jump list for `org_id` (never called on /login)."""
    try:
        inv = db.latest_global_inventory(org_id=org_id)
        unauth = int(((inv or {}).get("buckets") or {}).get("UNAUTHORIZED", {}).get("senders") or 0)
        senders_cnt = len((inv or {}).get("senders") or []) if inv and not inv.get("error") else 0
        la = db.latest_lookalike_overview(org_id=org_id, verified_only=True)
        mail_ready = int(la.get("total_mail_ready") or 0)
        unack = db.count_unack_events(org_id=org_id)
        doms = db.portfolio(limit_domains=200, org_id=org_id, verified_only=True)
        scored = [d for d in doms if d.get("verdict")]
        scored.sort(key=lambda d: (_PORTFOLIO_RISK_ORDER.get(d["verdict"], 9), d.get("score") if d.get("score") is not None else 999, d["domain"]))
        default_dom = scored[0]["domain"] if scored else (doms[0]["domain"] if doms else "")
        held_cnt = int(db.count_held_messages(org_id).get("held") or 0)
        case_counts = db.count_automation_cases(org_id)
        return {
            "open_cases": sum(int(case_counts.get(k) or 0) for k in ("new", "analysing", "review")),
            "domains_count": len(doms),
            "senders_count": senders_cnt,
            "unauthorized_senders": unauth,
            "mail_ready_lookalikes": mail_ready,
            "unack_drift": unack,
            "default_report_domain": default_dom,
            "primary_lookalike_domain": (la.get("primary") or {}).get("domain") or default_dom,
            "quick_domains": _pick_quick_domains(scored, limit=5),
            "held_messages": held_cnt,
        }
    except Exception:
        return {
            "domains_count": 0,
            "senders_count": 0,
            "unauthorized_senders": 0,
            "mail_ready_lookalikes": 0,
            "unack_drift": 0,
            "default_report_domain": "",
            "primary_lookalike_domain": "",
            "quick_domains": [],
            "held_messages": 0,
            "open_cases": 0,
        }


def _page(request, name, ctx=None, status_code=200):
    org_id, user, perms = _actor(request)
    nav_counts = _nav_context(org_id) if (user and name not in ("login.html", "invite.html")) else None
    base = {
        "product": "FailSafe",
        "current_user": user,
        "user_permissions": perms,
        "csrf_token": getattr(request.state, "csrf_token", "") or "",
        "nav_counts": nav_counts,
    }
    return templates.TemplateResponse(request, name, {**base, **(ctx or {})}, status_code=status_code)


def _offline_fields(scan: dict) -> dict:
    return {"offline": bool(scan.get("offline")), "cached_at": scan.get("cached_at")}


def _assess_scan_reputation(domain: str, scan: dict, *, collect_fn=None) -> dict:
    """Evaluate sender reputation; avoids live sockets when offline or when collect is mocked in tests."""
    active_collect = collect_fn or collect
    use_offline = bool(offline_mode() or scan.get("offline") or active_collect is not _collector_mod.collect)
    return assess_reputation(domain, scan, offline=use_offline)


async def _scan_and_save(domain: str, *, org_id: int = 1) -> tuple[dict, dict]:
    """Collect + evaluate + persist for `org_id`. Returns (scan, verdict)."""
    scan = await run_in_threadpool(collect, domain)
    verdict = evaluate(scan)
    if not (offline_mode() and scan.get("error") and "not in the offline demo cache" in scan["error"]):
        await run_in_threadpool(lambda: db.save_scan(domain, scan, verdict, org_id=org_id))
        if not scan.get("error"):
            rep = await run_in_threadpool(lambda: _assess_scan_reputation(domain, scan))
            await run_in_threadpool(lambda: db.save_reputation(domain, rep, org_id=org_id))
            verdict["reputation"] = rep
    return scan, verdict


async def _json_domain(request: Request, what: str):
    """Parse {"domain": "..."} -> (domain, raw, error_response)."""
    try:
        body = await request.json()
    except Exception:
        return None, None, JSONResponse({"error": 'request body must be JSON like {"domain": "example.com"}'},
                                        status_code=400)
    raw = body.get("domain") if isinstance(body, dict) else None
    domain, error = _domain_input(raw, what)
    return domain, raw, JSONResponse({"error": error}, status_code=400) if error else None


def _domain_input(raw, what: str):
    if not isinstance(raw, str) or not raw.strip():
        return None, f"enter a domain to {what}"
    if len(raw) > MAX_DOMAIN_INPUT:
        return None, "domain is too long"
    domain, err = normalize_domain(raw)
    if err:
        return None, f"'{raw.strip()[:80]}' is not a valid domain name"
    return domain, None


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error on %s", request.url.path)
    return JSONResponse({"error": "internal error; please try again"}, status_code=500)


# ---------------------------------------------------------------- single scan

@app.get("/", response_class=HTMLResponse)
async def overview_page(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    return _page(request, "overview.html", {"verdicts": VERDICTS})


@app.get("/scan", response_class=HTMLResponse)
async def legacy_scan_redirect(request: Request, domain: str = ""):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    raw = (domain or "").strip()
    if raw:
        return RedirectResponse(f"/domains/{quote(raw, safe='')}", status_code=302)
    return RedirectResponse("/domains", status_code=302)


@app.post("/api/scan")
async def api_scan(request: Request):
    denied = await _require_perm(request, "scan.run")
    if denied:
        return denied
    domain, raw, bad = await _json_domain(request, "scan")
    if bad:
        return bad
    org_id, _, _ = _actor(request)
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, domain):
        return JSONResponse(
            {"error": f"'{domain}' is not a verified domain in your organisation. Add and verify it on Domains, or use Quick check."},
            status_code=403,
        )
    result, status, _entry = await _record_scan(domain, raw, request.state.audit_session, org_id=org_id)
    await _audit(request, "scan.run", target_type="domain", target_id=domain, detail={"verdict": result.get("verdict")})
    return JSONResponse(result, status_code=status)


async def scan_domain(raw, session_id: str, *, org_id: int = 1):
    domain, error = _domain_input(raw, "scan")
    if error:
        return {"error": error}, 400, None
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, domain):
        return {"error": f"'{domain}' is not a verified domain in your organisation."}, 403, None
    return await _record_scan(domain, raw, session_id, org_id=org_id)


async def _record_scan(domain: str, raw: str, session_id: str, *, org_id: int = 1):
    started = time.monotonic()
    scan, result = await _scan_and_save(domain, org_id=org_id)
    result["scan_ms"] = int((time.monotonic() - started) * 1000)
    result["scanned_domain"] = domain
    result["input"] = raw.strip()[:MAX_DOMAIN_INPUT]
    result["records"] = {k: scan.get(k) for k in RAW_SECTIONS}
    result.update(_offline_fields(scan))
    # Provider labels (static table, offline-safe). Labels only: they never change the verdict.
    result["spf_includes"] = spf_includes(scan.get("spf"))
    result["dkim_hints"] = {k["selector"]: h["name"] for k in ((scan.get("dkim") or {}).get("found") or [])
                            if (h := dkim_selector_hint(k.get("selector")))}
    result["reject_readiness"] = reject_readiness(result, scan=scan)
    await run_in_threadpool(history.initialize)
    entry = await run_in_threadpool(
        lambda: history.save(session_id, "scan", domain, result["verdict"] or "ERROR", result, org_id=org_id)
    )
    return result, 502 if result["error"] else 200, entry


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
                     concurrency: int = BATCH_CONCURRENCY, save: bool = True, *, org_id: int = 1) -> dict:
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
        rep = None
        if save:
            await run_in_threadpool(lambda: db.save_scan(domain, scan, verdict, org_id=org_id))
            if not scan.get("error"):
                rep = await run_in_threadpool(lambda: _assess_scan_reputation(domain, scan, collect_fn=collect_fn))
                await run_in_threadpool(lambda: db.save_reputation(domain, rep, org_id=org_id))
        row.update(verdict=verdict.get("verdict"), summary=verdict.get("summary"),
                   reputation=rep.get("rating") if rep else None,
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
    denied = await _require_perm(request, "scan.run")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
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
    unverified = []
    for raw in entries:
        norm, err = normalize_domain(raw)
        if not err and not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, norm):
            unverified.append(norm)
    if unverified:
        return JSONResponse(
            {"error": f"Batch scan requires verified organisation domains (unverified: {', '.join(unverified[:5])}). Use Quick check for external domains."},
            status_code=403,
        )
    started = time.monotonic()
    result = await batch_scan(entries, org_id=org_id)
    result["batch_ms"] = int((time.monotonic() - started) * 1000)
    await _audit(request, "scan.batch", target_type="batch", detail={"count": len(entries)})
    return result


@app.get("/dashboard", response_class=HTMLResponse)
async def legacy_dashboard_redirect():
    return RedirectResponse("/", status_code=302)


OVERVIEW_RANGES = {
    "24h": 86400,
    "7d": 7 * 86400,
    "30d": 30 * 86400,
}


def _downsample_trend(scans_asc: list[dict], max_points: int = 36) -> list[dict]:
    """Keep oldest, newest, and any score-transition points while capping dense series cleanly."""
    if len(scans_asc) <= max_points:
        return scans_asc
    keep_idx = {0, len(scans_asc) - 1}
    for i in range(1, len(scans_asc)):
        if scans_asc[i].get("score") != scans_asc[i - 1].get("score"):
            keep_idx.add(i - 1)
            keep_idx.add(i)
    step = max(1, len(scans_asc) // max(max_points - len(keep_idx), 1))
    for i in range(0, len(scans_asc), step):
        keep_idx.add(i)
    return [scans_asc[i] for i in sorted(keep_idx)]


def _rua_summary(inv: dict | None) -> dict | None:
    if not inv or inv.get("error"):
        return None
    total = int(inv.get("total_volume") or 0)
    passed = int(inv.get("pass_volume") or 0)
    exact_pct = (passed / total * 100.0) if total else None
    buckets = inv.get("buckets") or {}
    return {
        "policy_domains": inv.get("policy_domains") or [],
        "reporting_orgs": inv.get("reporting_orgs") or [],
        "date_range": inv.get("date_range") or {},
        "total_volume": total,
        "pass_volume": passed,
        "pass_rate_pct": exact_pct,
        "pass_rate_display": f"{exact_pct:.1f}%" if exact_pct is not None else None,
        "buckets": buckets,
        "senders_count": len(inv.get("senders") or []),
        "unauthorized_senders": int((buckets.get("UNAUTHORIZED") or {}).get("senders") or 0),
        "uploaded_at": inv.get("uploaded_at"),
    }


def _build_overview(range_key: str, *, org_id: int = 1) -> dict:
    now_ts = time.time()
    seconds = OVERVIEW_RANGES[range_key]
    since_iso = datetime.fromtimestamp(now_ts - seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_iso = datetime.fromtimestamp(now_ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    domains = db.portfolio(org_id=org_id, verified_only=True)
    for d in domains:
        d.update(_lookalike_cols(db.lookalike_mail_ready(d["domain"], org_id=org_id)))
    domains.sort(key=lambda d: (
        _PORTFOLIO_RISK_ORDER.get(d["verdict"], 9),
        d["score"] if d.get("score") is not None else 999,
        d["domain"],
    ))
    counts = {v: sum(1 for d in domains if d["verdict"] == v) for v in VERDICTS}
    errors = sum(1 for d in domains if d["error"])
    scored = [d for d in domains if d.get("score") is not None and not d.get("error")]
    mean_score = round(sum(d["score"] for d in scored) / len(scored), 1) if scored else None
    worst = min(scored, key=lambda d: (d["score"], _PORTFOLIO_RISK_ORDER.get(d["verdict"], 9), d["domain"])) if scored else None
    worst_obj = {"domain": worst["domain"], "score": worst["score"], "verdict": worst["verdict"]} if worst else None
    last_scan_at = max((d["scanned_at"] for d in domains if d.get("scanned_at")), default=None)

    # Trend series: primary watched domain (worst posture first), else worst portfolio domain with >=2 scans
    watches = db.list_watches(org_id=org_id)
    watched_set = {w["domain"] for w in watches}
    trend_domain = None
    for d in domains:
        if d["domain"] in watched_set:
            trend_domain = d["domain"]
            break
    if not trend_domain and watches:
        trend_domain = watches[0]["domain"]
    if not trend_domain:
        multi = [d for d in domains if (d.get("scan_count") or 0) >= 2]
        if multi:
            trend_domain = multi[0]["domain"]
        elif scored:
            trend_domain = scored[0]["domain"]

    trend = None
    if trend_domain:
        raw_scans = list(reversed(db.scan_history_since(trend_domain, since_iso, limit=500, org_id=org_id)))
        scored_scans = [s for s in raw_scans if s.get("score") is not None and not s.get("error")]
        sampled = _downsample_trend(scored_scans)
        prev_score = scored_scans[0]["score"] if scored_scans else None
        last_score = scored_scans[-1]["score"] if scored_scans else None
        delta = (last_score - prev_score) if (last_score is not None and prev_score is not None and len(scored_scans) >= 2) else None
        trend = {
            "domain": trend_domain,
            "count": len(scored_scans),
            "last_score": last_score,
            "prev_score": prev_score,
            "delta": delta,
            "seeded": any(s.get("seeded") for s in scored_scans),
            "points": [
                {
                    "id": s["id"],
                    "scanned_at": s["scanned_at"],
                    "score": s["score"],
                    "verdict": s["verdict"],
                    "seeded": bool(s.get("seeded")),
                }
                for s in sampled
            ],
        }

    # Drift events filtered by selected range
    events = db.list_events(since=since_iso, limit=200, org_id=org_id)
    events.sort(key=lambda ev: (
        1 if ev.get("acknowledged_at") else 0,
        SEVERITIES.index(ev["severity"]) if ev["severity"] in SEVERITIES else 9,
        -int(datetime.strptime(ev["detected_at"], "%Y-%m-%dT%H:%M:%SZ").timestamp()),
    ))
    unack_in_range = [ev for ev in events if not ev.get("acknowledged_at")]
    unack_total = db.count_unack_events(org_id=org_id)

    inv = db.latest_global_inventory(org_id=org_id)
    rua = _rua_summary(inv)
    lookalikes = db.latest_lookalike_overview(org_id=org_id, verified_only=True)
    default_report = worst_obj["domain"] if worst_obj else (domains[0]["domain"] if domains else "")

    return {
        "range": range_key,
        "since": since_iso,
        "server_time": now_iso,
        "portfolio": {
            "total": len(domains),
            "counts": counts,
            "errors": errors,
            "mean_score": mean_score,
            "worst_domain": worst_obj,
            "last_scan_at": last_scan_at,
            "domains": domains,
        },
        "trend": trend,
        "drift": {
            "unacknowledged": len(unack_in_range),
            "unacknowledged_total": unack_total,
            "critical": sum(1 for ev in unack_in_range if ev["severity"] == "critical"),
            "high": sum(1 for ev in unack_in_range if ev["severity"] == "high"),
            "medium": sum(1 for ev in unack_in_range if ev["severity"] == "medium"),
            "low": sum(1 for ev in unack_in_range if ev["severity"] == "low"),
            "total_in_range": len(events),
            "events": events,
        },
        "rua": rua,
        "lookalikes": lookalikes,
        "counts_nav": {
            "domains_count": len(domains),
            "senders_count": rua["senders_count"] if rua else 0,
            "unauthorized_senders": rua["unauthorized_senders"] if rua else 0,
            "mail_ready_lookalikes": lookalikes["total_mail_ready"],
            "unack_drift": unack_total,
            "default_report_domain": default_report,
            "primary_lookalike_domain": (lookalikes.get("primary") or {}).get("domain") or default_report,
        },
        "monitor": _monitor_status(),
        "offline": offline_info(),
        "error": None,
    }


@app.get("/api/overview")
async def api_overview(request: Request, range: str = "24h"):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    key = (range or "24h").strip().lower()
    if key not in OVERVIEW_RANGES:
        return JSONResponse({"error": f"range must be one of {', '.join(OVERVIEW_RANGES)}"}, status_code=400)
    org_id, _, _ = _actor(request)
    return await run_in_threadpool(lambda: _build_overview(key, org_id=org_id))


@app.get("/api/rua/latest")
async def api_rua_latest(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    inv = await run_in_threadpool(lambda: db.latest_global_inventory(org_id=org_id))
    if inv and not inv.get("error"):
        total = int(inv.get("total_volume") or 0)
        passed = int(inv.get("pass_volume") or 0)
        inv = {**inv, "pass_rate_pct": (passed / total * 100.0) if total else None}
    return {"inventory": inv, "error": None}


@app.get("/api/dashboard")
async def api_dashboard(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    domains = await run_in_threadpool(lambda: db.portfolio(org_id=org_id, verified_only=True))
    for d in domains:
        dom = d["domain"]
        d.update(_lookalike_cols(await run_in_threadpool(lambda dm=dom: db.lookalike_mail_ready(dm, org_id=org_id))))
    counts = {v: sum(1 for d in domains if d["verdict"] == v) for v in VERDICTS}
    return {"domains": domains, "counts": counts, "errors": sum(1 for d in domains if d["error"]),
            "offline": offline_info()}


# ---------------------------------------------------------------- senders

@app.get("/senders", response_class=HTMLResponse)
async def senders(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    return _page(request, "senders.html")


@app.post("/api/rua")
async def api_rua(request: Request):
    denied = await _require_perm(request, "rua.upload")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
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
    result, status, _entry = await analyze_rua(files, request.state.audit_session, org_id=org_id)
    if status == 403:
        await _audit(request, "rua.rejected", target_type="rua", detail={"reason": result.get("error")})
    elif status == 200:
        await _audit(
            request,
            "rua.upload",
            target_type="rua",
            target_id=",".join(result.get("policy_domains") or []),
            detail={"total_volume": result.get("total_volume"), "files": len(files)},
        )
    return JSONResponse(result, status_code=status)


async def analyze_rua(files: list[tuple[str, bytes]], session_id: str, *, demo: bool = False, org_id: int = 1):
    if not files:
        return {"error": "choose a DMARC aggregate report (.xml, .xml.gz or .zip)"}, 400, None
    for name, data in files:
        if len(data) > MAX_UPLOAD_BYTES:
            return {"error": f"{name}: file larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB"}, 413, None
    started = time.monotonic()
    result = await run_in_threadpool(analyze_files, files, None if demo else get_ptr)
    result["analysis_ms"] = int((time.monotonic() - started) * 1000)
    result["offline"] = offline_mode()
    if result["error"]:
        return result, 422, None
    policy_domains = result.get("policy_domains") or []
    unverified_pds = []
    for pd in policy_domains:
        if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, pd):
            unverified_pds.append(pd)
    if not policy_domains or unverified_pds:
        bad_list = ", ".join(unverified_pds) if unverified_pds else "unknown"
        return {
            "error": (
                f"RUA report policy_published domain ({bad_list}) is not a verified domain in your organisation. "
                "Verify domain ownership on Domains before uploading aggregate reports."
            )
        }, 403, None
    subject = ", ".join(policy_domains) or "RUA"
    await run_in_threadpool(lambda: db.save_inventory(session_id, result, org_id=org_id))
    await run_in_threadpool(history.initialize)
    entry = await run_in_threadpool(
        lambda: history.save(session_id, "rua", subject, f"{result['total_volume']:,} messages", result, org_id=org_id)
    )
    return result, 200, entry


# ---------------------------------------------------------------- report + simulator

async def _verdict_for_report(name: str, raw_domain: str, session_id: str, *, org_id: int, can_scan: bool) -> dict:
    """Scan and record when actor holds scan.run; reuse stored scan for read-only / non-scanning roles."""
    if can_scan:
        verdict, _status, _entry = await _record_scan(name, raw_domain, session_id, org_id=org_id)
        return verdict
    recent = await run_in_threadpool(lambda: db.latest_scan(name, None, org_id=org_id))
    if recent and not recent.get("error"):
        scan = recent["scan"]
        v = await run_in_threadpool(evaluate, scan)
        return v | {
            "scanned_domain": name,
            "input": raw_domain.strip()[:MAX_DOMAIN_INPUT],
            "records": {k: scan.get(k) for k in RAW_SECTIONS},
            "spf_includes": spf_includes(scan.get("spf")),
            "dkim_hints": {k["selector"]: h["name"] for k in ((scan.get("dkim") or {}).get("found") or [])
                           if (h := dkim_selector_hint(k.get("selector")))},
            **_offline_fields(scan),
        }
    return {"error": f"{name} has not been scanned yet, and your role does not include scan.run."}


@app.get("/report", response_class=HTMLResponse)
async def report(request: Request, domain: str = "", inventory: str = ""):
    denied = await _require_perm(request, "report.view")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    p_doms = await run_in_threadpool(lambda: db.portfolio(200, org_id=org_id, verified_only=True))
    ctx = {"input": domain.strip()[:MAX_DOMAIN_INPUT], "error": None,
           "portfolio_domains": [d["domain"] for d in p_doms],
           "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    name, err = normalize_domain(domain) if domain.strip() else (None, "no domain given")
    if err or len(domain) > MAX_DOMAIN_INPUT:
        ctx["error"] = (f"'{ctx['input'][:80]}' is not a valid domain name" if domain.strip() else
                        "Add ?domain=example.com to the address, or select a verified domain.")
        return _page(request, "report.html", ctx, status_code=400)
    dstate = await run_in_threadpool(_domain_access_state, org_id, name)
    if dstate != "verified":
        code = 404 if dstate == "not_in_org" else 403
        ctx.update(domain=name, error=f"{name} is not a verified domain in your organisation.")
        return _page(request, "report.html", ctx, status_code=code)
    session_id = getattr(request.state, "audit_session", "") or "report"
    verdict = await _verdict_for_report(name, domain, session_id, org_id=org_id, can_scan=("scan.run" in perms))
    if verdict.get("error"):
        ctx.update(domain=name, error=f"Could not build report for {name}: {verdict['error']}")
        return _page(request, "report.html", ctx, status_code=502 if "scan.run" in perms else 409)
    entry = await run_in_threadpool(lambda: history.latest(session_id, "rua", org_id=org_id))
    inv = entry["payload"] if entry else await run_in_threadpool(
        lambda: db.load_inventory(session_id, SESSION_MAX_AGE, org_id=org_id)
    )
    if inv is None and inventory == "any":
        inv = await run_in_threadpool(lambda: db.latest_global_inventory(org_id=org_id))
    plan = build_roadmap(verdict, inventory=inv, force_inventory=(inventory == "any"))
    used = inv if plan["inventory_used"] else None
    readiness = reject_readiness(verdict, scan=verdict.get("records"), inventory=used)
    verdict["reject_readiness"] = readiness
    dom_meta = await run_in_threadpool(db.get_org_domain, org_id, name) or await run_in_threadpool(
        db.get_org_domain, org_id, organizational_domain(name)
    )
    ctx.update(domain=name, verdict=verdict, score=posture_score(verdict), roadmap=plan, inventory=used,
               reject_readiness=readiness, domain_meta=dom_meta,
               lookalike=await run_in_threadpool(lambda: db.lookalike_report(name, org_id=org_id)),
               summary=executive_summary(verdict, plan, used),
               mismatch=bool(used) and not inventory_matches(name, used), **_offline_fields(verdict))
    return _page(request, "report.html", ctx)


@app.get("/api/report/pdf")
async def api_report_pdf(request: Request, domain: str = "", inventory: str = ""):
    """Direct protected PDF audit report download (requires report.export + verified org domain)."""
    denied = await _require_perm(request, "report.export")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    name, err = normalize_domain(domain) if domain.strip() else (None, "no domain given")
    if err or len(domain) > MAX_DOMAIN_INPUT:
        return JSONResponse({"error": "enter a valid domain name"}, status_code=400)
    dstate = await run_in_threadpool(_domain_access_state, org_id, name)
    if dstate != "verified":
        return JSONResponse(
            {"error": f"{name} is not a verified domain in your organisation"},
            status_code=404 if dstate == "not_in_org" else 403,
        )
    session_id = getattr(request.state, "audit_session", "") or "pdf"
    verdict = await _verdict_for_report(name, domain, session_id, org_id=org_id, can_scan=("scan.run" in perms))
    if verdict.get("error"):
        return JSONResponse({"error": f"Could not export report for {name}: {verdict['error']}"}, status_code=502)
    entry = await run_in_threadpool(lambda: history.latest(session_id, "rua", org_id=org_id))
    inv = entry["payload"] if entry else await run_in_threadpool(
        lambda: db.load_inventory(session_id, SESSION_MAX_AGE, org_id=org_id)
    )
    if inv is None and inventory == "any":
        inv = await run_in_threadpool(lambda: db.latest_global_inventory(org_id=org_id))
    plan = build_roadmap(verdict, inventory=inv, force_inventory=(inventory == "any"))
    used = inv if plan["inventory_used"] else None
    verdict["reject_readiness"] = reject_readiness(verdict, scan=verdict.get("records"), inventory=used)
    pdf_bytes = await run_in_threadpool(build_pdf, verdict, plan, date.today(), used)
    await _audit(request, "report.export", target_type="domain", target_id=name)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="failsafe-{name}.pdf"'},
    )


@app.post("/api/simulate")
async def api_simulate(request: Request):
    """Builds and evaluates a forged message in memory. Sends no email and opens no SMTP connection."""
    denied = await _require_perm(request, "validation.run")
    if denied:
        return denied
    domain, _raw, bad = await _json_domain(request, "simulate")
    if bad:
        return bad
    org_id, _, _ = _actor(request)
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, domain):
        return JSONResponse(
            {"error": f"'{domain}' is not a verified domain in your organisation."},
            status_code=403,
        )
    recent = await run_in_threadpool(lambda: db.latest_scan(domain, SIMULATOR_SCAN_MAX_AGE, org_id=org_id))
    if recent and recent["offline"] == offline_mode():
        scan = recent["scan"]
    else:
        scan, _ = await _scan_and_save(domain, org_id=org_id)
    result = await run_in_threadpool(simulate, scan, get_addresses, get_mx_addresses)
    result.update(_offline_fields(scan))
    await _audit(request, "validation.simulate", target_type="domain", target_id=domain)
    if result["error"]:
        return JSONResponse(result, status_code=502)
    return result





# ---------------------------------------------------------------- continuous monitoring

SEVERITIES = ("critical", "high", "medium", "low", "info")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?Z?)?$")


def _iso_param(value: str | None, name: str):
    if not value:
        return None, None
    value = value.strip()
    if not _ISO_RE.match(value):
        return None, f"{name} must be an ISO 8601 UTC time such as 2026-11-20T16:00:00Z"
    if "T" not in value:
        value += "T00:00:00Z"
    elif not value.endswith("Z"):
        value += ":00Z" if value.count(":") == 1 else "Z"
    return value, None


def _monitor_status() -> dict:
    if monitor is not None:
        return monitor.status()
    return {"enabled": False, "reason": "disabled with FAILSAFE_MONITOR=0" if not monitor_enabled() else "not started"}


@app.get("/api/changes")
async def api_changes(request: Request, domain: str = "", severity: str = "", since: str = "", until: str = "",
                      limit: int = 100, changed_within: int = 86400):
    denied = await _require_perm(request, "monitor.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    name = None
    if domain.strip():
        name, err = normalize_domain(domain)
        if err:
            return JSONResponse({"error": f"'{domain.strip()[:80]}' is not a valid domain name"}, status_code=400)
    sevs = [s.strip().lower() for s in severity.split(",") if s.strip()]
    if any(s not in SEVERITIES for s in sevs):
        return JSONResponse({"error": f"severity must be one or more of {', '.join(SEVERITIES)}"}, status_code=400)
    since_iso, err1 = _iso_param(since, "since")
    until_iso, err2 = _iso_param(until, "until")
    if err1 or err2:
        return JSONResponse({"error": err1 or err2}, status_code=400)
    lim = max(1, min(limit, 1000))
    events = await run_in_threadpool(
        lambda: db.list_events(name, sevs or None, since_iso, until_iso, lim, org_id=org_id)
    )
    events.sort(key=lambda e: (1 if e.get("acknowledged_at") else 0,          # unacknowledged first
                               SEVERITIES.index(e["severity"]) if e["severity"] in SEVERITIES else 9,
                               -int(datetime.strptime(e["detected_at"], "%Y-%m-%dT%H:%M:%SZ").timestamp())))
    window = max(60, min(changed_within, 90 * 86400))
    cutoff = datetime.fromtimestamp(time.time() - window, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    changed = await run_in_threadpool(lambda: db.domains_with_events_since(cutoff, org_id=org_id))
    return {"events": events, "count": len(events), "changed_domains": changed, "changed_within_seconds": window,
            "monitor": _monitor_status()}


@app.get("/api/monitor")
async def api_monitor_list(request: Request):
    denied = await _require_perm(request, "monitor.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    return {"monitored": await run_in_threadpool(lambda: db.list_monitored(org_id=org_id)), "monitor": _monitor_status()}


@app.post("/api/monitor")
async def api_monitor(request: Request):
    denied = await _require_perm(request, "monitor.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": 'request body must be JSON like {"domain": "example.com", "action": "add"}'},
                            status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    action = str(body.get("action", "add")).lower()
    if action not in ("add", "remove"):
        return JSONResponse({"error": "action must be 'add' or 'remove'"}, status_code=400)
    domain, err = _domain_input(body.get("domain"), "monitor")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    if action == "add" and not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, domain):
        return JSONResponse({"error": f"'{domain}' is not a verified domain in your organisation."}, status_code=403)
    fn = db.add_monitored if action == "add" else db.remove_monitored
    ok = await run_in_threadpool(lambda: fn(domain, org_id=org_id))
    if not ok:
        return JSONResponse({"error": "could not update the monitoring list"}, status_code=500)
    await _audit(request, f"monitor.{action}", target_type="domain", target_id=domain)
    return {"domain": domain, "action": action, "monitored": await run_in_threadpool(lambda: db.list_monitored(org_id=org_id)),
            "monitor": _monitor_status()}


@app.get("/api/posture")
async def api_posture(request: Request, period: int = 86400):
    denied = await _require_perm(request, "monitor.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    clamped = max(60, min(period, 90 * 86400))
    rep = await run_in_threadpool(lambda: posture_report(clamped, org_id=org_id, verified_only=True))
    rep["monitor"] = _monitor_status()
    return rep


# ---------------------------------------------------------------- watches (scheduled monitoring per domain)

LABEL_MAX = 60


def _iso_ts(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


def _lookalike_cols(la: dict | None) -> dict:
    """/dashboard "Lookalikes" columns: MAIL-READY count of the latest lookalike scan, None if never checked."""
    return {"lookalikes_mail_ready": la["mail_ready"] if la else None,
            "lookalikes_checked_at": la["checked_at"] if la else None}


def _watch_row(w: dict, now: float, *, org_id: int = 1) -> dict:
    default = monitor_interval()
    interval = w["interval_seconds"] or default
    latest = db.latest_scan(w["domain"], org_id=org_id)
    if not w["enabled"]:
        status = "paused"
    elif w["consecutive_failures"]:
        status = "failing"
    elif w["last_status"] == "ok":
        status = "ok"
    else:
        status = "pending"
    return {"domain": w["domain"], "label": w["label"], "added_at": w["added_at"],
            "interval_seconds": interval, "uses_default_interval": w["interval_seconds"] is None,
            "interval_label": ("env default (" + interval_label(interval) + ")") if w["interval_seconds"] is None
            and int(interval) not in ALLOWED_INTERVALS else interval_label(interval),
            "enabled": w["enabled"], "lookalikes_enabled": w["lookalikes_enabled"],
            "lookalike_last_run_at": _iso_ts(w["lookalike_last_run_at"]), "status": status, "consecutive_failures": w["consecutive_failures"],
            "last_error": w["last_error"], "running": bool(w["claimed_until"] and w["claimed_until"] > now),
            "last_run_at": _iso_ts(w["last_run_at"]), "next_run_at": _iso_ts(w["next_run_at"]),
            "next_in_seconds": None if not w["enabled"] else
            (0 if w["next_run_at"] is None else max(0, round(w["next_run_at"] - now))),
            "verdict": latest["verdict"] if latest else None, "score": latest["score"] if latest else None,
            "policy": latest["policy"] if latest else None, "scanned_at": latest["scanned_at"] if latest else None,
            **_lookalike_cols(db.lookalike_mail_ready(w["domain"], org_id=org_id)), "error": None}


def _watch_interval(body: dict):
    """-> (stored value, error). None means "use FAILSAFE_MONITOR_INTERVAL"."""
    if "interval_seconds" not in body or body["interval_seconds"] in (None, ""):
        return None, None
    try:
        value = int(body["interval_seconds"])
    except (TypeError, ValueError):
        value = -1
    if value in ALLOWED_INTERVALS:
        return value, None
    if value == int(monitor_interval()):
        return None, None
    allowed = ", ".join(str(o["seconds"]) for o in interval_options())
    return None, f"interval_seconds must be one of {allowed}"


def _watch_label(body: dict):
    label = body.get("label")
    if label is None:
        return None, None
    if not isinstance(label, str):
        return None, "label must be text"
    label = label.strip()
    if len(label) > LABEL_MAX:
        return None, f"label is longer than {LABEL_MAX} characters"
    return label or None, None


async def _json_object(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = None
    return body if isinstance(body, dict) else None


async def _watch_or_404(domain: str, *, org_id: int = 1):
    name, err = _domain_input(domain, "watch")
    if err:
        return None, None, JSONResponse({"error": err}, status_code=400)
    watch = await run_in_threadpool(lambda: db.get_watch(name, org_id=org_id))
    if not watch:
        return name, None, JSONResponse({"error": f"{name} is not watched"}, status_code=404)
    return name, watch, None


@app.get("/api/watches")
async def api_watches(request: Request):
    denied = await _require_perm(request, "monitor.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    now = time.time()
    watches = await run_in_threadpool(lambda: db.list_watches(org_id=org_id))
    rows = [await run_in_threadpool(lambda w_item=w: _watch_row(w_item, now, org_id=org_id)) for w in watches]
    return {"watches": rows, "intervals": interval_options(), "default_interval_seconds": monitor_interval(),
            "now": _iso_ts(now), "monitor": _monitor_status(), "error": None}


@app.post("/api/watches")
async def api_watch_add(request: Request):
    denied = await _require_perm(request, "monitor.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": 'send JSON like {"domain": "example.com", "label": "Finance", '
                                      '"interval_seconds": 86400}'}, status_code=400)
    domain, err = _domain_input(body.get("domain"), "watch")
    interval, err2 = _watch_interval(body)
    label, err3 = _watch_label(body)
    lookalikes = body.get("lookalikes_enabled", False)
    err4 = None if isinstance(lookalikes, bool) else "lookalikes_enabled must be true or false"
    if err or err2 or err3 or err4:
        return JSONResponse({"error": err or err2 or err3 or err4}, status_code=400)
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, domain):
        return JSONResponse(
            {"error": f"'{domain}' is not a verified domain in your organisation. Verify ownership on Domains first."},
            status_code=403,
        )
    if await run_in_threadpool(lambda: db.get_watch(domain, org_id=org_id)):
        return JSONResponse({"error": f"{domain} is already watched"}, status_code=409)
    if not await run_in_threadpool(lambda: db.add_watch(domain, label, interval, lookalikes, org_id=org_id)):
        return JSONResponse({"error": "could not save the watch"}, status_code=500)
    watch = await run_in_threadpool(lambda: db.get_watch(domain, org_id=org_id))
    await _audit(request, "watch.add", target_type="domain", target_id=domain, detail={"interval_seconds": interval})
    return JSONResponse(await run_in_threadpool(lambda: _watch_row(watch, time.time(), org_id=org_id)), status_code=201)


@app.patch("/api/watches/{domain}")
async def api_watch_update(domain: str, request: Request):
    denied = await _require_perm(request, "monitor.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    name, watch, bad = await _watch_or_404(domain, org_id=org_id)
    if bad:
        return bad
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": 'send JSON with any of "label", "interval_seconds", "enabled", '
                                      '"lookalikes_enabled"'}, status_code=400)
    fields, now = {}, time.time()
    if "label" in body:
        fields["label"], err = _watch_label(body)
        if err:
            return JSONResponse({"error": err}, status_code=400)
    if "interval_seconds" in body:
        fields["interval_seconds"], err = _watch_interval(body)
        if err:
            return JSONResponse({"error": err}, status_code=400)
        new_interval = fields["interval_seconds"] or monitor_interval()
        if watch["next_run_at"] and watch["next_run_at"] > now + new_interval:   # a shorter interval applies now
            fields["next_run_at"] = now + new_interval
    if "enabled" in body:
        if not isinstance(body["enabled"], bool):
            return JSONResponse({"error": "enabled must be true or false"}, status_code=400)
        if body["enabled"] and not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, name):
            return JSONResponse({"error": f"'{name}' is no longer verified; re-verify DNS ownership before resuming."}, status_code=403)
        fields["enabled"] = body["enabled"]
        if body["enabled"] and not watch["enabled"]:
            fields["next_run_at"] = now                                          # resume: run at the next tick
    if "lookalikes_enabled" in body:
        if not isinstance(body["lookalikes_enabled"], bool):
            return JSONResponse({"error": "lookalikes_enabled must be true or false"}, status_code=400)
        fields["lookalikes_enabled"] = body["lookalikes_enabled"]
    if not await run_in_threadpool(lambda: db.update_watch(name, org_id=org_id, **fields)):
        return JSONResponse({"error": "could not update the watch"}, status_code=500)
    await _audit(request, "watch.update", target_type="domain", target_id=name, detail=fields)
    updated_w = await run_in_threadpool(lambda: db.get_watch(name, org_id=org_id))
    return await run_in_threadpool(lambda: _watch_row(updated_w, time.time(), org_id=org_id))


@app.delete("/api/watches/{domain}")
async def api_watch_delete(domain: str, request: Request):
    denied = await _require_perm(request, "monitor.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    name, _watch, bad = await _watch_or_404(domain, org_id=org_id)
    if bad:
        return bad
    if not await run_in_threadpool(lambda: db.remove_monitored(name, org_id=org_id)):
        return JSONResponse({"error": "could not remove the watch"}, status_code=500)
    await _audit(request, "watch.delete", target_type="domain", target_id=name)
    return {"domain": name, "removed": True, "scan_history_kept": True, "error": None}


@app.post("/api/watches/{domain}/run")
async def api_watch_run(domain: str, request: Request):
    denied = await _require_perm(request, "monitor.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    name, _watch, bad = await _watch_or_404(domain, org_id=org_id)
    if bad:
        return bad
    if monitor is None:
        return JSONResponse({"error": "monitoring is off (FAILSAFE_MONITOR=0); use the scan page instead"},
                            status_code=409)
    result = await monitor.run_watch(name, force=True, org_id=org_id)          # same claim as scheduled runs
    if result.get("skipped"):
        return JSONResponse({"error": f"{name} is already being scanned"}, status_code=409)
    await _audit(request, "watch.run", target_type="domain", target_id=name)
    updated_w = await run_in_threadpool(lambda: db.get_watch(name, org_id=org_id))
    row = await run_in_threadpool(lambda: _watch_row(updated_w, time.time(), org_id=org_id))
    row.update(run_error=result.get("error"), events=len(result.get("events") or []))
    return row


@app.get("/api/watches/{domain}/history")
async def api_watch_history(domain: str, request: Request, limit: int = 200):
    denied = await _require_perm(request, "monitor.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    name, err = _domain_input(domain, "show")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    dstate = await run_in_threadpool(_domain_access_state, org_id, name)
    if dstate == "not_in_org" and not await run_in_threadpool(lambda: db.get_watch(name, org_id=org_id)):
        return JSONResponse({"error": f"{name} not found in this organisation"}, status_code=404)
    lim = max(1, min(limit, 1000))
    scans = await run_in_threadpool(lambda: db.scan_history(name, lim, org_id=org_id))
    events = await run_in_threadpool(lambda: db.list_events(name, None, None, None, lim, org_id=org_id))
    return {"domain": name, "watched": bool(await run_in_threadpool(lambda: db.get_watch(name, org_id=org_id))),
            "scans": [{"id": s["id"], "scanned_at": s["scanned_at"], "verdict": s["verdict"], "score": s["score"],
                       "policy": s["policy"], "error": s["error"], "seeded": s["seeded"], "offline": s["offline"]}
                      for s in reversed(scans)],                 # oldest -> newest, ready to chart
            "events": events, "error": None}


@app.post("/api/events/{event_id}/ack")
async def api_event_ack(event_id: int, request: Request):
    denied = await _require_perm(request, "event.ack")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    event = await run_in_threadpool(lambda: db.ack_event(event_id, org_id=org_id))
    if not event:
        return JSONResponse({"error": f"no change event {event_id}"}, status_code=404)
    await _audit(request, "event.ack", target_type="event", target_id=str(event_id), detail={"domain": event.get("domain")})
    return {"event": event, "error": None}


# ---------------------------------------------------------------- lookalike domains

LOOKALIKE_NOTE_MAX = 200


async def _with_marks(org: str, result: dict, *, org_id: int = 1) -> dict:
    marks = await run_in_threadpool(lambda: db.lookalike_marks(org, org_id=org_id))
    return apply_lookalike_marks(result, marks)


@app.post("/api/lookalike")
async def api_lookalike(request: Request):
    denied = await _require_perm(request, "lookalike.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    domain, _raw, bad = await _json_domain(request, "check")
    if bad:
        return bad
    org = organizational_domain(domain)
    if not await run_in_threadpool(db.is_verified_org_domain, org_id, org):
        return JSONResponse(
            {"error": f"'{domain}' is not a verified domain in your organisation."},
            status_code=403,
        )
    result = await run_in_threadpool(lookalike_scan, org)
    if result["error"]:
        return JSONResponse(result, status_code=404 if result.get("offline") else 502)
    try:
        await run_in_threadpool(db.save_lookalike_observation, org, result, org_id=org_id)
    except PermissionError:
        return JSONResponse({"error": "lookalike scan requires a verified organizational domain"}, status_code=403)
    await _audit(request, "lookalike.scan", target_type="domain", target_id=org)
    return await _with_marks(org, result, org_id=org_id)


@app.get("/api/lookalike/{domain}")
async def api_lookalike_latest(domain: str, request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    name, err = _domain_input(domain, "show")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    org = organizational_domain(name)
    dstate = await run_in_threadpool(_domain_access_state, org_id, org)
    if dstate != "verified":
        return JSONResponse(
            {"error": f"{name} is not a verified domain in your organisation"},
            status_code=404 if dstate == "not_in_org" else 403,
        )
    stored = await run_in_threadpool(lambda: db.latest_lookalike_scan(org, org_id=org_id))
    if not stored:
        return JSONResponse({"domain": org, "error": f"no lookalike scan stored for {org}; POST /api/lookalike first"},
                            status_code=404)
    return await _with_marks(org, stored, org_id=org_id)


async def _mark_body(request: Request):
    """-> (org, candidate, body, error_response)"""
    try:
        body = await request.json()
    except Exception:
        body = None
    if not isinstance(body, dict):
        return None, None, None, JSONResponse(
            {"error": 'send JSON like {"domain": "example.com", "candidate": "examp1e.com", "mark": "owned"}'},
            status_code=400)
    domain, err = _domain_input(body.get("domain"), "mark")
    if err:
        return None, None, None, JSONResponse({"error": err}, status_code=400)
    cand, err = _domain_input(body.get("candidate"), "mark")
    if err:
        return None, None, None, JSONResponse({"error": err.replace("domain", "candidate", 1)}, status_code=400)
    return organizational_domain(domain), cand, body, None


@app.post("/api/lookalike/mark")
async def api_lookalike_mark(request: Request):
    denied = await _require_perm(request, "lookalike.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    org, cand, body, bad = await _mark_body(request)
    if bad:
        return bad
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, org):
        return JSONResponse({"error": f"'{org}' is not a verified domain in your organisation."}, status_code=403)
    mark = body.get("mark")
    if mark not in LOOKALIKE_MARKS:
        return JSONResponse({"error": "mark must be 'owned', 'known' or 'ignore'"}, status_code=400)
    note = body.get("note")
    if note is not None and not isinstance(note, str):
        return JSONResponse({"error": "note must be text"}, status_code=400)
    note = (note or "").strip() or None
    if note and len(note) > LOOKALIKE_NOTE_MAX:
        return JSONResponse({"error": f"note is longer than {LOOKALIKE_NOTE_MAX} characters"}, status_code=400)
    if cand == org:
        return JSONResponse({"error": "the candidate is the domain itself"}, status_code=400)
    if not await run_in_threadpool(lambda: db.set_lookalike_mark(org, cand, mark, note, org_id=org_id)):
        return JSONResponse({"error": "could not save the mark"}, status_code=500)
    await _audit(request, "lookalike.mark", target_type="domain", target_id=org, detail={"candidate": cand, "mark": mark})
    return {"domain": org, "candidate": cand, "mark": mark, "note": note, "error": None}


def _age(stored_at: str | None) -> str | None:
    if not stored_at:
        return None
    try:
        then = datetime.strptime(stored_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    s = max(0, int((datetime.now(timezone.utc) - then).total_seconds()))
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if s >= size:
            return f"{s // size} {unit} ago"
    return "just now"


async def _lookalike_ctx(domain: str, *, run: bool = False, org_id: int = 1, params=None) -> tuple[dict, int]:
    """Context for templates/_lookalike_results.html: the stored scan (or a fresh run) with marks applied."""
    ctx = {"la_domain": None, "la_result": None, "la_error": None, "la_panel": None, "la_age": None}
    if not domain.strip():
        return ctx, 200
    name, err = _domain_input(domain, "check")
    if err:
        ctx["la_error"] = err
        return ctx, 400
    org = organizational_domain(name)
    dstate = await run_in_threadpool(_domain_access_state, org_id, org)
    if dstate != "verified":
        ctx["la_error"] = f"{name} is not a verified domain in your organisation."
        return ctx, (403 if run or dstate != "not_in_org" else 404)
    ctx["la_domain"] = org
    schedule = await run_in_threadpool(db.lookalike_schedule, org_id, org)
    watch = await run_in_threadpool(lambda: db.get_watch(org, org_id=org_id)) if schedule is None else None
    ctx.update(la_schedule=schedule, la_next_run=_iso_ts(schedule["next_run_at"]) if schedule else None,
               la_legacy_schedule=bool(watch and watch["enabled"] and watch["lookalikes_enabled"]),
               la_offline=offline_mode(), la_monitor_enabled=monitor_enabled())
    status = 200
    if run:
        result = await run_in_threadpool(lookalike_scan, org)
        if result["error"]:
            ctx["la_error"] = result["error"]
            return ctx, 404 if result.get("offline") else 502
        try:
            await run_in_threadpool(db.save_lookalike_observation, org, result, org_id=org_id)
        except PermissionError:
            ctx["la_error"] = "lookalike scan requires a verified organizational domain"
            return ctx, 403
    stored = await run_in_threadpool(lambda: db.latest_lookalike_scan(org, org_id=org_id))
    if stored:
        marks = await run_in_threadpool(lambda: db.lookalike_marks(org, org_id=org_id))
        result = apply_lookalike_marks(stored, marks)
        ctx.update(la_result=result, la_panel=lookalike_panel_counts(result), la_age=_age(stored.get("stored_at")))
        view = _lookalike_view(result, marks, params)
        ctx["la_view"] = view
        ctx["la_export_query"] = urlencode({"domain": org, "q": view["query"], "category": view["category"],
                                             "sort": view["sort"], "direction": view["direction"],
                                             "revision": view["revision"]})
        candidates = frozenset(row["ascii"] for row in view["rows"])
        trend = await run_in_threadpool(db.lookalike_trend, org, org_id=org_id, candidates=candidates)
        ctx["la_trend"] = trend
        ctx["la_variant_history"] = {candidate: [] for candidate in candidates}
        for point in trend:
            for candidate, observation in point["variants"].items():
                ctx["la_variant_history"][candidate].append({
                    "scanned_at": point["scanned_at"], "sample": point["sample"], **observation,
                })
        events = await run_in_threadpool(db.list_events, domain=org, org_id=org_id)
        ctx["la_activity"] = [event for event in events if event["type"].startswith("LOOKALIKE_")][:20]
    return ctx, status


def _lookalike_view(result, marks, params):
    params = params or {}
    return results_view(result, marks, query=params.get("q", ""), category=params.get("category", "all"),
                        sort=params.get("sort", "risk"), direction=params.get("direction", "asc"))


@app.get("/lookalike", response_class=HTMLResponse)
async def lookalike_page(request: Request, domain: str = "", embed: str = ""):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    ctx, status = await _lookalike_ctx(domain, org_id=org_id, params=request.query_params)
    if embed != "1":
        domains = await run_in_threadpool(db.list_org_domains, org_id)
        ctx["brand_domains"] = [row["name"] for row in domains
                                if row["status"] == "verified" and organizational_domain(row["name"]) == row["name"]]
    return _page(
        request, "lookalike.html",
        {**ctx, "input": domain.strip()[:MAX_DOMAIN_INPUT], "embed": embed == "1"},
        status_code=status,
    )


@app.get("/lookalike/results", response_class=HTMLResponse)
async def lookalike_results(request: Request, domain: str = ""):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    ctx, status = await _lookalike_ctx(domain, org_id=org_id, params=request.query_params)
    return _page(request, "_lookalike_results.html", ctx, status_code=status)


@app.post("/lookalike/results", response_class=HTMLResponse)
async def lookalike_run(request: Request, domain: str = ""):
    """Runs the check (offline: reads the cache) and returns the results fragment."""
    denied = await _require_perm(request, "lookalike.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    ctx, status = await _lookalike_ctx(domain, run=True, org_id=org_id, params=request.query_params)
    if status == 200 and ctx.get("la_domain"):
        await _audit(request, "lookalike.scan", target_type="domain", target_id=ctx["la_domain"])
    return _page(request, "_lookalike_results.html", ctx, status_code=status)


@app.put("/api/lookalike/schedules/{domain}")
async def save_lookalike_schedule(request: Request, domain: str):
    denied = await _require_perm(request, "lookalike.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    name, err = _domain_input(domain, "schedule")
    if err or name != organizational_domain(name):
        return JSONResponse({"error": "Select a verified organizational domain."}, status_code=400)
    if not await run_in_threadpool(db.is_verified_org_domain, org_id, name):
        return JSONResponse({"error": "Verified domain not found."}, status_code=404)
    try:
        body = await request.json()
    except (ValueError, UnicodeError):
        body = None
    cadence = body.get("cadence") if isinstance(body, dict) else None
    if cadence not in ("off", "daily", "weekly"):
        return JSONResponse({"error": "Choose Off, Daily or Weekly."}, status_code=400)
    if not await run_in_threadpool(db.set_lookalike_schedule, org_id, name, cadence, time.time()):
        return JSONResponse({"error": "Schedule could not be saved."}, status_code=500)
    await _audit(request, "lookalike.schedule", target_type="domain", target_id=name, detail={"cadence": cadence})
    return {"cadence": cadence}


@app.get("/lookalike/export/{format}")
async def export_lookalike(request: Request, format: str, domain: str = "", revision: str = ""):
    if format not in ("csv", "pdf"):
        return JSONResponse({"error": "Export format not found."}, status_code=404)
    for permission in ("domain.view", "report.export"):      # CSV and PDF carry the same data: same permission
        denied = await _require_perm(request, permission)
        if denied:
            return denied
    org_id, _, _ = _actor(request)
    name, err = _domain_input(domain, "export")
    if err or not await run_in_threadpool(db.is_verified_org_domain, org_id, name):
        return JSONResponse({"error": "Verified domain not found."}, status_code=404)
    stored = await run_in_threadpool(lambda: db.latest_lookalike_scan(name, org_id=org_id))
    if not stored:
        return JSONResponse({"error": "No stored scan to export."}, status_code=404)
    marks = await run_in_threadpool(lambda: db.lookalike_marks(name, org_id=org_id))
    view = _lookalike_view(apply_lookalike_marks(stored, marks), marks, request.query_params)
    if revision != view["revision"]:
        return JSONResponse({"error": "The stored view changed. Refresh the results before exporting."}, status_code=409)
    columns = [label for _, label in view["columns"]]
    source = ("Cached observation " + (stored.get("cached_at") or "(capture time not recorded)")
              if stored.get("offline") else "Stored scan " + (stored.get("stored_at") or "(time not recorded)"))
    if format == "pdf":
        content = await run_in_threadpool(build_lookalike_pdf, name, source, columns, view["values"])
        media_type = "application/pdf"
    else:
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(columns)
        for row in view["values"]:
            writer.writerow(["'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value for value in row])
        content = output.getvalue().encode("utf-8-sig")
        media_type = "text/csv"
    await _audit(request, "lookalike.export", target_type="domain", target_id=name,
                 detail={"format": format, "rows": len(view["rows"])})
    return Response(content, media_type=media_type, headers={
        "Content-Disposition": f'attachment; filename="failsafe-lookalikes-{name}.{format}"',
        "Cache-Control": "no-store",
    })


@app.delete("/api/lookalike/mark")
async def api_lookalike_unmark(request: Request):
    denied = await _require_perm(request, "lookalike.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    org, cand, _body, bad = await _mark_body(request)
    if bad:
        return bad
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, org):
        return JSONResponse({"error": f"'{org}' is not a verified domain in your organisation."}, status_code=403)
    if not await run_in_threadpool(lambda: db.remove_lookalike_mark(org, cand, org_id=org_id)):
        return JSONResponse({"error": f"{cand} is not marked for {org}"}, status_code=404)
    await _audit(request, "lookalike.unmark", target_type="domain", target_id=org, detail={"candidate": cand})
    return {"domain": org, "candidate": cand, "mark": None, "error": None}


# ---------------------------------------------------------------- authentication & account

def _client_ip(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "unknown"


def _set_auth_cookie(response: Response, request: Request, raw_token: str, max_age: int) -> None:
    response.set_cookie(
        auth.AUTH_COOKIE_NAME,
        raw_token,
        max_age=max_age,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )


def _render_login(request: Request, *, next_url: str = "/", error: str | None = None,
                  status_code: int = 200, username: str = "") -> Response:
    lcsrf = auth.make_login_csrf()
    resp = _page(
        request,
        "login.html",
        {"csrf_token": lcsrf, "next": auth.safe_next_url(next_url), "error": error, "username": username[:64]},
        status_code=status_code,
    )
    resp.set_cookie(
        auth.LOGIN_CSRF_COOKIE_NAME,
        lcsrf,
        max_age=1800,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/login",
    )
    return resp


async def _render_account(request: Request, *, first_login: bool = False, error: str | None = None,
                          success: str | None = None, pw_error: str | None = None,
                          user_error: str | None = None, active_tab: str = "account",
                          status_code: int = 200) -> Response:
    org_id, user, perms = _actor(request)
    active_sessions = await run_in_threadpool(db.count_user_sessions, user["id"], now=time.time())
    org = await run_in_threadpool(db.get_org, org_id)
    org_domains = await run_in_threadpool(db.list_org_domains, org_id)
    verified_identity_domains = [
        d["name"] for d in org_domains if d["status"] == "verified" and not d.get("seeded_demo")
    ]
    return _page(
        request,
        "account.html",
        {
            "first_login": first_login or bool(user and user.get("must_change_password")),
            "active_settings_tab": active_tab,
            "org": org,
            "verified_identity_domains": verified_identity_domains,
            "permission_groups": rbac.PERMISSION_GROUPS,
            "all_permissions": rbac.ALL_PERMISSIONS,
            "can_manage_org": "settings.manage" in perms,
            "can_manage_users": "user.manage" in perms,
            "can_manage_roles": "role.manage" in perms,
            "can_view_audit": "audit.view" in perms,
            "error": error,
            "success": success,
            "pw_error": pw_error,
            "user_error": user_error,
            "active_sessions": active_sessions,
            "min_password_length": auth.MIN_PASSWORD_LENGTH,
        },
        status_code=status_code,
    )


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: str = "/"):
    user = getattr(request.state, "user", None)
    if user:
        if user.get("must_change_password"):
            return RedirectResponse("/account?first_login=1", status_code=303)
        return RedirectResponse(auth.safe_next_url(next), status_code=303)
    return _render_login(request, next_url=next)


@app.post("/login", response_class=HTMLResponse)
async def login_submit(request: Request):
    try:
        form = await request.form()
    except Exception:
        return _render_login(request, error="Invalid credentials", status_code=400)
    username = str(form.get("username") or "").strip()
    raw_secret = str(form.get("password") or "")
    submitted_csrf = str(form.get("csrf_token") or "")
    next_url = auth.safe_next_url(str(form.get("next") or "/"))
    cookie_csrf = request.cookies.get(auth.LOGIN_CSRF_COOKIE_NAME)

    if not auth.verify_login_csrf(cookie_csrf, submitted_csrf):
        return _render_login(
            request, next_url=next_url, error="Invalid or expired form token. Please try again.",
            status_code=403, username=username,
        )

    client_ip = _client_ip(request)
    locked_for = await run_in_threadpool(auth.check_login_lockout, client_ip, username)
    if locked_for > 0:
        return _render_login(
            request, next_url=next_url, error="Too many failed login attempts. Try again later.",
            status_code=429, username=username,
        )

    user = await run_in_threadpool(auth.authenticate_user, username, raw_secret)
    if not user:
        known = await run_in_threadpool(db.get_user_by_username, username)
        newly_locked = await run_in_threadpool(auth.record_login_failure, client_ip, username)
        await _audit(
            request,
            "auth.login.locked" if newly_locked > 0 else "auth.login.failure",
            org_id=known["org_id"] if known else 1,
            actor_user_id=known["id"] if known else None,
            actor_email=username[:160],
            target_type="user",
            target_id=username[:160],
        )
        if newly_locked > 0:
            return _render_login(
                request, next_url=next_url, error="Too many failed login attempts. Try again later.",
                status_code=429, username=username,
            )
        return _render_login(request, next_url=next_url, error="Invalid credentials", status_code=401, username=username)

    await run_in_threadpool(auth.clear_login_failures, client_ip, username)
    await run_in_threadpool(db.touch_user_login, user["id"])
    old_token = request.cookies.get(auth.AUTH_COOKIE_NAME)
    new_token, _csrf, max_age = await run_in_threadpool(auth.rotate_session, old_token, user["id"])
    await _audit(
        request,
        "auth.login.success",
        org_id=user["org_id"],
        actor_user_id=user["id"],
        actor_email=user.get("email") or user["username"],
        target_type="user",
        target_id=str(user["id"]),
    )

    dest = "/account?first_login=1" if user["must_change_password"] else next_url
    resp = RedirectResponse(dest, status_code=303)
    _set_auth_cookie(resp, request, new_token, max_age)
    resp.delete_cookie(auth.LOGIN_CSRF_COOKIE_NAME, path="/login")
    return resp


@app.post("/logout")
async def logout_submit(request: Request):
    session = request.state.auth_session
    submitted = ""
    ctype = request.headers.get("content-type", "")
    if ctype.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
        try:
            form = await request.form()
            submitted = str(form.get("csrf_token") or "")
        except Exception:
            submitted = ""
    if not submitted:
        submitted = request.headers.get("x-csrf-token") or ""
    if not auth.verify_session_csrf(session, submitted):
        return JSONResponse({"error": "invalid or missing CSRF token"}, status_code=403)
    await _audit(request, "auth.logout", target_type="user", target_id=str(session["user_id"]))
    raw_token = request.cookies.get(auth.AUTH_COOKIE_NAME)
    await run_in_threadpool(auth.invalidate_session, raw_token)
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(auth.AUTH_COOKIE_NAME, path="/")
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


def _render_invite(request: Request, token: str, *, invite_user: dict | None, error: str | None = None,
                   status_code: int = 200) -> Response:
    icsrf = auth.make_login_csrf()
    resp = _page(
        request,
        "invite.html",
        {
            "csrf_token": icsrf,
            "invite_token": token[:128],
            "invite_user": invite_user,
            "expired": invite_user is None,
            "error": error,
            "min_password_length": auth.MIN_PASSWORD_LENGTH,
        },
        status_code=status_code,
    )
    resp.set_cookie(
        auth.INVITE_CSRF_COOKIE_NAME,
        icsrf,
        max_age=1800,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/invite",
    )
    return resp


@app.get("/invite/{token}", response_class=HTMLResponse)
async def invite_page(request: Request, token: str):
    inv_user = await run_in_threadpool(auth.lookup_invite_token, token)
    return _render_invite(request, token, invite_user=inv_user, status_code=200 if inv_user else 404)


@app.post("/invite/{token}", response_class=HTMLResponse)
async def invite_accept(request: Request, token: str):
    inv_user = await run_in_threadpool(auth.lookup_invite_token, token)
    if not inv_user:
        return _render_invite(request, token, invite_user=None, status_code=404)
    try:
        form = await request.form()
    except Exception:
        return _render_invite(request, token, invite_user=inv_user, error="Invalid form submission.", status_code=400)
    submitted_csrf = str(form.get("csrf_token") or "")
    cookie_csrf = request.cookies.get(auth.INVITE_CSRF_COOKIE_NAME)
    if not auth.verify_login_csrf(cookie_csrf, submitted_csrf):
        return _render_invite(
            request, token, invite_user=inv_user, error="Invalid or expired form token. Please try again.", status_code=403
        )
    new_val = str(form.get("new_password") or "")
    confirm_val = str(form.get("confirm_password") or "")
    policy_err = auth.validate_password_policy(new_val, confirm_val)
    if policy_err:
        return _render_invite(request, token, invite_user=inv_user, error=policy_err, status_code=400)

    new_hash = await run_in_threadpool(auth.hash_password, new_val)
    if not await run_in_threadpool(db.consume_invite, inv_user["id"], new_hash):
        return _render_invite(request, token, invite_user=inv_user, error="Could not activate account.", status_code=500)
    await run_in_threadpool(db.touch_user_login, inv_user["id"])
    new_token, _csrf, max_age = await run_in_threadpool(auth.rotate_session, None, inv_user["id"], revoke_all=True)
    await _audit(
        request,
        "user.invite_accepted",
        org_id=inv_user["org_id"],
        actor_user_id=inv_user["id"],
        actor_email=inv_user.get("email") or inv_user["username"],
        target_type="user",
        target_id=str(inv_user["id"]),
    )
    resp = RedirectResponse("/", status_code=303)
    _set_auth_cookie(resp, request, new_token, max_age)
    resp.delete_cookie(auth.INVITE_CSRF_COOKIE_NAME, path="/invite")
    return resp


@app.get("/account", response_class=HTMLResponse)
async def account_page(request: Request, first_login: str = "", saved: str = "", tab: str = "account"):
    msg = None
    if saved == "password":
        msg = "Password updated. All other sessions have been signed out."
    elif saved == "username":
        msg = "Username updated."
    allowed_tabs = {"account", "org", "users", "roles", "audit"}
    chosen_tab = tab if tab in allowed_tabs else "account"
    if chosen_tab == "users":
        denied = await _require_perm(request, "user.manage")
        if denied:
            return denied
    elif chosen_tab == "roles":
        denied = await _require_perm(request, "role.manage")
        if denied:
            return denied
    elif chosen_tab == "audit":
        denied = await _require_perm(request, "audit.view")
        if denied:
            return denied
    return await _render_account(request, first_login=(first_login == "1"), success=msg, active_tab=chosen_tab)


@app.post("/account/password", response_class=HTMLResponse)
async def account_change_password(request: Request):
    session = request.state.auth_session
    try:
        form = await request.form()
    except Exception:
        return await _render_account(request, pw_error="Invalid form submission.", status_code=400)
    submitted_csrf = str(form.get("csrf_token") or request.headers.get("x-csrf-token") or "")
    if not auth.verify_session_csrf(session, submitted_csrf):
        return await _render_account(request, pw_error="Invalid or missing CSRF token.", status_code=403)

    current_val = str(form.get("current_password") or "")
    new_val = str(form.get("new_password") or "")
    confirm_val = str(form.get("confirm_password") or "")

    user = await run_in_threadpool(db.get_user_by_id, session["user_id"])
    if not user or not await run_in_threadpool(auth.verify_password, current_val, user["password_hash"]):
        return await _render_account(request, pw_error="Current password is incorrect.", status_code=400)

    policy_err = auth.validate_password_policy(new_val, confirm_val)
    if policy_err:
        return await _render_account(request, pw_error=policy_err, status_code=400)
    if current_val == new_val:
        return await _render_account(request, pw_error="New password must be different from the current password.", status_code=400)

    new_hash = await run_in_threadpool(auth.hash_password, new_val)
    if not await run_in_threadpool(db.update_user_password, user["id"], new_hash, must_change_password=False):
        return await _render_account(request, pw_error="Could not update password.", status_code=500)

    old_token = request.cookies.get(auth.AUTH_COOKIE_NAME)
    new_token, _csrf, max_age = await run_in_threadpool(
        auth.rotate_session, old_token, user["id"], revoke_all=True,
    )
    await _audit(request, "account.password_change", target_type="user", target_id=str(user["id"]))
    resp = RedirectResponse("/account?saved=password", status_code=303)
    _set_auth_cookie(resp, request, new_token, max_age)
    return resp


@app.post("/account/username", response_class=HTMLResponse)
async def account_change_username(request: Request):
    session = request.state.auth_session
    try:
        form = await request.form()
    except Exception:
        return await _render_account(request, user_error="Invalid form submission.", status_code=400)
    submitted_csrf = str(form.get("csrf_token") or request.headers.get("x-csrf-token") or "")
    if not auth.verify_session_csrf(session, submitted_csrf):
        return await _render_account(request, user_error="Invalid or missing CSRF token.", status_code=403)

    current_val = str(form.get("current_password") or "")
    new_username, err = auth.validate_username(str(form.get("new_username") or ""))
    if err:
        return await _render_account(request, user_error=err, status_code=400)

    user = await run_in_threadpool(db.get_user_by_id, session["user_id"])
    if not user or not await run_in_threadpool(auth.verify_password, current_val, user["password_hash"]):
        return await _render_account(request, user_error="Current password is incorrect.", status_code=400)
    if new_username.lower() == user["username"].lower() and new_username == user["username"]:
        return await _render_account(request, user_error="New username is the same as the current username.", status_code=400)

    ok, db_err = await run_in_threadpool(db.update_user_username, user["id"], new_username)
    if not ok:
        status = 409 if db_err and "taken" in db_err else 500
        return await _render_account(request, user_error=db_err or "Could not update username.", status_code=status)
    await _audit(request, "account.username_change", target_type="user", target_id=str(user["id"]), detail={"username": new_username})
    return RedirectResponse("/account?saved=username", status_code=303)


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, first_login: str = "", saved: str = "", tab: str = "account"):
    return await account_page(request, first_login=first_login, saved=saved, tab=tab)


@app.get("/team", response_class=HTMLResponse)
async def team_page(request: Request, tab: str = ""):
    """Team & access: organisation, users, roles and activity log (the admin half of the old Settings page)."""
    if tab == "integrations":
        denied = await _require_perm(request, "integration.manage")
        if denied:
            return denied
        org_id, _, _ = _actor(request)
        options = await run_in_threadpool(db.integration_options, org_id)
        return _page(request, "integrations.html", {"options": options})
    _, _, perms = _actor(request)
    if tab not in {"org", "users", "roles", "audit"}:
        tab = next((t for t, p in (("users", "user.manage"), ("roles", "role.manage"), ("audit", "audit.view"))
                    if p in perms), "org")
    if tab == "org":
        denied = await _require_perm(request, "domain.view")
        if denied:
            return denied
        return await _render_account(request, active_tab="org")
    return await account_page(request, tab=tab)


@app.get("/settings/org", response_class=HTMLResponse)
async def settings_org_page(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    return await _render_account(request, active_tab="org")


@app.get("/settings/users", response_class=HTMLResponse)
async def settings_users_page(request: Request):
    denied = await _require_perm(request, "user.manage")
    if denied:
        return denied
    return await _render_account(request, active_tab="users")


@app.get("/settings/roles", response_class=HTMLResponse)
async def settings_roles_page(request: Request):
    denied = await _require_perm(request, "role.manage")
    if denied:
        return denied
    return await _render_account(request, active_tab="roles")


@app.get("/settings/audit", response_class=HTMLResponse)
async def settings_audit_page(request: Request):
    denied = await _require_perm(request, "audit.view")
    if denied:
        return denied
    return await _render_account(request, active_tab="audit")


# ---------------------------------------------------------------- unified UI v2 routes & APIs

# v14 A6: planned modules the Automation workflow now delivers; their old URLs go to the workflow map
PLANNED_NOW_AUTOMATION = ("email-analysis", "inbox-triage", "phishing", "attachments", "automation")

PLANNED_PAGES: dict[str, dict] = {
    "credential-leaks": {
        "title": "Credential leak monitoring",
        "summary": (
            "Track exposed addresses and domain-scoped credential breach notifications relevant to your "
            "monitored domains. Imported breach feeds will be matched locally so domain names and employee "
            "addresses are not sent to external third parties."
        ),
        "capabilities": [
            "Import sanitized domain breach notifications and match affected accounts locally.",
            "Correlate exposed corporate addresses with high-priority domain spoofing posture.",
            "Track remediation acknowledgment per breach dataset in the local database.",
            "Respect FAILSAFE_OFFLINE=1 with zero external API queries.",
        ],
        "note": "Scheduled for a future milestone — not active in this build.",
    },
    "integrations": {
        "title": "Integrations",
        "summary": (
            "Forward posture drift events and high-risk lookalike alerts to Telegram, SIEM receivers, "
            "and ticketing workflows. Outbound webhooks will enforce strict allowlists, timeouts, and "
            "disabled redirects, and remain completely off when offline mode is enabled."
        ),
        "capabilities": [
            "Deliver structured JSON alerts when watched domains regress in DMARC/SPF posture.",
            "Block loopback, private, and link-local webhook targets with disabled HTTP redirects.",
            "Enforce strict request timeouts, payload size caps, and explicit operator opt-in.",
            "Automatically suppress all outbound notifications whenever FAILSAFE_OFFLINE=1 is set.",
        ],
        "note": "Scheduled for a future milestone — not active in this build.",
    },
}

_DEMO_CHALLENGES: dict[tuple[int, str, str], smtp_demo.Challenge] = {}
_DEMO_VERIFIED: dict[tuple[int, str, str], float] = {}
_MAX_CHALLENGES = 128


def _prune_challenges() -> None:
    now = time.monotonic()
    for k in [k for k, ch in _DEMO_CHALLENGES.items() if now >= ch.expires_at]:
        _DEMO_CHALLENGES.pop(k, None)
    for k in [k for k, exp in _DEMO_VERIFIED.items() if now >= exp]:
        _DEMO_VERIFIED.pop(k, None)
    while len(_DEMO_CHALLENGES) > _MAX_CHALLENGES:
        _DEMO_CHALLENGES.pop(next(iter(_DEMO_CHALLENGES)), None)


def _format_org_domain(d: dict, *, show_token: bool) -> dict:
    return {
        "id": d["id"],
        "name": d["name"],
        "status": d["status"],
        "seeded_demo": bool(d.get("seeded_demo")),
        "verified_at": d.get("verified_at"),
        "last_checked_at": d.get("last_checked_at"),
        "last_error": d.get("last_error"),
        "created_at": d.get("created_at"),
        "verify_record_name": smtp_demo.domain_verify_record_name(d["name"]).rstrip(".") if show_token else None,
        "verify_token": d["verify_token"] if show_token else None,
    }


def _build_domains_list(*, org_id: int = 1, show_tokens: bool = False) -> dict:
    domains = db.portfolio(limit_domains=500, org_id=org_id, verified_only=True)
    watches = {w["domain"]: w for w in db.list_watches(org_id=org_id)}
    rep_map = db.latest_reputations_for_org(org_id)
    for d in domains:
        dom = d["domain"]
        d.update(_lookalike_cols(db.lookalike_mail_ready(dom, org_id=org_id)))
        d["watched"] = dom in watches
        d["watch_enabled"] = bool(watches[dom]["enabled"]) if dom in watches else False
        latest = db.latest_scan(dom, 365 * 86400, org_id=org_id)
        scan_obj = (latest or {}).get("scan") or {}
        spf_obj = scan_obj.get("spf") or {}
        dmarc_obj = scan_obj.get("dmarc") or {}
        dkim_obj = scan_obj.get("dkim") or {}
        d["spf_record"] = spf_obj.get("record") or ("No SPF record" if (latest and not d.get("error")) else "")
        d["spf_qualifier"] = spf_obj.get("all_qualifier")
        d["spf_lookups"] = spf_obj.get("lookup_count")
        d["has_rua"] = bool(dmarc_obj.get("rua"))
        d["dmarc_record"] = dmarc_obj.get("record") or ""
        found_dkim = dkim_obj.get("found") or []
        dkim_bits = found_dkim[0].get("bits") or found_dkim[0].get("key_bits") if found_dkim else None
        d["dkim_summary"] = (
            f"{found_dkim[0].get('selector')} ({dkim_bits}-bit)" if (found_dkim and dkim_bits)
            else (f"{found_dkim[0].get('selector')}" if found_dkim else ("No selector matched" if latest else "Not scanned yet"))
        )
        rep = rep_map.get(dom) or (assess_reputation(dom, scan_obj, offline=True) if (latest and not d.get("error")) else None)
        d["reputation"] = rep.get("rating") if rep else "UNKNOWN"
        d["reputation_label"] = rep.get("label") if rep else REPUTATION_LABELS["UNKNOWN"]
        d["reputation_summary"] = rep.get("summary") if rep else ""
        d["reputation_has_sample"] = bool(rep.get("has_sample_data")) if rep else False
    domains.sort(key=lambda d: (
        _PORTFOLIO_RISK_ORDER.get(d["verdict"], 9),
        d["score"] if d.get("score") is not None else 999,
        d["domain"],
    ))
    counts = {v: sum(1 for d in domains if d["verdict"] == v) for v in VERDICTS}
    org_domains = [_format_org_domain(od, show_token=show_tokens) for od in db.list_org_domains(org_id)]
    return {
        "domains": domains,
        "org_domains": org_domains,
        "total": len(domains),
        "counts": counts,
        "errors": sum(1 for d in domains if d.get("error")),
        "server_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "offline": offline_info(),
        "error": None,
    }


@app.get("/domains", response_class=HTMLResponse)
async def domains_page(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    return _page(request, "domains.html", {"verdicts": VERDICTS})


@app.get("/api/domains")
async def api_domains(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    show_tokens = bool(perms & {"domain.manage", "domain.verify"})
    return await run_in_threadpool(lambda: _build_domains_list(org_id=org_id, show_tokens=show_tokens))


def _plain_verdict_headline(domain: str, verdict: str | None, scan: dict) -> str:
    if verdict == "SPOOFABLE":
        return f"Anyone can send email as {domain}"
    if verdict == "MONITORING":
        return f"{domain} collects DMARC reports, but does not block forged mail"
    if verdict == "WEAK_ENFORCEMENT":
        dmarc = scan.get("dmarc") or {}
        if dmarc.get("sp") == "none":
            return f"{domain} is protected, but its subdomains allow spoofing (sp=none)"
        return f"{domain} enforces DMARC with gaps that still let some forgeries through"
    if verdict == "PROTECTED_QUARANTINE":
        return f"Forged email as {domain} is routed to spam (p=quarantine at 100%)"
    if verdict == "PROTECTED_REJECT":
        return f"{domain} rejects unauthenticated email at the mail gateway"
    return f"Could not determine spoofing posture for {domain}"


def _explain_verdict_decision(domain: str, scan: dict, verdict_res: dict, inventory: dict | None = None,
                              *, org_id: int | None = 1) -> dict:
    """Mirror app/verdict.py's exact 2-stage decision tree + band penalty formula with zero invented numbers."""
    verdict = verdict_res.get("verdict")
    chain = verdict_res.get("reason_chain") or []
    by_code = {f["code"]: f for f in chain if isinstance(f, dict) and f.get("code")}
    drivers = [f for f in chain if f.get("drives_verdict")]
    driver_code = drivers[0]["code"] if drivers else ""
    driver_title = drivers[0]["title"] if drivers else ""

    dmarc = scan.get("dmarc") or {}
    spf = scan.get("spf") or {}
    dmarc_where = f"_dmarc.{dmarc.get('policy_domain') or domain}"
    syntax_bad = any(c in by_code for c in ("DMARC_MISSING", "DMARC_MULTIPLE", "DMARC_MALFORMED"))
    prior_spoof = verdict == "SPOOFABLE"
    prior_mon = verdict in ("SPOOFABLE", "MONITORING")
    prior_weak = verdict in ("SPOOFABLE", "MONITORING", "WEAK_ENFORCEMENT")
    prior_quar = verdict in ("SPOOFABLE", "MONITORING", "WEAK_ENFORCEMENT", "PROTECTED_QUARANTINE")

    rules = [
        {
            "status": "fail" if syntax_bad else "pass",
            "badge_label": "Failed" if syntax_bad else "Pass",
            "badge_tone": "coral" if syntax_bad else "sage",
            "decided": bool(verdict == "SPOOFABLE" and syntax_bad),
            "tone": "coral",
            "text": (
                driver_title if syntax_bad else
                f"Single syntactically valid DMARC record ({dmarc.get('record') or 'v=DMARC1'})"
            ),
            "right": "→ Spoofable (0–24)" if (verdict == "SPOOFABLE" and syntax_bad) else dmarc_where,
        },
        {
            "status": "matched" if (verdict == "SPOOFABLE" and not syntax_bad) else ("skip" if syntax_bad else "pass"),
            "badge_label": "Matched rule" if (verdict == "SPOOFABLE" and not syntax_bad) else ("Not reached" if syntax_bad else "Pass"),
            "badge_tone": "coral" if (verdict == "SPOOFABLE" and not syntax_bad) else ("neutral" if syntax_bad else "sage"),
            "decided": bool(verdict == "SPOOFABLE" and not syntax_bad),
            "tone": "coral",
            "text": (
                f"{driver_title} ({driver_code})" if (verdict == "SPOOFABLE" and not syntax_bad and driver_code)
                else "Baseline check: DMARC has reporting or enforcement, and SPF does not authorize +all"
            ),
            "right": "→ Spoofable (0–24)" if (verdict == "SPOOFABLE" and not syntax_bad) else "0–24",
        },
        {
            "status": "matched" if verdict == "MONITORING" else ("skip" if prior_spoof else "pass"),
            "badge_label": "Matched rule" if verdict == "MONITORING" else ("Not reached" if prior_spoof else "Pass"),
            "badge_tone": "sblue" if verdict == "MONITORING" else ("neutral" if prior_spoof else "sage"),
            "decided": verdict == "MONITORING",
            "tone": "sblue",
            "text": "Monitoring check: DMARC policy is p=none with rua= aggregate reporting configured",
            "right": "→ Monitoring (25–49)" if verdict == "MONITORING" else "25–49",
        },
        {
            "status": "matched" if verdict == "WEAK_ENFORCEMENT" else ("skip" if prior_mon else "pass"),
            "badge_label": "Matched rule" if verdict == "WEAK_ENFORCEMENT" else ("Not reached" if prior_mon else "Pass"),
            "badge_tone": "mustard" if verdict == "WEAK_ENFORCEMENT" else ("neutral" if prior_mon else "sage"),
            "decided": verdict == "WEAK_ENFORCEMENT",
            "tone": "mustard",
            "text": (
                f"{driver_title} ({driver_code})" if (verdict == "WEAK_ENFORCEMENT" and driver_code)
                else "Bypass-gap check: pct=100, no sp=none under enforcing p, and no broad-CIDR / weak-DKIM bypass"
            ),
            "right": "→ Weak enforcement (50–69)" if verdict == "WEAK_ENFORCEMENT" else "50–69",
        },
        {
            "status": "matched" if verdict == "PROTECTED_QUARANTINE" else ("skip" if prior_weak else "pass"),
            "badge_label": "Matched rule" if verdict == "PROTECTED_QUARANTINE" else ("Not reached" if prior_weak else "Pass"),
            "badge_tone": "teal" if verdict == "PROTECTED_QUARANTINE" else ("neutral" if prior_weak else "sage"),
            "decided": verdict == "PROTECTED_QUARANTINE",
            "tone": "teal",
            "text": "Protected · quarantine: DMARC p=quarantine at pct=100 with no bypass gaps (forgeries sent to spam)",
            "right": "→ Protected · quarantine (70–89)" if verdict == "PROTECTED_QUARANTINE" else "70–89",
        },
        {
            "status": "matched" if verdict == "PROTECTED_REJECT" else "skip",
            "badge_label": "Matched rule" if verdict == "PROTECTED_REJECT" else ("Not reached" if prior_quar else "Not matched"),
            "badge_tone": "sage" if verdict == "PROTECTED_REJECT" else "neutral",
            "decided": verdict == "PROTECTED_REJECT",
            "tone": "sage",
            "text": "Protected · reject: DMARC p=reject at pct=100 with no bypass gaps (forgeries rejected at SMTP)",
            "right": "→ Protected · reject (90–100)" if verdict == "PROTECTED_REJECT" else "90–100",
        },
    ]

    low_b, high_b = SCORE_BANDS.get(verdict, (0, 24))
    score = posture_score(verdict_res)
    sev_tone = {"critical": "coral", "high": "orange", "medium": "mustard", "low": "sblue", "info": "neutral"}
    penalties = []
    for f in chain:
        pen = SCORE_PENALTY.get(f.get("severity"), 0)
        penalties.append({
            "severity": (f.get("severity") or "info").capitalize(),
            "code": f.get("code") or "",
            "penalty": pen,
            "tone": sev_tone.get(f.get("severity"), "neutral"),
            "bar_pct": round(min(100.0, (pen / max(high_b, 1)) * 100.0), 1) if pen else 0.0,
        })

    band_tone_map = {
        "SPOOFABLE": ("Spoofable", "coral"),
        "MONITORING": ("Monitoring", "sblue"),
        "WEAK_ENFORCEMENT": ("Weak enforcement", "mustard"),
        "PROTECTED_QUARANTINE": ("Protected · quarantine", "teal"),
        "PROTECTED_REJECT": ("Protected · reject", "sage"),
    }
    b_name, b_tone = band_tone_map.get(verdict, ("Unknown", "neutral"))
    readiness = reject_readiness(verdict_res, scan=scan, inventory=inventory)

    dkim_found = (scan.get("dkim") or {}).get("found") or []
    mx_hosts = (scan.get("mx") or {}).get("hosts") or []
    mta_sts = scan.get("mta_sts") or {}
    la_info = db.lookalike_mail_ready(domain, org_id=org_id) if org_id is not None else None
    la_cnt = la_info["mail_ready"] if la_info else None

    eff_pol = (
        f"p={dmarc.get('effective_policy') or 'none'} (pct={dmarc.get('pct', 100)})"
        if dmarc.get("found") else "No DMARC record"
    )
    sp_val = f"{dmarc.get('sp') or 'inherits p'}" if dmarc.get("found") else "Unprotected"
    sp_tone = "coral" if dmarc.get("sp") == "none" and dmarc.get("p") in ("quarantine", "reject") else ""
    rua_val = ", ".join(dmarc.get("rua") or []) if dmarc.get("rua") else "None configured"
    spf_val = (
        f"{spf.get('all_qualifier') or 'none'} ({spf.get('lookup_count', 0)} / {spf.get('lookup_limit', 10)} lookups)"
        if spf.get("found") else "No SPF record"
    )
    dkim_val = (
        (
            f"{dkim_found[0]['selector']} · {(dkim_found[0].get('key_type') or 'rsa').upper()} {dkim_found[0]['key_bits']}-bit"
            if dkim_found[0].get("key_bits") else f"{dkim_found[0]['selector']} · key length unavailable"
        )
        if dkim_found else "None at common selectors"
    )
    mx_val = (
        f"{mx_hosts[0]['exchange']} ({mx_hosts[0]['preference']})"
        if mx_hosts else ("Null MX" if (scan.get("mx") or {}).get("null_mx") else "No MX")
    )
    la_val = f"{la_cnt} mail-ready" if la_cnt else ("0 mail-ready" if la_cnt == 0 else "Not checked")
    ready_tone = "sage" if readiness["status"] in ("already_reject", "ready") else "mustard"

    key_facts = [
        ("Domain", domain, "mono", ""),
        ("Verdict", b_name, "", b_tone),
        ("Ready for p=reject?", readiness["label"], "", ready_tone),
        ("Effective policy", eff_pol, "mono", "" if dmarc.get("found") else "coral"),
        ("Subdomains (sp=)", sp_val, "mono", sp_tone),
        ("Reporting (rua)", rua_val, "mono" if dmarc.get("rua") else "", "" if dmarc.get("rua") else "coral"),
        ("SPF qualifier", spf_val, "mono", ""),
        ("DKIM key", dkim_val, "mono" if dkim_found else "", ""),
        ("Inbound MX", mx_val, "mono", ""),
        ("MTA-STS", mta_sts.get("record") or "Not published", "mono" if mta_sts.get("found") else "tx-3", ""),
        ("Lookalikes", la_val, "", "mustard" if la_cnt else ""),
    ]

    return {
        "verdict": verdict,
        "verdict_label": b_name,
        "verdict_tone": b_tone,
        "band_low": low_b,
        "band_high": high_b,
        "score": score,
        "total_penalty": sum(p["penalty"] for p in penalties),
        "score_bar_pct": round(((score or 0) / max(high_b, 1)) * 100.0, 1) if score is not None else 0.0,
        "rules": rules,
        "penalties": penalties,
        "key_facts": key_facts,
        "reject_readiness": readiness,
    }


@app.get("/domains/{domain:path}", response_class=HTMLResponse)
async def domain_detail_page(request: Request, domain: str, tab: str = "posture", rescan: str = ""):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    if rescan == "1":
        denied_scan = await _require_perm(request, "scan.run")
        if denied_scan:
            return denied_scan
    org_id, _, perms = _actor(request)
    norm, err = _domain_input(domain, "inspect")
    valid_tabs = ("posture", "spoof", "senders", "roadmap", "lookalikes", "history")
    active_tab = tab if tab in valid_tabs else "posture"
    if err:
        return _page(request, "domain_detail.html", {
            "domain": domain.strip()[:80],
            "error": err,
            "active_tab": active_tab,
        }, status_code=400)

    dstate = await run_in_threadpool(_domain_access_state, org_id, norm)
    dom_meta = await run_in_threadpool(db.get_org_domain, org_id, norm) or await run_in_threadpool(
        db.get_org_domain, org_id, organizational_domain(norm)
    )
    if dstate == "not_in_org":
        return _page(request, "domain_detail.html", {
            "domain": norm,
            "error": f"{norm} is not registered in this organisation. Add and verify it on Domains, or run a Quick check.",
            "active_tab": active_tab,
        }, status_code=404)
    if dstate != "verified":
        show_tok = bool(perms & {"domain.manage", "domain.verify"})
        return _page(request, "domain_detail.html", {
            "domain": norm,
            "domain_meta": _format_org_domain(dom_meta, show_token=show_tok) if dom_meta else None,
            "error": f"{norm} is '{dstate}'. Publish the _failsafe-verify TXT record and verify ownership on Domains first.",
            "active_tab": active_tab,
        }, status_code=403)

    session_id = getattr(request.state, "audit_session", "") or secrets.token_urlsafe(24)
    can_scan = "scan.run" in perms
    max_age = SIMULATOR_SCAN_MAX_AGE if (can_scan and rescan != "1") else None
    recent = None if rescan == "1" else await run_in_threadpool(lambda: db.latest_scan(norm, max_age, org_id=org_id))
    if not recent and not can_scan:
        recent = await run_in_threadpool(lambda: db.latest_scan(norm, None, org_id=org_id))
    if recent and (not can_scan or recent["offline"] == offline_mode()) and not recent.get("error"):
        scan = recent["scan"]
        verdict = (await run_in_threadpool(evaluate, scan)) | {
            "scanned_domain": norm,
            "records": {k: scan.get(k) for k in RAW_SECTIONS},
            "spf_includes": spf_includes(scan.get("spf")),
            "dkim_hints": {k["selector"]: h["name"] for k in ((scan.get("dkim") or {}).get("found") or [])
                           if (h := dkim_selector_hint(k.get("selector")))},
            **_offline_fields(scan),
        }
        scanned_at = recent.get("scanned_at")
    elif can_scan:
        verdict, _st, _entry = await _record_scan(norm, norm, session_id, org_id=org_id)
        scan = verdict.get("records") or {}
        latest_row = await run_in_threadpool(lambda: db.latest_scan(norm, 365 * 86400, org_id=org_id))
        scanned_at = (latest_row or {}).get("scanned_at")
    else:
        return _page(request, "domain_detail.html", {
            "domain": norm,
            "domain_meta": _format_org_domain(dom_meta, show_token=False) if dom_meta else None,
            "error": f"{norm} has not been scanned yet, and your role does not include scan.run.",
            "active_tab": active_tab,
        }, status_code=409)

    if verdict.get("error"):
        return _page(request, "domain_detail.html", {
            "domain": norm,
            "error": verdict["error"],
            "active_tab": active_tab,
        }, status_code=502)

    inv = await run_in_threadpool(lambda: db.latest_global_inventory(org_id=org_id))
    rua_matches = bool(inv and not inv.get("error") and inventory_matches(norm, inv))
    matched_inv = inv if rua_matches else None
    decision = await run_in_threadpool(lambda: _explain_verdict_decision(norm, scan, verdict, matched_inv, org_id=org_id))
    plan = build_roadmap(verdict, inventory=matched_inv)
    phases = dated_roadmap(plan, date.today())
    watch = await run_in_threadpool(lambda: db.get_watch(norm, org_id=org_id))
    la_ctx, _la_st = await _lookalike_ctx(norm, org_id=org_id)
    domain_events = await run_in_threadpool(lambda: db.list_events(norm, None, None, None, 50, org_id=org_id))
    unack_dom_events = sum(1 for ev in domain_events if not ev.get("acknowledged_at"))
    reputation = None if rescan == "1" else await run_in_threadpool(lambda: db.latest_reputation(norm, org_id=org_id))
    if not reputation:
        reputation = verdict.get("reputation") or await run_in_threadpool(
            lambda: assess_reputation(norm, scan, offline=True)
        )
        await run_in_threadpool(lambda: db.save_reputation(norm, reputation, org_id=org_id))

    first_fix = None
    for st in plan.get("steps") or []:
        if st.get("records"):
            first_fix = st["records"][0]
            break

    show_tok = bool(perms & {"domain.manage", "domain.verify"})
    return _page(request, "domain_detail.html", {
        **la_ctx,
        "domain": norm,
        "domain_meta": _format_org_domain(dom_meta, show_token=show_tok) if dom_meta else None,
        "error": None,
        "active_tab": active_tab,
        "active_domain": norm,
        "scanned_at": scanned_at,
        "verdict": verdict,
        "reputation": reputation,
        "scan": scan,
        "headline": _plain_verdict_headline(norm, verdict.get("verdict"), scan),
        "decision": decision,
        "first_fix": first_fix,
        "roadmap": plan,
        "dated_phases": phases,
        "rua_inventory": inv if (inv and not inv.get("error")) else None,
        "rua_matches": rua_matches,
        "watch": watch,
        "intervals": interval_options(),
        "default_interval": monitor_interval(),
        "domain_events": domain_events,
        "unack_dom_events": unack_dom_events,
        "penalty_map": SCORE_PENALTY,
    })


@app.post("/api/rua/demo")
async def api_rua_demo(request: Request):
    """Load the bundled fictional northwind.example RUA fixtures into the inventory (requires rua.upload + verified northwind.example)."""
    denied = await _require_perm(request, "rua.upload")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    root = APP_DIR.parent / "fixtures"
    paths = sorted(root.glob("*northwind.example*"))
    if not paths:
        fallback = root.parent / "tests" / "fixtures" / "rua" / "yahoo_northwind.xml"
        paths = [fallback] if fallback.exists() else []
    if not paths:
        return JSONResponse({"error": "demo RUA fixtures not found"}, status_code=404)
    files = [(p.name, p.read_bytes()) for p in paths]
    result, status, _entry = await analyze_rua(files, request.state.audit_session, demo=True, org_id=org_id)
    if status == 200:
        await _audit(request, "rua.demo_load", target_type="domain", target_id="northwind.example")
    return JSONResponse(result, status_code=status)


@app.post("/api/smtp-demo/challenge")
async def api_smtp_challenge(request: Request):
    denied = await _require_perm(request, "validation.run")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    domain, _raw, bad = await _json_domain(request, "verify")
    if bad:
        return bad
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, domain):
        return JSONResponse({"error": f"'{domain}' is not a verified domain in your organisation."}, status_code=403)
    res = smtp_demo.create_challenge(domain)
    if res["error"] or not res["challenge"]:
        return JSONResponse({"error": res["error"] or "could not create challenge"}, status_code=400)
    _prune_challenges()
    ch = res["challenge"]
    session_id = getattr(request.state, "audit_session", "") or "default"
    _DEMO_CHALLENGES[(org_id, session_id, domain)] = ch
    return {"domain": domain, "name": ch.name.rstrip("."), "value": ch.value, "ttl_seconds": smtp_demo.CHALLENGE_TTL, "error": None}


@app.post("/api/smtp-demo/verify")
async def api_smtp_verify(request: Request):
    denied = await _require_perm(request, "validation.run")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    domain, _raw, bad = await _json_domain(request, "verify")
    if bad:
        return bad
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, domain):
        return JSONResponse({"verified": False, "error": f"'{domain}' is not a verified domain in your organisation."}, status_code=403)
    _prune_challenges()
    session_id = getattr(request.state, "audit_session", "") or "default"
    ch = _DEMO_CHALLENGES.get((org_id, session_id, domain))
    if not ch:
        return JSONResponse({"verified": False, "error": "Generate a TXT token first."}, status_code=400)
    res = await run_in_threadpool(smtp_demo.verify_challenge, ch)
    if res.get("verified"):
        _DEMO_VERIFIED[(org_id, session_id, domain)] = time.monotonic() + smtp_demo.CHALLENGE_TTL
    return JSONResponse(res, status_code=200 if res.get("verified") else 422)


@app.post("/api/smtp-demo/run")
async def api_smtp_run(request: Request):
    denied = await _require_perm(request, "validation.run")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "request body must be JSON"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    policy = str(body.get("policy") or "reject").strip().lower().removeprefix("p=")
    bypass = bool(body.get("demo_bypass", True))
    raw_dom = str(body.get("domain") or "").strip()
    if not bypass:
        domain, err = _domain_input(raw_dom, "verify")
        if err:
            return JSONResponse({"error": err}, status_code=400)
        if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, domain):
            return JSONResponse({"error": f"'{domain}' is not a verified domain in your organisation."}, status_code=403)
        _prune_challenges()
        session_id = getattr(request.state, "audit_session", "") or "default"
        if (org_id, session_id, domain) not in _DEMO_VERIFIED:
            return JSONResponse({
                "error": "Verify the _failsafe TXT token first, or enable Local demo bypass (.example addresses on 127.0.0.1).",
            }, status_code=403)
    res = await smtp_demo.run_local_demo(policy)
    await _audit(request, "validation.smtp_demo", target_type="smtp_demo", detail={"policy": policy, "bypass": bypass})
    return JSONResponse(res, status_code=400 if res.get("error") else 200)


@app.get("/monitoring", response_class=HTMLResponse)
async def monitoring_page(request: Request):
    denied = await _require_perm(request, "monitor.view")
    if denied:
        return denied
    return _page(request, "monitoring.html", {
        "intervals": interval_options(),
        "default_interval": monitor_interval(),
    })


@app.get("/reports", response_class=HTMLResponse)
async def reports_hub(request: Request, domain: str = "", inventory: str = "any", tab: str = ""):
    denied = await _require_perm(request, "report.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    if tab == "periodic":
        _, _, permissions = _actor(request)
        reports = await run_in_threadpool(db.list_posture_pdfs, org_id)
        options = (await run_in_threadpool(db.integration_options, org_id)
                   if "integration.manage" in permissions else None)
        return _page(request, "periodic_reports.html", {"reports": reports, "options": options})
    chosen = (domain or "").strip()
    if not chosen:
        doms = await run_in_threadpool(lambda: db.portfolio(200, org_id=org_id, verified_only=True))
        scored = [d for d in doms if d.get("verdict")]
        scored.sort(key=lambda d: (_PORTFOLIO_RISK_ORDER.get(d["verdict"], 9), d.get("score") if d.get("score") is not None else 999, d["domain"]))
        chosen = scored[0]["domain"] if scored else (doms[0]["domain"] if doms else "")
    if not chosen:
        return _page(request, "report.html", {
            "input": "",
            "domain": None,
            "error": None,
            "empty_reports": True,
            "portfolio_domains": [],
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        })
    return await report(request, domain=chosen, inventory=inventory or "any")


@app.get("/how-verdicts-work", response_class=HTMLResponse)
async def how_verdicts_work_page(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    return _page(request, "how_verdicts_work.html", {
        "score_bands": SCORE_BANDS,
        "score_penalty": SCORE_PENALTY,
    })


@app.get("/integrations", response_class=HTMLResponse)
async def integrations_page(request: Request):
    denied = await _require_perm(request, "integration.manage")
    if denied:
        return denied
    return RedirectResponse("/team?tab=integrations", status_code=307)


@app.put("/api/integrations")
@app.patch("/api/integrations")
async def save_integrations(request: Request):
    denied = await _require_perm(request, "integration.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    try:
        options = await request.json()
    except (ValueError, UnicodeError):
        options = None
    required = {*posture_schedule.CHANNELS, *posture_schedule.CADENCES}
    allowed = required | {"report_delivery"}
    partial = request.method == "PATCH"
    if (not isinstance(options, dict) or not options or not options.keys() <= allowed
            or (not partial and not required <= options.keys())
            or any(type(value) is not bool for value in options.values())):
        return JSONResponse({"error": "send valid integration options as booleans"}, status_code=400)
    save = db.patch_integration_options if partial else db.save_integration_options
    if not await run_in_threadpool(save, org_id, options):
        return JSONResponse({"error": "settings could not be saved"}, status_code=500)
    await _audit(request, "integration.configure", target_type="integration", detail=options)
    return options


@app.post("/api/integrations/test/{channel}")
async def test_integration(request: Request, channel: str):
    denied = await _require_perm(request, "integration.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    options = await run_in_threadpool(db.integration_options, org_id)
    if channel not in posture_schedule.CHANNELS or not options[channel]:
        return JSONResponse({"error": "channel unavailable"}, status_code=404)
    await _audit(request, "integration.test", target_type="integration", target_id=channel)
    outcome = await run_in_threadpool(
        posture_schedule.send_notification, org_id, channel, f"test:{secrets.token_hex(16)}",
        {"type": "test", "text": "FailSafe integration test"}, deliver=posture_schedule.live_transport(),
    )
    return {"outcome": outcome}


@app.get("/reports/periodic", response_class=HTMLResponse)
async def periodic_reports_page(request: Request):
    denied = await _require_perm(request, "report.view")
    if denied:
        return denied
    return RedirectResponse("/reports?tab=periodic", status_code=307)


@app.get("/reports/periodic/{report_id}.pdf")
async def download_periodic_report(request: Request, report_id: int):
    for permission in ("report.view", "report.export"):
        denied = await _require_perm(request, permission)
        if denied:
            return denied
    org_id, _, _ = _actor(request)
    report = await run_in_threadpool(db.get_posture_pdf, org_id, report_id)
    if report is None:
        return JSONResponse({"error": "report not found"}, status_code=404)
    await _audit(request, "posture.download", target_type="posture_pdf", target_id=str(report_id))
    return Response(report, media_type="application/pdf", headers={"Content-Disposition": 'attachment; filename="failsafe-posture.pdf"'})


@app.get("/credential-leaks", response_class=HTMLResponse)
async def credential_leaks_page(request: Request):
    denied = await _require_perm(request, "leak.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    notices = await run_in_threadpool(leak_monitor.notifications, org_id)
    await _audit(request, "leak.view", target_type="breach_notification")
    return _page(request, "credential_leaks.html", {"notices": notices, "leak_enabled": leak_monitor.enabled()})


@app.get("/api/credential-leaks/{notification_id}")
async def credential_leak_detail(request: Request, notification_id: int):
    denied = await _require_perm(request, "leak.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    rows = await run_in_threadpool(leak_monitor.notifications, org_id, notification_id=notification_id)
    if not rows:
        return JSONResponse({"error": "notification not found"}, status_code=404)
    await _audit(request, "leak.view", target_type="breach_notification", target_id=str(notification_id))
    return rows[0]


@app.post("/api/credential-leaks/sample")
async def credential_leaks_sample(request: Request, domain: str):
    for permission in ("leak.view", "settings.manage"):
        denied = await _require_perm(request, permission)
        if denied:
            return denied
    if not leak_monitor.enabled():
        return JSONResponse({"error": "credential leak monitoring is disabled"}, status_code=409)
    org_id, _, _ = _actor(request)
    if not await run_in_threadpool(db.is_verified_org_domain, org_id, domain):
        return JSONResponse({"error": "verified domain not found"}, status_code=404)
    result = await run_in_threadpool(leak_monitor.import_sample, org_id, domain)
    await _audit(request, "leak.sample_import", target_type="domain", target_id=domain,
                 detail={"imported": result["imported"], "failed": bool(result["error"])})
    return JSONResponse(result, status_code=422 if result["error"] else 200)


@app.get("/planned/{slug}", response_class=HTMLResponse)
async def planned_module_page(request: Request, slug: str):
    key = (slug or "").strip().lower()
    if key in PLANNED_NOW_AUTOMATION:          # v14 A6: the workflow delivers these modules
        return RedirectResponse("/automation/workflow", status_code=302)
    req_perm = rbac.PLANNED_PAGE_PERMISSIONS.get(key, "domain.view")
    denied = await _require_perm(request, req_perm)
    if denied:
        return denied
    spec = PLANNED_PAGES.get(key)
    if not spec:
        return JSONResponse({"error": "planned module not found"}, status_code=404)
    _, _, perms = _actor(request)
    visible_planned = {
        k: v for k, v in PLANNED_PAGES.items()
        if rbac.PLANNED_PAGE_PERMISSIONS.get(k, "domain.view") in perms
    }
    return _page(request, "planned.html", {"slug": key, "spec": spec, "all_planned": visible_planned})


@app.post("/api/automation/run")
async def api_automation_run(request: Request):
    """Run the playbook on every case that has not been triaged yet (status 'new')."""
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    await _audit(request, "automation.run", target_type="automation")
    pending = [c["id"] for c in await run_in_threadpool(lambda: db.list_automation_cases(org_id, status="new"))]
    audit = _request_audit(request)
    results = [await _triage_case(org_id, cid, trigger="manual", actor_email=_user_email(user), audit=audit)
               for cid in pending]
    return {"status": "done", "ran": sum(1 for r in results if not r.get("error")), "error": None}


@app.post("/api/automation/playbooks")
async def api_automation_playbooks(request: Request):
    """The organisation's playbook (POST kept for older clients; GET/PUT /api/automation/playbook is the main API)."""
    denied = await _require_perm(request, "automation.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    await _audit(request, "automation.manage", target_type="automation")
    return {"playbook": await run_in_threadpool(_org_playbook, org_id), "error": None}


# ---------------------------------------------------------------- quick check (ephemeral, never stored)

@app.get("/quick-check", response_class=HTMLResponse)
async def quick_check_page(request: Request, domain: str = ""):
    denied = await _require_perm(request, "quickcheck.run")
    if denied:
        return denied
    return _page(request, "quick_check.html", {"initial_domain": domain.strip()[:MAX_DOMAIN_INPUT]})


@app.post("/api/quick-check")
async def api_quick_check(request: Request):
    """Ephemeral passive public DNS posture check. Never persisted, monitored, or added to portfolio."""
    denied = await _require_perm(request, "quickcheck.run")
    if denied:
        return denied
    domain, raw, bad = await _json_domain(request, "check")
    if bad:
        return bad
    started = time.monotonic()
    scan = await run_in_threadpool(collect, domain)
    result = await run_in_threadpool(evaluate, scan)
    result["scan_ms"] = int((time.monotonic() - started) * 1000)
    result["scanned_domain"] = domain
    result["input"] = raw.strip()[:MAX_DOMAIN_INPUT]
    result["ephemeral"] = True
    result["stored"] = False
    result["records"] = {k: scan.get(k) for k in RAW_SECTIONS}
    result.update(_offline_fields(scan))
    result["spf_includes"] = spf_includes(scan.get("spf"))
    result["dkim_hints"] = {
        k["selector"]: h["name"] for k in ((scan.get("dkim") or {}).get("found") or [])
        if (h := dkim_selector_hint(k.get("selector")))
    }
    if not result.get("error"):
        result["score"] = posture_score(result)
        result["verdict_label"] = VERDICT_LABELS.get(result.get("verdict"), result.get("verdict"))
        result["headline"] = _plain_verdict_headline(domain, result.get("verdict"), scan)
        result["reject_readiness"] = reject_readiness(result, scan=scan, inventory=None)
        result["decision"] = await run_in_threadpool(
            lambda: _explain_verdict_decision(domain, scan, result, None, org_id=None)
        )
        result["reputation"] = await run_in_threadpool(lambda: _assess_scan_reputation(domain, scan))
    await _audit(request, "quickcheck.run", target_type="domain", target_id=domain, detail={"ephemeral": True})
    return JSONResponse(result, status_code=502 if result.get("error") else 200)


# ---------------------------------------------------------------- supplier & partner check (stored, re-checked daily)

MAX_SUPPLIERS_PER_ORG = 200     # bounds the daily DNS work one organisation can queue
SUPPLIER_RECHECK_MIN_SECONDS = 30  # a manual re-check sooner than this returns the stored result


def _supplier_view(row: dict) -> dict:
    row = dict(row)
    row["risk"] = SUPPLIER_RISK.get(row.get("verdict"))
    row["verdict_label"] = VERDICT_LABELS.get(row.get("verdict"), row.get("verdict"))
    v, pv = row.get("verdict"), row.get("prev_verdict")
    row["downgraded"] = v in VERDICTS and pv in VERDICTS and VERDICTS.index(v) < VERDICTS.index(pv)
    # Approximate: the monitor picks a due supplier on its next tick (every FAILSAFE_MONITOR_TICK seconds).
    row["next_check_at"] = (row["checked_at"] + supplier_interval()) if row.get("checked_at") else None
    return row


def _supplier_suggestions(org_id: int, taken: set[str]) -> list[dict]:
    """Third-party domains seen sending as us in the latest RUA inventory (SPF/DKIM domains), not yet suppliers."""
    inv = db.latest_global_inventory(org_id=org_id) or {}
    own = {d["name"] for d in db.list_org_domains(org_id)}
    found: dict[str, dict] = {}
    for s in inv.get("senders") or []:
        for raw in (s.get("dkim_domain"), s.get("spf_domain")):
            dom, err = normalize_domain(raw) if isinstance(raw, str) and raw.strip() else (None, "empty")
            if err or not dom:
                continue
            dom = organizational_domain(dom)
            if dom in taken or dom in own or any(dom == o or dom.endswith("." + o) for o in own):
                continue
            hit = found.setdefault(dom, {"domain": dom, "provider": s.get("provider"), "volume": 0})
            hit["volume"] += int(s.get("volume") or 0)
    return sorted(found.values(), key=lambda h: -h["volume"])[:20]


@app.get("/api/suppliers")
async def api_suppliers_list(request: Request):
    denied = await _require_perm(request, "quickcheck.run")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    rows = [_supplier_view(r) for r in await run_in_threadpool(lambda: db.list_suppliers(org_id=org_id))]
    # Suggestions come from the RUA sender inventory: only for users who may see senders and add suppliers.
    suggestions = (await run_in_threadpool(_supplier_suggestions, org_id, {r["domain"] for r in rows})
                   if {"domain.view", "monitor.manage"} <= perms else [])
    return {"suppliers": rows, "suggestions": suggestions, "interval_seconds": supplier_interval(),
            "auto_check": monitor is not None, "now": time.time(), "error": None}


@app.post("/api/suppliers")
async def api_suppliers_add(request: Request):
    denied = await _require_perm(request, "monitor.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    try:
        body = await request.json()
    except Exception:
        body = None
    if not isinstance(body, dict):
        return JSONResponse({"error": 'request body must be JSON like {"domain": "supplier.com"}'}, status_code=400)
    domain, err = _domain_input(body.get("domain"), "add")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    label = body.get("label")
    label = (label.strip()[:80] or None) if isinstance(label, str) else None
    existing = {r["domain"]: r for r in await run_in_threadpool(lambda: db.list_suppliers(org_id=org_id))}
    if domain not in existing and len(existing) >= MAX_SUPPLIERS_PER_ORG:
        return JSONResponse({"error": f"supplier list is full ({MAX_SUPPLIERS_PER_ORG}); remove one first"},
                            status_code=409)
    if not await run_in_threadpool(lambda: db.add_supplier(domain, label, org_id=org_id)):
        return JSONResponse({"error": "could not save the supplier"}, status_code=500)
    last = (existing.get(domain) or {}).get("checked_at")
    if not last or time.time() - last >= SUPPLIER_RECHECK_MIN_SECONDS:
        await run_in_threadpool(lambda: check_supplier(domain, collect, org_id=org_id))
    await _audit(request, "supplier.add", target_type="domain", target_id=domain)
    row = next((r for r in await run_in_threadpool(lambda: db.list_suppliers(org_id=org_id)) if r["domain"] == domain), None)
    return _supplier_view(row) if row else {"domain": domain, "error": None}


@app.post("/api/suppliers/{domain}/check")
async def api_suppliers_check(request: Request, domain: str):
    denied = await _require_perm(request, "quickcheck.run")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    norm, err = _domain_input(domain, "check")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    rows = await run_in_threadpool(lambda: db.list_suppliers(org_id=org_id))
    current = next((r for r in rows if r["domain"] == norm), None)
    if current is None:
        return JSONResponse({"error": f"{norm} is not on the supplier list"}, status_code=404)
    if current.get("checked_at") and time.time() - current["checked_at"] < SUPPLIER_RECHECK_MIN_SECONDS:
        return _supplier_view(current)   # just checked: no new DNS lookups
    await run_in_threadpool(lambda: check_supplier(norm, collect, org_id=org_id))
    await _audit(request, "supplier.check", target_type="domain", target_id=norm)
    row = next(r for r in await run_in_threadpool(lambda: db.list_suppliers(org_id=org_id)) if r["domain"] == norm)
    return _supplier_view(row)


@app.patch("/api/suppliers/{domain}")
async def api_suppliers_edit(request: Request, domain: str):
    """Change a supplier's label and/or domain without removing it. A changed domain is checked again at once."""
    denied = await _require_perm(request, "monitor.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    norm, err = _domain_input(domain, "edit")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    try:
        body = await request.json()
    except Exception:
        body = None
    if not isinstance(body, dict):
        return JSONResponse({"error": 'request body must be JSON like {"domain": "supplier.com", "label": "Bank"}'},
                            status_code=400)
    new_domain = norm
    if body.get("domain") is not None:
        new_domain, err = _domain_input(body.get("domain"), "save")
        if err:
            return JSONResponse({"error": err}, status_code=400)
    label = body.get("label")
    label = (label.strip()[:80] or None) if isinstance(label, str) else None
    status = await run_in_threadpool(lambda: db.update_supplier(norm, new_domain=new_domain, label=label, org_id=org_id))
    if status == "not_found":
        return JSONResponse({"error": f"{norm} is not on the supplier list"}, status_code=404)
    if status == "exists":
        return JSONResponse({"error": f"{new_domain} is already on the supplier list"}, status_code=409)
    if status:
        return JSONResponse({"error": "could not save the supplier"}, status_code=500)
    if new_domain != norm:
        await run_in_threadpool(lambda: check_supplier(new_domain, collect, org_id=org_id))
    await _audit(request, "supplier.edit", target_type="domain", target_id=new_domain,
                 detail={"from": norm} if new_domain != norm else None)
    row = next(r for r in await run_in_threadpool(lambda: db.list_suppliers(org_id=org_id)) if r["domain"] == new_domain)
    return _supplier_view(row)


@app.delete("/api/suppliers/{domain}")
async def api_suppliers_remove(request: Request, domain: str):
    denied = await _require_perm(request, "monitor.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    norm, err = _domain_input(domain, "remove")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    await run_in_threadpool(lambda: db.remove_supplier(norm, org_id=org_id))
    await _audit(request, "supplier.remove", target_type="domain", target_id=norm)
    return {"domain": norm, "removed": True, "error": None}


@app.get("/api/reputation/{domain:path}")
async def api_reputation_get(request: Request, domain: str):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    norm, err = _domain_input(domain, "inspect")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    dstate = await run_in_threadpool(_domain_access_state, org_id, norm)
    if dstate == "not_in_org":
        return JSONResponse({"error": f"{norm} is not in this organisation"}, status_code=404)
    if dstate != "verified":
        return JSONResponse({"error": f"{norm} is not verified ({dstate})"}, status_code=403)
    rep = await run_in_threadpool(lambda: db.latest_reputation(norm, org_id=org_id))
    if not rep:
        latest = await run_in_threadpool(lambda: db.latest_scan(norm, None, org_id=org_id))
        if latest and not latest.get("error"):
            rep = await run_in_threadpool(lambda: assess_reputation(norm, latest["scan"], offline=True))
            await run_in_threadpool(lambda: db.save_reputation(norm, rep, org_id=org_id))
    return JSONResponse(rep or {"domain": norm, "rating": "UNKNOWN", "label": "Unknown", "signals": [], "error": None})


# ---------------------------------------------------------------- reject hold queue (inbound DMARC-fail mail held for review)

MAX_HOLD_UPLOAD_FILES = 20
HOLD_DEMO_DOMAIN = "northwind.example"


def _hold_settings(org_id: int) -> dict:
    return db.get_holdqueue_settings(org_id, holdqueue.DEFAULT_RETENTION_DAYS)


async def _hold_purge(request: Request, org_id: int) -> int:
    """Apply the retention limit before every read; record how many messages expired."""
    removed = await run_in_threadpool(db.purge_expired_held_messages, org_id)
    if removed:
        await _audit(request, "holdqueue.expired", target_type="holdqueue", detail={"removed": removed})
    return removed


async def _hold_ingest(request: Request, org_id: int, files: list[tuple[str, bytes]], source: str) -> list[dict]:
    """Parse each .eml and hold it when it failed DMARC and is addressed to a verified org domain."""
    settings = await run_in_threadpool(_hold_settings, org_id)
    results = []
    for name, data in files:
        entry = {"file": name, "id": None, "status": "rejected", "error": None}
        parsed = await run_in_threadpool(holdqueue.parse_message, data)
        reason = holdqueue.hold_decision(parsed)
        if reason is None and not await run_in_threadpool(
                db.is_verified_org_domain_or_subdomain, org_id, parsed["rcpt_domain"]):
            reason = (f"recipient domain {parsed['rcpt_domain']} is not a verified domain in your organisation; "
                      "only mail to your own domains can be held")
        if reason:
            entry["error"] = reason
            results.append(entry)
            continue
        msg_id, err = await run_in_threadpool(
            lambda: db.add_held_message(org_id, parsed, data, source=source, retention_days=settings["retention_days"])
        )
        if err == "duplicate":
            entry.update(id=msg_id, status="duplicate", error="this exact message is already in the hold queue")
        elif err or msg_id is None:
            entry["error"] = "could not store the message"
        else:
            entry.update(id=msg_id, status="held")
            await _audit(request, "holdqueue.hold", target_type="held_message", target_id=str(msg_id),
                         detail={"source": source, "rcpt": parsed["rcpt"], "from_domain": parsed["from_domain"],
                                 "sha256": parsed["sha256"]})
        results.append(entry)
    return results


@app.get("/hold-queue", response_class=HTMLResponse)
async def hold_queue_page(request: Request):
    denied = await _require_perm(request, "holdqueue.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    await _hold_purge(request, org_id)
    settings = await run_in_threadpool(_hold_settings, org_id)
    return _page(request, "hold_queue.html", {
        "hq_settings": settings,
        "max_retention": holdqueue.MAX_RETENTION_DAYS,
        "max_eml_kb": holdqueue.MAX_EML_BYTES // 1024,
        "delivery_enabled": holdqueue.DELIVERY_ENABLED,
    })


@app.get("/api/holdqueue")
async def api_holdqueue_list(request: Request, status: str = "held"):
    denied = await _require_perm(request, "holdqueue.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    if status not in (*holdqueue.STATUSES, "all"):
        return JSONResponse({"error": "status must be held, discarded, release_approved or all"}, status_code=400)
    await _hold_purge(request, org_id)
    rows = await run_in_threadpool(
        lambda: db.list_held_messages(org_id, status=None if status == "all" else status))
    counts = await run_in_threadpool(db.count_held_messages, org_id)
    settings = await run_in_threadpool(_hold_settings, org_id)
    return {"messages": rows, "counts": counts, "settings": settings,
            "delivery_enabled": holdqueue.DELIVERY_ENABLED, "error": None}


@app.get("/api/holdqueue/{message_id}")
async def api_holdqueue_detail(request: Request, message_id: int):
    denied = await _require_perm(request, "holdqueue.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    await _hold_purge(request, org_id)
    row = await run_in_threadpool(lambda: db.get_held_message(org_id, message_id, with_raw=True))
    if not row:
        return JSONResponse({"error": "held message not found"}, status_code=404)
    raw = row.pop("raw", None)
    row["headers"] = holdqueue.header_list(raw)
    return {"message": row, "error": None}


@app.post("/api/holdqueue/ingest")
async def api_holdqueue_ingest(request: Request):
    """Add raw .eml files to the hold queue (stands in for the mail gateway feed)."""
    denied = await _require_perm(request, "holdqueue.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    settings = await run_in_threadpool(_hold_settings, org_id)
    if not settings["enabled"]:
        return JSONResponse({"error": "the hold queue is off for this organisation: DMARC-fail mail is rejected "
                                      "as usual. Turn it on in the hold queue settings first."}, status_code=409)
    try:
        async with request.form(max_files=MAX_HOLD_UPLOAD_FILES) as form:
            files = []
            for upload in [u for u in form.getlist("file") if hasattr(u, "read")]:
                data = await upload.read(holdqueue.MAX_EML_BYTES + 1)
                files.append(((upload.filename or "message.eml")[-200:], data))
    except Exception:
        return JSONResponse({"error": "upload must be multipart/form-data with a 'file' field"}, status_code=400)
    if not files:
        return JSONResponse({"error": "choose one or more raw .eml messages"}, status_code=400)
    results = await _hold_ingest(request, org_id, files, "upload")
    return {"results": results, "held": sum(1 for r in results if r["status"] == "held"), "error": None}


@app.post("/api/holdqueue/demo")
async def api_holdqueue_demo(request: Request):
    """Hold the bundled fictional northwind.example messages (requires holdqueue.manage + verified northwind.example)."""
    denied = await _require_perm(request, "holdqueue.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    settings = await run_in_threadpool(_hold_settings, org_id)
    if not settings["enabled"]:
        return JSONResponse({"error": "the hold queue is off for this organisation. Turn it on first."},
                            status_code=409)
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, HOLD_DEMO_DOMAIN):
        return JSONResponse({"error": f"demo messages are addressed to {HOLD_DEMO_DOMAIN}, which is not a verified "
                                      "domain in your organisation"}, status_code=403)
    paths = sorted((APP_DIR.parent / "fixtures" / "holdqueue").glob("*.eml"))
    if not paths:
        return JSONResponse({"error": "demo hold queue fixtures not found"}, status_code=404)
    results = await _hold_ingest(request, org_id, [(p.name, p.read_bytes()) for p in paths], "demo")
    return {"results": results, "held": sum(1 for r in results if r["status"] == "held"), "error": None}


async def _hold_decide(request: Request, message_id: int, status: str):
    denied = await _require_perm(request, "holdqueue.manage")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    body = await _json_object(request) or {}
    note = body.get("note", "")
    if not isinstance(note, str):
        return JSONResponse({"error": "note must be text"}, status_code=400)
    note = " ".join(note.split())[:300]
    row = await run_in_threadpool(lambda: db.get_held_message(org_id, message_id))
    if not row:
        return JSONResponse({"error": "held message not found"}, status_code=404)
    case = await run_in_threadpool(db.case_for_held_message, org_id, message_id)
    if case:
        return JSONResponse({"error": f"this message is Automation case #{case['id']}; decide it on the Cases page",
                             "case_id": case["id"]}, status_code=409)
    err = await run_in_threadpool(lambda: db.decide_held_message(
        org_id, message_id, status=status, user_id=user["id"] if user else None,
        user_email=(user.get("email") or user.get("username")) if user else None, note=note))
    if err == "already_decided":
        return JSONResponse({"error": "this message was already decided"}, status_code=409)
    if err:
        return JSONResponse({"error": "could not update the message"}, status_code=500)
    action = "holdqueue.discard" if status == "discarded" else "holdqueue.release_approved"
    await _audit(request, action, target_type="held_message", target_id=str(message_id),
                 detail={"rcpt": row["rcpt"], "from_domain": row["from_domain"], "sha256": row["sha256"],
                         "note": note, "delivered": False})
    updated = await run_in_threadpool(lambda: db.get_held_message(org_id, message_id))
    out = {"message": updated, "error": None}
    if status == "release_approved":
        out["notice"] = (f"Approved for release to {row['rcpt']} only. Delivery is disabled in this build: "
                         "FailSafe does not send mail, so nothing was delivered.")
    return out


@app.post("/api/holdqueue/{message_id}/discard")
async def api_holdqueue_discard(request: Request, message_id: int):
    return await _hold_decide(request, message_id, "discarded")


@app.post("/api/holdqueue/{message_id}/release")
async def api_holdqueue_release(request: Request, message_id: int):
    return await _hold_decide(request, message_id, "release_approved")


@app.put("/api/holdqueue/settings")
async def api_holdqueue_settings(request: Request):
    denied = await _require_perm(request, "settings.manage")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    current = await run_in_threadpool(_hold_settings, org_id)
    enabled = body.get("enabled", current["enabled"])
    if not isinstance(enabled, bool):
        return JSONResponse({"error": "enabled must be true or false"}, status_code=400)
    days = holdqueue.clamp_retention(body.get("retention_days", current["retention_days"]))
    if days is None:
        return JSONResponse({"error": f"retention_days must be a whole number from 1 to {holdqueue.MAX_RETENTION_DAYS}"},
                            status_code=400)
    if not await run_in_threadpool(lambda: db.set_holdqueue_settings(
            org_id, enabled=enabled, retention_days=days, user_id=user["id"] if user else None)):
        return JSONResponse({"error": "could not save the settings"}, status_code=500)
    await _audit(request, "holdqueue.settings", target_type="holdqueue",
                 detail={"enabled": enabled, "retention_days": days,
                         "was_enabled": current["enabled"], "was_retention_days": current["retention_days"]})
    return {"settings": await run_in_threadpool(_hold_settings, org_id), "error": None}


# ---------------------------------------------------------------- automation (SOAR): mail intake and cases (T11)

MAX_CASE_UPLOAD_FILES = 20
CASE_DEMO_DOMAIN = "northwind.example"
CASE_DECISIONS = {"block": "blocked", "release": "released", "review": "review"}
EVIDENCE_RETENTION_DAYS = holdqueue.MAX_RETENTION_DAYS
_intake_state: dict = {"last_poll": None, "last_error": None, "last_created": 0}


def _user_email(user: dict | None) -> str | None:
    return (user.get("email") or user.get("username")) if user else None


def _automation_settings(org_id: int) -> dict:
    return db.get_automation_settings(org_id)


async def _after_case_created(org_id: int, case_id: int, actor_email: str | None, audit) -> None:
    """Trigger "case.created": run the organisation's playbook on every new case (T14)."""
    await _triage_case(org_id, case_id, trigger="case.created", actor_email=actor_email, audit=audit)


def _org_playbook(org_id: int) -> dict:
    """The organisation's own playbook when it has a valid one, else the default (app/automation/playbooks)."""
    raw = db.get_automation_settings(org_id).get("playbook_json")
    if raw:
        try:
            pb, err = auto_playbook.validate_playbook(json.loads(raw))
            if not err:
                return pb
        except ValueError:
            pass
    return auto_playbook.load_default()


def _org_workflow(org_id: int, pb: dict | None = None) -> dict:
    """The organisation's latest saved workflow (v14 A2), else the default workflow carrying the thresholds, timeout and
    retries of its playbook (so Playbooks-page edits keep working until A6); the version then mirrors the playbook."""
    saved = db.get_workflow(org_id)
    if saved:
        wf, err = auto_workflow.validate_workflow(saved)
        if not err:
            return wf
    pb = pb or _org_playbook(org_id)
    wf = auto_workflow.from_playbook(pb)
    wf["version"] = int(pb.get("version") or 1)
    return wf


def _legacy_steps(run, act_status: str, action_result: str) -> list[dict]:
    """parse -> analyse -> score -> decide -> act, the step list the current workflow-map page draws."""
    parse = next((s for s in run.steps if s.type == "parse"), None)
    analysers = [s for s in run.steps if auto_workflow.NODE_TYPES[s.type].kind == "analyser"]
    return [{"id": "parse", "status": "ok" if parse and parse.status == "ok" else "partial",
             "detail": (parse.error or "") if parse else ""},
            {"id": "analyse", "status": "ok", "duration_ms": max((s.duration_ms for s in analysers), default=0)},
            {"id": "score", "status": "ok", "detail": f"{run.breakdown.get('score', 0)} points ({run.breakdown.get('rule')})"},
            {"id": "decide", "status": "ok", "detail": f"{run.triage.verdict} -> {run.triage.recommended_action} "
                                                      f"({run.outcome})"},
            {"id": "act", "status": act_status, "detail": action_result}]


async def _triage_case(org_id: int, case_id: int, *, trigger: str, actor_email: str | None, audit) -> dict:
    """Run the playbook on a case: analyse, score, decide; then act (live) or only record (shadow mode).
    Returns {"run": ..., "action_result": ...} or {"error": ...}. Never raises for analyser problems."""
    case = await run_in_threadpool(db.get_automation_case, org_id, case_id)
    if not case:
        return {"error": "case not found"}
    if case["status"] in ("blocked", "released", "closed"):
        return {"error": "this case is already closed"}
    held = None
    if case.get("held_message_id"):
        held = await run_in_threadpool(lambda: db.get_held_message(org_id, case["held_message_id"], with_raw=True))
    if not held or not held.get("raw"):
        await run_in_threadpool(lambda: db.update_automation_case(org_id, case_id, status="review"))
        await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "not_analysed",
                                                          {"reason": "raw message no longer stored"}, actor_email))
        return {"error": "the raw message is no longer stored, so the case cannot be analysed; it was sent to review"}
    await run_in_threadpool(lambda: db.update_automation_case(org_id, case_id, status="analysing"))
    pm = await run_in_threadpool(auto_contract.parse_message, held["raw"])
    ctx = await run_in_threadpool(lambda: _analysis_context(org_id, exclude_sha256=case["sha256"]))
    pb = await run_in_threadpool(_org_playbook, org_id)
    factories = {name: auto_playbook.builtin_factory(name) for name in auto_playbook.KNOWN_ANALYSERS}
    made = []

    def attachment_factory():
        analyser = auto_attachment.make_analyzer()
        # T27: inside the playbook the sandbox gets a short wait; an unfinished report is checked in the background
        analyser.sandbox.cfg.wait_seconds = min(analyser.sandbox.cfg.wait_seconds, PLAYBOOK_SANDBOX_WAIT_SECONDS)
        analyser.sandbox.on_submission = lambda sub: db.append_audit_log(
            org_id, None, actor_email or "system:intake", "sandbox.submit", target_type="attachment",
            target_id=sub.sha256[:16], detail={"sha256": sub.sha256})
        made.append(analyser)
        return analyser

    factories["attachment"] = attachment_factory
    wf = await run_in_threadpool(_org_workflow, org_id, pb)
    run_token = secrets.token_hex(8)       # v14 A2: every step is stored as it starts and ends (live map)

    def on_step(step):
        db.save_run_step(org_id, case_id, run_token, step.to_dict())

    run = await run_in_threadpool(lambda: auto_workflow.run_workflow(wf, pm, ctx, factories=factories, on_step=on_step))
    for step in run.steps:      # v14 A3: every external lookup is audited (service, indicator type, result; no content)
        for call in (step.output or {}).get("calls") or []:
            await audit("automation.external_call", target_type="automation_case", target_id=str(case_id),
                        detail={"node": step.node_id, "service": call.get("service"), "type": call.get("type"),
                                "result": call.get("result")})
    waiting = sorted({(p.task_id, p.sha256) for a in made for p in a.sandbox.pending})
    for task_id, sha in waiting:
        await run_in_threadpool(db.add_sandbox_pending, org_id, case_id, task_id, sha)
    if waiting:
        await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "sandbox_waiting", {
            "tasks": [t for t, _ in waiting], "note": "the sandbox report is checked again in the background"},
            actor_email))
    await _audit_ai_calls(audit, ctx, str(case_id))
    settings = await run_in_threadpool(_automation_settings, org_id)
    shadow = bool(settings["shadow_mode"])
    t = run.triage
    engine = f"engine (workflow {run.workflow_id} v{run.workflow_version})"
    if shadow:
        status, action_result = "review", f"shadow mode: would {t.recommended_action}; no action taken"
        act_status = "shadow"
    elif t.recommended_action == "review":
        status, action_result, act_status = "review", "sent to human review", "done"
    else:
        status = CASE_DECISIONS[t.recommended_action]
        await run_in_threadpool(lambda: db.decide_automation_case(
            org_id, case_id, decision=t.recommended_action, status=status, actor_email=engine, note=t.explanation[:300]))
        outcome = await _case_action(org_id, case, t.recommended_action)
        action_result, act_status = outcome["done"], ("failed" if outcome.get("error") else "done")
        if outcome.get("error"):
            action_result += f" ({outcome['error']})"
    run_dict = run.to_dict()
    # the fields the case views and the run table already read (playbook_* names = the definition that ran)
    run_dict.update(playbook_id=run.workflow_id, playbook_version=run.workflow_version, run_token=run_token,
                    steps=_legacy_steps(run, act_status, action_result))
    triage = {**t.to_dict(), "breakdown": run.breakdown, "playbook_id": run.workflow_id,
              "playbook_version": run.workflow_version, "outcome": run.outcome, "run_token": run_token}
    fields = {"verdict": t.verdict, "score": t.score, "engine_action": t.recommended_action, "shadow": shadow,
              "triage": triage}
    if shadow or t.recommended_action == "review":
        fields["status"] = status
    await run_in_threadpool(lambda: db.update_automation_case(org_id, case_id, **fields))
    run_id = await run_in_threadpool(lambda: db.add_automation_run(
        org_id, case_id, run_dict, trigger=trigger, shadow=shadow, action=t.recommended_action, action_result=action_result))
    await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "triaged", {
        "verdict": t.verdict, "score": t.score, "action": t.recommended_action, "shadow": shadow,
        "rule": run.breakdown["rule"], "outcome": run.outcome, "run": run_id}, actor_email))
    await audit("automation.engine_decision", target_type="automation_case", target_id=str(case_id),
                detail={"verdict": t.verdict, "score": t.score, "recommended_action": t.recommended_action,
                        "shadow": shadow, "rule": run.breakdown["rule"], "outcome": run.outcome,
                        "workflow": run.workflow_id, "workflow_version": run.workflow_version,
                        "action_result": action_result, "trigger": trigger,
                        "nodes": {s.node_id: s.status for s in run.steps}})
    return {"run": run_dict, "run_id": run_id, "action_result": action_result}


async def _case_ingest(org_id: int, files: list[tuple[str, bytes, str | None]], source: str, *,
                       actor_email: str | None, audit) -> list[dict]:
    """Parse each message; keep it (raw in the hold queue store) and open a case when it failed SPF/DKIM/DMARC and is
    addressed to a verified org domain. `files` = [(name, raw, mailbox_ref)]. `audit(action, **kw)` writes the audit log."""
    hq = await run_in_threadpool(_hold_settings, org_id)
    results = []
    for name, data, ref in files:
        entry = {"file": name, "id": None, "status": "rejected", "error": None}
        pm = await run_in_threadpool(auto_contract.parse_message, data)
        reason = auto_intake.intake_decision(pm)
        if reason is None and not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, pm.rcpt_domain):
            reason = (f"recipient domain {pm.rcpt_domain} is not a verified domain in your organisation; "
                      "only mail to your own domains enters Automation")
        if reason:
            entry["error"] = reason
            results.append(entry)
            continue
        held_id, err = await run_in_threadpool(lambda: db.add_held_message(
            org_id, auto_intake.held_message_fields(pm), data, source=f"automation:{source}",
            retention_days=hq["retention_days"]))
        if err not in (None, "duplicate") or held_id is None:
            entry["error"] = "could not store the message"
            results.append(entry)
            continue
        case_id, cerr = await run_in_threadpool(lambda: db.add_automation_case(
            org_id, pm.summary(), source=source, held_message_id=held_id, actor_email=actor_email, mailbox_ref=ref,
            dedupe_message_id=source in MAILBOX_SOURCES))
        if cerr == "duplicate":
            entry.update(id=case_id, status="duplicate", error="this exact message already has a case")
        elif cerr or case_id is None:
            entry["error"] = "could not create the case"
        else:
            entry.update(id=case_id, status="created")
            await audit("automation.case_created", target_type="automation_case", target_id=str(case_id),
                        detail={"source": source, "rcpt": pm.rcpt, "from_domain": pm.from_domain, "sha256": pm.sha256,
                                "spf": pm.auth.get("spf"), "dkim": pm.auth.get("dkim"), "dmarc": pm.auth.get("dmarc")})
            await _after_case_created(org_id, case_id, actor_email, audit)
        results.append(entry)
    return results


def _request_audit(request: Request):
    async def audit(action, **kw):
        await _audit(request, action, **kw)
    return audit


def _system_audit(org_id: int):
    async def audit(action, **kw):
        await run_in_threadpool(lambda: db.append_audit_log(
            org_id, None, "system:intake", action, target_type=kw.get("target_type"), target_id=kw.get("target_id"),
            ip_address="local", detail=kw.get("detail")))
    return audit


MAILBOX_SOURCES = ("imap", "graph", "gmail")


async def _intake_poll(mailbox, org_id: int, audit, actor_email: str | None) -> dict:
    """One poll of the quarantine mailbox: fetch new mail, open cases, remember every message taken. Read-only mode
    (the default) never changes the mailbox; managed mode also flags processed messages as seen."""
    def skip(ref: str) -> bool:
        return db.is_known_mailbox_ref(org_id, mailbox.name, ref)

    msgs, err = await run_in_threadpool(auto_intake.fetch_from, mailbox, skip)
    _intake_state.update(last_poll=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), last_error=err)
    if err:
        await audit("automation.intake_error", target_type="automation", detail={"error": err})
        return {"fetched": 0, "created": 0, "results": [], "error": err}
    results = await _case_ingest(org_id, [(f"{mailbox.name}:{m.ref}", m.raw, m.ref) for m in msgs], mailbox.name,
                                 actor_email=actor_email, audit=audit)
    for m, r in zip(msgs, results):
        if r["error"] not in ("could not store the message", "could not create the case"):   # those are retried
            await run_in_threadpool(db.record_mailbox_ref, org_id, mailbox.name, m.ref, r["status"], r["id"])
        if getattr(mailbox, "read_only", False):
            continue
        try:
            await run_in_threadpool(mailbox.mark_processed, m.ref)
        except Exception as exc:   # the case exists; the message may be fetched again and is then a duplicate
            log.warning("could not flag mailbox message %s as processed: %s", m.ref, type(exc).__name__)
    created = sum(1 for r in results if r["status"] == "created")
    _intake_state["last_created"] = created
    return {"fetched": len(msgs), "created": created, "results": results, "error": None}


async def _intake_loop() -> None:
    """Background poll of the configured quarantine mailbox (IMAP, Microsoft 365 or Gmail, set in the environment;
    only while the org has intake switched on)."""
    cfg = auto_intake.intake_config()
    if not cfg:
        return
    mailbox = auto_intake.mailbox_for(cfg)
    while True:
        try:
            if (await run_in_threadpool(_automation_settings, cfg.org_id))["intake_enabled"]:
                await _intake_poll(mailbox, cfg.org_id, _system_audit(cfg.org_id), "system:intake")
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("automation intake poll failed")
        await asyncio.sleep(cfg.poll_seconds)


# ---------------------------------------------------------------- automation (SOAR): background sandbox reports (T27)

PLAYBOOK_SANDBOX_WAIT_SECONDS = 5          # wait inside a playbook run; slower reports are checked in the background
SANDBOX_MAX_WAIT_HOURS = 6                 # a report that has not arrived by then is given up (case stays in review)
SANDBOX_MAX_CHECK_ERRORS = 20


def _sandbox_check_seconds() -> float:
    try:
        return max(15.0, min(3600.0, float(os.environ.get("FAILSAFE_SANDBOX_CHECK_SECONDS") or 60)))
    except ValueError:
        return 60.0


def _sandbox_audit(org_id: int):
    async def audit(action, **kw):
        await run_in_threadpool(lambda: db.append_audit_log(
            org_id, None, "system:sandbox", action, target_type=kw.get("target_type"), target_id=kw.get("target_id"),
            ip_address="local", detail=kw.get("detail")))
    return audit


async def _sandbox_check_once(*, transport=None, now: datetime | None = None) -> dict:
    """One pass over waiting sandbox tasks: re-run the playbook on a case whose report has arrived, record failures,
    give up after SANDBOX_MAX_WAIT_HOURS. Never raises; an unreachable sandbox leaves the tasks waiting."""
    counts = {"checked": 0, "rerun": 0, "closed": 0, "failed": 0, "expired": 0, "waiting": 0, "error": None}
    cfg = auto_sandbox.SandboxConfig.from_env()
    rows = await run_in_threadpool(db.list_sandbox_pending)
    if not rows:
        return counts
    if not cfg.enabled:
        counts["error"] = "no sandbox is configured"
        return counts
    client = auto_sandbox.CapeClient(cfg, transport)
    now = now or datetime.now(timezone.utc)
    for row in rows:
        counts["checked"] += 1
        org_id, case_id, pid = row["org_id"], row["case_id"], row["id"]
        audit = _sandbox_audit(org_id)
        created = datetime.strptime(row["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if (now - created).total_seconds() > SANDBOX_MAX_WAIT_HOURS * 3600:
            await run_in_threadpool(lambda: db.update_sandbox_pending(pid, state="expired"))
            await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "sandbox_expired", {
                "task": row["task_id"], "note": f"no sandbox report after {SANDBOX_MAX_WAIT_HOURS} hours"}, "system:sandbox"))
            counts["expired"] += 1
            continue
        try:
            state = await run_in_threadpool(client.status, row["task_id"])
        except auto_sandbox.SandboxUnavailable:
            counts["error"] = "the sandbox could not be reached"
            break                                   # try again on the next pass; nothing is lost
        except auto_sandbox.SandboxError as exc:
            err_text = str(exc)[:200]
            attempts = row["attempts"] + 1
            failed = attempts >= SANDBOX_MAX_CHECK_ERRORS
            await run_in_threadpool(lambda: db.update_sandbox_pending(pid, state="failed" if failed else None,
                                                                      attempts=attempts))
            if failed:
                await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "sandbox_failed", {
                    "task": row["task_id"], "error": err_text}, "system:sandbox"))
                counts["failed"] += 1
            continue
        if state in auto_sandbox.FAILED_STATUSES:
            await run_in_threadpool(lambda: db.update_sandbox_pending(pid, state="failed"))
            await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "sandbox_failed", {
                "task": row["task_id"], "state": state}, "system:sandbox"))
            counts["failed"] += 1
            continue
        if state != auto_sandbox.DONE:
            await run_in_threadpool(lambda: db.update_sandbox_pending(pid, attempts=row["attempts"] + 1))
            counts["waiting"] += 1
            continue
        case = await run_in_threadpool(db.get_automation_case, org_id, case_id)
        if not case or case["status"] in ("blocked", "released", "closed"):
            await run_in_threadpool(lambda: db.update_sandbox_pending(pid, state="closed"))
            if case:
                await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "sandbox_report", {
                    "task": row["task_id"], "note": "the report arrived after the case was closed; it was not re-run"},
                    "system:sandbox"))
            counts["closed"] += 1
            continue
        await run_in_threadpool(lambda: db.update_sandbox_pending(pid, state="done"))
        await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "sandbox_report", {
            "task": row["task_id"], "note": "the sandbox report arrived; the playbook runs again"}, "system:sandbox"))
        res = await _triage_case(org_id, case_id, trigger="sandbox.report", actor_email="system:sandbox", audit=audit)
        await audit("automation.sandbox_report", target_type="automation_case", target_id=str(case_id),
                    detail={"task": row["task_id"], "sha256": row["sha256"], "rerun": not res.get("error"),
                            "error": res.get("error")})
        counts["rerun"] += 1
    return counts


async def _sandbox_loop() -> None:
    """Background check for slow sandbox reports (only when FAILSAFE_SANDBOX_URL is set)."""
    while True:
        try:
            await _sandbox_check_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("sandbox report check failed")
        await asyncio.sleep(_sandbox_check_seconds())


def _intake_info() -> dict:
    cfg = auto_intake.intake_config()
    return {"mailbox": cfg.describe() if cfg else None, **_intake_state}


async def _require_intake_on(org_id: int) -> Response | None:
    if not (await run_in_threadpool(_automation_settings, org_id))["intake_enabled"]:
        return JSONResponse({"error": "mail intake is off for this organisation. Turn it on in the Automation settings "
                                      "first."}, status_code=409)
    return None


@app.get("/automation", response_class=HTMLResponse)
async def automation_home(request: Request):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    return RedirectResponse("/automation/cases", status_code=302)


@app.get("/automation/cases", response_class=HTMLResponse)
async def automation_cases_page(request: Request):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    settings = await run_in_threadpool(_automation_settings, org_id)
    return _page(request, "automation_cases.html", {
        "auto_settings": settings,
        "ai_providers": auto_ai.PROVIDERS, "ai_default_models": auto_ai.DEFAULT_MODELS, "ai_max_delta": auto_ai.AI_MAX_DELTA,
        "intake": _intake_info(),
        "max_eml_mb": auto_contract.MAX_MESSAGE_BYTES // (1024 * 1024),
        "delivery_enabled": holdqueue.DELIVERY_ENABLED,
    })


@app.get("/api/automation/cases")
async def api_automation_cases(request: Request, status: str = "open"):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    if status not in (*db.CASE_STATUSES, "all", "open"):
        return JSONResponse({"error": "status must be open, all, or one of " + ", ".join(db.CASE_STATUSES)}, status_code=400)
    await _hold_purge(request, org_id)
    if status == "open":
        rows = [r for r in await run_in_threadpool(lambda: db.list_automation_cases(org_id))
                if r["status"] in ("new", "analysing", "review")]
    else:
        rows = await run_in_threadpool(lambda: db.list_automation_cases(org_id, status=None if status == "all" else status))
    counts = await run_in_threadpool(db.count_automation_cases, org_id)
    return {"cases": rows, "counts": counts, "error": None}


@app.get("/api/automation/cases/{case_id}")
async def api_automation_case_detail(request: Request, case_id: int):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    case = await run_in_threadpool(db.get_automation_case, org_id, case_id)
    if not case:
        return JSONResponse({"error": "case not found"}, status_code=404)
    case["events"] = await run_in_threadpool(db.list_case_events, org_id, case_id)
    held = None
    if case.get("held_message_id"):
        held = await run_in_threadpool(lambda: db.get_held_message(org_id, case["held_message_id"], with_raw=True))
    case["message_available"] = bool(held and held.get("raw"))
    case["headers"] = holdqueue.header_list(held.pop("raw", None)) if held else []
    case["preview"] = (held or {}).get("preview") or ""
    case["evidence_expires_at"] = (held or {}).get("expires_at")
    return {"case": case, "error": None}


@app.post("/api/automation/cases/ingest")
async def api_automation_ingest(request: Request):
    """Add raw .eml files as cases (stands in for the gateway feed; the IMAP poller uses the same path)."""
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    off = await _require_intake_on(org_id)
    if off:
        return off
    try:
        async with request.form(max_files=MAX_CASE_UPLOAD_FILES) as form:
            files = []
            for upload in [u for u in form.getlist("file") if hasattr(u, "read")]:
                data = await upload.read(auto_contract.MAX_MESSAGE_BYTES + 1)
                files.append(((upload.filename or "message.eml")[-200:], data, None))
    except Exception:
        return JSONResponse({"error": "upload must be multipart/form-data with a 'file' field"}, status_code=400)
    if not files:
        return JSONResponse({"error": "choose one or more raw .eml messages"}, status_code=400)
    results = await _case_ingest(org_id, files, "upload", actor_email=_user_email(user), audit=_request_audit(request))
    return {"results": results, "created": sum(1 for r in results if r["status"] == "created"), "error": None}


@app.post("/api/automation/cases/demo")
async def api_automation_demo(request: Request):
    """Open cases for the bundled synthetic northwind.example messages (fixtures/automation)."""
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    off = await _require_intake_on(org_id)
    if off:
        return off
    if not await run_in_threadpool(db.is_verified_org_domain_or_subdomain, org_id, CASE_DEMO_DOMAIN):
        return JSONResponse({"error": f"demo messages are addressed to {CASE_DEMO_DOMAIN}, which is not a verified "
                                      "domain in your organisation"}, status_code=403)
    paths = sorted((APP_DIR.parent / "fixtures" / "automation").glob("*.eml"))
    if not paths:
        return JSONResponse({"error": "demo fixtures not found"}, status_code=404)
    results = await _case_ingest(org_id, [(p.name, p.read_bytes(), None) for p in paths], "demo",
                                 actor_email=_user_email(user), audit=_request_audit(request))
    return {"results": results, "created": sum(1 for r in results if r["status"] == "created"), "error": None}


@app.post("/api/automation/cases/from-held/{message_id}")
async def api_automation_from_held(request: Request, message_id: int):
    """Open an Automation case for a message already in the hold queue (same stored raw mail, no copy)."""
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    held = await run_in_threadpool(lambda: db.get_held_message(org_id, message_id, with_raw=True))
    if not held:
        return JSONResponse({"error": "held message not found"}, status_code=404)
    if held["status"] != "held" or not held.get("raw"):
        return JSONResponse({"error": "only a message still waiting in the hold queue can become a case"}, status_code=409)
    pm = await run_in_threadpool(auto_contract.parse_message, held["raw"])
    case_id, err = await run_in_threadpool(lambda: db.add_automation_case(
        org_id, pm.summary(), source="holdqueue", held_message_id=message_id, actor_email=_user_email(user)))
    if err == "duplicate":
        return JSONResponse({"error": "this message already has a case", "id": case_id}, status_code=409)
    if err or case_id is None:
        return JSONResponse({"error": "could not create the case"}, status_code=500)
    audit = _request_audit(request)
    await audit("automation.case_created", target_type="automation_case", target_id=str(case_id),
                detail={"source": "holdqueue", "held_message_id": message_id, "sha256": pm.sha256})
    await _after_case_created(org_id, case_id, _user_email(user), audit)
    return {"id": case_id, "error": None}


@app.get("/api/automation/assignees")
async def api_automation_assignees(request: Request):
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    users = await run_in_threadpool(db.list_org_users, org_id)
    out = []
    for u in users:
        if u["disabled"]:
            continue
        perms = await run_in_threadpool(db.user_permissions, u["id"])
        if "triage.decide" in perms:
            out.append({"id": u["id"], "email": u["email"], "display_name": u["display_name"]})
    return {"users": out, "error": None}


@app.post("/api/automation/cases/{case_id}/assign")
async def api_automation_assign(request: Request, case_id: int):
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    case = await run_in_threadpool(db.get_automation_case, org_id, case_id)
    if not case:
        return JSONResponse({"error": "case not found"}, status_code=404)
    uid = body.get("user_id")
    if uid is None:
        email = None
    else:
        if not isinstance(uid, int) or isinstance(uid, bool):
            return JSONResponse({"error": "user_id must be a number or null"}, status_code=400)
        target = await run_in_threadpool(lambda: db.get_user_by_id(uid, org_id=org_id))
        if not target or target.get("disabled"):
            return JSONResponse({"error": "user not found in your organisation"}, status_code=404)
        if "triage.decide" not in await run_in_threadpool(db.user_permissions, uid):
            return JSONResponse({"error": "this user cannot decide cases (needs triage.decide)"}, status_code=400)
        email = target.get("email") or target.get("username")
    await run_in_threadpool(lambda: db.update_automation_case(org_id, case_id, assigned_to=uid, assigned_email=email))
    await run_in_threadpool(lambda: db.add_case_event(org_id, case_id, "assigned", {"to": email}, _user_email(user)))
    await _audit(request, "automation.case_assigned", target_type="automation_case", target_id=str(case_id),
                 detail={"assigned_to": email})
    return {"case": await run_in_threadpool(db.get_automation_case, org_id, case_id), "error": None}


async def _case_action(org_id: int, case: dict, decision: str) -> dict:
    """Carry out a decision on the stored message. Release never sends mail: it is recorded (and, with a quarantine
    mailbox, the original message is moved back to the inbox by the T14 action step)."""
    held_id = case.get("held_message_id")
    if decision == "block" and held_id:
        await run_in_threadpool(db.extend_held_message_retention, org_id, held_id, EVIDENCE_RETENTION_DAYS)
        return {"done": "kept as evidence", "evidence_days": EVIDENCE_RETENTION_DAYS}
    if decision == "release":
        if held_id:
            held = await run_in_threadpool(db.get_held_message, org_id, held_id)
            if held and held["status"] == "held":
                await run_in_threadpool(lambda: db.decide_held_message(
                    org_id, held_id, status="release_approved", user_id=None, user_email="automation",
                    note=f"case {case['id']}"))
        cfg = auto_intake.intake_config()
        mailbox = auto_intake.mailbox_for(cfg)
        if case.get("mailbox_ref") and mailbox and case.get("source") == mailbox.name and cfg.org_id == org_id:
            if mailbox.read_only:
                return {"done": "approved for release; the quarantine mailbox is read-only, so move the message back "
                                "to the inbox by hand", "delivered": False}
            err = await run_in_threadpool(mailbox.release, case["mailbox_ref"])
            if err:
                return {"done": "release approved, but moving the message back to the inbox failed", "delivered": False,
                        "error": err}
            return {"done": "original message moved back to the recipient's inbox", "delivered": True}
        return {"done": "approved for release to the original recipient", "delivered": False}
    return {"done": "sent to human review"}


@app.post("/api/automation/cases/{case_id}/decide")
async def api_automation_decide(request: Request, case_id: int):
    """Human decision (always possible, overrides the engine): block, release or review."""
    denied = await _require_perm(request, "triage.decide")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    decision, note = body.get("decision"), body.get("note", "")
    if decision not in CASE_DECISIONS:
        return JSONResponse({"error": "decision must be block, release or review"}, status_code=400)
    if not isinstance(note, str):
        return JSONResponse({"error": "note must be text"}, status_code=400)
    note = " ".join(note.split())[:300]
    case = await run_in_threadpool(db.get_automation_case, org_id, case_id)
    if not case:
        return JSONResponse({"error": "case not found"}, status_code=404)
    if case.get("held_message_id") and decision == "release":
        held = await run_in_threadpool(db.get_held_message, org_id, case["held_message_id"])
        if held and held["status"] == "discarded":
            return JSONResponse({"error": "the message was discarded in the hold queue and can no longer be released"},
                                status_code=409)
    # A person may still change a case the engine closed in live mode (e.g. a false block); a person's decision is final.
    engine_closed = case["status"] in ("blocked", "released") and \
        (case.get("decided_by_email") or "").startswith(db.ENGINE_ACTOR_PREFIX)
    err = await run_in_threadpool(lambda: db.decide_automation_case(
        org_id, case_id, decision=decision, status=CASE_DECISIONS[decision], actor_email=_user_email(user), note=note,
        allow_engine_override=True))
    if err == "already_decided":
        return JSONResponse({"error": "this case is already closed by a person"}, status_code=409)
    if err:
        return JSONResponse({"error": "could not update the case"}, status_code=500)
    outcome = await _case_action(org_id, case, decision)
    if engine_closed:
        outcome["overrides_engine"] = case.get("final_decision")
        if case["status"] == "released" and decision == "block":
            outcome["done"] += ("; the engine had already released this message to the inbox, so remove it there "
                                "by hand if it was delivered")
    await _audit(request, f"automation.case_{decision}", target_type="automation_case", target_id=str(case_id),
                 detail={"rcpt": case["rcpt"], "from_domain": case["from_domain"], "sha256": case["sha256"], "note": note,
                         "engine_action": case.get("engine_action"), "override": bool(case.get("engine_action")
                                                                                     and case["engine_action"] != decision),
                         **outcome})
    out = {"case": await run_in_threadpool(db.get_automation_case, org_id, case_id), "outcome": outcome, "error": None}
    if decision == "release":
        out["notice"] = (f"Approved for release to {case['rcpt']} only. FailSafe never sends mail: with a quarantine "
                         "mailbox the original message is moved back to the inbox; otherwise nothing was delivered.")
    return out


@app.post("/api/automation/intake/poll")
async def api_automation_poll(request: Request):
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    off = await _require_intake_on(org_id)
    if off:
        return off
    cfg = auto_intake.intake_config()
    if not cfg:
        return JSONResponse({"error": "no quarantine mailbox is configured (set FAILSAFE_INTAKE_IMAP_*, "
                                      "FAILSAFE_INTAKE_GRAPH_* or FAILSAFE_INTAKE_GMAIL_* in the environment)"},
                            status_code=409)
    if cfg.org_id != org_id:
        return JSONResponse({"error": "the configured quarantine mailbox belongs to another organisation"}, status_code=403)
    res = await _intake_poll(auto_intake.mailbox_for(cfg), org_id, _request_audit(request), _user_email(user))
    return res if not res["error"] else JSONResponse(res, status_code=502)


@app.post("/api/automation/intake/test")
async def api_automation_intake_test(request: Request):
    """Connection test for the quarantine mailbox: sign in and find the folder. Reads and changes no message."""
    denied = await _require_perm(request, "automation.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    cfg = auto_intake.intake_config()
    if not cfg:
        return JSONResponse({"error": "no quarantine mailbox is configured (set FAILSAFE_INTAKE_IMAP_*, "
                                      "FAILSAFE_INTAKE_GRAPH_* or FAILSAFE_INTAKE_GMAIL_* in the environment)"},
                            status_code=409)
    if cfg.org_id != org_id:
        return JSONResponse({"error": "the configured quarantine mailbox belongs to another organisation"}, status_code=403)
    info, err = await run_in_threadpool(auto_intake.check_mailbox, auto_intake.mailbox_for(cfg))
    await _audit(request, "automation.mailbox_test", target_type="automation",
                 detail={"source": cfg.describe()["source"], "ok": err is None, "error": err})
    if err:
        return JSONResponse({"ok": False, "error": err, "mailbox": cfg.describe()}, status_code=502)
    return {"ok": True, "mailbox": cfg.describe(), "folder": info.get("folder"), "messages": info.get("messages"),
            "error": None}


@app.get("/api/automation/settings")
async def api_automation_settings_get(request: Request):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    s = await run_in_threadpool(_automation_settings, org_id)
    s.pop("playbook_json", None)
    return {"settings": s, "intake": _intake_info(), "error": None}


_AUTOMATION_SETTING_TYPES = {"intake_enabled": bool, "shadow_mode": bool, "ai_provider": str, "ai_model": str,
                             "ai_approved": bool, "ai_redact_pii": bool, "ai_daily_limit": int}


async def _validate_automation_settings(body: dict, current: dict) -> tuple[dict | None, str | None]:
    """Validate a settings change. Later tasks extend _AUTOMATION_SETTING_TYPES and this function."""
    values = {}
    for k, v in body.items():
        typ = _AUTOMATION_SETTING_TYPES.get(k)
        if typ is None:
            return None, f"unknown setting: {k}"
        if typ is bool and not isinstance(v, bool):
            return None, f"{k} must be true or false"
        if typ is str and not isinstance(v, str):
            return None, f"{k} must be text"
        if typ is int and (isinstance(v, bool) or not isinstance(v, int)):
            return None, f"{k} must be a whole number"
        values[k] = v.strip() if isinstance(v, str) else v
    ai_err = auto_ai.validate_settings(values, current)
    if ai_err:
        return None, ai_err
    return values, None


@app.put("/api/automation/settings")
async def api_automation_settings_put(request: Request):
    denied = await _require_perm(request, "automation.manage")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    current = await run_in_threadpool(_automation_settings, org_id)
    values, err = await _validate_automation_settings(body, current)
    if err:
        return JSONResponse({"error": err}, status_code=400)
    if not await run_in_threadpool(lambda: db.set_automation_settings(org_id, values, user["id"] if user else None)):
        return JSONResponse({"error": "could not save the settings"}, status_code=500)
    await _audit(request, "automation.settings", target_type="automation",
                 detail={"changed": {k: v for k, v in values.items() if current.get(k) != v}})
    s = await run_in_threadpool(_automation_settings, org_id)
    s.pop("playbook_json", None)
    return {"settings": s, "error": None}


@app.get("/api/automation/stats")
async def api_automation_stats(request: Request, since: str = ""):
    """Automation statistics for reports and alerts (blocked / released / reviewed, engine-vs-human FP/FN)."""
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    if since and not re.fullmatch(r"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}Z)?", since):
        return JSONResponse({"error": "since must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ"}, status_code=400)
    return {"stats": await run_in_threadpool(lambda: db.automation_case_stats(org_id, since or None)), "error": None}


# ---------------------------------------------------------------- automation (SOAR): standalone analyser tabs (T12+)

MAX_TOOL_TEXT = 200_000


def _analysis_context(org_id: int, *, exclude_sha256: str | None = None) -> auto_contract.AnalysisContext:
    """What analysers may know about the organisation: verified domains, brand, people, senders seen before."""
    domains = [d["name"] for d in db.list_org_domains(org_id) if d.get("status") == "verified"]
    org = db.get_org(org_id) or {}
    brands = {w for w in re.split(r"[^A-Za-z0-9]+", org.get("name") or "") if len(w) >= 4}
    brands |= {d.split(".")[0] for d in domains if len(d.split(".")[0]) >= 4}
    people = sorted({u["display_name"] for u in db.list_org_users(org_id)
                     if u.get("display_name") and len(u["display_name"].split()) >= 2 and not u.get("disabled")})
    return auto_contract.AnalysisContext(
        org_id=org_id, org_domains=domains, brand_names=sorted(brands, key=str.lower), internal_names=people,
        known_sender_domains=db.known_sender_domains(org_id, exclude_sha256), offline=offline_mode(),
        ai=auto_ai.AIService.for_org(org_id, db.get_automation_settings(org_id)))


async def _audit_ai_calls(audit, ctx, target_id: str) -> None:
    """Every model call is logged with prompt/output SHA-256 only (never the mail text or the answer)."""
    svc = getattr(ctx, "ai", None)
    for call in getattr(svc, "calls", []) or []:
        if call.status == "off":
            continue
        await audit("automation.ai_call", target_type="automation_case", target_id=target_id,
                    detail={"provider": call.provider, "model": call.model, "status": call.status, "reason": call.reason,
                            "prompt_sha256": call.prompt_sha256, "output_sha256": call.output_sha256,
                            "duration_ms": call.duration_ms})
    if svc is not None:
        svc.calls.clear()


# Standalone tabs: slug -> (title, analyser factory, input kind). Later tasks register more tabs here.
ANALYSER_TABS: dict[str, dict] = {
    "attachment": {
        "title": "Attachment analysis", "factory": lambda: [auto_attachment.make_analyzer()], "input": "file",
        "summary": "Upload a file or message to inspect file signatures, archives, macros and active PDF actions.",
    },
    "header": {
        "title": "Header analysis", "factory": lambda: [auto_header.HeaderAnalyzer()], "input": "headers",
        "summary": "Paste the headers of a message, or upload the .eml. FailSafe checks Authentication-Results, "
                   "Return-Path, Reply-To, the sender name, the Received chain, the Message-ID and whether the sender "
                   "domain resembles yours. Nothing in the message is opened or fetched.",
        "placeholder": "Return-Path: <...>\nReceived: from ...\nAuthentication-Results: ...\nFrom: ...\nReply-To: ...",
    },
    "content": {
        "title": "Content analysis", "factory": lambda: [auto_content.ContentAnalyzer(), auto_ai.AIAnalyzer()], "input": "body",
        "summary": "Paste the text of a message, or upload the .eml. FailSafe looks for pressure to hurry, payment or bank "
                   "changes, requests for passwords, secrecy, use of your organisation's name, look-alike letters, hidden "
                   "text and instructions aimed at an AI. When the organisation has switched the AI analyst on, the AI "
                   "adds one suggestion with limited weight. It never decides on its own.",
        "placeholder": "Paste the message text (or a full message: headers, blank line, body)",
    },
    "sender_domain": {
        "title": "Sender domain analysis", "factory": lambda: [auto_sender.make_analyzer()], "input": "domain",
        "summary": "Enter a sender domain or e-mail address, or upload the .eml. FailSafe checks the domain's own DMARC "
                   "protection with its audit engine, the domain's age and reputation, whether it resembles your "
                   "domains, and whether your organisation has received mail from it before. Resemblance and "
                   "first-time senders are shown here without points, because header analysis already scores them; "
                   "check the severity of each finding, not only the total. Nothing in the message is opened or fetched.",
        "placeholder": "billing.example or someone@billing.example",
        "label": "Sender domain or e-mail address",
    },
    # T22. "input": "file" and "perm" are generic, so the T21 attachment tab can reuse them (or absorb this tab).
    "url": {
        "title": "URL analysis", "factory": lambda: [auto_url.make_analyzer()], "input": "url",
        "summary": "Paste a URL or upload a message to inspect its link destinations. Links are displayed defanged.",
        "label": "URL", "placeholder": "https://portal.example/document",
    },
    "sandbox": {
        "title": "Attachment sandbox", "factory": lambda: [auto_sandbox.make_analyzer()], "input": "file",
        "perm": "sandbox.submit",
        "summary": "Upload a file, or an .eml to check all of its attachments. FailSafe sends each attachment to the "
                   "organisation's isolated sandbox, a separate machine where the file is run and watched, then shows "
                   "what the sandbox observed: its score, the behaviour behind it, processes, network contacts and "
                   "dropped files. FailSafe never opens or runs the file itself. Only the file's SHA-256 is written to "
                   "the audit log.",
        "placeholder": "",
    },
}

# An uploaded plain file is wrapped into a message (base64 grows it by about a third), so it must stay below this.
MAX_TOOL_FILE_BYTES = auto_contract.MAX_MESSAGE_BYTES * 7 // 10


async def _tool_input(request: Request, tab: dict) -> tuple[bytes | None, str | None]:
    """Raw .eml from a multipart 'file' field, or pasted text from JSON {"text": ...}.
    A tab with input "file" also takes any file and wraps it into a message as the only attachment."""
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        try:
            async with request.form(max_files=1) as form:
                up = form.get("file")
                if not up or not hasattr(up, "read"):
                    return None, "choose a file to upload"
                data = await up.read(auto_contract.MAX_MESSAGE_BYTES + 1)
                filename = str(getattr(up, "filename", "") or "")
        except Exception:
            return None, "upload must be multipart/form-data with a 'file' field"
        if tab["input"] == "file" and not filename.lower().endswith(".eml"):
            if len(data) > MAX_TOOL_FILE_BYTES:
                return None, f"the file is larger than {MAX_TOOL_FILE_BYTES // (1024 * 1024)} MB"
            return auto_sandbox.file_to_eml(filename, data), None
        return data, None
    if tab["input"] == "file":
        return None, "upload a file or an .eml message"
    body = await _json_object(request)
    if body is None or not isinstance(body.get("text"), str) or not body["text"].strip():
        return None, "paste the text to analyse, or upload an .eml file"
    text = body["text"][:MAX_TOOL_TEXT]
    if tab["input"] == "headers":
        return auto_header.headers_to_eml(text), None
    if tab["input"] == "domain":
        return auto_sender.domain_to_eml(text)
    if tab["input"] == "url":
        return auto_url.url_to_eml(text)
    return auto_content.text_to_eml(text), None


@app.get("/automation/analyse/{slug}", response_class=HTMLResponse)
async def automation_tool_page(request: Request, slug: str):
    """v14 A6: the separate analyser tabs are workflow nodes now; their old URLs open the workflow map. The analysis
    API below stays for scripts (POST /api/automation/analyse/{slug})."""
    if slug not in ANALYSER_TABS:
        return JSONResponse({"error": "analyser not found"}, status_code=404)
    return RedirectResponse("/automation/workflow", status_code=302)


@app.post("/api/automation/analyse/{slug}")
async def api_automation_tool(request: Request, slug: str):
    """Run one analyser on pasted input or an uploaded .eml. Nothing is stored except an audit entry (hash only)."""
    tab = ANALYSER_TABS.get(slug)
    if not tab:
        return JSONResponse({"error": "analyser not found"}, status_code=404)
    denied = await _require_perm(request, "analysis.submit") or (tab.get("perm") and await _require_perm(request, tab["perm"]))
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    raw, err = await _tool_input(request, tab)
    if err:
        return JSONResponse({"error": err}, status_code=400)
    pm = await run_in_threadpool(auto_contract.parse_message, raw)
    if pm.error and not pm.sha256:
        return JSONResponse({"error": pm.error}, status_code=400)
    ctx = await run_in_threadpool(lambda: _analysis_context(org_id, exclude_sha256=pm.sha256))
    analysers = tab["factory"]()
    if slug == "attachment":
        analyser = analysers[0]
        analyser.allow_sandbox = auth.has_permission(request, "sandbox.submit")
        _, user, _ = _actor(request)
        analyser.sandbox.on_submission = lambda sub: db.append_audit_log(
            org_id, user["id"], user.get("email"), "sandbox.submit", target_type="attachment",
            target_id=sub.sha256[:16], detail={"sha256": sub.sha256})
    runs = [await run_in_threadpool(lambda a=a: auto_contract.run_analyzer(a, pm, ctx)) for a in analysers]
    for r in runs:               # an analyser that finished with only "not checked" findings did not check anything
        if r.status == "ok" and r.signals and all(s.not_checked for s in r.signals):
            r.status = "not_checked"
    for a in analysers:          # files sent to an external sandbox (T22): one audit entry each, hash only
        for sub in getattr(a, "submissions", None) or []:
            await _audit(request, "sandbox.submit", target_type="attachment", target_id=sub.sha256[:16],
                         detail={"sha256": sub.sha256, "size": sub.size, "task_id": sub.task_id})
    await _audit(request, f"analysis.{slug}", target_type="analysis", target_id=pm.sha256[:16],
                 detail={"sha256": pm.sha256, "runs": {r.analyser: r.status for r in runs},
                         "findings": sum(r.findings for r in runs)})
    summary = None
    if slug in auto_summary.SUMMARISED_ANALYSERS:     # T25: explains the findings, never changes the points
        summary = await run_in_threadpool(auto_summary.summarise, ctx.ai, [s for r in runs for s in r.signals])
    await _audit_ai_calls(_request_audit(request), ctx, pm.sha256[:16])
    points = sum(s.score_delta for r in runs for s in r.signals)
    return {"runs": [r.to_dict() for r in runs], "run": runs[0].to_dict(), "points": points,
            "ai": ctx.ai.status_text() if ctx.ai else "off", "summary": summary,
            "message": {k: v for k, v in pm.summary().items() if k != "attachments"}, "error": None}


# ---------------------------------------------------------------- automation (SOAR): playbook engine (T14)

@app.post("/api/automation/cases/{case_id}/run")
async def api_automation_case_run(request: Request, case_id: int):
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    if not await run_in_threadpool(db.get_automation_case, org_id, case_id):
        return JSONResponse({"error": "case not found"}, status_code=404)
    res = await _triage_case(org_id, case_id, trigger="manual", actor_email=_user_email(user), audit=_request_audit(request))
    if res.get("error"):
        return JSONResponse(res, status_code=409)
    return {"case": await run_in_threadpool(db.get_automation_case, org_id, case_id), **res, "error": None}


@app.post("/api/automation/cases/{case_id}/summary")
async def api_automation_case_summary(request: Request, case_id: int):
    """T25: the AI analyst's plain-language summary of the latest run's attachment, URL and sender-domain findings.
    It explains only: nothing is stored on the case and no score or decision changes."""
    denied = await _require_perm(request, "automation.run")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    if not await run_in_threadpool(db.get_automation_case, org_id, case_id):
        return JSONResponse({"error": "case not found"}, status_code=404)
    runs = await run_in_threadpool(db.list_automation_runs, org_id, case_id)
    if not runs:
        return JSONResponse({"error": "this case has no playbook run yet"}, status_code=409)
    fields = ("analyser", "name", "severity", "score_delta", "confidence", "evidence", "explanation")
    signals = [auto_contract.Signal(**{k: s.get(k) for k in fields})
               for node in (runs[0].get("run") or {}).get("nodes", []) for s in node.get("signals", [])
               if isinstance(s, dict) and all(k in s for k in fields)]
    ctx = await run_in_threadpool(lambda: _analysis_context(org_id))
    summary = await run_in_threadpool(auto_summary.summarise, ctx.ai, signals)
    audit = _request_audit(request)
    await _audit_ai_calls(audit, ctx, str(case_id))
    await audit("automation.ai_summary", target_type="automation_case", target_id=str(case_id),
                detail={"status": summary["status"], "run": runs[0].get("id")})
    return {"summary": summary, "ai": ctx.ai.status_text() if ctx.ai else "off", "error": None}


@app.get("/api/automation/cases/{case_id}/runs")
async def api_automation_case_runs(request: Request, case_id: int):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    if not await run_in_threadpool(db.get_automation_case, org_id, case_id):
        return JSONResponse({"error": "case not found"}, status_code=404)
    return {"runs": await run_in_threadpool(db.list_automation_runs, org_id, case_id), "error": None}


@app.get("/automation/playbooks", response_class=HTMLResponse)
async def automation_playbooks_page(request: Request):
    """v14 A6: the steps are edited on the workflow map; the scoring rules stay in the playbook document
    (GET/PUT /api/automation/playbook), the AI analyst settings are on the Cases page and the shadow-mode
    evaluation is on the Reports page."""
    return RedirectResponse("/automation/workflow", status_code=302)


@app.get("/api/automation/playbook")
async def api_automation_playbook_get(request: Request):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    pb = await run_in_threadpool(_org_playbook, org_id)
    return {"playbook": pb, "is_default": pb == auto_playbook.load_default(), "analysers": auto_playbook.analyser_status(),
            "stats": await run_in_threadpool(db.automation_case_stats, org_id),
            "recent_runs": await run_in_threadpool(lambda: db.latest_runs_for_org(org_id, 25)), "error": None}


@app.put("/api/automation/playbook")
async def api_automation_playbook_put(request: Request):
    denied = await _require_perm(request, "automation.manage")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    body = await _json_object(request)
    if body is None or not isinstance(body.get("playbook"), dict):
        return JSONResponse({"error": "send {\"playbook\": {...}}"}, status_code=400)
    pb, err = auto_playbook.validate_playbook(body["playbook"])
    if err:
        return JSONResponse({"error": err}, status_code=400)
    current = await run_in_threadpool(_org_playbook, org_id)
    pb["version"] = int(current.get("version") or 1) + 1
    if not await run_in_threadpool(lambda: db.set_automation_settings(org_id, {"playbook_json": json.dumps(pb)},
                                                                      user["id"] if user else None)):
        return JSONResponse({"error": "could not save the playbook"}, status_code=500)
    await _audit(request, "automation.playbook_saved", target_type="automation", target_id=pb["id"],
                 detail={"version": pb["version"], "analysers": pb["steps"][1]["analysers"],
                         "thresholds": pb["steps"][2]["thresholds"]})
    return {"playbook": pb, "error": None}


@app.delete("/api/automation/playbook")
async def api_automation_playbook_reset(request: Request):
    denied = await _require_perm(request, "automation.manage")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    await run_in_threadpool(lambda: db.set_automation_settings(org_id, {"playbook_json": None}, user["id"] if user else None))
    await _audit(request, "automation.playbook_reset", target_type="automation")
    return {"playbook": auto_playbook.load_default(), "error": None}


# ---------------------------------------------------------------- automation: workflow engine (v14 A2)

@app.get("/api/automation/workflow")
async def api_automation_workflow_get(request: Request, version: str = ""):
    """The organisation's active workflow (or ?version=N, a saved version), its saved versions and the node types the
    editor can add."""
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    versions = await run_in_threadpool(db.list_workflow_versions, org_id)
    if version:
        if not version.isdigit() or len(version) > 9:
            return JSONResponse({"error": "version must be a number"}, status_code=400)
        saved = await run_in_threadpool(db.get_workflow, org_id, int(version))
        if saved is None:
            if versions:
                return JSONResponse({"error": "workflow version not found"}, status_code=404)
            saved = await run_in_threadpool(_org_workflow, org_id)        # the default the organisation still uses
        wf, err = auto_workflow.validate_workflow(saved)
        if err:
            return JSONResponse({"error": "this stored version is no longer valid: " + err}, status_code=409)
        wf["version"] = int(saved.get("version") or wf["version"])
    else:
        wf = await run_in_threadpool(_org_workflow, org_id)
    return {"workflow": wf, "is_default": not versions, "versions": versions,
            "node_types": auto_workflow.node_types(), "error": None}


WORKFLOW_TEST_FIXTURES = APP_DIR.parent / "fixtures" / "automation"


def _workflow_test_fixtures() -> list[str]:
    return sorted(p.name for p in WORKFLOW_TEST_FIXTURES.glob("*.eml"))


@app.post("/api/automation/workflow/test-run")
async def api_automation_workflow_test_run(request: Request):
    """Run the saved workflow, or an unsaved draft, on one bundled synthetic message (v14 A4). Offline: no external
    lookup, no AI call, no sandbox submission; no case is opened and nothing is stored except the audit entry."""
    denied = await _require_perm(request, "automation.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    name = body.get("fixture")
    if not isinstance(name, str) or name not in _workflow_test_fixtures():
        return JSONResponse({"error": "fixture must be one of: " + ", ".join(_workflow_test_fixtures())}, status_code=400)
    draft = body.get("workflow")
    if draft is not None:
        wf, err = auto_workflow.validate_workflow(draft)
        if err:
            return JSONResponse({"error": err}, status_code=400)
    else:
        wf = await run_in_threadpool(_org_workflow, org_id)
    raw = (WORKFLOW_TEST_FIXTURES / name).read_bytes()
    pm = await run_in_threadpool(auto_contract.parse_message, raw)
    ctx = await run_in_threadpool(_analysis_context, org_id)
    ctx.offline, ctx.ai = True, None
    factories = {n: auto_playbook.builtin_factory(n) for n in auto_playbook.KNOWN_ANALYSERS}

    def attachment_factory():
        analyser = auto_attachment.make_analyzer()
        analyser.allow_sandbox = False          # a test run never submits a file
        return analyser

    factories["attachment"] = attachment_factory
    run = await run_in_threadpool(lambda: auto_workflow.run_workflow(wf, pm, ctx, factories=factories))
    await _audit(request, "automation.workflow_test_run", target_type="automation", target_id=wf["id"],
                 detail={"fixture": name, "draft": draft is not None, "version": wf.get("version"),
                         "outcome": run.outcome, "score": run.triage.score})
    return {"run": run.to_dict(), "fixture": name, "workflow_version": wf.get("version"), "draft": draft is not None,
            "offline": True, "error": None}


@app.put("/api/automation/workflow")
async def api_automation_workflow_put(request: Request):
    """Save a new version of the organisation's workflow (engineers: automation.manage). Every save is a new version."""
    denied = await _require_perm(request, "automation.manage")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    body = await _json_object(request)
    if body is None or not isinstance(body.get("workflow"), dict):
        return JSONResponse({"error": "send {\"workflow\": {...}}"}, status_code=400)
    wf, err = auto_workflow.validate_workflow(body["workflow"])
    if err:
        return JSONResponse({"error": err}, status_code=400)
    version = await run_in_threadpool(db.save_workflow_version, org_id, wf, _user_email(user))
    if version is None:
        return JSONResponse({"error": "could not save the workflow"}, status_code=500)
    await _audit(request, "automation.workflow_saved", target_type="automation", target_id=wf["id"],
                 detail={"version": version, "nodes": len(wf["nodes"]), "edges": len(wf["edges"]),
                         "types": sorted({n["type"] for n in wf["nodes"]})})
    return {"workflow": {**wf, "version": version}, "error": None}


@app.delete("/api/automation/workflow")
async def api_automation_workflow_reset(request: Request):
    """Go back to the default workflow; it is saved as a new version so the history stays complete."""
    denied = await _require_perm(request, "automation.manage")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    wf, _ = auto_workflow.validate_workflow(auto_workflow.load_default())
    version = await run_in_threadpool(db.save_workflow_version, org_id, wf, _user_email(user))
    if version is None:
        return JSONResponse({"error": "could not reset the workflow"}, status_code=500)
    await _audit(request, "automation.workflow_reset", target_type="automation", target_id=wf["id"],
                 detail={"version": version})
    return {"workflow": {**wf, "version": version}, "error": None}


@app.get("/api/automation/cases/{case_id}/steps")
async def api_automation_case_steps(request: Request, case_id: int, run: str = ""):
    """The workflow steps of a case's latest run (or ?run=<token>), as they are stored while the run goes on."""
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    if not await run_in_threadpool(db.get_automation_case, org_id, case_id):
        return JSONResponse({"error": "case not found"}, status_code=404)
    token = run if re.fullmatch(r"[0-9a-f]{16}", run or "") else None
    token, steps = await run_in_threadpool(lambda: db.list_run_steps(org_id, case_id, token))
    return {"run_token": token, "steps": steps, "running": any(s.get("status") == "running" for s in steps),
            "error": None}


# ---------------------------------------------------------------- automation: case reports (v14 A5)

REPORT_OUTCOMES = ("TP", "FP", "REVIEW", "none")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FILTER_DOMAIN_RE = re.compile(r"^[a-z0-9.-]{1,253}$")


def _case_report(org_id: int, case_id: int) -> dict | None:
    """The report for one case of the organisation, or None when the case does not exist there."""
    case = db.get_automation_case(org_id, case_id)
    if not case:
        return None
    runs = db.list_automation_runs(org_id, case_id, 1)
    run = runs[0] if runs else None
    steps = ((run or {}).get("run") or {}).get("graph_steps") or []
    fallback = None
    if not any(s.get("type") == "ioc" for s in steps) and case.get("held_message_id"):
        # older runs, or a workflow without the IOC node: collect the indicators from the stored message
        held = db.get_held_message(org_id, case["held_message_id"], with_raw=True)
        if held and held.get("raw"):
            from app.automation import ioc as auto_ioc
            outputs = {s.get("node_id"): s.get("output") for s in steps if isinstance(s.get("output"), dict)}
            fallback = auto_ioc.extract(auto_contract.parse_message(held["raw"]), outputs)
    return auto_report.build_case_report(case, run, iocs_fallback=fallback)


def _report_filters(outcome: str, since: str, until: str, domain: str) -> tuple[dict | None, str | None]:
    if outcome and outcome not in REPORT_OUTCOMES:
        return None, "outcome must be TP, FP, REVIEW or none"
    for name, v in (("since", since), ("until", until)):
        if v and not _DATE_RE.match(v):
            return None, f"{name} must be a date like 2026-12-01"
    domain = domain.strip().lower().rstrip(".")
    if domain and not _FILTER_DOMAIN_RE.match(domain):
        return None, "sender domain must be a domain name like example.com"
    return {"outcome": outcome or None, "since": since or None, "until": until or None, "domain": domain or None}, None


@app.get("/api/automation/reports")
async def api_automation_reports(request: Request, outcome: str = "", since: str = "", until: str = "", domain: str = ""):
    """Case reports of the organisation with filters: outcome (TP / FP / REVIEW / none), received date, sender domain."""
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    f, err = _report_filters(outcome, since, until, domain)
    if err:
        return JSONResponse({"error": err}, status_code=400)
    rows = await run_in_threadpool(lambda: db.list_case_reports(org_id, **f))
    counts = {o: sum(1 for r in rows if (r["outcome"] or "none") == o) for o in REPORT_OUTCOMES}
    return {"reports": rows, "counts": counts, "filters": f, "error": None}


@app.get("/automation/reports", response_class=HTMLResponse)
async def automation_reports_page(request: Request, outcome: str = "", since: str = "", until: str = "", domain: str = ""):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    f, err = _report_filters(outcome, since, until, domain)
    rows = [] if err else await run_in_threadpool(lambda: db.list_case_reports(org_id, **f))
    return _page(request, "automation_reports.html", {
        "rows": rows, "error": err, "f": {"outcome": outcome, "since": since, "until": until, "domain": domain},
        "can_export": "report.export" in perms, "stats": await run_in_threadpool(db.automation_case_stats, org_id)})


@app.get("/automation/reports/{case_id}", response_class=HTMLResponse)
async def automation_report_page(request: Request, case_id: int):
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    rep = await run_in_threadpool(_case_report, org_id, case_id)
    if rep is None:
        return JSONResponse({"error": "case not found"}, status_code=404)
    return _page(request, "automation_report.html", {"r": rep, "can_export": "report.export" in perms})


@app.get("/api/automation/cases/{case_id}/report")
async def api_automation_case_report(request: Request, case_id: int, format: str = ""):
    """The case report as JSON for the page; ?format=json or ?format=pdf downloads it (report.export, audited)."""
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    if format and format not in ("json", "pdf"):
        return JSONResponse({"error": "format must be json or pdf"}, status_code=400)
    if format:
        denied = await _require_perm(request, "report.export")
        if denied:
            return denied
    org_id, _, _ = _actor(request)
    rep = await run_in_threadpool(_case_report, org_id, case_id)
    if rep is None:
        return JSONResponse({"error": "case not found"}, status_code=404)
    if not format:
        return {"report": rep, "error": None}
    await _audit(request, "automation.report_export", target_type="automation_case", target_id=str(case_id),
                 detail={"format": format, "outcome": rep["summary"]["outcome"], "iocs": len(rep["iocs"])})
    name = f"failsafe-case-{case_id}-report"
    if format == "json":
        return Response(json.dumps(rep, indent=2), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    pdf = await run_in_threadpool(auto_report.render_pdf, rep)
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}.pdf"'})


# ---------------------------------------------------------------- automation (SOAR): workflow map (T15)

@app.get("/automation/workflow", response_class=HTMLResponse)
async def automation_workflow_page(request: Request, case: str = "", run: str = ""):
    """Workflow map (v14 A4): the organisation's workflow graph; with ?case=N the case's run on it, live while it runs;
    edit mode (automation.manage) adds, connects, configures and saves nodes as a new version, and test-runs it."""
    denied = await _require_perm(request, "automation.view")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    case_id = int(case) if case.isdigit() and len(case) < 12 else None
    run_id = int(run) if run.isdigit() and len(run) < 12 else None
    if case_id and not await run_in_threadpool(db.get_automation_case, org_id, case_id):
        return JSONResponse({"error": "case not found"}, status_code=404)
    versions = await run_in_threadpool(db.list_workflow_versions, org_id)
    return _page(request, "automation_workflow.html", {
        "case_id": case_id, "run_id": run_id, "workflow": await run_in_threadpool(_org_workflow, org_id),
        "versions": versions, "node_types": auto_workflow.node_types(), "fixtures": _workflow_test_fixtures(),
        "can_edit": "automation.manage" in perms})


# ---------------------------------------------------------------- organisation, domain verification, users, roles & audit

@app.get("/api/org")
async def api_org_get(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    org = await run_in_threadpool(db.get_org, org_id)
    show_tokens = bool(perms & {"domain.manage", "domain.verify"})
    doms = [_format_org_domain(d, show_token=show_tokens) for d in await run_in_threadpool(db.list_org_domains, org_id)]
    return {"org": org, "domains": doms, "error": None}


@app.patch("/api/org")
async def api_org_update(request: Request):
    denied = await _require_perm(request, "settings.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    body = await _json_object(request)
    if not body or not isinstance(body.get("name"), str):
        return JSONResponse({"error": 'send JSON like {"name": "Acme Corp"}'}, status_code=400)
    new_name = body["name"].strip()
    if len(new_name) < 2 or len(new_name) > 80:
        return JSONResponse({"error": "organisation name must be 2–80 characters"}, status_code=400)
    if not await run_in_threadpool(db.update_org_name, org_id, new_name):
        return JSONResponse({"error": "could not update organisation name"}, status_code=500)
    await _audit(request, "org.update", target_type="org", target_id=str(org_id), detail={"name": new_name})
    return {"org": await run_in_threadpool(db.get_org, org_id), "error": None}


@app.get("/api/org/domains")
async def api_org_domains_list(request: Request):
    denied = await _require_perm(request, "domain.view")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    show_tokens = bool(perms & {"domain.manage", "domain.verify"})
    doms = [_format_org_domain(d, show_token=show_tokens) for d in await run_in_threadpool(db.list_org_domains, org_id)]
    return {"domains": doms, "error": None}


@app.post("/api/org/domains")
async def api_org_domains_add(request: Request):
    denied = await _require_perm(request, "domain.manage")
    if denied:
        return denied
    org_id, user, _ = _actor(request)
    domain, _raw, bad = await _json_domain(request, "add")
    if bad:
        return bad
    token = smtp_demo.make_domain_verify_token()
    created, err = await run_in_threadpool(
        lambda: db.add_org_domain(org_id, domain, token, status="pending", created_by=user["id"] if user else None)
    )
    if not created:
        status = 409 if (err and "already" in err) else 500
        return JSONResponse({"error": err or "could not register domain"}, status_code=status)
    await _audit(request, "domain.add", target_type="domain", target_id=domain)
    return JSONResponse({"domain": _format_org_domain(created, show_token=True), "error": None}, status_code=201)


@app.post("/api/org/domains/{domain}/verify")
async def api_org_domains_verify(domain: str, request: Request):
    denied = await _require_perm(request, "domain.verify")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    norm, err = _domain_input(domain, "verify")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    dom_row = await run_in_threadpool(db.get_org_domain, org_id, norm)
    if not dom_row:
        return JSONResponse({"error": f"{norm} is not registered in this organisation"}, status_code=404)
    res = await run_in_threadpool(smtp_demo.verify_domain_txt, norm, dom_row["verify_token"])
    if res.get("verified"):
        updated = await run_in_threadpool(lambda: db.set_domain_verification(org_id, norm, status="verified"))
        await _audit(request, "domain.verify.success", target_type="domain", target_id=norm)
        # Run initial baseline posture scan once ownership is proven
        await _scan_and_save(norm, org_id=org_id)
        return {"verified": True, "domain": _format_org_domain(updated, show_token=True), "error": None}
    status = dom_row["status"]
    if res.get("definitive_missing"):
        status = "verification_lost" if status in {"verified", "verification_lost"} else "failed"
    updated = await run_in_threadpool(
        lambda: db.set_domain_verification(org_id, norm, status=status, error=res.get("error"))
    )
    if status == "verification_lost":
        await run_in_threadpool(lambda: db.update_watch(norm, org_id=org_id, enabled=False))
    await _audit(
        request, "domain.verify.failure", target_type="domain", target_id=norm,
        detail={"reason": res.get("error")},
    )
    return JSONResponse(
        {"verified": False, "domain": _format_org_domain(updated, show_token=True), "error": res.get("error")},
        status_code=422,
    )


@app.delete("/api/org/domains/{domain}")
async def api_org_domains_remove(domain: str, request: Request):
    denied = await _require_perm(request, "domain.manage")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    norm, err = _domain_input(domain, "remove")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    dom_row = await run_in_threadpool(db.get_org_domain, org_id, norm)
    if not dom_row:
        return JSONResponse({"error": f"{norm} is not registered in this organisation"}, status_code=404)
    users = await run_in_threadpool(db.list_org_users, org_id)
    in_use = [u["email"] for u in users if not u["disabled"] and (u.get("email") or "").lower().endswith("@" + norm)]
    if in_use:
        return JSONResponse(
            {"error": f"Cannot remove {norm} while active organisation users authenticate with '@{norm}' emails."},
            status_code=409,
        )
    if not await run_in_threadpool(db.remove_org_domain, org_id, norm):
        return JSONResponse({"error": "could not remove domain"}, status_code=500)
    await _audit(request, "domain.remove", target_type="domain", target_id=norm)
    return {"domain": norm, "removed": True, "error": None}


@app.get("/api/org/users")
async def api_org_users_list(request: Request):
    denied = await _require_perm(request, "user.manage")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    users = await run_in_threadpool(db.list_org_users, org_id)
    roles = await run_in_threadpool(db.list_roles, org_id)
    assignable = [
        {"id": r["id"], "name": r["name"], "slug": r["slug"], "description": r.get("description") or ""}
        for r in roles
        if rbac.check_grant_ceiling(perms, r["permissions"]) is None
    ]
    return {"users": users, "assignable_roles": assignable, "error": None}


@app.post("/api/org/users")
async def api_org_users_create(request: Request):
    denied = await _require_perm(request, "user.manage")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    clean_email, email_err = await run_in_threadpool(auth.validate_org_email, org_id, body.get("email"))
    if email_err:
        return JSONResponse({"error": email_err}, status_code=422)
    disp = str(body.get("display_name") or "").strip()[:80]
    raw_role_id = body.get("role_id")
    if raw_role_id in (None, ""):
        role = await run_in_threadpool(db.get_role_by_slug, org_id, "read_only")
    else:
        try:
            rid = int(raw_role_id)
        except (TypeError, ValueError):
            return JSONResponse({"error": "role_id must be an integer"}, status_code=400)
        role = await run_in_threadpool(db.get_role, org_id, rid)
        if not role:
            return JSONResponse({"error": "role not found in this organisation"}, status_code=404)
    if not role:
        return JSONResponse({"error": "default Read-only role not available"}, status_code=500)
    ceiling_err = rbac.check_grant_ceiling(perms, role["permissions"])
    if ceiling_err:
        await _audit(
            request, "authz.escalation_blocked", target_type="role", target_id=str(role["id"]),
            detail={"email": clean_email, "role": role["name"]},
        )
        return JSONResponse({"error": ceiling_err}, status_code=403)

    one_time_pw = secrets.token_urlsafe(18)
    pw_hash = await run_in_threadpool(auth.hash_password, one_time_pw)
    with_invite = bool(body.get("create_invite", True))
    raw_invite, inv_hash, inv_exp = auth.make_invite_token() if with_invite else (None, None, None)
    created, db_err = await run_in_threadpool(
        lambda: db.create_org_user(
            org_id, clean_email, disp, pw_hash,
            role_id=role["id"], must_change_password=True,
            invite_token_hash=inv_hash, invite_expires_at=inv_exp,
        )
    )
    if not created:
        status = 409 if (db_err and "already" in db_err) else 500
        return JSONResponse({"error": db_err or "could not create user"}, status_code=status)
    await _audit(
        request, "user.create", target_type="user", target_id=str(created["id"]),
        detail={"email": clean_email, "role": role["name"], "invite_issued": with_invite},
    )
    return JSONResponse({
        "user": {
            "id": created["id"],
            "email": created["email"],
            "display_name": created["display_name"],
            "role_id": role["id"],
            "role_name": role["name"],
            "must_change_password": bool(created["must_change_password"]),
            "disabled": False,
        },
        "one_time_password": one_time_pw,
        "invite_url": f"/invite/{raw_invite}" if raw_invite else None,
        "invite_expires_in_seconds": auth.INVITE_TTL_SECONDS if raw_invite else None,
        "error": None,
    }, status_code=201)


@app.patch("/api/org/users/{user_id}")
async def api_org_users_update(user_id: int, request: Request):
    denied = await _require_perm(request, "user.manage")
    if denied:
        return denied
    org_id, actor, perms = _actor(request)
    target = await run_in_threadpool(lambda: db.get_user_by_id(user_id, org_id=org_id))
    if not target:
        return JSONResponse({"error": "user not found in this organisation"}, status_code=404)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)

    target_perms = await run_in_threadpool(db.user_permissions, target["id"])
    # Separation of duties: cannot modify an account that holds permissions the actor does not hold
    target_ceiling = rbac.check_grant_ceiling(perms, target_perms)
    if target_ceiling:
        await _audit(
            request, "authz.escalation_blocked", target_type="user", target_id=str(target["id"]),
            detail={"reason": "target holds permissions above actor"},
        )
        return JSONResponse({"error": "cannot modify a user holding permissions you do not hold"}, status_code=403)

    if "role_id" in body and body["role_id"] is not None:
        try:
            new_role_id = int(body["role_id"])
        except (TypeError, ValueError):
            return JSONResponse({"error": "role_id must be an integer"}, status_code=400)
        if new_role_id != target["role_id"]:
            if actor and target["id"] == actor["id"]:
                await _audit(request, "authz.escalation_blocked", target_type="user", target_id=str(target["id"]),
                             detail={"reason": "self_role_change"})
                return JSONResponse({"error": "you cannot change your own role"}, status_code=403)
            new_role = await run_in_threadpool(db.get_role, org_id, new_role_id)
            if not new_role:
                return JSONResponse({"error": "role not found in this organisation"}, status_code=404)
            ceiling_err = rbac.check_grant_ceiling(perms, new_role["permissions"])
            if ceiling_err:
                await _audit(request, "authz.escalation_blocked", target_type="role", target_id=str(new_role_id),
                             detail={"target_user_id": target["id"], "role": new_role["name"]})
                return JSONResponse({"error": ceiling_err}, status_code=403)
            if rbac.is_full_owner_permissions(target_perms) and not rbac.is_full_owner_permissions(new_role["permissions"]):
                other_owners = await run_in_threadpool(
                    lambda: db.count_active_owners(org_id, exclude_user_id=target["id"])
                )
                if other_owners == 0:
                    return JSONResponse({"error": "cannot demote the organisation's last active Org owner"}, status_code=409)
            if not await run_in_threadpool(db.set_user_role, org_id, target["id"], new_role["id"]):
                return JSONResponse({"error": "could not update user role"}, status_code=500)
            await _audit(
                request, "user.role_change", target_type="user", target_id=str(target["id"]),
                detail={"email": target["email"], "new_role": new_role["name"]},
            )

    if "disabled" in body:
        if not isinstance(body["disabled"], bool):
            return JSONResponse({"error": "disabled must be true or false"}, status_code=400)
        if body["disabled"] and actor and target["id"] == actor["id"]:
            return JSONResponse({"error": "you cannot disable your own account"}, status_code=403)
        if body["disabled"] and rbac.is_full_owner_permissions(target_perms):
            other_owners = await run_in_threadpool(
                lambda: db.count_active_owners(org_id, exclude_user_id=target["id"])
            )
            if other_owners == 0:
                return JSONResponse({"error": "cannot disable the organisation's last active Org owner"}, status_code=409)
        if not await run_in_threadpool(db.set_user_disabled, org_id, target["id"], body["disabled"]):
            return JSONResponse({"error": "could not update account status"}, status_code=500)
        await _audit(
            request, "user.disable" if body["disabled"] else "user.enable",
            target_type="user", target_id=str(target["id"]), detail={"email": target["email"]},
        )

    if "display_name" in body:
        if not isinstance(body["display_name"], str):
            return JSONResponse({"error": "display_name must be text"}, status_code=400)
        new_name = " ".join(body["display_name"].split())[:80]
        if not await run_in_threadpool(db.set_user_display_name, org_id, target["id"], new_name):
            return JSONResponse({"error": "could not update display name"}, status_code=500)
        await _audit(request, "user.rename", target_type="user", target_id=str(target["id"]),
                     detail={"email": target["email"]})

    users = await run_in_threadpool(db.list_org_users, org_id)
    updated_user = next((u for u in users if u["id"] == target["id"]), None)
    return {"user": updated_user, "error": None}


@app.post("/api/org/users/{user_id}/reset-password")
async def api_org_users_reset_password(user_id: int, request: Request):
    denied = await _require_perm(request, "user.manage")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    target = await run_in_threadpool(lambda: db.get_user_by_id(user_id, org_id=org_id))
    if not target:
        return JSONResponse({"error": "user not found in this organisation"}, status_code=404)
    target_perms = await run_in_threadpool(db.user_permissions, target["id"])
    if rbac.check_grant_ceiling(perms, target_perms):
        return JSONResponse({"error": "cannot reset password for a user holding permissions you do not hold"}, status_code=403)
    one_time_pw = secrets.token_urlsafe(18)
    pw_hash = await run_in_threadpool(auth.hash_password, one_time_pw)
    raw_invite, inv_hash, inv_exp = auth.make_invite_token()
    ok = await run_in_threadpool(
        lambda: db.reset_org_user_password(
            org_id, target["id"], pw_hash, invite_token_hash=inv_hash, invite_expires_at=inv_exp
        )
    )
    if not ok:
        return JSONResponse({"error": "could not reset user password"}, status_code=500)
    await _audit(request, "user.password_reset", target_type="user", target_id=str(target["id"]),
                 detail={"email": target["email"]})
    return {
        "user_id": target["id"],
        "email": target["email"],
        "one_time_password": one_time_pw,
        "invite_url": f"/invite/{raw_invite}",
        "error": None,
    }


@app.post("/api/org/users/{user_id}/revoke-sessions")
async def api_org_users_revoke_sessions(user_id: int, request: Request):
    denied = await _require_perm(request, "user.manage")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    target = await run_in_threadpool(lambda: db.get_user_by_id(user_id, org_id=org_id))
    if not target:
        return JSONResponse({"error": "user not found in this organisation"}, status_code=404)
    target_perms = await run_in_threadpool(db.user_permissions, target["id"])
    if rbac.check_grant_ceiling(perms, target_perms):
        return JSONResponse({"error": "cannot revoke sessions for a user holding permissions you do not hold"}, status_code=403)
    await run_in_threadpool(db.delete_user_sessions, target["id"])
    await _audit(request, "user.sessions_revoked", target_type="user", target_id=str(target["id"]),
                 detail={"email": target["email"]})
    return {"user_id": target["id"], "revoked": True, "error": None}


@app.get("/api/org/roles")
async def api_org_roles_list(request: Request):
    org_id, _, perms = _actor(request)
    if not (perms & {"role.manage", "user.manage"}):
        return await _require_perm(request, "role.manage")
    roles = await run_in_threadpool(db.list_roles, org_id)
    for r in roles:
        r["editable"] = ("role.manage" in perms) and (rbac.check_grant_ceiling(perms, r["permissions"]) is None)
    return {
        "roles": roles,
        "permission_groups": [
            {"group": g, "permissions": [{"key": k, "description": d} for k, d in items]}
            for g, items in rbac.PERMISSION_GROUPS
        ],
        "actor_permissions": sorted(perms),
        "error": None,
    }


@app.post("/api/org/roles")
async def api_org_roles_create(request: Request):
    denied = await _require_perm(request, "role.manage")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    raw_name = str(body.get("name") or "").strip()
    if not rbac.ROLE_NAME_RE.match(raw_name):
        return JSONResponse({"error": "role name must be 2–48 characters (letters, digits, spaces, '/', '_', '-', '.')"}, status_code=400)
    cleaned_perms, perm_err = rbac.validate_permissions(body.get("permissions"))
    if perm_err or cleaned_perms is None:
        return JSONResponse({"error": perm_err or "invalid permissions"}, status_code=400)
    ceiling_err = rbac.check_grant_ceiling(perms, cleaned_perms)
    if ceiling_err:
        await _audit(request, "authz.escalation_blocked", target_type="role", target_id=raw_name,
                     detail={"requested_permissions": list(cleaned_perms)})
        return JSONResponse({"error": ceiling_err}, status_code=403)
    desc = str(body.get("description") or "").strip()[:300]
    slug = rbac.slugify_role(raw_name)
    created, db_err = await run_in_threadpool(
        lambda: db.create_role(org_id, raw_name, slug, desc, cleaned_perms)
    )
    if not created:
        status = 409 if (db_err and "already" in db_err) else 500
        return JSONResponse({"error": db_err or "could not create role"}, status_code=status)
    await _audit(request, "role.create", target_type="role", target_id=str(created["id"]),
                 detail={"name": created["name"], "permissions": list(cleaned_perms)})
    return JSONResponse({"role": created, "error": None}, status_code=201)


@app.patch("/api/org/roles/{role_id}")
async def api_org_roles_update(role_id: int, request: Request):
    denied = await _require_perm(request, "role.manage")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    existing = await run_in_threadpool(db.get_role, org_id, role_id)
    if not existing:
        return JSONResponse({"error": "role not found in this organisation"}, status_code=404)
    if rbac.check_grant_ceiling(perms, existing["permissions"]):
        await _audit(request, "authz.escalation_blocked", target_type="role", target_id=str(role_id),
                     detail={"reason": "role holds permissions above actor"})
        return JSONResponse({"error": "cannot modify a role holding permissions you do not hold"}, status_code=403)
    body = await _json_object(request)
    if body is None:
        return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
    new_name = None
    if "name" in body and body["name"] is not None:
        cand_name = str(body["name"]).strip()
        if not rbac.ROLE_NAME_RE.match(cand_name):
            return JSONResponse({"error": "role name must be 2–48 valid characters"}, status_code=400)
        new_name = cand_name
    new_desc = str(body["description"]).strip()[:300] if ("description" in body and body["description"] is not None) else None
    new_perms = None
    if "permissions" in body:
        new_perms, perm_err = rbac.validate_permissions(body.get("permissions"))
        if perm_err or new_perms is None:
            return JSONResponse({"error": perm_err or "invalid permissions"}, status_code=400)
        ceiling_err = rbac.check_grant_ceiling(perms, new_perms)
        if ceiling_err:
            await _audit(request, "authz.escalation_blocked", target_type="role", target_id=str(role_id),
                         detail={"requested_permissions": list(new_perms)})
            return JSONResponse({"error": ceiling_err}, status_code=403)
        if rbac.is_full_owner_permissions(existing["permissions"]) and not rbac.is_full_owner_permissions(new_perms):
            if existing["slug"] == "org_owner":
                return JSONResponse({"error": "Org owner system role must retain all permissions"}, status_code=409)
    updated, db_err = await run_in_threadpool(
        lambda: db.update_role(org_id, role_id, name=new_name, description=new_desc, permissions=new_perms)
    )
    if not updated:
        status = 409 if (db_err and ("already" in db_err or "retain" in db_err)) else 500
        return JSONResponse({"error": db_err or "could not update role"}, status_code=status)
    await _audit(request, "role.update", target_type="role", target_id=str(role_id),
                 detail={"name": updated["name"], "permissions": updated["permissions"]})
    return {"role": updated, "error": None}


@app.delete("/api/org/roles/{role_id}")
async def api_org_roles_delete(role_id: int, request: Request):
    denied = await _require_perm(request, "role.manage")
    if denied:
        return denied
    org_id, _, perms = _actor(request)
    existing = await run_in_threadpool(db.get_role, org_id, role_id)
    if not existing:
        return JSONResponse({"error": "role not found in this organisation"}, status_code=404)
    if rbac.check_grant_ceiling(perms, existing["permissions"]):
        return JSONResponse({"error": "cannot delete a role holding permissions you do not hold"}, status_code=403)
    ok, db_err = await run_in_threadpool(db.delete_role, org_id, role_id)
    if not ok:
        status = 409 if (db_err and ("system" in db_err or "reassign" in db_err)) else 500
        return JSONResponse({"error": db_err or "could not delete role"}, status_code=status)
    await _audit(request, "role.delete", target_type="role", target_id=str(role_id), detail={"name": existing["name"]})
    return {"role_id": role_id, "deleted": True, "error": None}


@app.get("/api/org/audit")
async def api_org_audit(request: Request, action: str = "", actor: str = "", target_type: str = "", limit: int = 200):
    denied = await _require_perm(request, "audit.view")
    if denied:
        return denied
    org_id, _, _ = _actor(request)
    entries = await run_in_threadpool(
        lambda: db.list_audit_log(org_id, action=action or None, actor_email=actor or None,
                                  target_type=target_type or None, limit=limit)
    )
    return {"entries": entries, "count": len(entries), "error": None}


# Outermost ASGI middleware: protects HTTP routes, WebSocket upgrades, and CSRF enforcement.
app.add_middleware(auth.AuthMiddleware)
