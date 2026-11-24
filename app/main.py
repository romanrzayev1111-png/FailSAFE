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
import logging
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from starlette.concurrency import run_in_threadpool

from app import auth, db
from app.collector import collect, get_addresses, get_mx_addresses, get_ptr, normalize_domain, offline_info, offline_mode
from app.dashboard import mount_dashboard
from app.dmarc import organizational_domain
from app.lookalike import MARKS as LOOKALIKE_MARKS
from app.lookalike import TECHNIQUE_LABELS
from app.lookalike import apply_marks as apply_lookalike_marks
from app.lookalike import bucket as lookalike_bucket
from app.lookalike import panel_counts as lookalike_panel_counts
from app.lookalike import scan as lookalike_scan
from app.monitor import ALLOWED_INTERVALS, Monitor, interval_label, interval_options, monitor_enabled, monitor_interval, posture_report
from app.pdf_report import build_pdf
from app.roadmap import build_roadmap, executive_summary, inventory_matches
from app.rua import MAX_UPLOAD_BYTES, analyze_files
from app.simulator import simulate
from app.vendors import dkim_selector_hint, spf_includes
from app.verdict import VERDICTS, evaluate

log = logging.getLogger("failsafe")

MAX_DOMAIN_INPUT = 300
MAX_UPLOAD_FILES = 20
SESSION_COOKIE = "fs_session"
SESSION_MAX_AGE = 8 * 3600
SESSION_PATTERN = re.compile(r"[\w-]{32}", flags=re.ASCII)
SESSION_ROUTES = {"/", "/api/scan", "/api/rua", "/report", "/api/report/pdf"}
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
    try:
        yield
    finally:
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
        return RedirectResponse(f"/scan?{request.url.query}")
    if path not in SESSION_ROUTES:
        return await call_next(request)
    existing = request.cookies.get(SESSION_COOKIE, "")
    valid = SESSION_PATTERN.fullmatch(existing)
    request.state.audit_session = existing if valid else secrets.token_urlsafe(24)
    response = await call_next(request)
    if not valid or path == "/api/rua":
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


def _nav_context() -> dict:
    """Real sidebar badge counters & default report target for authenticated pages (never called on /login)."""
    try:
        inv = db.latest_global_inventory()
        unauth = int(((inv or {}).get("buckets") or {}).get("UNAUTHORIZED", {}).get("senders") or 0)
        la = db.latest_lookalike_overview()
        mail_ready = int(la.get("total_mail_ready") or 0)
        unack = db.count_unack_events()
        doms = db.portfolio(limit_domains=50)
        risk_rank = {"SPOOFABLE": 0, "MONITORED_ONLY": 1, "PARTIALLY_PROTECTED": 2, "ENFORCED": 3}
        scored = [d for d in doms if d.get("verdict")]
        scored.sort(key=lambda d: (risk_rank.get(d["verdict"], 4), d.get("score") if d.get("score") is not None else 999, d["domain"]))
        default_dom = scored[0]["domain"] if scored else (doms[0]["domain"] if doms else "")
        return {
            "unauthorized_senders": unauth,
            "mail_ready_lookalikes": mail_ready,
            "unack_drift": unack,
            "default_report_domain": default_dom,
            "primary_lookalike_domain": (la.get("primary") or {}).get("domain") or default_dom,
        }
    except Exception:
        return {
            "unauthorized_senders": 0,
            "mail_ready_lookalikes": 0,
            "unack_drift": 0,
            "default_report_domain": "",
            "primary_lookalike_domain": "",
        }


def _page(request, name, ctx=None, status_code=200):
    user = getattr(request.state, "user", None)
    nav_counts = _nav_context() if (user and name != "login.html") else None
    base = {
        "product": "FailSafe",
        "current_user": user,
        "csrf_token": getattr(request.state, "csrf_token", "") or "",
        "nav_counts": nav_counts,
    }
    return templates.TemplateResponse(request, name, {**base, **(ctx or {})}, status_code=status_code)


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

@app.get("/scan", response_class=HTMLResponse)
async def index(request: Request):
    return _page(request, "scan.html")


@app.post("/api/scan")
async def api_scan(request: Request):
    domain, raw, bad = await _json_domain(request, "scan")
    if bad:
        return bad
    result, status, _entry = await _record_scan(domain, raw, request.state.audit_session)
    return JSONResponse(result, status_code=status)


async def scan_domain(raw, session_id: str):
    domain, error = _domain_input(raw, "scan")
    if error:
        return {"error": error}, 400, None
    return await _record_scan(domain, raw, session_id)


async def _record_scan(domain: str, raw: str, session_id: str):
    started = time.monotonic()
    scan, result = await _scan_and_save(domain)
    result["scan_ms"] = int((time.monotonic() - started) * 1000)
    result["scanned_domain"] = domain
    result["input"] = raw.strip()[:MAX_DOMAIN_INPUT]
    result["records"] = {k: scan.get(k) for k in RAW_SECTIONS}
    result.update(_offline_fields(scan))
    # Provider labels (static table, offline-safe). Labels only: they never change the verdict.
    result["spf_includes"] = spf_includes(scan.get("spf"))
    result["dkim_hints"] = {k["selector"]: h["name"] for k in ((scan.get("dkim") or {}).get("found") or [])
                            if (h := dkim_selector_hint(k.get("selector")))}
    entry = await run_in_threadpool(history.save, session_id, "scan", domain, result["verdict"] or "ERROR", result)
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


OVERVIEW_RANGES = {
    "24h": 86400,
    "7d": 7 * 86400,
    "30d": 30 * 86400,
}
_PORTFOLIO_RISK_ORDER = {"SPOOFABLE": 0, "MONITORED_ONLY": 1, "PARTIALLY_PROTECTED": 2, "ENFORCED": 3}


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


def _build_overview(range_key: str) -> dict:
    now_ts = time.time()
    seconds = OVERVIEW_RANGES[range_key]
    since_iso = datetime.fromtimestamp(now_ts - seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_iso = datetime.fromtimestamp(now_ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    domains = db.portfolio()
    for d in domains:
        d.update(_lookalike_cols(db.lookalike_mail_ready(d["domain"])))
    domains.sort(key=lambda d: (
        _PORTFOLIO_RISK_ORDER.get(d["verdict"], 4),
        d["score"] if d.get("score") is not None else 999,
        d["domain"],
    ))
    counts = {v: sum(1 for d in domains if d["verdict"] == v) for v in VERDICTS}
    errors = sum(1 for d in domains if d["error"])
    scored = [d for d in domains if d.get("score") is not None and not d.get("error")]
    mean_score = round(sum(d["score"] for d in scored) / len(scored), 1) if scored else None
    worst = min(scored, key=lambda d: (d["score"], _PORTFOLIO_RISK_ORDER.get(d["verdict"], 4), d["domain"])) if scored else None
    worst_obj = {"domain": worst["domain"], "score": worst["score"], "verdict": worst["verdict"]} if worst else None
    last_scan_at = max((d["scanned_at"] for d in domains if d.get("scanned_at")), default=None)

    # Trend series: primary watched domain (worst posture first), else worst portfolio domain with >=2 scans
    watches = db.list_watches()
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
        raw_scans = list(reversed(db.scan_history_since(trend_domain, since_iso, limit=500)))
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
    events = db.list_events(since=since_iso, limit=200)
    events.sort(key=lambda ev: (
        1 if ev.get("acknowledged_at") else 0,
        SEVERITIES.index(ev["severity"]) if ev["severity"] in SEVERITIES else 9,
        -int(datetime.strptime(ev["detected_at"], "%Y-%m-%dT%H:%M:%SZ").timestamp()),
    ))
    unack_in_range = [ev for ev in events if not ev.get("acknowledged_at")]
    unack_total = db.count_unack_events()

    inv = db.latest_global_inventory()
    rua = _rua_summary(inv)
    lookalikes = db.latest_lookalike_overview()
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
async def api_overview(range: str = "24h"):
    key = (range or "24h").strip().lower()
    if key not in OVERVIEW_RANGES:
        return JSONResponse({"error": f"range must be one of {', '.join(OVERVIEW_RANGES)}"}, status_code=400)
    return await run_in_threadpool(_build_overview, key)


@app.get("/api/rua/latest")
async def api_rua_latest():
    inv = await run_in_threadpool(db.latest_global_inventory)
    if inv and not inv.get("error"):
        total = int(inv.get("total_volume") or 0)
        passed = int(inv.get("pass_volume") or 0)
        inv = {**inv, "pass_rate_pct": (passed / total * 100.0) if total else None}
    return {"inventory": inv, "error": None}


@app.get("/api/dashboard")
async def api_dashboard():
    domains = await run_in_threadpool(db.portfolio)
    for d in domains:
        d.update(_lookalike_cols(await run_in_threadpool(db.lookalike_mail_ready, d["domain"])))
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
    result["offline"] = offline_mode()
    if result["error"]:
        return result, 422, None
    subject = ", ".join(result["policy_domains"]) or "RUA"
    await run_in_threadpool(db.save_inventory, session_id, result)
    entry = await run_in_threadpool(history.save, session_id, "rua", subject, f"{result['total_volume']:,} messages", result)
    return result, 200, entry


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
    session_id = request.state.audit_session
    verdict, _status, _entry = await _record_scan(name, domain, session_id)
    if verdict["error"]:
        ctx.update(domain=name, error=f"The scan of {name} failed: {verdict['error']}")
        return _page(request, "report.html", ctx, status_code=502)
    entry = await run_in_threadpool(history.latest, session_id, "rua")
    inv = entry["payload"] if entry else await run_in_threadpool(db.load_inventory, session_id, SESSION_MAX_AGE)
    if inv is None and inventory == "any":
        inv = await run_in_threadpool(db.latest_global_inventory)
    plan = build_roadmap(verdict, inventory=inv, force_inventory=(inventory == "any"))
    used = inv if plan["inventory_used"] else None
    ctx.update(domain=name, verdict=verdict, roadmap=plan, inventory=used,
               lookalike=await run_in_threadpool(db.lookalike_report, name),
               summary=executive_summary(verdict, plan, used),
               mismatch=bool(used) and not inventory_matches(name, used), **_offline_fields(verdict))
    return _page(request, "report.html", ctx)


@app.get("/api/report/pdf")
async def api_report_pdf(request: Request, domain: str = "", inventory: str = ""):
    """Direct protected PDF audit report download (uses app/pdf_report.py)."""
    name, err = normalize_domain(domain) if domain.strip() else (None, "no domain given")
    if err or len(domain) > MAX_DOMAIN_INPUT:
        return JSONResponse({"error": "enter a valid domain name"}, status_code=400)
    session_id = request.state.audit_session
    verdict, _status, _entry = await _record_scan(name, domain, session_id)
    if verdict["error"]:
        return JSONResponse({"error": f"The scan of {name} failed: {verdict['error']}"}, status_code=502)
    entry = await run_in_threadpool(history.latest, session_id, "rua")
    inv = entry["payload"] if entry else await run_in_threadpool(db.load_inventory, session_id, SESSION_MAX_AGE)
    if inv is None and inventory == "any":
        inv = await run_in_threadpool(db.latest_global_inventory)
    plan = build_roadmap(verdict, inventory=inv, force_inventory=(inventory == "any"))
    used = inv if plan["inventory_used"] else None
    pdf_bytes = await run_in_threadpool(build_pdf, verdict, plan, date.today(), used)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="failsafe-{name}.pdf"'},
    )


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
async def api_changes(domain: str = "", severity: str = "", since: str = "", until: str = "", limit: int = 100,
                      changed_within: int = 86400):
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
    events = await run_in_threadpool(db.list_events, name, sevs or None, since_iso, until_iso, max(1, min(limit, 1000)))
    events.sort(key=lambda e: (1 if e.get("acknowledged_at") else 0,          # unacknowledged first
                               SEVERITIES.index(e["severity"]) if e["severity"] in SEVERITIES else 9,
                               -int(datetime.strptime(e["detected_at"], "%Y-%m-%dT%H:%M:%SZ").timestamp())))
    # Row marker: posture changed within this window. (Changed *at the latest scan* would vanish at the next
    # routine re-scan, which with a short demo interval is seconds later.)
    window = max(60, min(changed_within, 90 * 86400))
    cutoff = datetime.fromtimestamp(time.time() - window, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    changed = await run_in_threadpool(db.domains_with_events_since, cutoff)
    return {"events": events, "count": len(events), "changed_domains": changed, "changed_within_seconds": window,
            "monitor": _monitor_status()}


@app.get("/api/monitor")
async def api_monitor_list():
    return {"monitored": await run_in_threadpool(db.list_monitored), "monitor": _monitor_status()}


@app.post("/api/monitor")
async def api_monitor(request: Request):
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
    ok = await run_in_threadpool(db.add_monitored if action == "add" else db.remove_monitored, domain)
    if not ok:
        return JSONResponse({"error": "could not update the monitoring list"}, status_code=500)
    return {"domain": domain, "action": action, "monitored": await run_in_threadpool(db.list_monitored),
            "monitor": _monitor_status()}


@app.get("/api/posture")
async def api_posture(period: int = 86400):
    report = await run_in_threadpool(posture_report, max(60, min(period, 90 * 86400)))
    report["monitor"] = _monitor_status()
    return report


# ---------------------------------------------------------------- watches (scheduled monitoring per domain)

LABEL_MAX = 60


def _iso_ts(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


def _lookalike_cols(la: dict | None) -> dict:
    """/dashboard "Lookalikes" columns: MAIL-READY count of the latest lookalike scan, None if never checked."""
    return {"lookalikes_mail_ready": la["mail_ready"] if la else None,
            "lookalikes_checked_at": la["checked_at"] if la else None}


def _watch_row(w: dict, now: float) -> dict:
    default = monitor_interval()
    interval = w["interval_seconds"] or default
    latest = db.latest_scan(w["domain"])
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
            **_lookalike_cols(db.lookalike_mail_ready(w["domain"])), "error": None}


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


async def _watch_or_404(domain: str):
    name, err = _domain_input(domain, "watch")
    if err:
        return None, None, JSONResponse({"error": err}, status_code=400)
    watch = await run_in_threadpool(db.get_watch, name)
    if not watch:
        return name, None, JSONResponse({"error": f"{name} is not watched"}, status_code=404)
    return name, watch, None


@app.get("/api/watches")
async def api_watches():
    now = time.time()
    watches = await run_in_threadpool(db.list_watches)
    rows = [await run_in_threadpool(_watch_row, w, now) for w in watches]
    return {"watches": rows, "intervals": interval_options(), "default_interval_seconds": monitor_interval(),
            "now": _iso_ts(now), "monitor": _monitor_status(), "error": None}


@app.post("/api/watches")
async def api_watch_add(request: Request):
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
    if await run_in_threadpool(db.get_watch, domain):
        return JSONResponse({"error": f"{domain} is already watched"}, status_code=409)
    if not await run_in_threadpool(db.add_watch, domain, label, interval, lookalikes):
        return JSONResponse({"error": "could not save the watch"}, status_code=500)
    watch = await run_in_threadpool(db.get_watch, domain)
    return JSONResponse(await run_in_threadpool(_watch_row, watch, time.time()), status_code=201)


@app.patch("/api/watches/{domain}")
async def api_watch_update(domain: str, request: Request):
    name, watch, bad = await _watch_or_404(domain)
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
        fields["enabled"] = body["enabled"]
        if body["enabled"] and not watch["enabled"]:
            fields["next_run_at"] = now                                          # resume: run at the next tick
    if "lookalikes_enabled" in body:
        if not isinstance(body["lookalikes_enabled"], bool):
            return JSONResponse({"error": "lookalikes_enabled must be true or false"}, status_code=400)
        fields["lookalikes_enabled"] = body["lookalikes_enabled"]
    if not await run_in_threadpool(lambda: db.update_watch(name, **fields)):
        return JSONResponse({"error": "could not update the watch"}, status_code=500)
    return await run_in_threadpool(_watch_row, await run_in_threadpool(db.get_watch, name), time.time())


@app.delete("/api/watches/{domain}")
async def api_watch_delete(domain: str):
    name, _watch, bad = await _watch_or_404(domain)
    if bad:
        return bad
    if not await run_in_threadpool(db.remove_monitored, name):
        return JSONResponse({"error": "could not remove the watch"}, status_code=500)
    return {"domain": name, "removed": True, "scan_history_kept": True, "error": None}


@app.post("/api/watches/{domain}/run")
async def api_watch_run(domain: str):
    name, _watch, bad = await _watch_or_404(domain)
    if bad:
        return bad
    if monitor is None:
        return JSONResponse({"error": "monitoring is off (FAILSAFE_MONITOR=0); use the scan page instead"},
                            status_code=409)
    result = await monitor.run_watch(name, force=True)          # same claim as scheduled runs
    if result.get("skipped"):
        return JSONResponse({"error": f"{name} is already being scanned"}, status_code=409)
    row = await run_in_threadpool(_watch_row, await run_in_threadpool(db.get_watch, name), time.time())
    row.update(run_error=result.get("error"), events=len(result.get("events") or []))
    return row


@app.get("/api/watches/{domain}/history")
async def api_watch_history(domain: str, limit: int = 200):
    name, err = _domain_input(domain, "show")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    limit = max(1, min(limit, 1000))
    scans = await run_in_threadpool(db.scan_history, name, limit)
    events = await run_in_threadpool(db.list_events, name, None, None, None, limit)
    return {"domain": name, "watched": bool(await run_in_threadpool(db.get_watch, name)),
            "scans": [{"id": s["id"], "scanned_at": s["scanned_at"], "verdict": s["verdict"], "score": s["score"],
                       "policy": s["policy"], "error": s["error"], "seeded": s["seeded"], "offline": s["offline"]}
                      for s in reversed(scans)],                 # oldest -> newest, ready to chart
            "events": events, "error": None}


@app.post("/api/events/{event_id}/ack")
async def api_event_ack(event_id: int):
    event = await run_in_threadpool(db.ack_event, event_id)
    if not event:
        return JSONResponse({"error": f"no change event {event_id}"}, status_code=404)
    return {"event": event, "error": None}


# ---------------------------------------------------------------- lookalike domains

LOOKALIKE_NOTE_MAX = 200


async def _with_marks(org: str, result: dict) -> dict:
    marks = await run_in_threadpool(db.lookalike_marks, org)
    return apply_lookalike_marks(result, marks)


@app.post("/api/lookalike")
async def api_lookalike(request: Request):
    domain, _raw, bad = await _json_domain(request, "check")
    if bad:
        return bad
    org = organizational_domain(domain)
    result = await run_in_threadpool(lookalike_scan, domain)
    if result["error"]:
        # offline and not cached -> 404; a failed live scan -> 502. Never a made-up result.
        return JSONResponse(result, status_code=404 if result.get("offline") else 502)
    await run_in_threadpool(db.save_lookalike_scan, org, result)
    return await _with_marks(org, result)


@app.get("/api/lookalike/{domain}")
async def api_lookalike_latest(domain: str):
    name, err = _domain_input(domain, "show")
    if err:
        return JSONResponse({"error": err}, status_code=400)
    org = organizational_domain(name)
    stored = await run_in_threadpool(db.latest_lookalike_scan, org)
    if not stored:
        return JSONResponse({"domain": org, "error": f"no lookalike scan stored for {org}; POST /api/lookalike first"},
                            status_code=404)
    return await _with_marks(org, stored)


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
    org, cand, body, bad = await _mark_body(request)
    if bad:
        return bad
    mark = body.get("mark")
    if mark not in LOOKALIKE_MARKS:
        return JSONResponse({"error": "mark must be 'owned' or 'known'"}, status_code=400)
    note = body.get("note")
    if note is not None and not isinstance(note, str):
        return JSONResponse({"error": "note must be text"}, status_code=400)
    note = (note or "").strip() or None
    if note and len(note) > LOOKALIKE_NOTE_MAX:
        return JSONResponse({"error": f"note is longer than {LOOKALIKE_NOTE_MAX} characters"}, status_code=400)
    if cand == org:
        return JSONResponse({"error": "the candidate is the domain itself"}, status_code=400)
    if not await run_in_threadpool(db.set_lookalike_mark, org, cand, mark, note):
        return JSONResponse({"error": "could not save the mark"}, status_code=500)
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


async def _lookalike_ctx(domain: str, *, run: bool = False) -> tuple[dict, int]:
    """Context for templates/_lookalike_results.html: the stored scan (or a fresh run) with marks applied."""
    ctx = {"la_domain": None, "la_result": None, "la_error": None, "la_panel": None, "la_age": None}
    if not domain.strip():
        return ctx, 200
    name, err = _domain_input(domain, "check")
    if err:
        ctx["la_error"] = err
        return ctx, 400
    org = organizational_domain(name)
    ctx["la_domain"] = org
    status = 200
    if run:
        result = await run_in_threadpool(lookalike_scan, name)
        if result["error"]:
            ctx["la_error"] = result["error"]
            return ctx, 404 if result.get("offline") else 502
        await run_in_threadpool(db.save_lookalike_scan, org, result)
    stored = await run_in_threadpool(db.latest_lookalike_scan, org)
    if stored:
        result = await _with_marks(org, stored)
        ctx.update(la_result=result, la_panel=lookalike_panel_counts(result), la_age=_age(stored.get("stored_at")))
    return ctx, status


@app.get("/lookalike", response_class=HTMLResponse)
async def lookalike_page(request: Request, domain: str = "", embed: str = ""):
    ctx, _status = await _lookalike_ctx(domain)
    return _page(request, "lookalike.html", {**ctx, "input": domain.strip()[:MAX_DOMAIN_INPUT], "embed": embed == "1"})


@app.get("/lookalike/results", response_class=HTMLResponse)
async def lookalike_results(request: Request, domain: str = ""):
    ctx, status = await _lookalike_ctx(domain)
    return _page(request, "_lookalike_results.html", ctx, status_code=status)


@app.post("/lookalike/results", response_class=HTMLResponse)
async def lookalike_run(request: Request, domain: str = ""):
    """Runs the check (offline: reads the cache) and returns the results fragment."""
    ctx, status = await _lookalike_ctx(domain, run=True)
    return _page(request, "_lookalike_results.html", ctx, status_code=status)


@app.delete("/api/lookalike/mark")
async def api_lookalike_unmark(request: Request):
    org, cand, _body, bad = await _mark_body(request)
    if bad:
        return bad
    if not await run_in_threadpool(db.remove_lookalike_mark, org, cand):
        return JSONResponse({"error": f"{cand} is not marked for {org}"}, status_code=404)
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
                          user_error: str | None = None, status_code: int = 200) -> Response:
    user = request.state.user
    active_sessions = await run_in_threadpool(db.count_user_sessions, user["id"], now=time.time())
    return _page(
        request,
        "account.html",
        {
            "first_login": first_login or bool(user and user.get("must_change_password")),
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
        newly_locked = await run_in_threadpool(auth.record_login_failure, client_ip, username)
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
    raw_token = request.cookies.get(auth.AUTH_COOKIE_NAME)
    await run_in_threadpool(auth.invalidate_session, raw_token)
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(auth.AUTH_COOKIE_NAME, path="/")
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@app.get("/account", response_class=HTMLResponse)
async def account_page(request: Request, first_login: str = "", saved: str = ""):
    msg = None
    if saved == "password":
        msg = "Password updated. All other sessions have been signed out."
    elif saved == "username":
        msg = "Username updated."
    return await _render_account(request, first_login=(first_login == "1"), success=msg)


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
    return RedirectResponse("/account?saved=username", status_code=303)


# Mount the NiceGUI app last: its catch-all at / must not shadow the routes above.
mount_dashboard(app, history, scan_domain, analyze_rua)
# Outermost ASGI middleware: protects HTTP routes, NiceGUI pages, WebSocket upgrades, and Socket.IO polling.
app.add_middleware(auth.AuthMiddleware)
