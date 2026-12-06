"""Continuous monitoring: periodic re-scans, drift detection, posture reports.

- detect_changes(prev, new) is pure: two scans in, a list of change events out.
- rescan_domain() runs one scan, stores it, compares it with the previous scan and stores
  the events.
- Monitor is an asyncio background task (stdlib only) started from the FastAPI lifespan.
  It catches everything: a failed scan, a database error or a bug in a cycle is logged and
  the loop carries on, so it can never take the web app down. Scans run on their own
  small thread pool, separate from the pool that serves interactive requests.
- posture_report() is the periodic report: verdict counts now, changes in the period,
  regressions, and the domains closest to enforcement.

- Watches: every monitored domain is a watch with its own interval (NULL = the env default),
  label and enabled flag. A tick loop runs the due ones. Each run first claims the watch with an
  atomic UPDATE (db.claim_watch), so --reload twins or two workers never run the same watch twice.
  Success: next run = now + interval +/- 5% jitter. Failure: retry after
  min(interval, 60 s * 2^(failures-1)), i.e. 60, 120, 240 ... s; the 3rd consecutive failure writes one
  SCAN_FAILING event and the next success writes SCAN_RECOVERED.
- Lookalikes: a watch with lookalikes_enabled also runs a lookalike scan (app.lookalike) inside the same
  claim, at most every FAILSAFE_LOOKALIKE_INTERVAL seconds. A failed lookalike scan does not fail the watch.
  Each such scan is compared with the previously stored lookalike scan of the domain (manual, scheduled or
  seeded): LOOKALIKE_NEW (a name that did not resolve now resolves, MEDIUM or HIGH) and LOOKALIKE_MAIL_READY
  (a name gained a usable MX or an SPF record that authorizes senders, now HIGH). Marked, defensive and
  likely-yours names never produce events; manual lookalike checks never produce events.

Environment:
  FAILSAFE_MONITOR=0               disable the scheduler entirely
  FAILSAFE_MONITOR_INTERVAL=3600   default seconds between runs of a watch (a short value such as 10 works for a demo)
  FAILSAFE_MONITOR_TICK=15         seconds between checks for due watches
  FAILSAFE_LOOKALIKE_INTERVAL=86400  minimum seconds between scheduled lookalike scans of a watch
  FAILSAFE_OFFLINE=1               cycles read the offline cache via app.collector; no DNS is queried
"""
from __future__ import annotations

import asyncio
import logging
import os
import random
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Callable

from app import db, smtp_demo
from app.collector import collect, offline_mode
from app.dmarc import organizational_domain
from app.lookalike import TECHNIQUE_LABELS, _usable_mx, changed_observations
from app.lookalike import scan as lookalike_scan
from app.roadmap import build_roadmap
from app.verdict import VERDICTS, evaluate, posture_score

log = logging.getLogger("failsafe.monitor")

DEFAULT_INTERVAL = 3600
SCAN_TIMEOUT_SECONDS = 60
MONITOR_CONCURRENCY = 2
LOOKUP_LIMIT = 10

VERDICT_RANK = {
    "SPOOFABLE": 0,
    "MONITORING": 1,
    "WEAK_ENFORCEMENT": 2,
    "PROTECTED_QUARANTINE": 3,
    "PROTECTED_REJECT": 4,
}
POLICY_RANK = {None: -1, "none": 0, "quarantine": 1, "reject": 2}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _event(domain, etype, severity, description, old, new) -> dict:
    return {"domain": domain, "detected_at": _now_iso(), "type": etype, "severity": severity,
            "description": description, "old_value": old, "new_value": new}


# ---------------------------------------------------------------- drift detection

def _dmarc_tags(dmarc: dict) -> dict:
    if not dmarc or not dmarc.get("found"):
        return {"p": None, "sp": None, "pct": None, "rua": []}
    return {"p": dmarc.get("p"), "sp": dmarc.get("sp"),
            "pct": dmarc.get("pct") if isinstance(dmarc.get("pct"), int) else 100,
            "rua": sorted(dmarc.get("rua") or [])}


def _policy_change(domain, tag, old, new, events):
    if old == new:
        return
    o, n = POLICY_RANK.get(old, -1), POLICY_RANK.get(new, -1)
    label = lambda v: f"{tag}={v}" if v else "no DMARC record"  # noqa: E731
    if n < o:
        if tag == "p":
            severity = "critical" if (o == 2 and n <= 0) or n < 0 else "high"
        else:  # sp only governs subdomains
            severity = "high" if o == 2 and n <= 0 else "medium"
        what = "weakened"
    else:
        severity, what = "info", "strengthened"
    scope = "subdomain policy" if tag == "sp" else "DMARC policy"
    events.append(_event(domain, f"dmarc_{tag}_changed", severity,
                         f"{scope} {what}: {label(old)} -> {label(new)}", old, new))


def detect_changes(domain: str, prev_scan: dict, prev_verdict: str | None,
                   new_scan: dict, new_verdict: str | None) -> list[dict]:
    """Compare two successful scans of one domain. Returns change events (empty if nothing changed)."""
    events: list[dict] = []
    if not prev_scan or not new_scan or prev_scan.get("error") or new_scan.get("error"):
        return events

    # verdict
    if prev_verdict and new_verdict and prev_verdict != new_verdict:
        worse = VERDICT_RANK.get(new_verdict, 0) < VERDICT_RANK.get(prev_verdict, 0)
        if worse:
            severity = "critical" if new_verdict == "SPOOFABLE" else "high"
            what = "regressed"
        else:
            severity, what = "info", "improved"
        events.append(_event(domain, "verdict_changed", severity,
                             f"verdict {what}: {prev_verdict} -> {new_verdict}",
                             prev_verdict, new_verdict) | {"direction": "regression" if worse else "improvement"})

    # DMARC p / sp / pct / rua
    pd, nd = prev_scan.get("dmarc") or {}, new_scan.get("dmarc") or {}
    if not pd.get("error") and not nd.get("error"):
        old, new = _dmarc_tags(pd), _dmarc_tags(nd)
        _policy_change(domain, "p", old["p"], new["p"], events)
        if old["p"] is not None and new["p"] is not None:
            _policy_change(domain, "sp", old["sp"], new["sp"], events)
            if old["pct"] != new["pct"]:
                lower = (new["pct"] or 0) < (old["pct"] or 0)
                enforcing = new["p"] in ("quarantine", "reject")
                events.append(_event(domain, "dmarc_pct_changed",
                                     ("high" if new["pct"] == 0 else "medium") if lower and enforcing else "info",
                                     f"DMARC pct {'lowered' if lower else 'raised'}: {old['pct']} -> {new['pct']}",
                                     old["pct"], new["pct"]))
        for addr in sorted(set(old["rua"]) - set(new["rua"])):
            left = len(new["rua"])
            events.append(_event(domain, "rua_removed", "high" if left == 0 else "low",
                                 f"rua address removed: {addr}" + ("; no aggregate reports will arrive" if left == 0 else ""),
                                 addr, None))
        for addr in sorted(set(new["rua"]) - set(old["rua"])):
            events.append(_event(domain, "rua_added", "info", f"rua address added: {addr}", None, addr))

    # SPF
    ps, ns = prev_scan.get("spf") or {}, new_scan.get("spf") or {}
    if not ps.get("error") and not ns.get("error"):
        old_rec, new_rec = ps.get("record") if ps.get("found") else None, ns.get("record") if ns.get("found") else None
        if old_rec != new_rec:
            if new_rec is None:
                severity, desc = "high", "SPF record removed"
            elif old_rec is None:
                severity, desc = "info", "SPF record published"
            else:
                severity, desc = "low", "SPF record changed"
            events.append(_event(domain, "spf_record_changed", severity, desc, old_rec, new_rec))
        if ps.get("found") and ns.get("found"):
            oc, nc = ps.get("lookup_count") or 0, ns.get("lookup_count") or 0
            if (oc > LOOKUP_LIMIT) != (nc > LOOKUP_LIMIT):
                if nc > LOOKUP_LIMIT:
                    events.append(_event(domain, "spf_lookup_limit", "critical",
                                         f"SPF now needs {nc} DNS lookups (limit {LOOKUP_LIMIT}): receivers return permerror, SPF fails for all mail",
                                         oc, nc))
                else:
                    events.append(_event(domain, "spf_lookup_limit", "info",
                                         f"SPF back within the lookup limit: {oc} -> {nc} lookups", oc, nc))

    # DKIM keys per selector (revoked or wildcard answers do not count as a key)
    pk, nk = prev_scan.get("dkim") or {}, new_scan.get("dkim") or {}
    if not pk.get("error") and not nk.get("error"):
        def keys(d):
            return set() if d.get("wildcard") else {k["selector"] for k in d.get("found", []) if not k.get("revoked")}
        old_keys, new_keys = keys(pk), keys(nk)
        for sel in sorted(old_keys - new_keys):
            events.append(_event(domain, "dkim_key_removed", "high",
                                 f"DKIM key disappeared at selector {sel}", sel, None))
        for sel in sorted(new_keys - old_keys):
            events.append(_event(domain, "dkim_key_added", "info", f"DKIM key appeared at selector {sel}", None, sel))

    # MX, including becoming / ceasing to be parked
    pm, nm = prev_scan.get("mx") or {}, new_scan.get("mx") or {}
    known = ("ok", "nxdomain", "nodata")
    if pm.get("status") in known and nm.get("status") in known:
        hosts = lambda m: sorted(h.get("exchange") for h in m.get("hosts", []) if h.get("exchange"))  # noqa: E731
        parked = lambda m: m.get("status") in ("nxdomain", "nodata") or bool(m.get("null_mx"))  # noqa: E731
        oh, nh = hosts(pm), hosts(nm)
        if parked(pm) != parked(nm):
            if parked(nm):
                weak = POLICY_RANK.get(_dmarc_tags(nd)["p"], -1) < 2
                events.append(_event(domain, "mx_parked", "high" if weak else "info",
                                     "domain became parked (no MX)" + (" without p=reject: free to spoof" if weak else ""),
                                     oh, nh))
            else:
                events.append(_event(domain, "mx_unparked", "medium",
                                     "domain now receives mail again (MX published); check SPF/DKIM for its senders",
                                     oh, nh))
        elif oh != nh:
            events.append(_event(domain, "mx_changed", "low", f"MX hosts changed: {', '.join(oh) or 'none'} -> {', '.join(nh) or 'none'}",
                                 oh, nh))

    events.sort(key=lambda e: SEVERITY_ORDER.get(e["severity"], 9))
    return events


# ---------------------------------------------------------------- one re-scan

def rescan_domain(domain: str, collect_fn: Callable = collect, baseline: dict | None = None,
                  *, org_id: int = 1) -> dict:
    """Scan, store, compare with the previous successful scan, store events. Never raises."""
    try:
        scan = collect_fn(domain)
    except Exception as exc:
        return _failed_rescan(domain, exc)
    return _store_domain_scan(domain, scan, baseline=baseline, org_id=org_id)


def _failed_rescan(domain: str, exc: Exception) -> dict:
    log.exception("re-scan of %s failed", domain)
    return {"domain": domain, "scan_id": None, "verdict": None, "events": [],
            "error": f"re-scan failed: {exc.__class__.__name__}"}


def _store_domain_scan(domain: str, scan: dict, *, baseline: dict | None = None, org_id: int) -> dict:
    out = {"domain": domain, "scan_id": None, "verdict": None, "events": [], "error": None}
    try:
        prev = baseline or db.latest_scan(domain, org_id=org_id)
        if not isinstance(scan, dict):
            scan = {"domain": domain, "error": "scan returned no data"}
        verdict = evaluate(scan)
        scan_id = db.save_scan(domain, scan, verdict, org_id=org_id)
        out.update(scan_id=scan_id, verdict=verdict.get("verdict"))
        if scan.get("error") or verdict.get("error"):
            out["error"] = scan.get("error") or verdict.get("error")
            return out
        if prev:
            events = detect_changes(domain, prev["scan"], prev["verdict"], scan, verdict["verdict"])
            for e in events:
                e.update(scan_id=scan_id, prev_scan_id=prev["id"], seeded=bool(prev.get("seeded")), org_id=org_id)
            db.save_events(events, org_id=org_id)
            out["events"] = events
    except Exception as exc:  # never let one domain break a cycle
        log.exception("re-scan of %s failed", domain)
        out["error"] = f"re-scan failed: {exc.__class__.__name__}"
    return out


# ---------------------------------------------------------------- scheduled lookalike scan

def _mail_ready(r: dict) -> bool:
    """A usable MX (junk such as localhost, "~" or a private IP does not count) or an SPF record that authorizes senders."""
    return bool(_usable_mx(r) or r.get("spf_authorizes") or r.get("dkim_key_seen"))


def _lookalike_evidence(r: dict) -> dict:
    mx = _usable_mx(r)
    return {"candidate": r.get("domain"), "ascii": r.get("ascii"),
            "technique": TECHNIQUE_LABELS.get(r.get("technique"), r.get("technique")), "detail": r.get("detail"),
            "risk": r.get("risk"), "mx": mx[0] if mx else None, "mx_hosts": mx, "spf": r.get("spf"),
            "dmarc": r.get("dmarc"), "web_available": r.get("web_available"), "why": r.get("why"),
            **{key: r.get(key) for key in ("status", "a", "aaaa", "ns", "dkim_key_seen", "certificates")}}


LOOKALIKE_ALERT_EVENTS = frozenset({"LOOKALIKE_NEW", "LOOKALIKE_MAIL_READY"})


def detect_lookalike_changes(domain: str, prev_result: dict, new_result: dict, marks: dict | None = None) -> list[dict]:
    """Compare two lookalike scans of one domain (pure). Names marked by the owner, defensive registrations
    and likely-yours names are skipped. Returns change events (empty if nothing changed)."""
    events: list[dict] = []
    if not prev_result or not new_result or prev_result.get("error") or new_result.get("error"):
        return events
    before = {r.get("ascii"): r for r in [*prev_result.get("not_resolving", []), *prev_result.get("results", [])]}
    for r in [*new_result.get("results", []), *new_result.get("not_resolving", [])]:
        if r.get("ascii") in (marks or {}) or r.get("defensive") or r.get("likely_yours"):
            continue
        old, ev = before.get(r.get("ascii")), _lookalike_evidence(r)
        new_resolution = old is None or old.get("status") == "does not resolve"
        if new_resolution:
            if r.get("risk") in ("HIGH", "MEDIUM"):
                what = "can send or receive email" if r["risk"] == "HIGH" else "has an address record"
                events.append(_event(domain, "LOOKALIKE_NEW", r["risk"].lower(),
                                     f"lookalike {r['domain']} now resolves and {what} ({ev['technique']})", None, ev))
            elif old is None and r.get("certificates"):
                events.append(_event(domain, "LOOKALIKE_ACTIVITY_CHANGED", "low",
                                     f"certificate evidence seen for {r['domain']}", None, ev))
        elif r.get("risk") == "HIGH" and _mail_ready(r) and not _mail_ready(old):
            how = f"MX {ev['mx']}" if ev["mx"] else f"SPF '{r['spf']}'" if r.get("spf_authorizes") else "DKIM public key"
            events.append(_event(domain, "LOOKALIKE_MAIL_READY", "high",
                                 f"lookalike {r['domain']} can now send or receive email ({how})",
                                 {"mx_hosts": _usable_mx(old), "spf": old.get("spf")}, ev))
        if old is not None:
            previous = _lookalike_evidence(old)
            changed = changed_observations(old, r)
            if new_resolution and r.get("risk") in ("HIGH", "MEDIUM") and "status" in changed:
                changed.remove("status")
            if changed:
                labels = {"mx_hosts": "MX", "spf": "SPF", "dmarc": "DMARC", "web_available": "web availability",
                          "status": "resolution", "dkim_key_seen": "DKIM evidence", "certificates": "certificate evidence",
                          "a": "A records", "aaaa": "AAAA records", "ns": "NS records"}
                events.append(_event(domain, "LOOKALIKE_ACTIVITY_CHANGED", "low",
                                     f"lookalike {r['domain']} changed " + ", ".join(labels[field] for field in changed),
                                     previous, {**ev, "changed": changed}))
    events.sort(key=lambda e: SEVERITY_ORDER.get(e["severity"], 9))
    return events


def rescan_lookalikes(domain: str, scan_fn: Callable = lookalike_scan, *, org_id: int = 1) -> dict:
    """Lookalike scan of a watched domain, stored under its organizational domain, compared with the
    previously stored lookalike scan; events are stored. The first scan has nothing to compare. Never raises."""
    try:
        org = organizational_domain(domain)
        if not db.is_verified_org_domain(org_id, org):
            return _store_lookalike_result(org, {"error": "lookalike scan requires a verified organizational domain"},
                                           org_id=org_id)
        return _store_lookalike_result(org, scan_fn(org), org_id=org_id)
    except Exception as exc:
        log.exception("lookalike scan of %s failed", domain)
        return _store_lookalike_result(domain, {"error": f"lookalike scan failed: {exc.__class__.__name__}"}, org_id=org_id)


def _store_lookalike_result(domain: str, result: dict, *, org_id: int) -> dict:
    out = {"domain": domain, "lookalike_scan_id": None, "events": [], "error": None}
    if not isinstance(result, dict) or result.get("error"):
        out["error"] = result.get("error") if isinstance(result, dict) else "lookalike scan returned no data"
        return out
    out["lookalike_scan_id"], out["events"] = db.save_lookalike_observation(domain, result, org_id=org_id)
    db.append_audit_log(org_id, None, None, "lookalike.scheduled_scan", target_type="domain", target_id=domain,
                        detail={"scan_id": out["lookalike_scan_id"]})
    return out


# ---------------------------------------------------------------- supplier & partner check

# A supplier whose domain does not enforce DMARC can be impersonated in invoices sent to us (BEC).
SUPPLIER_RISK = {
    "SPOOFABLE": "high", "MONITORING": "high", "WEAK_ENFORCEMENT": "medium",
    "PROTECTED_QUARANTINE": "low", "PROTECTED_REJECT": "low",
}
DEFAULT_SUPPLIER_INTERVAL = 86400


def supplier_interval() -> float:
    try:
        value = float(os.environ.get("FAILSAFE_SUPPLIER_INTERVAL", "") or DEFAULT_SUPPLIER_INTERVAL)
        return value if value > 0 else float(DEFAULT_SUPPLIER_INTERVAL)
    except ValueError:
        return float(DEFAULT_SUPPLIER_INTERVAL)


def check_supplier(domain: str, collect_fn: Callable = collect, *, org_id: int = 1, now: float | None = None) -> dict:
    """Passive DNS posture of a supplier domain, stored on its supplier row. Never raises."""
    now = time.time() if now is None else now
    out = {"domain": domain, "verdict": None, "score": None, "policy": None, "error": None}
    try:
        scan = collect_fn(domain)
        result = evaluate(scan) if not scan.get("error") else {"error": scan["error"]}
        if result.get("error"):
            out["error"] = str(result["error"])[:200]
        else:
            out.update(verdict=result.get("verdict"), score=posture_score(result),
                       policy=db.describe_policy(scan.get("dmarc")))
    except Exception as exc:  # fail safe: a broken supplier check never stops the monitor
        log.exception("supplier check of %s failed", domain)
        out["error"] = f"check failed: {exc.__class__.__name__}"
    db.save_supplier_check(domain, checked_at=now, verdict=out["verdict"], score=out["score"],
                           policy=out["policy"], error=out["error"], org_id=org_id)
    out["risk"] = SUPPLIER_RISK.get(out["verdict"])
    return out


# ---------------------------------------------------------------- scheduler

def monitor_enabled() -> bool:
    return os.environ.get("FAILSAFE_MONITOR", "1").strip().lower() not in ("0", "false", "no", "off")


def monitor_interval() -> float:
    raw = os.environ.get("FAILSAFE_MONITOR_INTERVAL", "").strip()
    if not raw:
        return float(DEFAULT_INTERVAL)
    try:
        value = float(raw)
        if value <= 0:
            raise ValueError
        return value
    except ValueError:
        log.warning("FAILSAFE_MONITOR_INTERVAL=%r is not a positive number; using %s", raw, DEFAULT_INTERVAL)
        return float(DEFAULT_INTERVAL)


DEFAULT_TICK = 15
DEFAULT_LOOKALIKE_INTERVAL = 86400
LOOKALIKE_TIMEOUT_SECONDS = 180
STARTUP_SPREAD_SECONDS = 60
JITTER = 0.05
BACKOFF_BASE_SECONDS = 60
FAILING_AFTER = 3
ALLOWED_INTERVALS = (900, 3600, 21600, 86400, 604800)


def monitor_tick() -> float:
    raw = os.environ.get("FAILSAFE_MONITOR_TICK", "").strip()
    try:
        value = float(raw) if raw else float(DEFAULT_TICK)
        if value <= 0:
            raise ValueError
        return value
    except ValueError:
        log.warning("FAILSAFE_MONITOR_TICK=%r is not a positive number; using %s", raw, DEFAULT_TICK)
        return float(DEFAULT_TICK)


def lookalike_interval() -> float:
    raw = os.environ.get("FAILSAFE_LOOKALIKE_INTERVAL", "").strip()
    try:
        value = float(raw) if raw else float(DEFAULT_LOOKALIKE_INTERVAL)
        if value <= 0:
            raise ValueError
        return value
    except ValueError:
        log.warning("FAILSAFE_LOOKALIKE_INTERVAL=%r is not a positive number; using %s", raw, DEFAULT_LOOKALIKE_INTERVAL)
        return float(DEFAULT_LOOKALIKE_INTERVAL)


def interval_label(seconds: float) -> str:
    s = int(seconds)
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if s >= size and s % size == 0 and not (unit == "d" and s == 86400):   # one day reads better as "24 h"
            return f"{s // size} {unit}"
    return f"{s} s"


def interval_options() -> list[dict]:
    """The intervals a watch may use. The env default is offered too when it is not one of them."""
    opts = [{"seconds": s, "label": interval_label(s), "env_default": False} for s in ALLOWED_INTERVALS]
    env = monitor_interval()
    if int(env) not in ALLOWED_INTERVALS:
        opts.insert(0, {"seconds": int(env), "label": f"env default ({interval_label(env)})", "env_default": True})
    return opts


def jittered(interval: float, rand: Callable[[], float] = random.random) -> float:
    """interval +/- JITTER (5%), so watches added together drift apart instead of firing in lockstep."""
    return interval * (1 + JITTER * (2 * rand() - 1))


def backoff_delay(failures: int, interval: float) -> float:
    """Retry delay after `failures` consecutive failures (>= 1): 60, 120, 240 ... s, never longer than the interval."""
    return min(interval, BACKOFF_BASE_SECONDS * 2 ** max(0, failures - 1))


DEFAULT_VERIFY_RECHECK_SECONDS = 3600


def verify_recheck_seconds() -> float:
    raw = os.environ.get("FAILSAFE_VERIFY_RECHECK_SECONDS", "").strip()
    if not raw:
        return float(DEFAULT_VERIFY_RECHECK_SECONDS)
    try:
        val = float(raw)
        return max(0.0, val)
    except ValueError:
        return float(DEFAULT_VERIFY_RECHECK_SECONDS)


class Monitor:
    def __init__(self, interval: float | None = None, collect_fn: Callable = collect,
                 concurrency: int = MONITOR_CONCURRENCY, scan_timeout: float = SCAN_TIMEOUT_SECONDS,
                 tick: float | None = None, rand: Callable[[], float] = random.random,
                 lookalike_fn: Callable = lookalike_scan, lookalike_every: float | None = None,
                 lookalike_timeout: float = LOOKALIKE_TIMEOUT_SECONDS,
                 verify_txt_fn: Callable | None = None):
        self.interval = interval if interval is not None else monitor_interval()
        # Never tick slower than the default interval (a 10 s demo interval needs ticks at least that often).
        self.tick_seconds = tick if tick is not None else min(monitor_tick(), self.interval)
        self.rand = rand
        self.collect_fn = collect_fn
        self.scan_timeout = scan_timeout
        self.lookalike_fn = lookalike_fn
        self.lookalike_every = lookalike_every if lookalike_every is not None else lookalike_interval()
        self.lookalike_timeout = lookalike_timeout
        self.verify_txt_fn = verify_txt_fn or smtp_demo.verify_domain_txt
        self.task: asyncio.Task | None = None
        # Its own small pool: background scans never queue behind or ahead of interactive requests.
        self.pool = ThreadPoolExecutor(max_workers=max(1, concurrency), thread_name_prefix="failsafe-monitor")
        self.concurrency = max(1, concurrency)
        self.cycles = 0
        self.last_cycle_at: str | None = None
        self.last_cycle_seconds: float | None = None
        self.last_error: str | None = None
        self.last_events = 0

    def status(self) -> dict:
        return {"enabled": self.task is not None and not self.task.done(), "interval_seconds": self.interval,
                "tick_seconds": self.tick_seconds, "lookalike_interval_seconds": self.lookalike_every,
                "offline": offline_mode(), "cycles": self.cycles, "last_cycle_at": self.last_cycle_at,
                "last_cycle_seconds": self.last_cycle_seconds, "last_events": self.last_events,
                "last_error": self.last_error}

    async def _scan_domain(self, domain: str, org_id: int) -> dict:
        loop = asyncio.get_running_loop()
        # A timed-out executor job can keep running, so the timeout covers only the network scan (which writes
        # nothing). The write starts after the scan was accepted and is awaited to the end: it is never reported
        # as "timed out" while it may still land in the database.
        try:
            async with asyncio.timeout(self.scan_timeout):
                scan = await loop.run_in_executor(self.pool, self.collect_fn, domain)
        except asyncio.TimeoutError:
            log.warning("monitor: %s timed out after %ss", domain, self.scan_timeout)
            return {"domain": domain, "events": [], "error": "timed out"}
        except Exception as exc:
            return _failed_rescan(domain, exc)
        return await loop.run_in_executor(self.pool, lambda: _store_domain_scan(domain, scan, org_id=org_id))

    async def _one(self, domain: str, sem: asyncio.Semaphore, org_id: int = 1) -> dict:
        async with sem:
            return await self._scan_domain(domain, org_id)

    async def run_cycle(self) -> list[dict]:
        started = time.monotonic()
        targets = await asyncio.get_running_loop().run_in_executor(self.pool, db.list_all_monitored)
        sem = asyncio.Semaphore(self.concurrency)
        results = await asyncio.gather(*(self._one(d, sem, oid) for oid, d in targets))
        self.cycles += 1
        self.last_cycle_at = _now_iso()
        self.last_cycle_seconds = round(time.monotonic() - started, 2)
        self.last_events = sum(len(r.get("events") or []) for r in results)
        errors = [f"{r['domain']}: {r['error']}" for r in results if r.get("error")]
        self.last_error = "; ".join(errors)[:500] or None
        log.info("monitor cycle %d: %d domains, %d events, %d errors (%.1fs)", self.cycles, len(targets),
                 self.last_events, len(errors), self.last_cycle_seconds)
        return results

    # ------------------------------------------------------------ watches

    def _reverify_domain_sync(self, org_id: int, domain: str, now: float) -> dict | None:
        """Re-check _failsafe-verify.<domain> TXT when registered in `domains`.
        Returns None when verified/unmanaged, or an early-exit result dict if verification was lost."""
        dom_row = db.get_org_domain(org_id, domain)
        if dom_row is None:
            return None
        if dom_row["status"] != "verified":
            db.finish_watch(domain, now=now, ok=False, error=f"domain is {dom_row['status']}",
                            next_run_at=now + self.interval, consecutive_failures=0, org_id=org_id)
            db.update_watch(domain, org_id=org_id, enabled=False)
            return {"domain": domain, "events": [], "skipped": True, "error": f"domain status is {dom_row['status']}"}
        if dom_row.get("seeded_demo"):
            return None
        recheck_every = verify_recheck_seconds()
        if dom_row.get("last_checked_at") and recheck_every > 0:
            try:
                last_dt = datetime.strptime(dom_row["last_checked_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if (now - last_dt.timestamp()) < recheck_every:
                    return None
            except ValueError:
                pass
        v = self.verify_txt_fn(domain, dom_row["verify_token"])
        if v.get("verified"):
            db.set_domain_verification(org_id, domain, status="verified")
            return None
        if v.get("definitive_missing"):
            err_msg = v.get("error") or "DNS TXT ownership token no longer present"
            db.set_domain_verification(org_id, domain, status="verification_lost", error=err_msg)
            db.finish_watch(domain, now=now, ok=False, error="ownership verification lost",
                            next_run_at=now + self.interval, consecutive_failures=0, org_id=org_id)
            db.update_watch(domain, org_id=org_id, enabled=False)
            ev = _event(
                domain,
                "domain_verification_lost",
                "high",
                f"DNS TXT ownership record (_failsafe-verify.{domain}) disappeared; watch paused until re-verified",
                "verified",
                "verification_lost",
            )
            ev["org_id"] = org_id
            db.save_events([ev], org_id=org_id)
            db.append_audit_log(
                org_id,
                None,
                "system@monitor",
                "domain.verification_lost",
                target_type="domain",
                target_id=domain,
                detail={"reason": err_msg},
            )
            return {"domain": domain, "events": [ev], "verification_lost": True, "error": err_msg}
        # Keep the previous verification on transient resolver errors.
        db.record_domain_verification_error(org_id, domain, dom_row["verify_token"], v.get("error"))
        return None

    async def reverify_domains(self, now: float | None = None) -> None:
        """Recheck ownership independently of the posture watch schedule."""
        loop = asyncio.get_running_loop()
        now = time.time() if now is None else now
        interval = max(verify_recheck_seconds(), 1)
        cutoff = datetime.fromtimestamp(now - interval, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        targets = await loop.run_in_executor(self.pool, db.due_domain_verifications, cutoff)
        sem = asyncio.Semaphore(self.concurrency)

        async def recheck(org_id: int, domain: str) -> None:
            async with sem:
                await loop.run_in_executor(self.pool, self._reverify_domain_sync, org_id, domain, now)

        await asyncio.gather(*(recheck(org_id, domain) for org_id, domain in targets))

    def _finish(self, domain: str, result: dict, now: float, org_id: int = 1) -> None:
        """Record the outcome of one watch run, schedule the next, write SCAN_FAILING / SCAN_RECOVERED."""
        watch = db.get_watch(domain, org_id=org_id)
        if not watch:   # removed while it ran
            return
        interval = watch["interval_seconds"] or self.interval
        before = watch["consecutive_failures"]
        events = []
        if result.get("error"):
            failures = before + 1
            next_run = now + backoff_delay(failures, interval)
            if failures == FAILING_AFTER:
                events.append(_event(domain, "SCAN_FAILING", "high",
                                     f"scan failed {FAILING_AFTER} times in a row: {result['error']}",
                                     None, str(result["error"])[:200]))
        else:
            failures = 0
            next_run = now + jittered(interval, self.rand)
            if before >= FAILING_AFTER:
                events.append(_event(domain, "SCAN_RECOVERED", "info",
                                     f"scan succeeded again after {before} consecutive failures", before, 0))
        for e in events:
            e["scan_id"] = result.get("scan_id")
            e["org_id"] = org_id
        if events:
            db.save_events(events, org_id=org_id)
            result["events"] = list(result.get("events") or []) + events
        db.finish_watch(domain, now=now, ok=not result.get("error"), error=result.get("error"),
                        next_run_at=next_run, consecutive_failures=failures, org_id=org_id)

    async def run_watch(self, domain: str, now: float | None = None, force: bool = False, *, org_id: int = 1) -> dict:
        """Claim, verify ownership if managed, scan, record. Returns {"skipped": True} when another run holds the claim."""
        loop = asyncio.get_running_loop()
        started = time.time() if now is None else now
        watch = await loop.run_in_executor(self.pool, lambda: db.get_watch(domain, org_id=org_id))
        lookalikes_due = bool(watch and watch["lookalikes_enabled"] and (
            watch["lookalike_last_run_at"] is None or started - watch["lookalike_last_run_at"] >= self.lookalike_every))
        if lookalikes_due:
            configured = await loop.run_in_executor(self.pool, db.lookalike_schedule, org_id, organizational_domain(domain))
            lookalikes_due = configured is None
        hold = self.scan_timeout + 5 + (self.lookalike_timeout if lookalikes_due else 0)
        claimed = await loop.run_in_executor(
            self.pool, lambda: db.claim_watch(domain, started, hold, not force, org_id=org_id)
        )
        if not claimed:
            return {"domain": domain, "events": [], "skipped": True, "error": None}
        lost = await loop.run_in_executor(self.pool, self._reverify_domain_sync, org_id, domain, started)
        if lost is not None:
            return lost
        result = await self._scan_domain(domain, org_id)
        if lookalikes_due:   # still inside the claim; its outcome never fails the watch
            la = await self._scan_lookalikes(organizational_domain(domain), org_id)
            result["lookalike"] = {"scan_id": la.get("lookalike_scan_id"), "error": la.get("error")}
            result["events"] = list(result.get("events") or []) + list(la.get("events") or [])
            try:
                await loop.run_in_executor(
                    self.pool, lambda: db.update_watch(domain, org_id=org_id, lookalike_last_run_at=started)
                )
            except Exception:
                log.exception("monitor: could not record the lookalike run of %s", domain)
        done = time.time() if now is None else now
        try:
            await loop.run_in_executor(self.pool, self._finish, domain, result, done, org_id)
        except Exception:
            log.exception("monitor: could not record the run of %s", domain)
        return result

    async def _scan_lookalikes(self, domain: str, org_id: int) -> dict:
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(self.lookalike_timeout):
                verified = await loop.run_in_executor(self.pool, db.is_verified_org_domain, org_id, domain)
                if not verified:
                    return {"events": [], "error": "lookalike scan requires a verified organizational domain"}
                result = await loop.run_in_executor(self.pool, self.lookalike_fn, domain)
                return await loop.run_in_executor(self.pool, lambda: _store_lookalike_result(domain, result, org_id=org_id))
        except asyncio.TimeoutError:
            error = f"lookalike scan timed out after {self.lookalike_timeout}s"
        except Exception as exc:
            error = exc.__class__.__name__
        log.warning("monitor: lookalike scan of %s: %s", domain, error)
        return {"events": [], "error": error}

    async def run_lookalike_schedules(self, now: float | None = None) -> None:
        loop = asyncio.get_running_loop()
        started = time.time() if now is None else now
        targets = await loop.run_in_executor(self.pool, db.due_lookalike_schedules, started)
        concurrency = asyncio.Semaphore(self.concurrency)

        async def run(org_id, domain):
            async with concurrency:
                current = time.time() if now is None else now
                lease = current + self.lookalike_timeout + 5
                cadence = await loop.run_in_executor(self.pool, db.claim_lookalike_schedule, org_id, domain, current, lease)
                if cadence:
                    outcome = await self._scan_lookalikes(domain, org_id)
                    await loop.run_in_executor(self.pool, db.finish_lookalike_schedule, org_id, domain,
                                               cadence, lease, time.time() if now is None else now, outcome["error"])

        await asyncio.gather(*(run(org_id, domain) for org_id, domain in targets))

    async def tick(self, now: float | None = None) -> list[dict]:
        """Run every enabled watch that is due across all orgs, oldest first, at most `concurrency` at a time."""
        now = time.time() if now is None else now
        targets = await asyncio.get_running_loop().run_in_executor(self.pool, db.due_watch_targets, now)
        if not targets:
            return []
        started = time.monotonic()
        sem = asyncio.Semaphore(self.concurrency)

        async def one(oid: int, d: str):
            async with sem:
                return await self.run_watch(d, now, org_id=oid)

        results = await asyncio.gather(*(one(oid, d) for oid, d in targets))
        ran = [r for r in results if not r.get("skipped")]
        if ran:
            self.cycles += 1
            self.last_cycle_at = _now_iso()
            self.last_cycle_seconds = round(time.monotonic() - started, 2)
            self.last_events = sum(len(r.get("events") or []) for r in ran)
            errors = [f"{r['domain']}: {r['error']}" for r in ran if r.get("error")]
            self.last_error = "; ".join(errors)[:500] or None
            log.info("monitor tick: %d watches run, %d events, %d errors", len(ran), self.last_events, len(errors))
        return results

    async def run_suppliers(self, now: float | None = None) -> list[dict]:
        """Re-check suppliers not checked within FAILSAFE_SUPPLIER_INTERVAL (one by one, in the monitor pool)."""
        now = time.time() if now is None else now
        loop = asyncio.get_running_loop()
        targets = await loop.run_in_executor(self.pool, db.due_supplier_targets, now, supplier_interval())
        return [await loop.run_in_executor(self.pool, lambda o=o, d=d: check_supplier(d, self.collect_fn, org_id=o, now=now))
                for o, d in targets]

    async def _loop(self) -> None:
        from app.posture_schedule import live_transport, run_schedule

        # Overdue watches (e.g. after downtime) are spread over the first minute instead of all firing at once
        # (over one interval if that is shorter, as in the 10 s demo).
        await asyncio.get_running_loop().run_in_executor(
            self.pool, db.spread_overdue, time.time(), min(STARTUP_SPREAD_SECONDS, self.interval), self.rand)
        while True:
            try:
                await self.reverify_domains()
                await self.tick()
                await self.run_lookalike_schedules()
                await self.run_suppliers()
                await asyncio.get_running_loop().run_in_executor(
                    self.pool, lambda: run_schedule(deliver=live_transport()))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # fail safe: log and keep going
                self.last_error = f"tick failed: {exc.__class__.__name__}: {exc}"
                log.exception("monitor tick failed; continuing")
            await asyncio.sleep(self.tick_seconds)

    def start(self) -> None:
        if self.task is None or self.task.done():
            self.task = asyncio.get_running_loop().create_task(self._loop(), name="failsafe-monitor")
            self.task.add_done_callback(self._on_done)
            log.info("monitor started: every %ss%s", self.interval, " (offline cache)" if offline_mode() else "")

    def _on_done(self, task: asyncio.Task) -> None:
        if not task.cancelled() and task.exception():
            log.error("monitor task stopped: %r", task.exception())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):
                pass
        self.pool.shutdown(wait=False, cancel_futures=True)


# ---------------------------------------------------------------- posture report

def posture_report(period_seconds: int = 86400, *, org_id: int = 1, verified_only: bool = False) -> dict:
    """Counts per verdict now, changes in the period, regressions, and who is closest to enforcement."""
    now = datetime.now(timezone.utc)
    since = (now - timedelta(seconds=period_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    latest = db.portfolio(org_id=org_id, verified_only=verified_only)
    monitored = set(db.list_monitored(org_id=org_id))
    counts = {v: sum(1 for d in latest if d["verdict"] == v) for v in VERDICTS}
    events = db.list_events(since=since, limit=1000, org_id=org_id)
    by_sev = {s: sum(1 for e in events if e["severity"] == s) for s in SEVERITY_ORDER}

    regressed = {}
    # Verdict regressions first, so they define from/to; other critical events only add domains not yet listed.
    for e in events:
        if e["type"] == "verdict_changed" and VERDICT_RANK.get(e["new_value"], 0) < VERDICT_RANK.get(e["old_value"], 0):
            regressed.setdefault(e["domain"], {"domain": e["domain"], "from": e["old_value"], "to": e["new_value"],
                                               "detected_at": e["detected_at"], "seeded": e["seeded"]})
    for e in events:
        if e["severity"] == "critical":
            regressed.setdefault(e["domain"], {"domain": e["domain"], "from": None, "to": None,
                                               "detected_at": e["detected_at"], "seeded": e["seeded"],
                                               "reason": e["description"]})

    closest = []
    for d in latest:
        if not d["verdict"] or d["verdict"] == "PROTECTED_REJECT":
            continue
        row = db.latest_scan(d["domain"], org_id=org_id)
        if not row:
            continue
        verdict = evaluate(row["scan"])
        if verdict.get("error"):
            continue
        plan = build_roadmap(verdict, scan=row["scan"])
        steps = plan.get("steps") or []
        closest.append({"domain": d["domain"], "verdict": d["verdict"], "policy": d["policy"],
                        "steps_to_enforcement": len(steps), "timeline": (plan.get("timeline") or {}).get("label"),
                        "next_step": steps[0]["title"] if steps else None, "monitored": d["domain"] in monitored})
    closest.sort(key=lambda c: (c["steps_to_enforcement"], -VERDICT_RANK.get(c["verdict"], 0), c["domain"]))

    return {"generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "period_seconds": period_seconds, "since": since,
            "domains": len(latest), "monitored": sorted(monitored), "counts": counts,
            "changes": {"total": len(events), "by_severity": by_sev, "events": events[:50]},
            "regressed": sorted(regressed.values(), key=lambda r: r["detected_at"], reverse=True),
            "closest_to_enforcement": closest[:10],
            "includes_seeded_demo_data": any(e["seeded"] for e in events)}
