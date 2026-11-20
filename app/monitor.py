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

Environment:
  FAILSAFE_MONITOR=0               disable the scheduler entirely
  FAILSAFE_MONITOR_INTERVAL=3600   seconds between cycles (a short value such as 10 works for a demo)
  FAILSAFE_OFFLINE=1               cycles read the offline cache via app.collector; no DNS is queried
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Callable

from app import db
from app.collector import collect, offline_mode
from app.roadmap import build_roadmap
from app.verdict import VERDICTS, evaluate

log = logging.getLogger("failsafe.monitor")

DEFAULT_INTERVAL = 3600
SCAN_TIMEOUT_SECONDS = 60
MONITOR_CONCURRENCY = 2
LOOKUP_LIMIT = 10

VERDICT_RANK = {"SPOOFABLE": 0, "MONITORED_ONLY": 1, "PARTIALLY_PROTECTED": 2, "ENFORCED": 3}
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

def rescan_domain(domain: str, collect_fn: Callable = collect, baseline: dict | None = None) -> dict:
    """Scan, store, compare with the previous successful scan, store events. Never raises."""
    out = {"domain": domain, "scan_id": None, "verdict": None, "events": [], "error": None}
    try:
        prev = baseline or db.latest_scan(domain)
        scan = collect_fn(domain)
        if not isinstance(scan, dict):
            scan = {"domain": domain, "error": "scan returned no data"}
        verdict = evaluate(scan)
        scan_id = db.save_scan(domain, scan, verdict)
        out.update(scan_id=scan_id, verdict=verdict.get("verdict"))
        if scan.get("error") or verdict.get("error"):
            out["error"] = scan.get("error") or verdict.get("error")
            return out
        if prev:
            events = detect_changes(domain, prev["scan"], prev["verdict"], scan, verdict["verdict"])
            for e in events:
                e.update(scan_id=scan_id, prev_scan_id=prev["id"], seeded=bool(prev.get("seeded")))
            db.save_events(events)
            out["events"] = events
    except Exception as exc:  # never let one domain break a cycle
        log.exception("re-scan of %s failed", domain)
        out["error"] = f"re-scan failed: {exc.__class__.__name__}"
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


class Monitor:
    def __init__(self, interval: float | None = None, collect_fn: Callable = collect,
                 concurrency: int = MONITOR_CONCURRENCY, scan_timeout: float = SCAN_TIMEOUT_SECONDS):
        self.interval = interval if interval is not None else monitor_interval()
        self.collect_fn = collect_fn
        self.scan_timeout = scan_timeout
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
                "offline": offline_mode(), "cycles": self.cycles, "last_cycle_at": self.last_cycle_at,
                "last_cycle_seconds": self.last_cycle_seconds, "last_events": self.last_events,
                "last_error": self.last_error}

    async def _one(self, domain: str, sem: asyncio.Semaphore) -> dict:
        async with sem:
            loop = asyncio.get_running_loop()
            try:
                return await asyncio.wait_for(
                    loop.run_in_executor(self.pool, rescan_domain, domain, self.collect_fn), self.scan_timeout)
            except asyncio.TimeoutError:
                log.warning("monitor: %s timed out after %ss", domain, self.scan_timeout)
                return {"domain": domain, "events": [], "error": "timed out"}
            except Exception as exc:
                log.exception("monitor: %s failed", domain)
                return {"domain": domain, "events": [], "error": exc.__class__.__name__}

    async def run_cycle(self) -> list[dict]:
        started = time.monotonic()
        domains = await asyncio.get_running_loop().run_in_executor(self.pool, db.list_monitored)
        sem = asyncio.Semaphore(self.concurrency)
        results = await asyncio.gather(*(self._one(d, sem) for d in domains))
        self.cycles += 1
        self.last_cycle_at = _now_iso()
        self.last_cycle_seconds = round(time.monotonic() - started, 2)
        self.last_events = sum(len(r.get("events") or []) for r in results)
        errors = [f"{r['domain']}: {r['error']}" for r in results if r.get("error")]
        self.last_error = "; ".join(errors)[:500] or None
        log.info("monitor cycle %d: %d domains, %d events, %d errors (%.1fs)", self.cycles, len(domains),
                 self.last_events, len(errors), self.last_cycle_seconds)
        return results

    async def _loop(self) -> None:
        await asyncio.sleep(min(self.interval, 15))
        while True:
            try:
                await self.run_cycle()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # fail safe: log and keep going
                self.last_error = f"cycle failed: {exc.__class__.__name__}: {exc}"
                log.exception("monitor cycle failed; continuing")
            await asyncio.sleep(self.interval)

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

def posture_report(period_seconds: int = 86400) -> dict:
    """Counts per verdict now, changes in the period, regressions, and who is closest to enforcement."""
    now = datetime.now(timezone.utc)
    since = (now - timedelta(seconds=period_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    latest = db.portfolio()
    monitored = set(db.list_monitored())
    counts = {v: sum(1 for d in latest if d["verdict"] == v) for v in VERDICTS}
    events = db.list_events(since=since, limit=1000)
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
        if not d["verdict"] or d["verdict"] == "ENFORCED":
            continue
        row = db.latest_scan(d["domain"])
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
