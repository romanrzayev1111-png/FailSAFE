"""Dynamic analysis workflow node: Hybrid Analysis (v14 A3).

Looks up EXISTING sandbox reports for each attachment by its SHA-256 (Hybrid Analysis API v2, /search/hash). It never
uploads a file: on free sandbox tiers a submitted file can become public, and company files must not be sent without
approval. Submitting files is a later, per-organisation decision (documented in docs/AUTOMATION.md).

Off unless FAILSAFE_HYBRID_ANALYSIS_API_KEY is set, and always off in offline mode ("not checked", 0 points). A failed
lookup is "not analysed" (never safe). At most MAX_LOOKUPS hashes per node, a 15-second timeout per call; each call is
listed in the output (service, indicator type, result) for the audit log.

Output: configured, checked, verdict (worst seen: malicious > suspicious > no specific threat > none), threat_score,
items [{indicator, found, verdict, threat_score, family}], calls.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from urllib.parse import urlencode

from app.automation import workflow
from app.automation.contract import Signal, not_analysed, not_checked

NAME = "hybrid_analysis"
API = "https://www.hybrid-analysis.com/api/v2"
TIMEOUT_SECONDS = 15
MAX_LOOKUPS = 3
MAX_BYTES = 2 * 1024 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RANK = {"malicious": 3, "suspicious": 2, "no specific threat": 1, "whitelisted": 0}


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - fixed https API endpoint
            return resp.status, resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, b""


def lookup(sha256: str, key: str, transport=None) -> dict:
    """{found, verdict, threat_score, family, error}. Never raises."""
    out = {"found": False, "verdict": None, "threat_score": None, "family": None, "error": None}
    headers = {"api-key": key, "User-Agent": "Falcon Sandbox", "accept": "application/json",
               "Content-Type": "application/x-www-form-urlencoded"}
    try:
        status, raw = (transport or urllib_transport)("POST", API + "/search/hash", headers,
                                                      urlencode({"hash": sha256}).encode(), TIMEOUT_SECONDS)
    except Exception as exc:
        out["error"] = f"Hybrid Analysis unreachable ({type(exc).__name__})"
        return out
    if status in (401, 403):
        out["error"] = "Hybrid Analysis refused the API key"
        return out
    if status == 429:
        out["error"] = "Hybrid Analysis rate limit reached"
        return out
    if status != 200 or len(raw) > MAX_BYTES:
        out["error"] = f"Hybrid Analysis answered HTTP {status}"
        return out
    try:
        reports = json.loads(raw.decode("utf-8", "replace"))
        if isinstance(reports, dict):
            reports = reports.get("reports") or reports.get("result") or []
        reports = [r for r in reports if isinstance(r, dict)]
    except ValueError:
        out["error"] = "Hybrid Analysis answer could not be read"
        return out
    if not reports:
        return out
    worst = max(reports, key=lambda r: (_RANK.get(str(r.get("verdict") or "").lower(), -1), r.get("threat_score") or 0))
    score = worst.get("threat_score")
    out.update(found=True, verdict=str(worst.get("verdict") or "").lower() or None,
               threat_score=int(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
               family=str(worst.get("vx_family") or "")[:60] or None)
    return out


def run_node(node: dict, state: dict) -> dict:
    msg, ctx = state["msg"], state["ctx"]
    base = {"configured": False, "checked": 0, "verdict": None, "threat_score": 0, "items": [], "calls": [],
            "submission": "off"}
    key = os.environ.get("FAILSAFE_HYBRID_ANALYSIS_API_KEY", "")
    if getattr(ctx, "offline", False) or not key:
        why = "offline mode" if getattr(ctx, "offline", False) else "no Hybrid Analysis API key is configured"
        return {"status": "not_checked", "output": base,
                "signals": [not_checked(NAME, f"dynamic analysis is off ({why})")]}
    base["configured"] = True
    hashes = list(dict.fromkeys(a.sha256 for a in msg.attachments if _SHA256.match(a.sha256 or "")))
    signals: list[Signal] = []
    worst_rank = -1
    for sha in hashes[:MAX_LOOKUPS]:
        res = lookup(sha, key, transport=urllib_transport)
        base["calls"].append({"service": NAME, "type": "hash",
                              "result": "error" if res["error"] else ("found" if res["found"] else "not_found")})
        base["items"].append({"indicator": sha, **{k: res[k] for k in ("found", "verdict", "threat_score", "family", "error")}})
        if res["error"]:
            signals.append(not_analysed(NAME, f"{sha[:16]}…: {res['error']}"))
            continue
        base["checked"] += 1
        if not res["found"]:
            signals.append(not_checked(NAME, f"no sandbox report exists for {sha[:16]}… and uploading files is off"))
            continue
        rank = _RANK.get(res["verdict"] or "", -1)
        if rank > worst_rank:
            worst_rank, base["verdict"] = rank, res["verdict"]
        base["threat_score"] = max(base["threat_score"], res["threat_score"] or 0)
        fam = f" ({res['family']})" if res["family"] else ""
        evidence = f"{sha[:16]}… · {res['verdict']} · threat score {res['threat_score']}{fam}"
        if res["verdict"] == "malicious" and (res["threat_score"] or 0) >= 70:
            signals.append(Signal(NAME, "sandbox_report_malicious", "critical", 60, 0.9, evidence,
                                  f"An existing Hybrid Analysis sandbox report rates this file malicious{fam}."))
        elif res["verdict"] == "malicious":
            signals.append(Signal(NAME, "sandbox_report_malicious", "high", 35, 0.75, evidence,
                                  f"An existing Hybrid Analysis sandbox report rates this file malicious{fam}."))
        elif res["verdict"] == "suspicious":
            signals.append(Signal(NAME, "sandbox_report_suspicious", "medium", 15, 0.5, evidence,
                                  "An existing Hybrid Analysis sandbox report rates this file suspicious."))
        else:
            signals.append(Signal(NAME, "sandbox_report_quiet", "info", 0, 0.4, evidence,
                                  "An existing sandbox report found no specific threat. That is not proof the file is "
                                  "safe."))
    if not hashes:
        signals.append(Signal(NAME, "no_attachments", "info", 0, 1.0, "0 attachments", "Nothing to look up."))
    status = "failed" if hashes and base["checked"] == 0 else "ok"
    return {"status": status, "output": base, "signals": signals}


workflow.register_node_type(workflow.NodeType(
    "hybrid_analysis", "Dynamic analysis (Hybrid Analysis)", "intel",
    "Existing sandbox reports for the attachments, looked up by hash. Off by default; files are never uploaded.",
    run=run_node))
