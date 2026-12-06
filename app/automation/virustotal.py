"""VirusTotal lookup workflow node (v14 A3).

Reputation of attachment hashes, link URLs or domains through the VirusTotal v3 API. LOOKUPS ONLY: no file is ever
uploaded (uploaded files can become visible to other VirusTotal users; company documents must not be sent without
approval). Links are looked up without their query string, which can carry personal tokens.

Off unless FAILSAFE_VIRUSTOTAL_API_KEY is set, and always off in offline mode: the node then reports "not checked"
(0 points, never safe). A lookup that fails is "not analysed", so the case cannot become FP. At most MAX_LOOKUPS calls per
node (the free API allows 4 per minute); a 10-second timeout per call. Every call is listed in the node output
(service, indicator type, result) for the audit log: never the file content.

Node config: {"lookup": "hash" | "url" | "domain"}
Output: configured, checked, malicious (highest count), suspicious, items [{type, indicator (defanged), malicious,
suspicious, found}], calls.
"""
from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

from app.automation import workflow
from app.automation.contract import Signal, not_analysed, not_checked
from app.automation.sandbox import defang

NAME = "virustotal"
API = "https://www.virustotal.com/api/v3"
TIMEOUT_SECONDS = 10
MAX_LOOKUPS = 4
MAX_BYTES = 2 * 1024 * 1024
CRITICAL_AT = 5            # engines flagging it as malicious -> critical (a critical finding blocks: rule R1)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - fixed https API endpoint
            return resp.status, resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, b""


def _strip_query(u: str) -> str:
    p = urlsplit(u)
    return f"{p.scheme}://{p.netloc}{p.path or '/'}"


def indicators(kind: str, msg, org_domains=()) -> list[str]:
    """The indicators of one kind in a message, deduplicated, in order."""
    out: list[str] = []
    if kind == "hash":
        out = [a.sha256 for a in msg.attachments if _SHA256.match(a.sha256 or "")]
    elif kind == "url":
        out = [_strip_query(u.url) for u in msg.urls if urlsplit(u.url).scheme.lower() in ("http", "https")]
    elif kind == "domain":
        own = {d.lower() for d in org_domains}
        hosts = [msg.from_domain] + [(urlsplit(u.url).hostname or "") for u in msg.urls]
        out = [h.lower().rstrip(".") for h in hosts if h and _DOMAIN.match(h.lower().rstrip("."))
               and not any(h.lower() == o or h.lower().endswith("." + o) for o in own)]
    seen, uniq = set(), []
    for x in out:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq


def _path(kind: str, indicator: str) -> str:
    if kind == "hash":
        return f"/files/{indicator}"
    if kind == "url":
        return "/urls/" + base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
    return f"/domains/{quote(indicator)}"


def lookup(kind: str, indicator: str, key: str, transport=None) -> dict:
    """{found, malicious, suspicious, harmless, undetected, error}. Never raises."""
    out = {"found": False, "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "error": None}
    try:
        status, raw = (transport or urllib_transport)("GET", API + _path(kind, indicator),
                                                      {"x-apikey": key, "accept": "application/json"}, None,
                                                      TIMEOUT_SECONDS)
    except Exception as exc:
        out["error"] = f"VirusTotal unreachable ({type(exc).__name__})"
        return out
    if status == 404:
        return out
    if status in (401, 403):
        out["error"] = "VirusTotal refused the API key"
    elif status == 429:
        out["error"] = "VirusTotal rate limit reached"
    elif status != 200 or len(raw) > MAX_BYTES:
        out["error"] = f"VirusTotal answered HTTP {status}"
    else:
        try:
            stats = json.loads(raw.decode("utf-8", "replace"))["data"]["attributes"]["last_analysis_stats"]
            out.update(found=True, **{k: int(stats.get(k) or 0) for k in ("malicious", "suspicious", "harmless", "undetected")})
        except (ValueError, KeyError, TypeError, AttributeError):
            out["error"] = "VirusTotal answer could not be read"
    return out


def run_node(node: dict, state: dict) -> dict:
    kind = (node.get("config") or {}).get("lookup", "hash")
    msg, ctx = state["msg"], state["ctx"]
    base = {"configured": False, "lookup": kind, "checked": 0, "malicious": 0, "suspicious": 0, "items": [], "calls": []}
    if kind not in ("hash", "url", "domain"):
        return {"status": "failed", "output": base, "error": "lookup must be hash, url or domain",
                "signals": [not_analysed(NAME, "the VirusTotal node has an invalid lookup type")]}
    key = os.environ.get("FAILSAFE_VIRUSTOTAL_API_KEY", "")
    if getattr(ctx, "offline", False) or not key:
        why = "offline mode" if getattr(ctx, "offline", False) else "no VirusTotal API key is configured"
        return {"status": "not_checked", "output": base, "signals": [not_checked(NAME, f"VirusTotal is off ({why})")]}
    items = indicators(kind, msg, getattr(ctx, "org_domains", ()) or ())
    base["configured"] = True
    signals: list[Signal] = []
    skipped = items[MAX_LOOKUPS:]
    for ind in items[:MAX_LOOKUPS]:
        res = lookup(kind, ind, key, transport=urllib_transport)
        shown = ind if kind == "hash" else defang(ind)
        base["calls"].append({"service": NAME, "type": kind,
                              "result": "error" if res["error"] else ("found" if res["found"] else "not_found")})
        base["items"].append({"type": kind, "indicator": shown, "found": res["found"], "malicious": res["malicious"],
                              "suspicious": res["suspicious"], "error": res["error"]})
        if res["error"]:
            signals.append(not_analysed(NAME, f"{kind} {shown}: {res['error']}"))
            continue
        base["checked"] += 1
        base["malicious"] = max(base["malicious"], res["malicious"])
        base["suspicious"] = max(base["suspicious"], res["suspicious"])
        if res["malicious"] >= CRITICAL_AT:
            signals.append(Signal(NAME, "vt_malicious", "critical", 80, 0.95, f"{shown} · {res['malicious']} engines",
                                  f"{res['malicious']} VirusTotal engines flag this {kind} as malicious."))
        elif res["malicious"] > 0:
            signals.append(Signal(NAME, "vt_flagged", "high", 25, 0.7, f"{shown} · {res['malicious']} engines",
                                  f"{res['malicious']} VirusTotal engine(s) flag this {kind} as malicious."))
        elif res["suspicious"] > 0:
            signals.append(Signal(NAME, "vt_suspicious", "medium", 10, 0.5, f"{shown} · {res['suspicious']} engines",
                                  f"{res['suspicious']} VirusTotal engine(s) call this {kind} suspicious."))
        elif res["found"]:
            signals.append(Signal(NAME, "vt_clean", "info", 0, 0.5, shown,
                                  f"VirusTotal knows this {kind} and no engine flags it. That is not proof it is safe."))
        else:
            signals.append(Signal(NAME, "vt_unknown", "info", 0, 0.3, shown, f"VirusTotal has not seen this {kind}."))
    if skipped:
        signals.append(not_checked(NAME, f"{len(skipped)} more {kind}(s) not looked up (limit {MAX_LOOKUPS} per step)"))
    if not items:
        signals.append(Signal(NAME, "vt_nothing", "info", 0, 1.0, kind, f"The message has no {kind} to look up."))
    status = "failed" if items and base["checked"] == 0 else "ok"
    return {"status": status, "output": base, "signals": signals}


workflow.register_node_type(workflow.NodeType(
    "virustotal", "VirusTotal lookup", "intel",
    "Reputation of attachment hashes, link URLs or domains on VirusTotal. Lookups only; files are never uploaded.",
    run=run_node, config_keys=("lookup",)))
