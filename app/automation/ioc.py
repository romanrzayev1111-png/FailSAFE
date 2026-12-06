"""IOC extraction workflow node (v14 A3).

Collects indicators of compromise from the message and from earlier nodes, for the case report (A5):
  email    sender (From), Return-Path and Reply-To addresses
  domain   sender, Return-Path and link host domains
  url      links (scheme, host and path; the query string is left out because it can carry personal tokens)
  ip       public IPv4 addresses from the Received chain (private, loopback and documentation-free ranges skipped)
  sha256   attachment hashes (with the file name)
Results of earlier VirusTotal / Hybrid Analysis nodes are attached to the matching indicator. Every IOC is stored with a
defanged form for display ("example[.]com", "hxxps://"). The node only collects: it adds no points and calls nothing.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from app.automation import workflow
from app.automation.sandbox import defang

NAME = "ioc"
MAX_IOCS = 200
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_ADDR = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")


def _public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified)


def extract(msg, outputs: dict | None = None) -> list[dict]:
    """Deduplicated IOCs [{type, value, defanged, source, note?, intel?}], in a stable order."""
    found: dict[tuple[str, str], dict] = {}

    def add(kind, value, source, note=None):
        value = (value or "").strip()
        if not value or len(found) >= MAX_IOCS:
            return
        key = (kind, value.lower())
        if key in found:
            return
        found[key] = {"type": kind, "value": value, "defanged": value if kind == "sha256" else defang(value),
                      "source": source, **({"note": note} if note else {})}

    for addr in [msg.from_addr, msg.return_path] + list(msg.reply_to or []):
        m = _ADDR.search(addr or "")
        if m:
            add("email", m.group(0).lower(), "header")
    for dom in (msg.from_domain, msg.return_path_domain):
        add("domain", (dom or "").lower(), "header")
    for u in msg.urls:
        p = urlsplit(u.url)
        if p.scheme.lower() not in ("http", "https") or not p.hostname:
            continue
        add("url", f"{p.scheme}://{p.netloc}{p.path or '/'}", "body")
        host = p.hostname.lower()
        try:
            ipaddress.ip_address(host)
            if _public_ip(host):
                add("ip", host, "body")
        except ValueError:
            add("domain", host, "body")
    for hop in msg.received or []:
        for ip in _IPV4.findall(hop):
            if _public_ip(ip):
                add("ip", ip, "received")
    for a in msg.attachments:
        if a.sha256:
            add("sha256", a.sha256, "attachment", note=a.filename)
    # attach the reputation results earlier nodes found for the same indicator
    for out in (outputs or {}).values():
        if not isinstance(out, dict):
            continue
        for item in out.get("items") or []:
            if not isinstance(item, dict):
                continue
            ind = str(item.get("indicator") or "").replace("[.]", ".").replace("hxxp", "http")
            for ioc in found.values():
                if ioc["value"].lower() == ind.lower() or (ioc["type"] == "sha256" and ind.startswith(ioc["value"][:16])):
                    ioc.setdefault("intel", []).append({k: item.get(k) for k in ("malicious", "suspicious", "verdict",
                                                                                   "threat_score", "found") if k in item})
    return list(found.values())


def run_node(node: dict, state: dict) -> dict:
    iocs = extract(state["msg"], state.get("outputs"))
    counts: dict[str, int] = {}
    for i in iocs:
        counts[i["type"]] = counts.get(i["type"], 0) + 1
    return {"status": "ok", "output": {"iocs": iocs, "count": len(iocs), "by_type": counts}, "signals": []}


workflow.register_node_type(workflow.NodeType(
    "ioc", "IOC extract", "intel",
    "Collects sender addresses, domains, links, IP addresses and file hashes (with any reputation found) for the report.",
    run=run_node))
