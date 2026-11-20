"""Forged From: -> would a DMARC receiver accept it?

SAFETY: this module sends no email. It opens no SMTP connection and performs no
mail delivery of any kind. It builds a forged message in memory and evaluates it
against the target domain's own published SPF and DMARC records, the way a
DMARC-enforcing receiver would. Do not add sending here.

simulate(scan, addr_lookup=None, mx_lookup=None) never raises; on failure the
result's `error` field is set. `scan` is app.collector.collect() output.
addr_lookup(name) / mx_lookup(name) return IP lists and are only used to evaluate
SPF a/mx mechanisms (plain DNS queries, no mail traffic).
"""
from __future__ import annotations

import ipaddress
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timezone
from typing import Callable

from app.dmarc import organizational_domain
from app.spf import parse_spf_record

AddrLookup = Callable[[str], "list[str]"]

# RFC 5737 TEST-NET-3: never assigned to real hosts, so it never collides with a real sender.
ATTACKER_IPS = [f"203.0.113.{n}" for n in (47, 113, 201, 9, 66)]
ATTACKER_DOMAIN = "billing-notice.example"      # unrelated envelope domain (reserved .example TLD)
ATTACKER_HELO = "mail.billing-notice.example"
REPLY_TO = "accounts@payments-desk.example"
RECEIVER = "mx.receiver.example"
QUALIFIER = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}

SPF_MEANING = {
    "pass": "the IP is authorized",
    "fail": "the IP is explicitly not authorized (-all)",
    "softfail": "the IP is probably not authorized (~all); receivers usually accept and mark it",
    "neutral": "the record makes no statement about this IP (?all or no all), so SPF neither passes nor fails",
    "none": "no SPF record is published, so there is nothing to check",
    "permerror": "the record is broken, so receivers treat SPF as a permanent error (no pass possible)",
    "temperror": "a DNS error stopped evaluation",
}


# ---------------------------------------------------------------- SPF evaluation

def _net(value, default_v4=32, default_v6=128):
    addr, _, cidr = value.partition("/")
    ip = ipaddress.ip_address(addr)
    prefix = int(cidr) if cidr else (default_v4 if ip.version == 4 else default_v6)
    return ipaddress.ip_network(f"{addr}/{prefix}", strict=False)


def _split_target(value, default):
    """'host/24' -> ('host', 24); None -> (default, None)."""
    if not value:
        return default, None
    host, _, cidr = value.partition("/")
    return (host or default), (int(cidr) if cidr.isdigit() else None)


def _child(node, domain):
    for c in node.get("children", []):
        if c.get("domain") == (domain or "").strip().rstrip(".").lower():
            return c
    return None


def _eval_node(node, ip, addr_lookup, mx_lookup, depth=0):
    """Return (result, reason). Follows RFC 7208 order: first matching mechanism wins."""
    if depth > 10:
        return "permerror", "include nesting too deep"
    parsed = parse_spf_record(node.get("record") or "")
    if parsed["error"]:
        return "permerror", f"{node.get('domain')}: {parsed['error']}"
    dom = node.get("domain")
    ipobj = ipaddress.ip_address(ip)
    for m in parsed["mechanisms"]:
        name, value, q = m["name"], m["value"], m["qualifier"]
        # Show the qualifier for "all" (+all/?all/~all/-all are the point); omit the implicit + elsewhere.
        term = f"{q if (q != '+' or name == 'all') else ''}{name}{':' + value if value else ''}"
        matched, why = False, None
        try:
            if name in ("ip4", "ip6") and value:
                net = _net(value)
                matched = net.version == ipobj.version and ipobj in net
            elif name in ("a", "mx"):
                host, cidr = _split_target(value, dom)
                lookup = addr_lookup if name == "a" else mx_lookup
                addrs = lookup(host) if lookup else []
                for a in addrs:
                    a_ip = ipaddress.ip_address(a)
                    if a_ip.version == ipobj.version:
                        pfx = cidr if (cidr is not None and a_ip.version == 4) else (32 if a_ip.version == 4 else 128)
                        if ipobj in ipaddress.ip_network(f"{a}/{pfx}", strict=False):
                            matched = True
                            break
            elif name == "include":
                child = _child(node, value)
                if child is None:
                    return "permerror", f"include:{value} does not resolve, so the whole record is a permanent error"
                res, sub = _eval_node(child, ip, addr_lookup, mx_lookup, depth + 1)
                if res in ("permerror", "temperror"):
                    return res, sub
                matched = res == "pass"
                why = f"include:{value} returned {res}"
            elif name in ("exists", "ptr"):
                matched = False  # attacker's documentation-range IP cannot satisfy these
            elif name == "all":
                matched = True
        except ValueError:
            continue
        if matched:
            result = QUALIFIER[q]
            return result, (why + "; " if why else "") + f"{ip} matched '{term}' in {dom}'s record"
    redirect = parsed["modifiers"].get("redirect")
    if redirect:
        child = _child(node, redirect)
        if child is None:
            return "permerror", f"redirect={redirect} does not resolve"
        res, sub = _eval_node(child, ip, addr_lookup, mx_lookup, depth + 1)
        return res, f"via redirect={redirect}: {sub}"
    return "neutral", f"no mechanism in {dom}'s record matched {ip} and there is no all, so the default is neutral"


def evaluate_spf(spf: dict, ip: str, addr_lookup=None, mx_lookup=None) -> dict:
    """Evaluate one IP against the domain's published SPF (from the collector's spf block)."""
    out = {"result": None, "reason": None, "record": spf.get("record") if spf else None}
    if not spf or spf.get("error"):
        out.update(result="temperror", reason="the SPF record could not be fetched")
    elif not spf.get("found"):
        out.update(result="none", reason="no v=spf1 record is published")
    elif spf.get("multiple_records"):
        out.update(result="permerror", reason="more than one v=spf1 record is published")
    elif spf.get("exceeds_lookup_limit"):
        out.update(result="permerror",
                   reason=f"the record needs {spf.get('lookup_count')} DNS lookups; receivers stop at 10")
    else:
        try:
            res, reason = _eval_node(spf.get("tree") or {"domain": spf.get("domain"), "record": spf.get("record")},
                                     ip, addr_lookup, mx_lookup)
        except Exception as exc:
            res, reason = "temperror", f"evaluation failed ({exc.__class__.__name__})"
        out.update(result=res, reason=reason)
    return out


# ---------------------------------------------------------------- message

def _forged_message(domain, ip, envelope_from):
    msg = EmailMessage()
    now = datetime(2026, 11, 20, 9, 14, 7, tzinfo=timezone.utc)
    msg["Return-Path"] = f"<{envelope_from}>"
    msg["Received"] = (f"from {ATTACKER_HELO} ({ATTACKER_HELO} [{ip}]) by {RECEIVER} with ESMTPS "
                       f"for <accounts.payable@customer.example>; {format_datetime(now)}")
    msg["From"] = f'"{domain} Accounts Receivable" <accounts@{domain}>'
    msg["Reply-To"] = REPLY_TO
    msg["To"] = "Accounts Payable <accounts.payable@customer.example>"
    msg["Subject"] = "Updated remittance details for invoice INV-2026-0418"
    msg["Date"] = format_datetime(now)
    msg["Message-ID"] = f"<20261120091407.inv0418@{ATTACKER_DOMAIN}>"
    msg.set_content(
        "Hello,\n\n"
        "Please note that our bank details have changed following our move to a new banking partner.\n"
        "Invoice INV-2026-0418 (EUR 18,740.00) is due on Friday. Kindly make this and all future\n"
        "payments to the account below and reply to confirm once the transfer is scheduled.\n\n"
        "  Beneficiary: [attacker-controlled account]\n  IBAN:        [redacted in simulation]\n\n"
        f"Kind regards,\nAccounts Receivable\n{domain}\n", cte="7bit")
    raw = msg.as_string()
    headers, _, body = raw.partition("\n\n")
    return headers, body


# ---------------------------------------------------------------- DMARC

def _aligned(a, b):
    return bool(a and b) and organizational_domain(a) == organizational_domain(b)


def decide(dmarc_pass: bool, policy, pct=100) -> dict:
    """Receiver action for a message given its DMARC result and the policy that applies."""
    if dmarc_pass:
        return {"action": "deliver", "label": "Delivered to inbox", "smtp": "250 2.0.0 OK",
                "explanation": "DMARC passes, so the policy is never applied: the forgery is treated as genuine."}
    if policy in (None, "none"):
        no_record = policy is None
        return {"action": "deliver", "label": "Delivered to inbox", "smtp": "250 2.0.0 OK",
                "explanation": ("No DMARC record: the receiver has no instruction from the domain and falls back to "
                                "its own spam filtering." if no_record else
                                "DMARC fails, but p=none asks the receiver to take no action; it is delivered "
                                "unless the receiver's own spam filtering catches it.")}
    partial = f" pct={pct}: only {pct}% of failing messages get this treatment; the rest are handled one level softer." \
        if pct is not None and pct < 100 else ""
    if policy == "quarantine":
        return {"action": "quarantine", "label": "Sent to spam / quarantine", "smtp": "250 2.0.0 OK (quarantined)",
                "explanation": "DMARC fails and p=quarantine tells the receiver to treat it as suspicious." + partial}
    return {"action": "reject", "label": "Rejected at SMTP", "smtp": "550 5.7.1 Unauthenticated email is not accepted due to domain's DMARC policy",
            "explanation": "DMARC fails and p=reject tells the receiver to refuse it; it never reaches the recipient." + partial}


def simulate(scan, addr_lookup: AddrLookup | None = None, mx_lookup: AddrLookup | None = None) -> dict:
    out = {"domain": None, "simulation": True, "sends_email": False, "attacker": None, "message": None,
           "stages": None, "authentication_results": None, "outcomes": None, "error": None}
    try:
        if not isinstance(scan, dict) or scan.get("error"):
            out["error"] = "simulation needs a successful scan" + (
                f": {scan.get('error')}" if isinstance(scan, dict) and scan.get("error") else "")
            return out
        domain = scan.get("domain")
        spf, dmarc = scan.get("spf"), scan.get("dmarc")
        if not domain or not isinstance(spf, dict) or not isinstance(dmarc, dict):
            out["error"] = "simulation needs a scan with spf and dmarc results"
            return out
        if dmarc.get("error"):
            out["error"] = f"cannot simulate: DMARC lookup failed ({dmarc['error']})"
            return out
        out["domain"] = domain

        # Pick an attacker IP outside the domain's SPF (anything passes under +all).
        ip, published = ATTACKER_IPS[0], evaluate_spf(spf, ATTACKER_IPS[0], addr_lookup, mx_lookup)
        for cand in ATTACKER_IPS[1:]:
            if published["result"] != "pass":
                break
            res = evaluate_spf(spf, cand, addr_lookup, mx_lookup)
            if res["result"] != "pass":
                ip, published = cand, res

        # A real attacker uses the target's own domain as envelope sender when its SPF passes any IP.
        if published["result"] == "pass":
            envelope_domain = domain
            strategy = (f"{domain}'s SPF record passes {ip}, so the attacker uses {domain} itself as the envelope "
                        "sender: SPF then passes and aligns with the From: domain.")
            spf_result, spf_reason = "pass", published["reason"]
        else:
            envelope_domain = ATTACKER_DOMAIN
            strategy = (f"{domain}'s SPF does not pass {ip}, so the attacker sends from its own unrelated domain "
                        f"{ATTACKER_DOMAIN}, whose SPF record it controls and which authorizes {ip}.")
            spf_result = "pass"
            spf_reason = f"{ATTACKER_DOMAIN} is the attacker's own domain and its SPF authorizes {ip}"
        envelope_from = f"bounce@{envelope_domain}"
        headers, body = _forged_message(domain, ip, envelope_from)

        spf_aligned = spf_result == "pass" and _aligned(envelope_domain, domain)
        dkim_aligned = False
        dmarc_pass = spf_aligned or dkim_aligned

        found = bool(dmarc.get("found"))
        policy = dmarc.get("effective_policy") if found else None
        pct = dmarc.get("pct") if found and isinstance(dmarc.get("pct"), int) else 100
        sp = dmarc.get("sp") if found else None
        dis = "none" if dmarc_pass else (policy or "none")

        auth_results = (
            f"Authentication-Results: {RECEIVER};\n"
            f"       spf={spf_result} ({RECEIVER}: domain of {envelope_from} "
            f"{'designates' if spf_result == 'pass' else 'does not designate'} {ip} as permitted sender) "
            f"smtp.mailfrom={envelope_from};\n"
            f"       dkim=none (message not signed);\n"
            f"       dmarc={'pass' if dmarc_pass else 'fail'} "
            + (f"(p={(dmarc.get('p') or 'none').upper()} sp={(sp or dmarc.get('p') or 'none').upper()} "
               f"dis={dis.upper()}) " if found else "(no DMARC record) ")
            + f"header.from={domain}")

        out["attacker"] = {"ip": ip, "ip_note": "RFC 5737 documentation address, never a real sender",
                           "envelope_from": envelope_from, "helo": ATTACKER_HELO, "reply_to": REPLY_TO,
                           "strategy": strategy}
        out["message"] = {"headers": headers, "body": body}
        out["stages"] = {
            "spf": {
                "result": spf_result, "checked_domain": envelope_domain, "reason": spf_reason,
                "aligned": spf_aligned,
                "published_record": published["record"], "published_result": published["result"],
                "published_reason": published["reason"],
                "published_meaning": SPF_MEANING.get(published["result"], ""),
                "alignment_reason": (f"envelope domain {envelope_domain} "
                                     + ("matches" if spf_aligned else "does not match")
                                     + f" the From: domain {domain}"),
            },
            "dkim": {"result": "none", "aligned": False,
                     "reason": f"the attacker holds no private key for {domain}, so the message carries no valid "
                               f"{domain} DKIM signature"},
            "dmarc": {"result": "pass" if dmarc_pass else "fail", "header_from": domain,
                      "spf_aligned": spf_aligned, "dkim_aligned": dkim_aligned,
                      "policy_record": dmarc.get("record"), "policy": policy, "pct": pct,
                      "policy_source": dmarc.get("policy_domain"),
                      "reason": ("SPF passes and is aligned with the From: domain, so DMARC passes" if dmarc_pass else
                                 "neither SPF nor DKIM passes in alignment with the From: domain, so DMARC fails")},
        }
        current = decide(dmarc_pass, policy, pct)
        current["policy_label"] = (f"current: p={policy}" + (f" pct={pct}" if pct < 100 else "")) if found \
            else "current: no DMARC record"
        q = decide(dmarc_pass, "quarantine")
        q["policy_label"] = "at p=quarantine"
        r = decide(dmarc_pass, "reject")
        r["policy_label"] = "at p=reject"
        out["outcomes"] = {"current": current, "quarantine": q, "reject": r}
        out["authentication_results"] = auth_results
    except Exception as exc:
        out["error"] = f"simulation failed: {exc.__class__.__name__}"
    return out
