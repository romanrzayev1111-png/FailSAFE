"""Verdict + sender inventory -> ordered fix steps.

build_roadmap(verdict, inventory=None, scan=None) never raises; on failure the
result's `error` field is set. `scan` is the collector output (or the `records`
block the API attaches to a verdict); it supplies the current record text.

Order: SPF faults -> DKIM -> DMARC path
       (rua -> monitor -> p=quarantine; pct=25 -> pct=100 -> p=reject).
Steps the domain has already completed are skipped.
"""
from __future__ import annotations

import re
from datetime import date, timedelta

from app.dmarc import organizational_domain, parse_dmarc

BLOCKING_BUCKETS = ("UNAUTHORIZED", "UNKNOWN")
NO_INVENTORY_BLOCKER = {
    "kind": "unknown",
    "text": "Blocking senders cannot be known until DMARC aggregate (RUA) reports are collected. "
            "Publish the rua address, wait for reports, and upload them before enforcing.",
}


def _wait(label, lo, hi):
    return {"label": label, "min_days": lo, "max_days": hi}


NO_WAIT = _wait("none, continue straight away", 0, 0)


def _step(kind, title, records, why, effort, wait, note=None, blockers=None):
    return {"kind": kind, "title": title, "records": records, "note": note, "why": why,
            "effort": effort, "wait": wait, "blockers": blockers or []}


def _txt(name, value):
    return {"type": "TXT", "name": name, "value": value}


# ---------------------------------------------------------------- inventory

def inventory_matches(domain: str, inventory) -> bool:
    if not isinstance(inventory, dict) or not domain:
        return False
    org = organizational_domain(domain)
    return any(d == domain or organizational_domain(d) == org for d in inventory.get("policy_domains") or [])


def _sender_label(s):
    return f"{s.get('source_ip') or 'unknown IP'} ({s.get('rdns') or 'no PTR'})"


def _blockers(inventory):
    out = []
    for s in inventory.get("senders", []):
        if s.get("bucket") not in BLOCKING_BUCKETS or not s.get("volume"):
            continue
        provider = s.get("provider")
        if provider:
            # A recognised provider is still unauthorised: the label says who runs the server, not that it is allowed.
            auth = ("not authorised in SPF" if s.get("spf_result") != "pass"
                    else f"SPF passes only for {s.get('spf_domain') or 'another domain'}, not yours")
            auth += "; no aligned DKIM" if not s.get("dkim_aligned") else ""
            if s["bucket"] == "UNAUTHORIZED":
                action = (f"If your organisation uses {provider}, authorize it (add {provider}'s SPF include and turn on "
                          f"DKIM for your domain in {provider}); if nobody does, this is spoofing from {provider}'s "
                          "infrastructure and enforcement will block it.")
            else:
                action = f"Find out who in your organisation sends through {provider} before enforcing."
            n = s.get("volume")
            text = (f"{provider} — {n} message{'' if n == 1 else 's'} — {auth} "
                    f"({s['bucket']}, {_sender_label(s)}). {action}")
        else:
            if s["bucket"] == "UNAUTHORIZED":
                action = ("If this is a service you use, authorize it (add it to SPF and turn on DKIM for your domain); "
                          "if not, it is spoofing and enforcement will block it.")
            else:
                action = "Identify who operates this sender before enforcing; it may be a vendor you forgot."
            text = f"{s['bucket']} {_sender_label(s)}: {s.get('volume')} message(s). {action}"
        out.append({
            "kind": "sender", "bucket": s["bucket"], "source_ip": s.get("source_ip"),
            "rdns": s.get("rdns"), "volume": s.get("volume"), "reason": s.get("reason"), "action": action,
            "provider": provider, "provider_category": s.get("provider_category"),
            "text": text,
        })
    return out


# ---------------------------------------------------------------- SPF

def _subtree_lookups(node):
    return node.get("lookups", 0) + sum(_subtree_lookups(c) for c in node.get("children", []))


def _spf_step(domain, spf, codes, mx, inventory):
    if spf.get("error"):
        return None
    if not spf.get("found"):
        has_mx = bool((mx or {}).get("hosts")) and not (mx or {}).get("null_mx")
        value = "v=spf1 mx ~all" if has_mx else "v=spf1 -all"
        note = ("Add include: for each service that sends as this domain (e.g. include:_spf.google.com for "
                "Google Workspace, include:spf.protection.outlook.com for Microsoft 365) before the ~all."
                if has_mx else "The domain receives no mail; '-all' declares that it sends none either.")
        return _step("spf", "Publish an SPF record", [_txt(domain, value)],
                     "Without SPF, receivers cannot tell your real mail servers from anyone else's.",
                     "30 minutes", _wait("24-48 hours (DNS propagation)", 1, 2), note)

    record = spf.get("record") or ""
    tokens = record.split()
    changes, notes = [], []
    failed = spf.get("failed_includes") or []

    for f in failed:
        if f.get("parent") == domain:
            prefix = "include:" if f.get("type") == "include" else "redirect="
            pat = re.compile(rf"^[+\-~?]?{re.escape(prefix)}{re.escape(f.get('domain') or '')}$", re.I)
            before = len(tokens)
            tokens = [t for t in tokens if not pat.match(t)]
            if len(tokens) < before:
                changes.append(f"remove {prefix}{f.get('domain')} ({f.get('reason')})")
        else:
            notes.append(f"{f.get('type')} {f.get('domain')} inside {f.get('parent')} fails ({f.get('reason')}): "
                         f"ask the owner of {f.get('parent')} to fix it, or stop including it.")

    if spf.get("uses_ptr"):
        if domain in (spf.get("ptr_domains") or []):
            tokens = [t for t in tokens if not re.match(r"^[+\-~?]?ptr(:.*)?$", t, re.I)]
            changes.append("remove the deprecated ptr mechanism")
        others = sorted({d for d in spf.get("ptr_domains") or [] if d != domain})
        if others:
            notes.append("ptr is used inside " + ", ".join(others) + " (a provider's record).")

    q = spf.get("all_qualifier")
    has_redirect = any(t.lower().startswith("redirect=") for t in tokens)
    if q in ("+all", "?all", None) and (has_redirect or spf.get("all_source") not in (None, domain)):
        # Appending an all here would silently disable the redirect; the fix belongs in the target record.
        target = spf.get("all_source") or next(t.split("=", 1)[1] for t in tokens if t.lower().startswith("redirect="))
        notes.append(f"The effective all comes from the redirect target {target}; change it there to ~all or -all.")
    elif q in ("+all", "?all", None):
        tokens = [t for t in tokens if not re.match(r"^[+\-~?]?all$", t, re.I)]
        tokens.append("~all")
        changes.append(f"replace {'the missing all' if q is None else q} with ~all (move to -all once reports "
                       "confirm every sender is listed)")

    over = spf.get("exceeds_lookup_limit")
    if over:
        contrib = []
        for child in (spf.get("tree") or {}).get("children", []):
            contrib.append((1 + _subtree_lookups(child), child.get("domain")))
        contrib.sort(reverse=True)
        notes.insert(0, (f"The record needs {spf.get('lookup_count')} DNS lookups; receivers stop at 10 and treat SPF "
                         "as a permanent error, so every message fails SPF. Lookups per include: "
                         + ", ".join(f"include:{d} = {n}" for n, d in contrib)
                         + ". Remove includes for services you no longer use, or replace them with the "
                           "provider's ip4:/ip6: ranges, until the total is 10 or fewer."))
    if spf.get("multiple_records"):
        notes.insert(0, "Two or more v=spf1 records are published; receivers reject both. Delete all but the "
                        "record below.")
        changes.append("delete the duplicate SPF record(s)")

    if not changes and not notes:
        return None
    new_record = " ".join(tokens)
    title = ("Bring SPF under the 10-DNS-lookup limit" if over else
             "Fix SPF" if not spf.get("multiple_records") else "Merge duplicate SPF records")
    if changes:
        notes.insert(0, "Changes: " + "; ".join(changes) + ".")
    return _step("spf", title, [_txt(domain, new_record)],
                 "Enforcing DMARC on a broken SPF record makes receivers reject your real mail, so SPF is fixed first.",
                 "1-3 hours" if over else "30 minutes",
                 _wait("24-48 hours, then confirm SPF passes in the next reports", 1, 2),
                 " ".join(notes))


# ---------------------------------------------------------------- DKIM

def _dkim_step(domain, dkim, codes, inventory):
    if "DKIM_NOT_FOUND" not in codes:
        return None
    if inventory and any(s.get("dkim_aligned") for s in inventory.get("senders", [])):
        return None  # reports show aligned DKIM working (custom selector we didn't probe)
    note = ("No DKIM key was found at the 14 common selectors. In each sending service (mail platform, "
            "newsletter tool, CRM), turn on DKIM for this domain and publish the CNAME or TXT record it gives "
            f"you at <selector>._domainkey.{domain}. If DKIM is already on with a custom selector, the next "
            "RUA reports will show it.")
    return _step("dkim", "Turn on DKIM signing for every sending service", [],
                 "DKIM survives forwarding where SPF does not, so it keeps real mail passing once DMARC is enforced.",
                 "1-2 hours per service", _wait("24-48 hours, then confirm DKIM passes in reports", 1, 2), note)


# ---------------------------------------------------------------- DMARC

def _dmarc_value(base_tags, p, rua, pct=100, sp=None):
    parts = ["v=DMARC1", f"p={p}"]
    if sp:
        parts.append(f"sp={sp}")
    if pct < 100:
        parts.append(f"pct={pct}")
    parts.append("rua=" + ",".join(rua))
    for k in ("ruf", "adkim", "aspf", "fo"):
        if base_tags.get(k):
            parts.append(f"{k}={base_tags[k]}")
    return "; ".join(parts)


def _dmarc_steps(domain, dmarc, codes, inventory, parked, offset=0):
    org = (dmarc or {}).get("org_domain") or organizational_domain(domain)
    name = f"_dmarc.{domain}"
    valid = bool(dmarc.get("found")) and "DMARC_MALFORMED" not in codes and "DMARC_MULTIPLE" not in codes
    tags = parse_dmarc(dmarc.get("record") or "")["tags"] if valid else {}
    tags = {k: v for k, v in tags.items() if k in ("ruf", "adkim", "aspf", "fo")}
    policy = dmarc.get("effective_policy") if valid else None
    pct = dmarc.get("pct") if valid and isinstance(dmarc.get("pct"), int) else 100
    rua = list(dmarc.get("rua") or []) if valid else []
    sp_tag = parse_dmarc(dmarc.get("record") or "")["tags"].get("sp") if valid else None
    sp_tag = sp_tag.lower() if isinstance(sp_tag, str) else None
    rua_new = rua or [f"mailto:dmarc@{org}"]  # same address the verdict fix suggests
    blockers = _blockers(inventory) if inventory else [dict(NO_INVENTORY_BLOCKER)]
    steps = []

    if parked:
        steps.append(_step(
            "dmarc", "Lock down the unused domain with p=reject now",
            [_txt(name, _dmarc_value(tags, "reject", rua_new, sp="reject"))],
            "The domain sends no mail, so there is nothing legitimate to break and no reason to ramp up slowly.",
            "15 minutes", _wait("24-48 hours (DNS propagation)", 1, 2),
            "No ramp-up is needed: with no MX the domain receives and sends no mail.",
            blockers if inventory else []))
        return steps

    if not valid or not rua:
        if not valid:
            title = ("Replace the broken DMARC record" if dmarc.get("found") or "DMARC_MULTIPLE" in codes
                     else "Publish a DMARC record with a reporting address")
        else:
            title = "Add a rua reporting address to DMARC"
        cur = policy or "none"
        steps.append(_step(
            "dmarc", title, [_txt(name, _dmarc_value(tags, cur, rua_new, pct=pct, sp=sp_tag))],
            "Aggregate reports are the only way to see every server sending mail as this domain.",
            "15 minutes", _wait("24-48 hours until the first daily reports arrive", 1, 2),
            f"Reports go to {rua_new[0][7:] if rua_new[0].startswith('mailto:') else rua_new[0]}; use a mailbox "
            "you read or a DMARC report service. Receivers start sending reports within a day."))

    if policy in (None, "none"):
        if inventory:
            n_block = sum(1 for b in blockers if b["kind"] == "sender")
            note = (f"Uploaded reports cover {inventory.get('total_volume', 0)} messages from "
                    f"{len(inventory.get('senders', []))} senders ({inventory.get('date_range', {}).get('begin')} to "
                    f"{inventory.get('date_range', {}).get('end')}); {n_block} sender(s) still block enforcement "
                    "(listed on the next step).")
        else:
            note = "Upload the reports to FailSafe each week to build the sender inventory."
        steps.append(_step(
            "monitor", "Monitor reports and authorize every legitimate sender", [],
            "Every real sender must pass SPF or DKIM before enforcement, or its mail will be quarantined.",
            "1-2 hours per week", _wait("2-4 weeks of reports", 14, 28), note))

    first_enforcement = []

    def attach(step):
        """Blockers go on the first step that turns on enforcement; later ones point back to it."""
        step["_pos"] = offset + len(steps) + 1
        if not first_enforcement:
            step["blockers"] = blockers
            first_enforcement.append(step)
        else:
            step["note"] = ((step["note"] + " ") if step["note"] else "") + \
                f"Only proceed once every blocker on step {first_enforcement[0]['_pos']} is resolved."
        return step

    if policy in (None, "none"):
        steps.append(attach(_step(
            "quarantine", "Start enforcing: p=quarantine at 25%",
            [_txt(name, _dmarc_value(tags, "quarantine", rua_new, pct=25, sp=sp_tag))],
            "Sends a quarter of forged mail to spam while limiting the damage if a real sender was missed.",
            "15 minutes", _wait("1-2 weeks", 7, 14),
            "Watch the next reports: any legitimate sender now failing must be fixed before ramping up.")))
    if policy in (None, "none") or (policy == "quarantine" and pct < 100):
        steps.append(attach(_step(
            "quarantine", "Ramp quarantine to 100%",
            [_txt(name, _dmarc_value(tags, "quarantine", rua_new, sp=sp_tag))],
            "Every forged message now goes to spam instead of a quarter of them.",
            "15 minutes", _wait("2 weeks", 14, 14))))
    if policy != "reject" or pct < 100 or sp_tag in ("none", "quarantine"):
        clean_quarantine = (policy == "quarantine" and pct == 100 and sp_tag != "none")
        title = ("Ramp p=reject to 100%" if policy == "reject" and pct < 100 else
                 "Close the subdomain gap: sp=reject" if policy == "reject" else
                 "Next step when ready: move to p=reject" if clean_quarantine else
                 "Move to p=reject")
        why_txt = (
            "p=quarantine already protects inboxes by routing forged mail to spam; move to p=reject once "
            "the sender inventory is clean so receivers refuse forgeries outright."
            if clean_quarantine else
            "Receivers refuse forged mail outright, so it never reaches an inbox or spam folder."
        )
        steps.append(attach(_step(
            "reject", title,
            [_txt(name, _dmarc_value(tags, "reject", rua_new, sp="reject" if sp_tag else None))],
            why_txt,
            "15 minutes", _wait("none; keep reviewing reports monthly", 0, 0),
            "Subdomains inherit p=reject." if not sp_tag else "sp=reject protects every subdomain too.")))
    return steps


# ---------------------------------------------------------------- public

def build_roadmap(verdict, inventory=None, scan=None, force_inventory=False) -> dict:
    out = {"domain": None, "verdict": None, "steps": [], "inventory_used": False,
           "inventory_domains": [], "blockers_known": False, "timeline": None, "notes": [], "error": None}
    try:
        if not isinstance(verdict, dict) or verdict.get("error") or not verdict.get("verdict"):
            out["error"] = "no verdict to plan from" + (f": {verdict.get('error')}" if isinstance(verdict, dict)
                                                        and verdict.get("error") else "")
            return out
        domain = verdict.get("domain")
        out.update(domain=domain, verdict=verdict["verdict"])
        records = scan if isinstance(scan, dict) else (verdict.get("records") or {})
        spf, dmarc, dkim, mx = (records.get(k) or {} for k in ("spf", "dmarc", "dkim", "mx"))
        codes = {f.get("code") for f in verdict.get("reason_chain", [])}

        if inventory is not None:
            out["inventory_domains"] = list(inventory.get("policy_domains") or [])
            if inventory.get("error"):
                inventory = None
            elif not inventory_matches(domain, inventory) and not force_inventory:
                out["notes"].append(
                    f"The uploaded sender inventory is for {', '.join(out['inventory_domains']) or 'another domain'}, "
                    f"not {domain}, so it was not used.")
                inventory = None
            elif not inventory_matches(domain, inventory):
                out["notes"].append(
                    f"The sender inventory is for {', '.join(out['inventory_domains'])}, not {domain}; it is "
                    "included for demonstration only.")
        out["inventory_used"] = inventory is not None
        out["blockers_known"] = inventory is not None

        parked = "DOMAIN_PARKED" in codes and not (
            inventory and any(s.get("bucket") == "AUTHORIZED" for s in inventory.get("senders", [])))

        steps = [s for s in (_spf_step(domain, spf, codes, mx, inventory),
                             None if parked else _dkim_step(domain, dkim, codes, inventory)) if s]
        steps += _dmarc_steps(domain, dmarc, codes, inventory, parked, offset=len(steps))
        for i, s in enumerate(steps, 1):
            s.pop("_pos", None)
            s["number"] = i
        out["steps"] = steps
        lo = sum(s["wait"]["min_days"] for s in steps)
        hi = sum(s["wait"]["max_days"] for s in steps)
        out["timeline"] = {"min_days": lo, "max_days": hi,
                           "label": "already complete" if not steps else
                           f"about {_weeks(lo)} to {_weeks(hi)}" if hi > 7 else f"{lo}-{hi} days"}
        if not steps:
            out["notes"].append("Nothing to change: the domain already enforces DMARC p=reject. "
                                "Keep reviewing aggregate reports monthly.")
    except Exception as exc:
        out["error"] = f"roadmap failed: {exc.__class__.__name__}: {exc}"
    return out


def _weeks(days):
    w = round(days / 7)
    return f"{max(w, 1)} week{'s' if w != 1 else ''}"


def dated_roadmap(roadmap: dict, start: date) -> list[dict]:
    """Group actions by earliest start, while preserving their waits and blockers."""
    phases = [
        {"first_day": first, "last_day": last, "start": start + timedelta(days=first - 1),
         "end": start + timedelta(days=last - 1) if last else None, "steps": []}
        for first, last in ((1, 7), (8, 14), (15, 21), (22, None))
    ]
    day = 1
    for step in roadmap["steps"]:
        phase = phases[min((day - 1) // 7, len(phases) - 1)]
        phase["steps"].append({**step, "earliest": start + timedelta(days=day - 1)})
        day += step["wait"]["min_days"]
    return phases


VERDICT_PLAIN = {
    "SPOOFABLE": "Criminals can currently send email that appears to come from {d}, and most receiving mail "
                 "systems have no instruction to stop it. This is how invoice fraud and phishing in your name happen.",
    "MONITORING": "{d} is watching who sends email in its name, but it does not yet tell receivers to block "
                  "forgeries, so fake messages still reach inboxes.",
    "WEAK_ENFORCEMENT": "{d} blocks some forged email, but gaps in the setup still let some through.",
    "PROTECTED_QUARANTINE": (
        "{d} sends forged email to spam (p=quarantine at 100%). This is a valid enforcement choice to limit "
        "false positives; moving to p=reject is the next hardening step once the sender inventory is clean."
    ),
    "PROTECTED_REJECT": "{d} instructs receivers to reject forged email. The protection is in place and needs only "
                        "routine monitoring.",
}


PLAIN_FINDING = {
    "DMARC_MISSING": "there is no DMARC policy at all",
    "DMARC_MULTIPLE": "the DMARC policy is published twice, so receivers ignore it",
    "DMARC_MALFORMED": "the DMARC policy is written incorrectly, so receivers ignore it",
    "DMARC_NONE_NO_RUA": "the policy tells receivers to take no action, and nobody receives the reports that would show abuse",
    "DMARC_MONITOR_ONLY": "the policy only monitors and does not block forged email",
    "DMARC_PCT_PARTIAL": "the policy is applied to only part of the forged email",
    "DMARC_SP_NONE": "subdomains (anything.{d}) are left unprotected",
    "SPF_PLUS_ALL": "the sender list (SPF) authorizes every server on the internet",
    "SPF_NEUTRAL_ALL": "the sender list (SPF) never rejects an unlisted server",
    "SPF_NO_ALL": "the sender list (SPF) never rejects an unlisted server",
    "SPF_MISSING": "there is no list of approved sending servers (SPF)",
    "SPF_LOOKUP_LIMIT": "the list of approved sending servers (SPF) is too long for receivers to evaluate, so it fails for all mail",
    "SPF_INCLUDE_UNRESOLVED": "the list of approved sending servers (SPF) points at a service that no longer exists",
    "SPF_MULTIPLE": "the list of approved sending servers (SPF) is published twice, so receivers reject it",
    "DOMAIN_PARKED": "the domain is unused but not locked down",
}


def executive_summary(verdict, roadmap, inventory=None) -> list[str]:
    """Plain-language paragraphs for a non-technical reader."""
    d = verdict.get("domain")
    chain = verdict.get("reason_chain", [])
    codes = {f.get("code") for f in chain}
    if "SPF_WITHOUT_ENFORCEMENT" in codes:
        # Same accuracy rule as the verdict summary: SPF -all + DKIM exist, so don't overstate.
        paras = [f"{d} has the basic email authentication checks in place, but it does not tell receiving mail "
                 "systems to act when a message fails them. Whether a forged email is blocked therefore depends on "
                 "each recipient's provider, and results are inconsistent."]
    else:
        paras = [VERDICT_PLAIN.get(verdict.get("verdict"), "{d} was assessed.").format(d=d)]
    if chain:
        counts = {}
        for f in chain:
            counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
        names = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "informational"}
        parts = [f"{counts[s]} {names[s]}" for s in names if counts.get(s)]
        text = (f"The audit recorded {len(chain)} finding{'s' if len(chain) != 1 else ''}: "
                + ", ".join(parts) + ".")
        serious = [f for f in chain if f.get("severity") in ("critical", "high")]
        if serious:
            top = PLAIN_FINDING.get(serious[0]["code"], serious[0]["title"].rstrip(".")).format(d=d)
            text += f" The most important: {top}."
        paras.append(text)
    if verdict.get("parked"):
        paras.append(f"{d} does not receive email, which makes it attractive to impersonate and simple to lock down.")
    if inventory and roadmap.get("inventory_used"):
        b = inventory.get("buckets", {})
        paras.append(
            f"Reports from receiving mail providers show {inventory.get('total_volume', 0):,} messages sent as "
            f"{', '.join(inventory.get('policy_domains') or [d])}: {b.get('AUTHORIZED', {}).get('volume', 0):,} from approved services, "
            f"{b.get('UNAUTHORIZED', {}).get('volume', 0):,} from {b.get('UNAUTHORIZED', {}).get('senders', 0)} "
            f"unapproved source(s), and {b.get('UNKNOWN', {}).get('volume', 0):,} that need review.")
    steps = roadmap.get("steps", [])
    if steps:
        paras.append(f"The plan below has {len(steps)} step{'s' if len(steps) != 1 else ''} and takes "
                     f"{roadmap['timeline']['label']}, mostly waiting time while reports confirm each change is "
                     "safe. Each change is a single DNS record edit.")
        if not roadmap.get("blockers_known"):
            paras.append("Which senders could be disrupted by enforcement is not yet known: that requires the "
                         "reports the first step switches on.")
    return paras
