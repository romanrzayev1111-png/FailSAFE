"""Decision tree -> verdict + reason chain.

Input is the dict produced by app.collector.collect(). evaluate() never raises;
on failure it returns a result whose `error` field is set and `verdict` is None.

Usage: python -m app.verdict <domain | scan.json | ->   (prints JSON)
"""
from __future__ import annotations

import json
import sys

from app.dmarc import POLICIES, organizational_domain, parse_dmarc
from app.spf import parse_spf_record

SPOOFABLE = "SPOOFABLE"
MONITORING = "MONITORING"
WEAK_ENFORCEMENT = "WEAK_ENFORCEMENT"
PROTECTED_QUARANTINE = "PROTECTED_QUARANTINE"
PROTECTED_REJECT = "PROTECTED_REJECT"
VERDICTS = (SPOOFABLE, MONITORING, WEAK_ENFORCEMENT, PROTECTED_QUARANTINE, PROTECTED_REJECT)

VERDICT_LABELS = {
    SPOOFABLE: "Spoofable",
    MONITORING: "Monitoring",
    WEAK_ENFORCEMENT: "Weak enforcement",
    PROTECTED_QUARANTINE: "Protected · quarantine",
    PROTECTED_REJECT: "Protected · reject",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# dmarc.analyze_dmarc reports duplicate records only as an issue string.
_MULTIPLE_DMARC_MARKER = "multiple DMARC records"

SUMMARIES = {
    SPOOFABLE: "Anyone can send mail that passes as {d}: receivers have no policy telling them to block forgeries.",
    MONITORING: "{d} collects DMARC reports but does not block forged mail (p=none).",
    WEAK_ENFORCEMENT: "{d} has an enforcing DMARC policy, but gaps let some forged mail through.",
    PROTECTED_QUARANTINE: (
        "Forged mail is sent to spam. A valid choice to limit false positives; "
        "p=reject is the next step when the sender inventory is clean."
    ),
    PROTECTED_REJECT: "{d} rejects forged mail: DMARC p=reject at 100% with no bypass gaps.",
}

SPF_FAULT_CODES = frozenset({
    "SPF_LOOKUP_ERROR", "SPF_MISSING", "SPF_MULTIPLE",
    "SPF_LOOKUP_LIMIT", "SPF_INCLUDE_UNRESOLVED", "SPF_SYNTAX_ERROR",
    "SPF_PLUS_ALL", "SPF_BROAD_CIDR",
})


def _f(code, severity, title, evidence, fix, drives=False):
    return {"code": code, "severity": severity, "title": title, "evidence": evidence,
            "fix": fix, "drives_verdict": drives}


def evaluate(scan) -> dict:
    out = {"domain": None, "verdict": None, "summary": None, "parked": False,
           "reason_chain": [], "error": None}
    try:
        if not isinstance(scan, dict):
            out["error"] = "scan is not a dict"
            return out
        domain = scan.get("domain")
        out["domain"] = domain
        if scan.get("error"):
            out["error"] = f"scan failed: {scan['error']}"
            return out
        dmarc, spf = scan.get("dmarc"), scan.get("spf")
        if not isinstance(dmarc, dict) or not isinstance(spf, dict):
            out["error"] = "scan is missing dmarc or spf section"
            return out
        if dmarc.get("error"):
            out["error"] = f"cannot judge DMARC: {dmarc['error']}"
            return out

        findings: list[dict] = []
        d = _dmarc_findings(domain, dmarc, findings)
        s = _spf_findings(domain, spf, findings, d)
        k = _dkim_findings(scan.get("dkim") or {}, findings)
        out["parked"] = _parked_findings(domain, scan.get("mx") or {}, dmarc, d, findings)
        auth_no_enforce = _spf_without_enforcement(domain, spf, scan.get("dkim") or {}, d, findings)

        # Decision tree: first matching branch wins.
        if d["state"] != "ok" or (d["policy"] == "none" and not d["rua"]) or s["spoofable"]:
            verdict = SPOOFABLE
            drivers = {"DMARC_MISSING", "DMARC_MULTIPLE", "DMARC_MALFORMED", "DMARC_NONE_NO_RUA",
                       "SPF_PLUS_ALL", "SPF_NEUTRAL_ALL", "SPF_NO_ALL"}
        elif d["policy"] == "none":
            verdict = MONITORING
            drivers = {"DMARC_MONITOR_ONLY"}
        elif d["pct"] < 100 or d["sp_none"] or s["bypass"] or k["bypass"]:
            verdict = WEAK_ENFORCEMENT
            drivers = {"DMARC_PCT_PARTIAL", "DMARC_SP_NONE", "SPF_BROAD_CIDR", "DKIM_WEAK_KEY", "DKIM_WILDCARD_SIGNING"}
        elif d["policy"] == "quarantine":
            verdict = PROTECTED_QUARANTINE
            drivers = {"DMARC_QUARANTINE"}
        elif d["policy"] == "reject":
            verdict = PROTECTED_REJECT
            drivers = {"DMARC_ENFORCED", "SPF_HARDFAIL", "SPF_SOFTFAIL"}
        else:  # defensive: unknown combination is never reported as Protected
            verdict = WEAK_ENFORCEMENT
            drivers = set()
        for f in findings:
            f["drives_verdict"] = f["code"] in drivers

        findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], not f["drives_verdict"]))
        out["verdict"] = verdict
        out["summary"] = SUMMARIES[verdict].format(d=domain)
        if verdict == SPOOFABLE and auth_no_enforce:
            # SPF -all + DKIM exist, so "anyone can send mail that passes" overstates it.
            out["summary"] = _no_enforcement_text(domain, d)
        out["reason_chain"] = findings
        out["reject_readiness"] = reject_readiness(out, scan=scan, inventory=None)
    except Exception as exc:
        out["error"] = f"verdict failed: {exc}"
        out["verdict"] = None
    return out


# ---------------------------------------------------------------- posture score & p=reject readiness

SCORE_BANDS = {
    SPOOFABLE: (0, 24),
    MONITORING: (25, 49),
    WEAK_ENFORCEMENT: (50, 69),
    PROTECTED_QUARANTINE: (70, 89),
    PROTECTED_REJECT: (90, 100),
}
SCORE_PENALTY = {"critical": 8, "high": 5, "medium": 3, "low": 1, "info": 0}


def posture_score(verdict_result) -> int | None:
    """0-100 posture score that can never contradict the verdict.

    Each verdict owns a band: SPOOFABLE 0-24, MONITORING 25-49,
    WEAK_ENFORCEMENT 50-69, PROTECTED_QUARANTINE 70-89, PROTECTED_REJECT 90-100.

        score = clamp(band_top - sum(penalty per finding), band_bottom, band_top)
        penalty: critical 8, high 5, medium 3, low 1, info 0

    So the verdict picks the band and the findings place the domain inside it.
    Returns None when there is no verdict (a failed scan).
    """
    if not isinstance(verdict_result, dict) or verdict_result.get("verdict") not in SCORE_BANDS:
        return None
    low, high = SCORE_BANDS[verdict_result["verdict"]]
    penalty = sum(SCORE_PENALTY.get(f.get("severity"), 0) for f in verdict_result.get("reason_chain") or []
                  if isinstance(f, dict))
    return max(low, min(high, high - penalty))


def reject_readiness(verdict_result: dict, scan: dict | None = None, inventory: dict | None = None) -> dict:
    """Separate operational indicator: is the domain ready for p=reject without breaking real mail?

    Never alters `verdict` or `posture_score`.
    """
    if not isinstance(verdict_result, dict) or verdict_result.get("error") or not verdict_result.get("verdict"):
        return {"status": "not_yet", "label": "Not yet", "reasons": ["Domain scan has not succeeded yet."]}
    verdict = verdict_result["verdict"]
    domain = verdict_result.get("domain") or ""
    chain = [f for f in (verdict_result.get("reason_chain") or []) if isinstance(f, dict)]
    codes = {f.get("code") for f in chain}
    reasons: list[str] = []

    for f in chain:
        if f.get("code") in SPF_FAULT_CODES:
            reasons.append(f"{f['title']} — legitimate mail relying on SPF may fail under p=reject.")
        elif f.get("code") in {"DMARC_MISSING", "DMARC_MULTIPLE", "DMARC_MALFORMED",
                               "DMARC_PCT_PARTIAL", "DMARC_SP_NONE", "DKIM_WEAK_KEY", "DKIM_WILDCARD_SIGNING"}:
            reasons.append(f"{f['title']}.")

    if verdict == PROTECTED_REJECT and not reasons:
        return {"status": "already_reject", "label": "Already at p=reject", "reasons": []}

    dkim_sec = (scan or {}).get("dkim") if isinstance(scan, dict) else None
    inv_ok = (
        isinstance(inventory, dict)
        and not inventory.get("error")
        and bool(domain)
        and any(
            d == domain or organizational_domain(d) == organizational_domain(domain)
            for d in (inventory.get("policy_domains") or [])
        )
    )
    inv_dkim = bool(inv_ok and any(s.get("dkim_aligned") for s in (inventory.get("senders") or [])))
    dns_dkim = _has_real_dkim(dkim_sec) if isinstance(dkim_sec, dict) and "found" in dkim_sec else ("DKIM_NOT_FOUND" not in codes)
    if not verdict_result.get("parked") and not dns_dkim and not inv_dkim:
        reasons.append(
            "No DKIM key found (alignment relies on SPF only — forwarded legitimate mail would fail under p=reject)."
        )

    if "DMARC_NONE_NO_RUA" in codes or "DMARC_NO_RUA" in codes:
        reasons.append("No DMARC rua reporting address is published.")

    if not verdict_result.get("parked"):
        if not inv_ok:
            reasons.append("No DMARC aggregate (RUA) reports uploaded for this domain yet.")
        else:
            buckets = inventory.get("buckets") or {}
            unauth_n = int((buckets.get("UNAUTHORIZED") or {}).get("senders") or 0)
            unk_n = int((buckets.get("UNKNOWN") or {}).get("senders") or 0)
            if unauth_n > 0 or unk_n > 0:
                parts = []
                if unauth_n:
                    parts.append(f"{unauth_n} unauthorized")
                if unk_n:
                    parts.append(f"{unk_n} unknown")
                reasons.append(f"{' and '.join(parts)} sender(s) in RUA must be resolved or confirmed as spoofing.")

    if reasons:
        return {"status": "not_yet", "label": "Not yet", "reasons": reasons}
    return {"status": "ready", "label": "Yes", "reasons": []}


# ---------------------------------------------------------------- DMARC

def _dmarc_findings(domain, dmarc, findings) -> dict:
    state = {"state": "ok", "policy": None, "rua": [], "pct": 100, "sp_none": False}
    org = dmarc.get("org_domain") or domain
    looked = f"_dmarc.{domain}" + (f" and _dmarc.{org}" if org != domain else "")

    if not dmarc.get("found"):
        if any(_MULTIPLE_DMARC_MARKER in i for i in dmarc.get("issues", [])):
            state["state"] = "multiple"
            findings.append(_f(
                "DMARC_MULTIPLE", "critical", "Multiple DMARC records: receivers ignore all of them",
                next(i for i in dmarc["issues"] if _MULTIPLE_DMARC_MARKER in i),
                f"Delete all but one v=DMARC1 TXT record at _dmarc.{domain}."))
        else:
            state["state"] = "missing"
            findings.append(_f(
                "DMARC_MISSING", "critical", "No DMARC record",
                f"no v=DMARC1 TXT record at {looked}",
                f"Publish 'v=DMARC1; p=none; rua=mailto:dmarc@{org}' at _dmarc.{domain}, "
                "then tighten to p=reject."))
        return state

    record = dmarc.get("record") or ""
    where = f"_dmarc.{dmarc.get('policy_domain') or domain}"
    evidence = f"{where}: {record}"
    parsed = parse_dmarc(record)
    p_raw = parsed["tags"].get("p")
    if parsed["error"] or p_raw is None or p_raw.lower() not in POLICIES:
        state["state"] = "malformed"
        findings.append(_f(
            "DMARC_MALFORMED", "critical",
            "DMARC record is malformed: " + ("p= tag missing" if p_raw is None else f"invalid p={p_raw}"),
            evidence, f"Rewrite the record at {where} with a valid p=none|quarantine|reject tag."))
        return state

    bad_tags = [i for i in parsed["issues"] if i.startswith(("invalid", "malformed tag")) or "is not mailto" in i]
    if bad_tags:
        findings.append(_f("DMARC_TAG_ERRORS", "low", "DMARC record has invalid tags (ignored by receivers)",
                           f"{evidence}  [{'; '.join(bad_tags)}]",
                           "Correct or remove the invalid tags so the record means what you intend."))

    inherited = dmarc.get("source") == "organizational"
    tag = "sp" if inherited else "p"
    policy = dmarc.get("effective_policy")
    pct = dmarc.get("pct") if isinstance(dmarc.get("pct"), int) else 100
    rua = dmarc.get("rua") or []
    state.update(policy=policy, pct=pct, rua=rua)

    if inherited:
        sp_tag = parsed["tags"].get("sp")
        sp_note = (f"sp={sp_tag} is set, so subdomains get {policy}."
                   if sp_tag is not None else
                   f"sp is absent, so sp defaults to p={dmarc.get('p')} and subdomains get {policy}.")
        findings.append(_f(
            "DMARC_INHERITED", "info", f"Policy inherited from organizational domain {org}",
            f"No DMARC record at _dmarc.{domain}. The policy comes from the organizational domain {org}: "
            f"{where}: {record}  {sp_note}",
            f"Publish a record at _dmarc.{domain} if this subdomain needs its own policy."))

    if policy == "none":
        if not rua:
            findings.append(_f("DMARC_NONE_NO_RUA", "critical", f"{tag}=none with no reporting address",
                               evidence, f"Add rua=mailto:dmarc@{org} now, then move to p=quarantine and p=reject."))
        else:
            findings.append(_f("DMARC_MONITOR_ONLY", "high", f"{tag}=none: forged mail is reported but delivered",
                               evidence, "Use the rua reports to authorize every real sender, then move to p=quarantine."))
    elif policy == "quarantine":
        findings.append(_f(
            "DMARC_QUARANTINE", "info",
            f"{tag}=quarantine at 100%: forged mail is sent to spam" if pct == 100 else f"{tag}=quarantine: forged mail goes to spam",
            evidence,
            "Forged mail is sent to spam. A valid choice to limit false positives; p=reject is the next step when the sender inventory is clean.",
        ))

    if policy in ("quarantine", "reject") and pct < 100:
        findings.append(_f("DMARC_PCT_PARTIAL", "high", f"pct={pct}: policy applies to only {pct}% of forged mail",
                           evidence, "Set pct=100 (or remove the pct tag)."))

    if not inherited and dmarc.get("p") in ("quarantine", "reject") and dmarc.get("sp") == "none":
        state["sp_none"] = True
        findings.append(_f("DMARC_SP_NONE", "high", "sp=none: subdomains can be spoofed even though p is enforcing",
                           evidence, "Set sp=reject, or remove sp so subdomains inherit p."))

    if policy in ("quarantine", "reject") and not rua:
        findings.append(_f("DMARC_NO_RUA", "low", "No rua address: no aggregate reports",
                           evidence, f"Add rua=mailto:dmarc@{org} to see who sends mail as this domain."))

    if policy == "reject" and pct == 100:
        findings.append(_f("DMARC_ENFORCED", "info", f"{tag}=reject at 100%: forged mail is rejected",
                           evidence, "No change needed; keep monitoring reports."))
    return state


# ---------------------------------------------------------------- SPF

def _find_node(node, domain):
    if not node:
        return None
    if node.get("domain") == domain:
        return node
    for child in node.get("children", []):
        hit = _find_node(child, domain)
        if hit:
            return hit
    return None


def _spf_findings(domain, spf, findings, d) -> dict:
    s = {"spoofable": False, "bypass": False, "fault": False, "valid": False}
    if spf.get("error"):
        s["fault"] = True
        findings.append(_f("SPF_LOOKUP_ERROR", "high", "SPF record could not be checked",
                           spf["error"], "Check that the domain's DNS servers answer TXT queries reliably."))
        return s
    if not spf.get("found"):
        s["fault"] = True
        findings.append(_f("SPF_MISSING", "high", "No SPF record",
                           f"no v=spf1 TXT record at {domain}",
                           "Publish v=spf1 with your senders' includes ending in -all (or 'v=spf1 -all' if the domain sends no mail)."))
        return s

    record = spf.get("record") or ""
    evidence = f"{domain}: {record}"
    if spf.get("multiple_records"):
        s["fault"] = True
        findings.append(_f("SPF_MULTIPLE", "high", "Multiple SPF records: receivers return permerror",
                           evidence, "Merge everything into a single v=spf1 TXT record."))

    syntax_errs = list(spf.get("syntax_errors") or [])
    if not syntax_errs and record:
        parsed_root = parse_spf_record(record)
        syntax_errs = [f"{domain}: {iss}" for iss in parsed_root["issues"] if "(permerror)" in iss]
        if parsed_root["error"]:
            syntax_errs.append(f"{domain}: {parsed_root['error']}")
    if syntax_errs:
        s["fault"] = True
        findings.append(_f(
            "SPF_SYNTAX_ERROR", "high",
            "SPF record has a syntax error: receivers return permerror",
            "; ".join(syntax_errs),
            "Remove unknown mechanisms or duplicate modifiers so the record is valid v=spf1 syntax.",
        ))

    if spf.get("exceeds_lookup_limit"):
        s["fault"] = True
        findings.append(_f("SPF_LOOKUP_LIMIT", "high",
                           f"SPF needs {spf.get('lookup_count')} DNS lookups (limit 10): receivers return permerror",
                           evidence, "Remove unused includes or replace them with ip4/ip6 ranges to get to 10 or fewer lookups."))

    redirect_failed = False
    for fail in spf.get("failed_includes", []):
        s["fault"] = True
        redirect_failed |= fail.get("type") == "redirect"
        parent = _find_node(spf.get("tree"), fail.get("parent"))
        findings.append(_f("SPF_INCLUDE_UNRESOLVED", "high",
                           f"SPF {fail.get('type', 'include')} {fail.get('domain')} does not resolve ({fail.get('reason')})",
                           f"{fail.get('parent')}: {parent['record'] if parent else record}",
                           f"Remove or correct the {fail.get('type', 'include')}:{fail.get('domain')} term."))

    for inc_plus in spf.get("include_plus_all") or []:
        s["spoofable"] = True
        findings.append(_f(
            "SPF_PLUS_ALL", "critical",
            "Included SPF record uses +all and authorizes every server on the internet",
            inc_plus,
            "Remove the include that publishes +all and list only authorized sending infrastructure.",
        ))

    for broad in spf.get("broad_cidrs") or []:
        s["bypass"] = True
        findings.append(_f(
            "SPF_BROAD_CIDR", "high",
            "SPF authorizes an overly broad IP range that lets third-party hosts pass aligned SPF",
            broad,
            "Narrow the CIDR range to your actual sending subnets.",
        ))

    q = spf.get("all_qualifier")
    src = spf.get("all_source") or domain
    all_ev = f"{src}: {(_find_node(spf.get('tree'), src) or {}).get('record', record)}"
    if q == "+all":
        s["spoofable"] = True
        findings.append(_f("SPF_PLUS_ALL", "critical", "SPF +all authorizes every server on the internet",
                           all_ev, "Replace +all with -all after listing your real senders."))
    elif q == "?all" or (q is None and not redirect_failed):
        code = "SPF_NEUTRAL_ALL" if q == "?all" else "SPF_NO_ALL"
        fix = "Replace ?all with -all (or ~all while testing)." if q == "?all" else "End the record with -all (or ~all while testing)."
        if d["state"] != "ok" or d["policy"] == "none":
            what = "SPF ?all is neutral" if q == "?all" else "SPF has no all mechanism (defaults to neutral, same as ?all)"
            s["spoofable"] = True
            findings.append(_f(code, "high", f"{what}: unauthorized servers are never failed and no DMARC policy blocks them",
                               all_ev, fix))
        else:
            msg = (
                "SPF ends in ?all (neutral); DMARC still blocks forgeries, but tighten to ~all or -all for receivers that check SPF alone."
                if q == "?all" else
                "SPF has no all mechanism (neutral); DMARC still blocks forgeries, but tighten to ~all or -all for receivers that check SPF alone."
            )
            findings.append(_f(code, "low", msg, all_ev, fix))
    elif q == "~all":
        findings.append(_f("SPF_SOFTFAIL", "info", "SPF ends ~all (softfail)", all_ev,
                           "Acceptable under p=reject; switch to -all once every sender is listed."))
    elif q == "-all":
        findings.append(_f("SPF_HARDFAIL", "info", "SPF ends -all (hard fail)", all_ev, "No change needed."))

    if spf.get("uses_ptr"):
        for dom in sorted(set(spf.get("ptr_domains", []))):
            node = _find_node(spf.get("tree"), dom)
            findings.append(_f("SPF_PTR", "low", f"Deprecated ptr mechanism in {dom}",
                               f"{dom}: {node['record'] if node else record}",
                               "Replace ptr with explicit ip4/ip6 ranges or an include."))

    s["valid"] = not s["fault"] and not s["bypass"] and q in ("-all", "~all")
    return s


# ---------------------------------------------------------------- DKIM / parked

def _has_real_dkim(dkim) -> bool:
    if dkim.get("error") or dkim.get("wildcard"):
        return False
    return any(not k.get("revoked") for k in dkim.get("found", []))


def _no_enforcement_text(domain, d) -> str:
    text = (f"{domain} has SPF (-all) and DKIM configured, but DMARC p=none tells receivers to take "
            "no action on DMARC failure, so whether a forgery is blocked depends on each receiver's "
            "own handling and is inconsistent.")
    if not d["rua"]:
        text += " With no rua address, the domain owner cannot see what is being sent in its name."
    return text


def _spf_without_enforcement(domain, spf, dkim, d, findings) -> bool:
    """p=none + SPF -all + a real DKIM key: authentication exists but nothing enforces it."""
    if not (d["state"] == "ok" and d["policy"] == "none" and spf.get("found")
            and not spf.get("error") and spf.get("all_qualifier") == "-all" and _has_real_dkim(dkim)):
        return False
    findings.append(_f(
        "SPF_WITHOUT_ENFORCEMENT", "medium",
        "SPF and DKIM are configured but DMARC p=none enforces nothing",
        f"{domain}: {spf.get('record')}",
        "Add a rua= address, review the reports, then move DMARC to p=quarantine and p=reject."
        if not d["rua"] else "Review the rua reports, then move DMARC to p=quarantine and p=reject.",
    ))
    # Deliberately different from the headline summary: this explains the mechanics.
    findings[-1]["explanation"] = (
        "Today: a forged message from a server not in the SPF record gets SPF fail and carries no valid "
        "DKIM signature, so it fails DMARC; p=none then asks the receiver to deliver it anyway, and only "
        "receivers with their own SPF-fail rules will reject or spam it. At p=quarantine: every receiver "
        "that honours DMARC sends that same message to spam."
    )
    return True


def _dkim_findings(dkim, findings) -> dict:
    out = {"bypass": False}
    if dkim.get("error") or "found" not in dkim:
        return out
    if dkim.get("wildcard"):
        rec = dkim["found"][0]["record"] if dkim.get("found") else ""
        findings.append(_f("DKIM_WILDCARD", "info", "Wildcard DKIM record answers every selector",
                           f"*._domainkey: {rec}", "No change needed if the domain sends no mail."))
    elif not dkim.get("found"):
        findings.append(_f("DKIM_NOT_FOUND", "info", "No DKIM key at common selectors",
                           "checked: " + ", ".join(dkim.get("checked", [])),
                           "Confirm every sending service signs with DKIM (it may use a custom selector)."))
    for k in dkim.get("found") or []:
        bits = k.get("key_bits")
        if not k.get("revoked") and isinstance(bits, int) and bits < 1024:
            out["bypass"] = True
            findings.append(_f(
                "DKIM_WEAK_KEY", "high",
                f"DKIM selector {k.get('selector')} uses a {bits}-bit key (factorable; allows forged signatures)",
                f"{k.get('name')}: {k.get('record')}",
                "Rotate to a 2048-bit RSA or Ed25519 DKIM key.",
            ))
    return out


def _parked_findings(domain, mx, dmarc, d, findings) -> bool:
    status = mx.get("status")
    if status not in ("ok", "nxdomain", "nodata"):
        return False  # MX unknown: don't guess
    parked = status in ("nxdomain", "nodata") or bool(mx.get("null_mx"))
    if not parked:
        return False
    locked = d["state"] == "ok" and d["policy"] == "reject" and d["pct"] == 100
    if not locked:
        mx_ev = "null MX (0 .)" if mx.get("null_mx") else "no MX records"
        dm_ev = f"_dmarc: {dmarc.get('record')}" if dmarc.get("found") else "no DMARC record"
        findings.append(_f("DOMAIN_PARKED", "high",
                           "Parked domain (receives no mail) without p=reject: free to spoof",
                           f"{domain}: {mx_ev}; {dm_ev}",
                           f"Publish 'v=DMARC1; p=reject' at _dmarc.{domain} and 'v=spf1 -all' at {domain}."))
    return True


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python -m app.verdict <domain | scan.json | ->", file=sys.stderr)
        return 2
    arg = argv[0]
    try:
        if arg == "-":
            scan = json.load(sys.stdin)
        elif arg.endswith(".json"):
            with open(arg, encoding="utf-8") as fh:
                scan = json.load(fh)
        else:
            from app.collector import collect
            scan = collect(arg)
    except Exception as exc:
        scan = {"domain": arg, "error": f"could not load scan: {exc}"}
    result = evaluate(scan)
    print(json.dumps(result, indent=2))
    return 1 if result["error"] else 0


if __name__ == "__main__":
    sys.exit(main())
