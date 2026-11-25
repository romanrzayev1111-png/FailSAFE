"""SPF parser: recursion, 10-lookup limit, qualifiers, ptr.

All public functions return plain dicts with an `error` key and never raise.
DNS access is injected as `lookup(name) -> (txt_records, status)` where status
is "ok", "nxdomain", "nodata", "timeout", "servfail" or "error: ...".
"""
from __future__ import annotations

import re
from typing import Callable

TxtLookup = Callable[[str], "tuple[list[str], str]"]

LOOKUP_LIMIT = 10
MAX_DEPTH = 10
MAX_FETCHES = 60  # hard stop so a hostile record tree can't make us query forever
LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists"}
KNOWN_MECHANISMS = LOOKUP_MECHANISMS | {"all", "ip4", "ip6"}
QUALIFIERS = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
_MODIFIER_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9_.-]*)=(.*)$")


def is_spf_record(txt: str) -> bool:
    t = txt.strip().lower()
    return t == "v=spf1" or t.startswith("v=spf1 ")


def parse_spf_record(record) -> dict:
    """Split one SPF record into mechanisms and modifiers."""
    out = {"mechanisms": [], "modifiers": {}, "issues": [], "error": None}
    try:
        if not isinstance(record, str) or not is_spf_record(record):
            out["error"] = "not an SPF record (must start with v=spf1)"
            return out
        for tok in record.split()[1:]:
            m = _MODIFIER_RE.match(tok)
            if m:
                name = m.group(1).lower()
                if name in out["modifiers"]:
                    out["issues"].append(f"duplicate modifier {name}= (permerror)")
                out["modifiers"][name] = m.group(2)
                continue
            qualifier = tok[0] if tok[0] in QUALIFIERS else "+"
            body = tok[1:] if tok[0] in QUALIFIERS else tok
            name, value = re.split(r"[:/]", body, maxsplit=1)[0].lower(), None
            if ":" in body:
                value = body.split(":", 1)[1]
            if name not in KNOWN_MECHANISMS:
                out["issues"].append(f"unknown mechanism '{tok}' (permerror)")
                continue
            out["mechanisms"].append({"qualifier": qualifier, "name": name, "value": value})
    except Exception as exc:  # never raise to caller
        out["error"] = f"parse failure: {exc}"
    return out


def _fetch(name: str, lookup: TxtLookup) -> tuple[list[str], str | None, bool]:
    """Return (spf_records, failure_reason, is_hard_dns_error)."""
    try:
        records, status = lookup(name)
    except Exception as exc:
        return [], f"lookup failed: {exc}", True
    if status == "ok":
        spf = [r for r in records if is_spf_record(r)]
        if not spf:
            return [], "no SPF record", False
        return spf, None, False
    if status in ("nxdomain", "nodata"):
        return [], "domain does not exist" if status == "nxdomain" else "no TXT records", False
    return [], f"DNS {status}", True


def analyze_spf(domain: str, lookup: TxtLookup) -> dict:
    """Fetch and recursively evaluate the SPF policy of `domain`."""
    result = {
        "domain": domain,
        "found": False,
        "record": None,
        "multiple_records": False,
        "lookup_count": 0,
        "lookup_limit": LOOKUP_LIMIT,
        "exceeds_lookup_limit": False,
        "all_qualifier": None,  # "+all" / "?all" / "~all" / "-all" / None
        "all_result": None,  # pass / neutral / softfail / fail
        "all_source": None,  # domain whose record supplied the effective all
        "uses_ptr": False,
        "ptr_domains": [],
        "failed_includes": [],
        "syntax_errors": [],
        "broad_cidrs": [],
        "include_plus_all": [],
        "tree": None,
        "issues": [],
        "error": None,
    }
    try:
        records, reason, hard = _fetch(domain, lookup)
        if hard:
            result["error"] = f"SPF lookup for {domain} failed: {reason}"
            return result
        if not records:
            result["issues"].append(f"no SPF record published ({reason})")
            return result
        result["found"] = True
        result["record"] = records[0]
        if len(records) > 1:
            result["multiple_records"] = True
            result["issues"].append("multiple SPF records published (permerror at receivers)")

        state = {"count": 0, "fetches": 1, "truncated": False}
        tree, eff_all, eff_src = _walk(domain, records[0], 0, (domain,), lookup, state, result)
        result["tree"] = tree
        result["lookup_count"] = state["count"]
        result["exceeds_lookup_limit"] = state["count"] > LOOKUP_LIMIT
        if eff_all:
            result["all_qualifier"] = eff_all + "all"
            result["all_result"] = QUALIFIERS[eff_all]
            result["all_source"] = eff_src
        result["uses_ptr"] = bool(result["ptr_domains"])
        _summarize(result, state)
    except Exception as exc:
        result["error"] = f"SPF analysis failed: {exc}"
    return result


def _walk(domain, record, depth, path, lookup, state, result):
    """Evaluate one record. Returns (node, effective_all_qualifier, all_source_domain)."""
    parsed = parse_spf_record(record)
    node = {"domain": domain, "record": record, "lookups": 0, "children": [], "issues": list(parsed["issues"])}
    for iss in parsed["issues"]:
        if "(permerror)" in iss:
            result["syntax_errors"].append(f"{domain}: {iss}")
    if parsed["error"]:
        node["issues"].append(parsed["error"])
        result["syntax_errors"].append(f"{domain}: {parsed['error']}")
        return node, None, None

    own_all = None
    for mech in parsed["mechanisms"]:
        name, value, qual = mech["name"], mech["value"], mech["qualifier"]
        if name in LOOKUP_MECHANISMS:
            state["count"] += 1
            node["lookups"] += 1
        if name in ("ip4", "ip6") and qual == "+" and value and "/" in value:
            _, _, cidr = value.partition("/")
            if cidr.isdigit():
                pfx = int(cidr)
                if (name == "ip4" and 0 <= pfx <= 8) or (name == "ip6" and 0 <= pfx <= 15):
                    result["broad_cidrs"].append(f"{domain}: {name}:{value}")
        if name == "ptr":
            result["ptr_domains"].append(domain)
        elif name == "all" and own_all is None:
            own_all = qual
        elif name == "include":
            child = _follow(domain, value, "include", depth, path, lookup, state, result)
            if child:
                node["children"].append(child[0])
                if qual == "+" and child[1] == "+":
                    result["include_plus_all"].append(f"{domain}: include:{value} -> +all")

    eff_all, eff_src = (own_all, domain) if own_all else (None, None)
    redirect = parsed["modifiers"].get("redirect")
    if redirect is not None and own_all is None:  # RFC 7208 6.1: redirect ignored if all present
        state["count"] += 1
        node["lookups"] += 1
        child = _follow(domain, redirect, "redirect", depth, path, lookup, state, result)
        if child:
            node["children"].append(child[0])
            eff_all, eff_src = child[1], child[2]
    elif redirect is not None:
        node["issues"].append("redirect= ignored because record has an all mechanism")
    return node, eff_all, eff_src


def _follow(parent, target, kind, depth, path, lookup, state, result):
    def fail(reason):
        result["failed_includes"].append({"domain": target, "parent": parent, "type": kind, "reason": reason})
        return None

    if not target:
        return fail(f"{kind} has no target domain")
    target = target.strip().rstrip(".").lower()
    if "%" in target:
        return fail("contains SPF macro; not evaluated")
    if target in path:
        return fail("include loop detected")
    if depth + 1 > MAX_DEPTH:
        return fail("include nesting too deep")
    if state["fetches"] >= MAX_FETCHES:
        state["truncated"] = True
        return fail("evaluation stopped: too many nested records")
    state["fetches"] += 1
    records, reason, _hard = _fetch(target, lookup)
    if not records:
        return fail(reason)
    return _walk(target, records[0], depth + 1, path + (target,), lookup, state, result)


def _summarize(result, state):
    issues = result["issues"]
    if result["exceeds_lookup_limit"]:
        issues.append(
            f"{result['lookup_count']} DNS lookups exceeds the limit of {LOOKUP_LIMIT} "
            "(receivers return permerror; SPF effectively fails)"
        )
    q = result["all_qualifier"]
    if q == "+all":
        issues.append("+all authorizes every server on the internet to send as this domain")
    elif q == "?all":
        issues.append("?all is neutral: unauthorized senders are not rejected")
    elif q == "~all":
        issues.append("~all is softfail: unauthorized mail is usually accepted but marked")
    elif q is None:
        issues.append("no all mechanism: unmatched senders default to neutral")
    if result["uses_ptr"]:
        doms = ", ".join(sorted(set(result["ptr_domains"])))
        issues.append(f"deprecated ptr mechanism used (in: {doms})")
    for f in result["failed_includes"]:
        issues.append(f"{f['type']} {f['domain']} (from {f['parent']}) failed: {f['reason']}")
    if state["truncated"]:
        issues.append("record tree truncated; lookup count is a lower bound")
