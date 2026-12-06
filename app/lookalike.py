"""Lookalike domains: names that resemble a domain, which of them resolve, and which can handle email.

DMARC protects only the exact domain. A different name that resembles it (inn0way.az, innoway-az.com)
can publish its own SPF/DKIM, and its mail then passes authentication. This module:

  generate(domain)   candidate names, ranked by how deceptive they look
  check(candidates)  two-phase DNS check through the pinned resolver in app.collector
                     (phase 1: NS, A/AAAA, MX for all; phase 2: MX hosts, SPF, _dmarc for resolving ones)
  assess(orig, chk)  mail_ready / web / locked_down / likely_yours -> risk HIGH / MEDIUM / LOW + one-sentence why
  scan(domain)       all of the above, or the offline cache when FAILSAFE_OFFLINE=1
  apply_marks(r, m)  flag candidates the owner marked 'owned' / 'known'; they never count as HIGH

Wording: a name "resolves" or "does not resolve" (a registered name can have no DNS). Output says a name
resembles the domain and can send or receive email; it never guesses at intent.

Every public function returns a dict with an `error` field and never raises.

Usage: python -m app.lookalike <domain>   (prints JSON)
"""
from __future__ import annotations

import copy
import http.client
import ipaddress
import json
import math
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from typing import Callable
from urllib.parse import urlencode

import dns.exception
import dns.resolver

from app import collector
from app.collector import normalize_domain, offline_mode
from app.dkim import DEFAULT_SELECTORS, probe_selectors
from app.dmarc import analyze_dmarc, organizational_domain
from app.spf import is_spf_record, parse_spf_record

DEFAULT_LIMIT = 300
DEFAULT_CONCURRENCY = 20
DEFAULT_TIMEOUT = 5.0   # per DNS query; 2 s timed out on about a third of real .az names (C1 live acceptance)
DNS_QUERIES_PER_SECOND = 100
CT_RESPONSE_LIMIT = 1_048_576
CT_TIMEOUT = 8.0
CT_CACHE_SECONDS = 3600
CT_PROVIDERS = {"crtsh": "https://crt.sh/"}
CT_MIN_BRAND = 3          # shortest brand label searched in CT (akm.az, C1 live acceptance)
CT_SHORT_BRAND = 4        # below this, a CT name must contain the brand as a whole hyphen-separated part
_dns_gate = threading.Lock()
_next_dns_query = 0.0
_ct_gate = threading.Lock()
_next_ct_request = 0.0
_ct_cache = OrderedDict()

# ---------------------------------------------------------------- generation tables

QWERTY = {
    "q": "wa", "w": "qeas", "e": "wrsd", "r": "etdf", "t": "ryfg", "y": "tugh", "u": "yihj", "i": "uojk",
    "o": "ipkl", "p": "ol", "a": "qwsz", "s": "weadzx", "d": "erfsxc", "f": "rtgdcv", "g": "tyhfvb",
    "h": "yujgbn", "j": "uikhnm", "k": "iolmj", "l": "opk", "z": "asx", "x": "zsdc", "c": "xdfv",
    "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}
VOWELS = "aeiou"
ASCII_HOMOGLYPHS = [("o", "0"), ("0", "o"), ("l", "1"), ("l", "i"), ("i", "1"), ("i", "l"), ("1", "l"),
                    ("rn", "m"), ("m", "rn"), ("vv", "w"), ("w", "vv"), ("cl", "d"), ("d", "cl")]
CYRILLIC = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х",
            "y": "у", "i": "і"}
AZERBAIJANI = [("i", "ı"), ("s", "ş"), ("c", "ç"), ("g", "ğ"), ("o", "ö"),
               ("u", "ü"), ("e", "ə"), ("a", "ə")]
SWAP_TLDS = ("com", "net", "org", "co", "io", "info", "biz", "online", "site", "xyz", "az",
             "com.az", "net.az", "org.az")
KEYWORDS = ("login", "secure", "support", "pay", "billing", "invoice", "mail", "account", "verify",
            "portal", "online")

# Lower = more deceptive. Typos and hyphenation share a tier; the second number orders them inside it.
RANK = {"idn_homoglyph": (0, 0), "ascii_homoglyph": (1, 0), "tld_swap": (2, 0),
        "omission": (3, 0), "transposition": (3, 1), "repetition": (3, 2), "vowel_swap": (3, 3),
        "replacement": (3, 4), "plural": (3, 5), "hyphenation": (3, 6), "insertion": (3, 7),
        "subdomain": (2, 1), "keyword": (4, 0)}
RISK_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
MARKS = ("owned", "known", "ignore")


def _split(org: str) -> tuple[str, str]:
    brand, _, suffix = org.partition(".")
    return brand, suffix


def _contains_brand(name: str, brand: str) -> bool:
    """Does a CT name carry the brand text? Short brands must be a whole hyphen-separated part of a label."""
    if len(brand) < CT_MIN_BRAND:
        return False
    labels = name.split(".")[:-1]
    if len(brand) >= CT_SHORT_BRAND:
        return any(brand in label for label in labels)
    return any(brand in label.split("-") for label in labels)


def discover(domain: str, *, certificates=(), activity=()) -> dict:
    """Read CT name_value rows and passive activity rows from an injected snapshot."""
    out = {"results": [], "error": None}
    try:
        brand, _ = _split(domain)
        found = {}
        for source, rows in (("certificate_transparency", certificates), ("domain_activity", activity)):
            for row in rows[:1000]:
                if not isinstance(row, dict):
                    continue
                value = row.get("name_value" if source == "certificate_transparency" else "domain")
                if not isinstance(value, str) or len(value) > 4096:
                    continue
                for raw in value.splitlines()[:30]:
                    hostname = raw.strip().removeprefix("*.")
                    if any(char in hostname for char in "/?#@:"):
                        continue
                    name, error = normalize_domain(hostname)
                    if error:
                        continue
                    score = lookalike_score(name, 0, org_domains=[domain])
                    if score["score"] < 65:
                        if source != "certificate_transparency" or not _contains_brand(name, brand)                                 or _within(name, domain):
                            continue
                        score = {"score": 65, "reasons": [f"certificate name contains the {brand} label text"]}
                    candidate = found.setdefault(name, {
                        "domain": name, "ascii": name, "technique": "discovery",
                        "detail": score["reasons"][0], "similarity": score["score"],
                        "sources": [], "web_available": None, "certificates": [],
                    })
                    if source not in candidate["sources"]:
                        candidate["sources"].append(source)
                    if source == "certificate_transparency":
                        evidence = {"name": name, "wildcard": raw.strip().startswith("*.")}
                        for key in ("id", "issuer_name", "entry_timestamp", "not_before", "not_after"):
                            if type(row.get(key)) in (int, str):
                                evidence[key] = str(row[key])[:250]
                        if len(candidate["certificates"]) < 10 and evidence not in candidate["certificates"]:
                            candidate["certificates"].append(evidence)
                    if source == "domain_activity" and isinstance(row.get("web_available"), bool):
                        candidate["web_available"] = row["web_available"]
        out["results"] = sorted(found.values(), key=lambda row: (-row["similarity"], row["ascii"]))[:100]
    except (TypeError, ValueError):
        out["error"] = "invalid discovery snapshot"
    return out


def _discovery_snapshot(domain: str) -> dict:
    """Load an optional operator-supplied snapshot from disk."""
    path = os.environ.get("FAILSAFE_LOOKALIKE_DISCOVERY_FILE")
    if not path:
        return {"results": [], "error": None}
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(1_048_577)
        if len(raw) > 1_048_576:
            raise ValueError("snapshot too large")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("invalid snapshot")
        certificates = payload.get("certificates", [])
        activity = payload.get("activity", [])
        if not isinstance(certificates, list) or not isinstance(activity, list):
            raise ValueError("invalid snapshot")
        return discover(domain, certificates=certificates, activity=activity)
    except (OSError, ValueError):
        return {"results": [], "error": "discovery snapshot unavailable"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect from the CT provider is an error, never a second request to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_ct_opener() -> urllib.request.OpenerDirector:
    """No proxies from the environment (an empty ProxyHandler replaces the default one) and no redirects."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


_CT_OPENER = _build_ct_opener()


def ct_transport(url: str, timeout: float, limit: int) -> tuple[int, dict, bytes]:
    """GET one allow-listed CT endpoint (stdlib only). Returns (status, lower-case headers, body). Reads at most
    limit + 1 bytes within one overall deadline; raises ValueError when the budget is exceeded."""
    deadline = time.monotonic() + timeout
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "FailSafe lookalike check"})
    try:
        resp = _CT_OPENER.open(req, timeout=timeout)  # nosec B310 - fixed allow-listed https endpoint (CT_PROVIDERS)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, b""
    with resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = bytearray()
        while len(body) <= limit:
            if time.monotonic() >= deadline:
                raise ValueError("certificate transparency response exceeded budget")
            chunk = resp.read(65536)
            if not chunk:
                break
            body.extend(chunk)
        return resp.status, headers, bytes(body)


def _live_certificates(domain: str) -> dict:
    """Search the fixed CT endpoint when enabled. Bound request cadence, duration and response size."""
    global _next_ct_request
    provider = os.environ.get("FAILSAFE_LOOKALIKE_CT_PROVIDER", "").strip()
    enabled = {name.strip().lower() for name in os.environ.get("FAILSAFE_LOOKALIKE_CT_DOMAINS", "").split(",")}
    if offline_mode() or not provider:
        return {"results": [], "error": "certificate transparency not checked"}
    endpoint = CT_PROVIDERS.get(provider)
    if endpoint is None:
        return {"results": [], "error": "unsupported certificate transparency provider"}
    if domain not in enabled:
        return {"results": [], "error": "certificate transparency not checked"}
    brand, _ = _split(domain)
    if len(brand) < CT_MIN_BRAND:
        return {"results": [], "error": "certificate transparency query too broad"}
    with _ct_gate:
        now = time.monotonic()
        cached = _ct_cache.get(domain)
        if cached and cached[0] > now:
            _ct_cache.move_to_end(domain)
            return copy.deepcopy(cached[1])
        if now < _next_ct_request:
            return {"results": [], "error": "certificate transparency rate limited"}
        _next_ct_request = now + CT_TIMEOUT
    out = {"results": [], "error": "certificate transparency unavailable"}
    cooldown = 5
    try:
        url = endpoint + "?" + urlencode({"q": f"%{brand}%", "output": "json"})
        status, headers, payload = ct_transport(url, CT_TIMEOUT, CT_RESPONSE_LIMIT)
        if status in (429, 503):
            cooldown = 60
            retry = headers.get("retry-after", "")
            if retry.isascii() and retry.isdecimal() and len(retry) <= 9:
                cooldown = max(cooldown, int(retry))
        if status != 200:
            raise ValueError(f"certificate transparency answered HTTP {status}")
        if len(payload) > CT_RESPONSE_LIMIT:
            raise ValueError("certificate transparency response exceeded budget")
        rows = json.loads(payload)
        if not isinstance(rows, list):
            raise ValueError("invalid certificate transparency response")
        out = discover(domain, certificates=rows)
    except (OSError, http.client.HTTPException, ValueError):   # URLError and socket timeouts are OSError
        pass
    with _ct_gate:
        finished = time.monotonic()
        _next_ct_request = max(_next_ct_request, finished + cooldown)
        _ct_cache[domain] = (finished + (CT_CACHE_SECONDS if not out["error"] else 60), out)
        _ct_cache.move_to_end(domain)
        if len(_ct_cache) > 64:
            _ct_cache.popitem(last=False)
    return copy.deepcopy(out)


def lookalike_score(domain, org_id, *, org_domains=None) -> dict:
    """Compare a name with verified domains, without making network requests."""
    from app import db
    from app.automation.contract import lookalike_score_stub

    out = {"score": 0, "closest": "", "reasons": [], "error": None}
    try:
        candidate, error = normalize_domain(domain)
        if error:
            return {**out, "error": "invalid domain"}
        if org_domains is None:
            org_domains = [row["name"] for row in db.list_org_domains(org_id) if row["status"] == "verified"]
        domains = sorted({name for value in org_domains for name, error in [normalize_domain(value)] if not error})
        result = lookalike_score_stub(candidate, org_id, org_domains=domains)
        result.pop("source", None)
        if result["score"] >= 88 or (result["score"] == 0 and result["closest"]):
            return result
        label, _ = _split(organizational_domain(candidate))
        for own in domains:
            own_label, _ = _split(organizational_domain(own))
            if len(own_label) < 4 or len(own_label) != len(label):
                continue
            differences = [index for index, char in enumerate(label) if char != own_label[index]]
            if len(differences) == 2:
                first, second = differences
                if second == first + 1 and label[first:second + 1] == own_label[first:second + 1][::-1]:
                    return {**out, "score": 88, "closest": own, "reasons": [f"two adjacent characters are swapped in {own}"]}
        return result
    except Exception as exc:
        return {**out, "error": f"lookalike scoring failed: {type(exc).__name__}"}


def _brand_variants(brand: str):
    """(technique, new_label, detail) for every single-edit variant of the brand label."""
    n = len(brand)
    for i, ch in enumerate(brand):
        if n > 1:
            yield "omission", brand[:i] + brand[i + 1:], f"missing '{ch}'"
        yield "repetition", brand[:i] + ch + brand[i:], f"doubled '{ch}'"
        if i < n - 1 and brand[i + 1] != ch:
            yield "transposition", brand[:i] + brand[i + 1] + ch + brand[i + 2:], f"'{ch}' and '{brand[i + 1]}' swapped"
        for k in QWERTY.get(ch, ""):
            yield "replacement", brand[:i] + k + brand[i + 1:], f"'{k}' for '{ch}' (adjacent key)"
            yield "insertion", brand[:i] + k + brand[i:], f"extra '{k}' before '{ch}' (adjacent key)"
            yield "insertion", brand[:i + 1] + k + brand[i + 1:], f"extra '{k}' after '{ch}' (adjacent key)"
        if ch in VOWELS:
            for v in VOWELS:
                if v != ch:
                    yield "vowel_swap", brand[:i] + v + brand[i + 1:], f"'{v}' for '{ch}'"
        if 0 < i and brand[i - 1] != "-" and ch != "-":
            yield "hyphenation", brand[:i] + "-" + brand[i:], f"hyphen added: {brand[:i]}-{brand[i:]}"
    if not brand.endswith("s"):
        yield "plural", brand + "s", "plural 's' added"
    for old, new in ASCII_HOMOGLYPHS:
        start = brand.find(old)
        while start != -1:
            yield "ascii_homoglyph", brand[:start] + new + brand[start + len(old):], f"{new} for {old}"
            start = brand.find(old, start + 1)
    for i, ch in enumerate(brand):
        if ch in CYRILLIC:
            yield "idn_homoglyph", brand[:i] + CYRILLIC[ch] + brand[i + 1:], f"Cyrillic {CYRILLIC[ch]} for {ch}"
        for latin, az in AZERBAIJANI:
            if ch == latin:
                yield "idn_homoglyph", brand[:i] + az + brand[i + 1:], f"Azerbaijani {az} for {ch}"


def generate(domain, limit: int = DEFAULT_LIMIT) -> dict:
    """Candidate lookalike names for the organizational domain of `domain`, most deceptive first."""
    out = {"domain": None, "org_domain": None, "candidates": [], "generated": 0, "error": None}
    try:
        name, err = normalize_domain(domain)
        if err:
            out["error"] = f"'{str(domain)[:80]}' is not a valid domain name"
            return out
        org = organizational_domain(name)
        out.update(domain=name, org_domain=org)
        brand, suffix = _split(org)
        raw = []   # (technique, unicode domain, detail)
        for tech, label, detail in _brand_variants(brand):
            raw.append((tech, f"{label}.{suffix}", detail))
        for tld in SWAP_TLDS:
            if tld != suffix:
                raw.append(("tld_swap", f"{brand}.{tld}", f".{tld} instead of .{suffix}"))
        for index in range(2, len(brand) - 1):
            raw.append(("subdomain", f"{brand[:index]}.{brand[index:]}.{suffix}",
                        "brand split across DNS labels"))
        flat = suffix.replace(".", "")
        raw.append(("tld_swap", f"{brand}{flat}.com", f".{suffix} folded into the name on .com"))
        raw.append(("tld_swap", f"{brand}-{flat}.com", f".{suffix} hyphenated into the name on .com"))
        for kw in KEYWORDS:
            for tld in dict.fromkeys((suffix, "com")):
                raw.append(("keyword", f"{brand}-{kw}.{tld}", f"'{kw}' added after the name"))
                raw.append(("keyword", f"{kw}-{brand}.{tld}", f"'{kw}' added before the name"))

        seen = {org, name}
        cands = []
        for order, (tech, uni, detail) in enumerate(raw):
            ascii_name, bad = normalize_domain(uni)
            if bad or ascii_name in seen:
                continue
            try:   # the stdlib idna codec must round-trip, or the name is not a usable IDN
                if ascii_name.encode("ascii").decode("idna") != uni:
                    continue
            except (UnicodeError, ValueError):
                continue
            seen.add(ascii_name)
            cands.append({"domain": uni, "ascii": ascii_name, "technique": tech, "detail": detail,
                          "_order": (*RANK[tech], order)})
        cands.sort(key=lambda c: c["_order"])
        out["generated"] = len(cands)
        cut = cands[:max(0, int(limit))]
        for rank, c in enumerate(cut):
            c.pop("_order")
            c["rank"] = rank
        out["candidates"] = cut
    except Exception as exc:
        out["error"] = f"generation failed: {exc.__class__.__name__}"
    return out


# ---------------------------------------------------------------- DNS

Resolver = Callable[[str, str], "tuple[list[str], str]"]


def dns_resolver(timeout: float = DEFAULT_TIMEOUT) -> Resolver:
    """resolver(name, rtype) -> (records as text, status) through app.collector's pinned resolver."""
    cache = {}
    cache_lock = threading.Lock()

    def resolve(name: str, rtype: str):
        if offline_mode():
            return [], "error: offline mode (no DNS)"
        key = (name, rtype)
        with cache_lock:
            cached = cache.get(key)
        if cached is not None:
            return cached
        result = lookup(name, rtype)
        if result[1] == "timeout":          # public resolvers drop some queries; one retry (C1 live acceptance)
            result = lookup(name, rtype)
        if result[1] in ("ok", "nxdomain", "nodata"):
            with cache_lock:
                if len(cache) < 4096:
                    cache[key] = result
        return result

    def lookup(name: str, rtype: str):
        global _next_dns_query
        with _dns_gate:
            now = time.monotonic()
            delay = max(0.0, _next_dns_query - now)
            if delay >= timeout:
                return [], "rate limited"
            _next_dns_query = now + delay + 1 / DNS_QUERIES_PER_SECOND
        if delay:
            time.sleep(delay)
        try:
            answer = collector._resolver.resolve(name, rtype, lifetime=timeout - delay)
            if rtype == "TXT":
                return [b"".join(r.strings).decode("utf-8", "replace") for r in answer[:30]], "ok"
            return [r.to_text() for r in answer[:30]], "ok"
        except dns.resolver.NXDOMAIN:
            return [], "nxdomain"
        except dns.resolver.NoAnswer:
            return [], "nodata"
        except dns.exception.Timeout:
            return [], "timeout"
        except dns.resolver.NoNameservers:
            return [], "servfail"
        except Exception as exc:
            return [], f"error: {exc.__class__.__name__}"
    return resolve


def _mx_hosts(records: list[str]) -> list[dict]:
    hosts = []
    for r in records:
        parts = r.split()
        try:
            pref = int(parts[0])
            host = parts[1].rstrip(".").lower() if len(parts) > 1 else ""
        except (ValueError, IndexError):
            continue
        hosts.append({"preference": pref, "exchange": host})
    return sorted(hosts, key=lambda h: h["preference"])


def spf_authorizes(record: str | None) -> bool:
    """True if an SPF record lets any server send: everything except a bare 'v=spf1 -all'."""
    if not record:
        return False
    parsed = parse_spf_record(record)
    if parsed["error"]:
        return False
    if parsed["modifiers"].get("redirect"):
        return True
    return any(m["name"] != "all" or m["qualifier"] != "-" for m in parsed["mechanisms"])


def _phase1(c: dict, resolve: Resolver) -> dict:
    r = dict(c, status=None, resolves=False, ns=[], a=[], aaaa=[], mx=[], null_mx=False,
             spf=None, spf_authorizes=False, dmarc=None, error=None)
    statuses = {}
    recs, statuses["NS"] = resolve(r["ascii"], "NS")
    r["ns"] = sorted(x.rstrip(".").lower() for x in recs)
    if statuses["NS"] != "nxdomain":       # NXDOMAIN on NS: the name does not exist, skip the rest
        for rtype in ("A", "AAAA", "MX"):
            recs, statuses[rtype] = resolve(r["ascii"], rtype)
            if rtype == "MX":
                r["mx"] = _mx_hosts(recs)
            else:
                r[rtype.lower()] = sorted(recs)
    r["null_mx"] = len(r["mx"]) == 1 and r["mx"][0]["exchange"] in ("", ".")
    r["mx_observed"] = statuses.get("MX") in ("ok", "nodata", "nxdomain")
    r["dns_observed"] = [rtype for rtype, status in statuses.items() if status in ("ok", "nodata", "nxdomain")]
    r["resolves"] = bool(r["ns"] or r["a"] or r["aaaa"] or r["mx"])
    failed = [f"{t} {s}" for t, s in statuses.items() if s not in ("ok", "nxdomain", "nodata")]
    if r["resolves"]:
        r["status"] = "resolves"
    elif failed and "nxdomain" not in statuses.values():   # one NXDOMAIN proves the name does not exist
        r["status"], r["error"] = "check_failed", "; ".join(failed)
    else:
        r["status"] = "does not resolve"
    return r


def _phase2(r: dict, resolve: Resolver) -> dict:
    r = dict(r)
    txt, status = resolve(r["ascii"], "TXT")
    spf = [t for t in txt if is_spf_record(t)]
    r["spf"] = spf[0] if spf else None
    r["spf_multiple"] = len(spf) > 1
    r["spf_observed"] = status in ("ok", "nodata", "nxdomain")
    r["spf_authorizes"] = spf_authorizes(r["spf"])
    dm = analyze_dmarc(r["ascii"], lambda name: resolve(name, "TXT"))
    r["dmarc"] = {"found": bool(dm.get("found")), "p": dm.get("p"), "record": dm.get("record"),
                  "error": dm.get("error")}
    dkim = probe_selectors(r["ascii"], lambda name: resolve(name, "TXT"), selectors=DEFAULT_SELECTORS[:4])
    r["dkim"] = dkim
    r["dkim_key_seen"] = any(key.get("key_bits") and not key.get("testing") and not key.get("revoked")
                             for key in dkim["found"]) and not dkim["wildcard"]
    return r


def _pool_map(fn, items, concurrency, wall):
    """Use a single deadline for the phase so one timeout cannot multiply by the candidate count."""
    workers = max(1, min(concurrency, DEFAULT_CONCURRENCY))
    deadline = time.monotonic() + min(45, wall * math.ceil(len(items) / workers))
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="failsafe-lookalike")
    try:
        futures = [pool.submit(fn, it) for it in items]
        out = []
        for f in futures:
            try:
                out.append(f.result(timeout=max(0, deadline - time.monotonic())))
            except FutureTimeout:
                out.append(None)
            except Exception:
                out.append(None)
        return out
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def mx_host_status(host: str, resolve: Resolver) -> tuple[bool, str | None]:
    """(usable, reason) for one MX host. Unusable: not a valid hostname (incl. "~", IP literals, single
    labels), localhost, does not resolve, or resolves only to non-public addresses (loopback, private,
    link-local, unspecified, reserved). A lookup that times out counts as usable: uncertainty must not
    hide a name that can receive mail."""
    host = (host or "").rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return False, "an IP address, not a hostname"
    except ValueError:
        pass
    labels = host.split(".")
    if host == "localhost" or host.endswith(".localhost"):
        return False, "localhost"
    if len(labels) < 2 or not all(_HOST_LABEL.match(label) for label in labels) or labels[-1].isdigit():
        return False, "not a valid hostname"
    addrs, failed = [], False
    for rtype in ("A", "AAAA"):
        recs, st = resolve(host, rtype)
        if st == "ok":
            addrs += recs
        elif st not in ("nxdomain", "nodata"):
            failed = True
    if not addrs:
        return (True, "lookup failed; counted as usable") if failed else (False, "does not resolve")
    ips = []
    for a in addrs:
        try:
            ips.append(ipaddress.ip_address(a.strip()))
        except ValueError:
            continue
    if ips and not any(ip.is_global for ip in ips):
        return False, f"resolves only to {ips[0]} (loopback, private or reserved)"
    return True, None


def check(candidates, resolver: Resolver | None = None, concurrency: int = DEFAULT_CONCURRENCY,
          timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Two-phase DNS check. A candidate whose lookups time out is marked check_failed; the check succeeds."""
    out = {"checked": [], "error": None}
    try:
        resolve = resolver or dns_resolver(timeout)
        items = [c for c in (candidates or []) if isinstance(c, dict) and c.get("ascii")]
        wall = timeout * 6 + 1          # 4 phase-1 queries at most, plus slack
        first = _pool_map(lambda c: _phase1(c, resolve), items, concurrency, wall)
        checked = []
        for c, r in zip(items, first):
            if r is None:
                r = dict(c, status="check_failed", resolves=False, ns=[], a=[], aaaa=[], mx=[], null_mx=False,
                         spf=None, spf_authorizes=False, dmarc=None, error=f"timed out after {wall:g}s")
            checked.append(r)
        live = [r for r in checked if r["resolves"]]
        second = _pool_map(lambda r: _phase2(r, resolve), live, concurrency, timeout * 4 + 1)
        for r, done in zip(live, second):
            if done is None:
                r["error"] = "SPF/DMARC lookup timed out"
            else:
                r.update(done)
        # Can each MX host receive mail? Every distinct host is checked once, however many candidates share it.
        hosts = sorted({h["exchange"] for r in live for h in r["mx"] if h["exchange"] not in ("", ".")})
        status = dict(zip(hosts, _pool_map(lambda h: mx_host_status(h, resolve), hosts, concurrency, timeout * 2 + 1)))
        for r in live:
            for h in r["mx"]:
                if h["exchange"] in ("", "."):
                    h.update(usable=False, unusable_reason="null MX")
                    continue
                usable, why = status.get(h["exchange"]) or (True, "lookup timed out; counted as usable")
                h.update(usable=usable, unusable_reason=None if usable else why, note=why if usable else None)
        out["checked"] = checked
    except Exception as exc:
        out["error"] = f"check failed: {exc.__class__.__name__}"
    return out


# ---------------------------------------------------------------- assessment

def _within(host: str, org: str) -> bool:
    return bool(host) and (host == org or host.endswith("." + org))


# Brand-protection registrars: a candidate whose NS or MX hosts sit under one of these suffixes is most
# likely a defensive registration by the brand owner. Only suffixes seen in real DNS answers are listed:
#   markmonitor.com  NS of walmart.net (ns1-3.markmonitor.com); NS and MX (bh.markmonitor.com) of
#                    paypal.net, paypal.org, paypa1.com and others (live scan, 2026-11-21)
#   cscdns.net       NS of bmw.net and mastercard.net (dns1/dns2.cscdns.net, no MX) (live, 2026-11-21)
BRAND_PROTECTION = {"markmonitor.com": "MarkMonitor", "cscdns.net": "CSC"}
SAME_NAME_NOTE = (" The same name on another TLD often belongs to an unrelated organization; "
                  "confirm ownership before acting.")


def _defensive(r: dict, real_mx: list[str]):
    """(True, {"provider", "host", "record"}) if an MX host (checked first) or NS host is at a
    brand-protection registrar, else (False, None)."""
    for record, hosts in (("MX", real_mx), ("NS", r.get("ns") or [])):
        for host in hosts:
            for suffix, provider in BRAND_PROTECTION.items():
                if _within(host, suffix):
                    return True, {"provider": provider, "host": host, "record": record}
    return False, None


def _usable_mx(r: dict) -> list[str]:
    """MX hosts that can receive mail (older stored results without the flag count as usable)."""
    return [h["exchange"] for h in r.get("mx", []) if h["exchange"] not in ("", ".") and h.get("usable", True)]


def _junk_mx(r: dict) -> list[str]:
    return [h["exchange"] or "." for h in r["mx"] if h["exchange"] not in ("", ".") and h.get("usable") is False]


def _why(org: str, r: dict) -> str:
    lead = f"Resembles {org} ({r['detail']})"
    real_mx = _usable_mx(r)
    junk = _junk_mx(r)
    junk_note = f" Its MX ({', '.join(junk[:2])}) cannot receive mail." if junk and not real_mx else ""
    if r["locked_down"]:
        return (f"{lead} but has a null MX and 'v=spf1 -all': it is set up to send and receive no email, "
                "a typical defensive registration.")
    if r.get("defensive"):
        ev = r["defensive_evidence"]
        where = "mail servers are" if ev["record"] == "MX" else "name servers are"
        return (f"Resembles {org}; its {where} at {ev['provider']} ({ev['host']}), a brand-protection registrar, "
                "so this is most likely a defensive registration by the brand owner.")
    if r["likely_yours"]:
        return f"{lead} and {r['likely_yours_reason']}: it is likely registered by the same owner."
    if r["mail_ready"]:
        if real_mx and r["spf_authorizes"]:
            return (f"{lead}, has MX {real_mx[0]} and an SPF record that authorizes senders: "
                    "it can send email and receive replies.")
        if real_mx:
            return f"{lead} and has MX {real_mx[0]}: it can receive mail and reply inside a conversation."
        if r["spf_authorizes"]:
            return f"{lead} and publishes SPF '{r['spf']}': it can send email that passes SPF.{junk_note}"
        return f"{lead} and publishes a DKIM public key, which is evidence of a mail-signing setup.{junk_note}"
    if not r.get("mail_checked", True):
        failed = [x for x, ok in (("MX", r.get("mx_observed", True)), ("SPF", r.get("spf_observed", True))) if not ok]
        addr = f" and has DNS address {(r['a'] or r['aaaa'])[0]}" if r["web"] else " and resolves in DNS"
        return (f"{lead}{addr}. Its mail records ({', '.join(failed)}) could not be checked because the DNS "
                "lookup failed, so it may still be able to send or receive email; scan again later.")
    if junk:
        tail = f" Its DNS points to {(r['a'] or r['aaaa'])[0]}." if r["web"] else ""
        return f"{lead}, but its MX ({', '.join(junk[:2])}) cannot receive mail.{tail}"
    if r["web"]:
        addr = (r["a"] or r["aaaa"])[0]
        return f"{lead} and has DNS address {addr}. Sending or receiving capability was not established."
    return f"{lead} and resolves in DNS. The scan found no address or usable mail records."


def assess(original_scan: dict, checked) -> dict:
    """Risk for every resolving candidate. original_scan is the check() record of the original domain
    (its NS set and MX hosts decide likely_yours)."""
    out = {"results": [], "error": None}
    try:
        orig = original_scan or {}
        org = organizational_domain(orig.get("ascii") or orig.get("domain") or "")
        orig_ns = set(orig.get("ns") or [])
        for c in checked or []:
            if not c.get("resolves"):
                continue
            r = dict(c)
            real_mx = [h["exchange"] for h in r["mx"] if h["exchange"]]
            r["web"] = bool(r["a"] or r["aaaa"])
            r.setdefault("web_available", None)
            r["certificate_seen"] = True if r.get("certificates") else None
            r["can_receive_email"] = bool(_usable_mx(r)) if r.get("mx_observed") else None
            r["sending_dns_evidence"] = bool(r["spf_authorizes"] or r.get("dkim_key_seen"))
            r["mail_ready"] = bool(_usable_mx(r)) or r["sending_dns_evidence"]
            # A failed MX or TXT lookup is not evidence of "no mail": say so, and never rate the name LOW for it.
            r["mail_checked"] = bool(r.get("mx_observed", True) and r.get("spf_observed", True))
            mech = parse_spf_record(r["spf"])["mechanisms"] if r["spf"] else []
            bare_reject = not r["spf_authorizes"] and [(m["qualifier"], m["name"]) for m in mech] == [("-", "all")]
            r["locked_down"] = r["null_mx"] and bare_reject and not r.get("dkim_key_seen")
            reason = None
            if orig_ns and set(r["ns"]) == orig_ns:
                reason = f"uses the same name servers as {org}"
            else:
                own = [h for h in real_mx if _within(h, org)]
                if own:
                    reason = f"uses {org}'s own mail server {own[0]}"
            r["likely_yours"], r["likely_yours_reason"] = bool(reason), reason
            r["defensive"], r["defensive_evidence"] = _defensive(r, real_mx)
            if r["locked_down"] or r["likely_yours"]:
                r["risk_unmarked"] = "LOW"
            elif r["mail_ready"]:
                r["risk_unmarked"] = "HIGH"
            elif r["web"] or not r["mail_checked"]:
                r["risk_unmarked"] = "MEDIUM"
            else:
                r["risk_unmarked"] = "LOW"
            # risk_unmarked: what the DNS evidence alone says. A defensive registration (or an owner mark,
            # see apply_marks) lowers the shown risk to LOW but keeps that value.
            r["risk"] = "LOW" if r["defensive"] else r["risk_unmarked"]
            r["why"] = _why(org, r)
            if r["technique"] == "tld_swap" and r["ascii"].split(".")[0] == org.split(".")[0]:
                r["why"] += SAME_NAME_NOTE
            out["results"].append(r)
        out["results"].sort(key=lambda r: (RISK_ORDER[r["risk"]], r.get("rank", 0)))
    except Exception as exc:
        out["error"] = f"assessment failed: {exc.__class__.__name__}"
    return out


def _counts(results: list[dict], unresolved: int, failed: int) -> dict:
    counted = [r for r in results if not r.get("mark")]
    return {"high": sum(r["risk"] == "HIGH" for r in counted),
            "medium": sum(r["risk"] == "MEDIUM" for r in counted),
            "low": sum(r["risk"] == "LOW" for r in counted),      # includes the defensive ones
            "defensive": sum(bool(r.get("defensive")) for r in counted),
            "marked": len(results) - len(counted), "unresolved": unresolved, "check_failed": failed}


def apply_marks(result: dict, marks: dict | None) -> dict:
    """Copy of a scan result with owner marks applied. A marked candidate stays listed, flagged,
    and its risk drops to LOW (risk_unmarked keeps the computed one); counts exclude it from HIGH."""
    out = copy.deepcopy(result or {})
    try:
        marks = marks or {}
        for r in out.get("results") or []:
            m = marks.get(r.get("ascii"))
            r["risk_unmarked"] = r.get("risk_unmarked") or r.get("risk")
            r["risk"] = "LOW" if m or r.get("defensive") else r["risk_unmarked"]
            r["mark"] = m["mark"] if m else None
            r["mark_note"] = m.get("note") if m else None
        if "results" in out:
            out["results"].sort(key=lambda r: (RISK_ORDER[r["risk"]], r.get("rank", 0)))
            c = out.get("counts") or {}
            out["counts"] = _counts(out["results"], c.get("unresolved", 0), c.get("check_failed", 0))
    except Exception as exc:
        out["error"] = out.get("error") or f"could not apply marks: {exc.__class__.__name__}"
    return out


def changed_observations(old: dict, new: dict) -> list[str]:
    """Compare fields with evidence on both scans and newly seen certificates."""
    observed = {
        "status": all(row.get("status") in ("resolves", "does not resolve") for row in (old, new)),
        **{key: all(rtype in row.get("dns_observed", []) for row in (old, new))
           for key, rtype in (("a", "A"), ("aaaa", "AAAA"), ("ns", "NS"))},
        "spf": old.get("spf_observed") and new.get("spf_observed"),
        "dmarc": all(row.get("dmarc") and not row["dmarc"].get("error") for row in (old, new)),
        "web_available": all(isinstance(row.get("web_available"), bool) for row in (old, new)),
        "dkim_key_seen": all(row.get("dkim") and not row["dkim"].get("dns_errors") and
                             not row["dkim"].get("error") for row in (old, new)),
    }
    changed = [key for key, known in observed.items() if known and old.get(key) != new.get(key)]
    if old.get("mx_observed") and new.get("mx_observed") and _usable_mx(old) != _usable_mx(new):
        changed.append("mx_hosts")
    if any(entry not in (old.get("certificates") or []) for entry in (new.get("certificates") or [])):
        changed.append("certificates")
    return changed


def stamp_observations(result: dict, previous: dict, previous_at: str, now: str) -> None:
    """Carry first observation and last confirmed evidence change across scans."""
    def observations(snapshot):
        return [*snapshot.get("results", []), *snapshot.get("not_resolving", [])]

    if result.get("offline"):
        now = result.get("cached_at")
        previous_at = previous.get("cached_at")
    before = {row["ascii"]: row for row in observations(previous)}
    for row in observations(result):
        old = before.get(row["ascii"])
        confirmed = row.get("status") in (None, "resolves") or bool(row.get("certificates"))
        old_confirmed = old and (old.get("status") in (None, "resolves") or old.get("certificates"))
        prior = previous_at if old_confirmed else None
        row["first_seen"] = (old.get("first_seen", prior) if old else None) or (now if confirmed else None)
        row["last_changed"] = (old.get("last_changed", prior) if old else None) or row["first_seen"]
        if old and changed_observations(old, row):
            row["last_changed"] = now


# ---------------------------------------------------------------- presentation helpers (pages, report, PDF)

TECHNIQUE_LABELS = {
    "idn_homoglyph": "IDN homoglyph", "ascii_homoglyph": "ASCII homoglyph", "tld_swap": "TLD swap",
    "omission": "Typo", "transposition": "Typo", "repetition": "Typo", "vowel_swap": "Typo",
    "replacement": "Typo", "plural": "Typo", "insertion": "Typo", "hyphenation": "Hyphenation",
    "keyword": "Brand + keyword", "subdomain": "Split DNS labels",
}
BUCKETS = ("mail", "web", "yours", "locked", "other")


def bucket(r: dict) -> str:
    """Which counter a resolving result belongs to: mail (MAIL-READY), web (WEBSITE ONLY),
    yours (DEFENSIVE OR YOURS: defensive, likely yours or marked), locked (LOCKED DOWN), other."""
    if r.get("mark") or r.get("defensive") or r.get("likely_yours"):
        return "yours"
    if r.get("locked_down"):
        return "locked"
    return {"HIGH": "mail", "MEDIUM": "web"}.get(r.get("risk"), "other")


def panel_counts(result: dict) -> dict:
    out = {b: 0 for b in BUCKETS}
    for r in result.get("results") or []:
        out[bucket(r)] += 1
    out["checked"] = result.get("checked") or 0
    out["check_failed"] = (result.get("counts") or {}).get("check_failed", 0)
    return out


REPORT_MAX_AGE_DAYS = 7


def report_section(stored: dict | None, now=None, max_age_days: int = REPORT_MAX_AGE_DAYS) -> dict | None:
    """The "Lookalike exposure" block for /report and the PDF: a stored scan (marks applied) at most
    max_age_days old, else None."""
    from datetime import datetime, timezone
    if not stored or stored.get("error") or not stored.get("stored_at"):
        return None
    try:
        at = datetime.strptime(stored["stored_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    now = now or datetime.now(timezone.utc)
    if (now - at).total_seconds() > max_age_days * 86400:
        return None
    high = [r for r in stored.get("results") or [] if r.get("risk") == "HIGH"]
    return {"domain": stored.get("domain"), "stored_at": stored["stored_at"], "offline": bool(stored.get("offline")),
            "cached_at": stored.get("cached_at"), "checked": stored.get("checked") or 0,
            "counts": stored.get("counts") or {}, "panel": panel_counts(stored),
            "high": [{"domain": r["domain"], "ascii": r["ascii"], "why": r["why"]} for r in high[:5]],
            "high_total": len(high)}


# ---------------------------------------------------------------- scan + offline cache

LOOKALIKE_CACHE_ENV = "FAILSAFE_LOOKALIKE_CACHE"
DEFAULT_LOOKALIKE_CACHE = Path(__file__).resolve().parent.parent / "fixtures" / "lookalike_cache.json"
_cache = {"key": None, "data": None}
_cache_lock = threading.Lock()


def lookalike_cache_path() -> Path:
    return Path(os.environ.get(LOOKALIKE_CACHE_ENV) or DEFAULT_LOOKALIKE_CACHE)


def _load_cache() -> dict:
    path = lookalike_cache_path()
    try:
        key = (str(path), path.stat().st_mtime_ns)
    except OSError:
        return {"error": f"offline lookalike cache not found at {path}; run scripts/cache_lookalike.py while online"}
    with _cache_lock:
        if _cache["key"] != key:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or not isinstance(data.get("scans"), dict):
                    raise ValueError("missing 'scans'")
            except (OSError, ValueError) as exc:
                return {"error": f"offline lookalike cache at {path} is unreadable: {exc}"}
            _cache.update(key=key, data=data)
        return _cache["data"]


def _empty(domain) -> dict:
    return {"domain": domain, "input": domain, "generated": 0, "checked": 0, "results": [], "unresolved_top": [],
            "not_resolving": [],
            "counts": {"high": 0, "medium": 0, "low": 0, "defensive": 0, "marked": 0, "unresolved": 0,
                       "check_failed": 0},
            "scan_ms": 0, "offline": offline_mode(), "cached_at": None, "error": None}


def _scan_offline(org: str, raw) -> dict:
    out = _empty(org)
    out["input"] = str(raw)[:300]
    c = _load_cache()
    if c.get("error"):
        out["error"] = c["error"]
        return out
    hit = c["scans"].get(org)
    if not hit:
        known = ", ".join(sorted(c["scans"])) or "none"
        out["error"] = f"{org} is not in the offline lookalike cache (cached: {known})"
        return out
    out.update(copy.deepcopy(hit))
    out.update(input=str(raw)[:300], offline=True, cached_at=hit.get("cached_at") or c.get("captured_at"), error=None)
    return out


def scan(domain, limit: int = DEFAULT_LIMIT, resolver: Resolver | None = None,
         concurrency: int = DEFAULT_CONCURRENCY, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Generate, check and assess lookalikes of a domain. Offline mode serves the cache file instead."""
    started = time.monotonic()
    out = _empty(domain)
    try:
        name, err = normalize_domain(domain)
        if err:
            out["error"] = f"'{str(domain)[:80]}' is not a valid domain name"
            return out
        org = organizational_domain(name)
        discovery = _discovery_snapshot(org)
        if offline_mode() and resolver is None:
            return {**_scan_offline(org, domain), "discovery": discovery}
        out.update(domain=org, input=str(domain).strip()[:300], discovery=discovery)
        live_ct = _live_certificates(org) if resolver is None else {"results": [], "error": "certificate transparency not checked"}
        discovery["ct_error"] = live_ct["error"]
        merged = {row["ascii"]: row for row in discovery["results"]}
        for row in live_ct["results"]:
            candidate = merged.setdefault(row["ascii"], row)
            candidate["sources"] = sorted(set(candidate["sources"] + row["sources"]))
            entries = {json.dumps(entry, sort_keys=True): entry for entry in candidate["certificates"] + row["certificates"]}
            candidate["certificates"] = list(entries.values())[:10]
        discovery["results"] = sorted(merged.values(), key=lambda row: (-row["similarity"], row["ascii"]))[:100]
        gen = generate(org, min(DEFAULT_LIMIT, limit))
        if gen["error"]:
            out["error"] = gen["error"]
            return out
        resolve = resolver or dns_resolver(timeout)
        orig_chk = check([{"domain": org, "ascii": org, "technique": "original", "detail": "original", "rank": -1}],
                         resolve, 1, timeout)
        candidates = {row["ascii"]: row for row in gen["candidates"]}
        for index, row in enumerate(discovery["results"], len(candidates)):
            candidate = candidates.setdefault(row["ascii"], {**row, "rank": index})
            candidate.update(sources=row["sources"], web_available=row["web_available"], similarity=row["similarity"],
                             certificates=row["certificates"])
        chk = check(list(candidates.values()), resolve, concurrency, timeout)
        if chk["error"] or orig_chk["error"]:
            out["error"] = chk["error"] or orig_chk["error"]
            return out
        original = orig_chk["checked"][0] if orig_chk["checked"] else {"ascii": org}
        res = assess(original, chk["checked"])
        if res["error"]:
            out["error"] = res["error"]
            return out
        down = [c for c in chk["checked"] if c["status"] == "does not resolve"]
        failed = [c for c in chk["checked"] if c["status"] == "check_failed"]
        out.update(generated=gen["generated"], checked=len(chk["checked"]), results=res["results"],
                   unresolved_top=[{k: c[k] for k in ("domain", "ascii", "technique", "detail", "rank")}
                                   for c in sorted(down, key=lambda c: c["rank"])[:10]],
                   not_resolving=[{k: c.get(k) for k in ("domain", "ascii", "technique", "detail", "rank", "status",
                                                         "error", "certificates", "sources", "web_available", "dns_observed")}
                                  for c in sorted(down + failed, key=lambda c: c["rank"])],
                   original={k: original.get(k) for k in ("ns", "mx", "status")},
                   counts=_counts(res["results"], len(down), len(failed)))
    except Exception as exc:
        out["error"] = f"lookalike scan failed: {exc.__class__.__name__}"
    out["scan_ms"] = int((time.monotonic() - started) * 1000)
    return out


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python -m app.lookalike <domain>", file=sys.stderr)
        return 2
    result = scan(argv[0])
    print(json.dumps(result, indent=2))   # ASCII escapes: IDN names print on any console encoding
    return 1 if result.get("error") else 0


if __name__ == "__main__":
    sys.exit(main())
