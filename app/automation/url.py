"""Analyse parsed links without connecting to their destinations."""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import threading
import time
import unicodedata
from datetime import UTC, datetime
from urllib.parse import urlencode, urlsplit, urlunsplit

from app import reputation
from app.automation import contract
from app.automation.content import text_to_eml
from app.automation.sandbox import defang
from app.dmarc import organizational_domain

NAME = "url"
NON_WEB_SCHEMES = {"mailto", "tel", "sms"}
SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "is.gd", "ow.ly", "buff.ly", "shorturl.at"}
LABEL = re.compile(r"(?:https?://|www\.)[^\s<>]+|(?:[\w-]+\.)+[^\W\d_]{2,}(?:/[^\s<>]*)?", re.I)
_lock = threading.Lock()
_next_lookup = 0.0


def normalize(value):
    if not value or len(value) > 2000 or "\\" in value or any(ord(c) <= 32 for c in value):
        raise ValueError("invalid link")
    parts = urlsplit(value)
    if parts.scheme.lower() not in {"https", "http"} or not parts.hostname:
        raise ValueError("expected an absolute HTTP or HTTPS link")
    if parts.username is not None or parts.password is not None:
        raise ValueError("link contains embedded credentials")
    host = parts.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if ":" in host:
        authority = f"[{ipaddress.IPv6Address(host).compressed}]"
    else:
        if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")):
            raise ValueError("invalid hostname")
        authority = host
    if parts.port is not None and parts.port != {"http": 80, "https": 443}[parts.scheme]:
        authority += f":{parts.port}"
    return urlunsplit((parts.scheme, authority, parts.path or "/", parts.query, "")), host


def url_to_eml(text):
    value = text.strip()
    if "://" not in value:
        value = "https://" + value
    try:
        canonical, _ = normalize(value)
    except (ValueError, UnicodeError):
        return None, "Enter a valid HTTP or HTTPS URL without embedded credentials."
    return text_to_eml(canonical), None


def _signal(name, severity, points, evidence, explanation):
    return contract.Signal(NAME, name, severity, points, 1.0, evidence, explanation)


def _lookup(url, key):
    # The destination and request path are constants. HTTP redirects are never followed.
    conn = http.client.HTTPSConnection("urlhaus-api.abuse.ch", timeout=3)
    try:
        conn.request("POST", "/v1/url/", urlencode({"url": url}),
                     {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("provider unavailable")
        return json.loads(response.read(128_001))
    finally:
        conn.close()


def without_query(url):
    """scheme://host/path only: a query string can carry personal tokens (password-reset links, e-mail addresses),
    and those must not leave the organisation in a reputation lookup."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _feed(url, offline):
    global _next_lookup
    url = without_query(url)
    key = os.getenv("FAILSAFE_URLHAUS_KEY")
    if offline or not key:
        return contract.not_checked(NAME, "URLhaus is off")
    with _lock:
        if time.monotonic() < _next_lookup:
            return contract.not_checked(NAME, "URLhaus request rate limit reached")
        _next_lookup = time.monotonic() + 15
    try:
        row = _lookup(url, key)
        if row.get("query_status") == "no_results":
            return _signal("feed_no_record", "info", 0, "URLhaus", "The feed has no record of this link.")
        if row.get("query_status") == "ok" and without_query(normalize(row["url"])[0]) == url:
            return _signal("feed_match", "critical", 80, defang(url), "URLhaus lists this link (compared without its "
                                                                         "query string, which is never sent).")
    except (ValueError, OSError, TypeError, AttributeError, KeyError, http.client.HTTPException):
        pass
    return contract.not_analysed(NAME, "URLhaus lookup unavailable or returned an invalid response")


def _host_checks(host, ctx, bootstrap, cache):
    shown = defang(host)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return [_signal("ip_link", "medium", 10, shown, "This link uses a literal IP address.")]
    out = []
    if host in SHORTENERS:
        out.append(_signal("url_shortener", "medium", 10, shown, "This shortening service conceals the final destination."))
    if any(label.startswith("xn--") for label in host.split(".")):
        out.append(_signal("punycode", "low", 3, shown, "The hostname uses an internationalized domain label."))
        decoded = host.encode("ascii").decode("idna")
        for label in decoded.split("."):
            scripts = {unicodedata.name(ch, "").partition(" ")[0] for ch in label if ch.isalpha()}
            if len(scripts & {"CYRILLIC", "GREEK", "LATIN"}) > 1:
                out.append(_signal("mixed_script_label", "high", 20, shown, "A domain label mixes scripts with visually similar letters."))
                break
    score = contract.lookalike_score(host, ctx.org_id, org_domains=ctx.org_domains)
    if score.get("error"):
        out.append(contract.not_analysed(NAME, "lookalike scoring failed"))
    elif score["score"] >= 60:
        out.append(_signal("org_lookalike", "high", 20, shown, f"The link domain resembles {defang(score['closest'])}. Confirm ownership."))
    now = datetime.now(UTC)
    age = reputation._eval_domain_age(organizational_domain(host), now_dt=now, checked_iso=now.isoformat(),
                                      is_offline=ctx.offline or os.getenv("FAILSAFE_URL_RDAP") != "1",
                                      bootstrap=bootstrap, rep_cache=cache)
    if age["status"] == "AT_RISK":
        out.append(_signal("young_domain", "high", 20, shown, "The registration date falls within the configured high-risk age window."))
    elif age["status"] == "UNKNOWN":
        out.append(contract.not_checked(NAME, f"registration date unavailable for {shown}"))
    return out


class UrlAnalyzer:
    name = NAME
    timeout_seconds = 20

    def analyze(self, msg, ctx):
        if not msg.urls:
            return []
        bootstrap = reputation.load_rdap_bootstrap()
        cache = reputation.load_reputation_cache()
        seen_hosts, seen_urls = set(), set()
        out = []
        for link in msg.urls:
            if urlsplit(link.url).scheme.lower() in NON_WEB_SCHEMES:
                continue            # an e-mail address or phone number is not a web destination: nothing to judge
            try:
                url, host = normalize(link.url)
                label = link.text.strip()
                if link.source == "html" and LABEL.fullmatch(label):
                    _, visible = normalize(label if "://" in label else "https://" + label)
                    # same site (www., a subdomain of the same organisation) is not a mismatch
                    if organizational_domain(visible) != organizational_domain(host):
                        out.append(_signal("link_mismatch", "high", 25, f"{defang(visible)} / {defang(host)}",
                                           "The displayed hostname differs from the link destination."))
                if host not in seen_hosts:
                    out.extend(_host_checks(host, ctx, bootstrap, cache))
                    seen_hosts.add(host)
                if url not in seen_urls:
                    out.append(_signal("link_target", "info", 0, defang(url.split("?")[0]), "Normalized destination with query values omitted."))
                    out.append(_feed(url, ctx.offline))
                    seen_urls.add(url)
            except (ValueError, UnicodeError):
                out.append(contract.not_analysed(NAME, "invalid or unsupported link"))
        return out


def make_analyzer():
    return UrlAnalyzer()
