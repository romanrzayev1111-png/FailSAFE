"""Sender reputation assessment (Stage 3).

Evaluates five passive, transparent infrastructure & provenance signals:
  1. domain_age   — Authoritative RDAP registration age (RFC 9082 / 9083 / 9224)
  2. tld_risk     — Optional versioned TLD risk feed (FAILSAFE_TLD_RISK_FILE)
  3. blocklists   — Opt-in Spamhaus DBL / ZEN lookup (FAILSAFE_DNSBL_ENABLED=1)
  4. dns_hygiene  — MX / Null MX, PTR, MTA-STS, TLS-RPT, DNSSEC, DKIM bits, SPF headroom
  5. bulk_sender  — Google / Yahoo DNS-observable bulk-sender baseline

Reputation is completely independent of the anti-spoofing Protection verdict and
never alters app.verdict.evaluate() or posture_score(). Every public entrypoint
returns a structured dict with an `error` field instead of raising.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from app import collector
from app.dmarc import organizational_domain

RATINGS = ("GOOD", "FAIR", "AT_RISK", "UNKNOWN")
RATING_LABELS: dict[str, str] = {
    "GOOD": "Good",
    "FAIR": "Fair",
    "AT_RISK": "At risk",
    "UNKNOWN": "Unknown",
}

SAMPLE_NOTICE = "Sample data — not a real feed"
SPAMHAUS_LICENSE_NOTE = (
    "Spamhaus public DNSBL mirrors permit low-volume non-commercial queries only; "
    "commercial or high-volume deployments require a Spamhaus DQS license."
)

BOOTSTRAP_ENV = "FAILSAFE_RDAP_BOOTSTRAP"
REP_CACHE_ENV = "FAILSAFE_REPUTATION_CACHE"
TLD_RISK_ENV = "FAILSAFE_TLD_RISK_FILE"
DNSBL_ENV = "FAILSAFE_DNSBL_ENABLED"
AGE_RISK_ENV = "FAILSAFE_REP_AGE_RISK_DAYS"
AGE_FAIR_ENV = "FAILSAFE_REP_AGE_FAIR_DAYS"

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_BOOTSTRAP = ROOT_DIR / "fixtures" / "rdap_bootstrap.json"
DEFAULT_REP_CACHE = ROOT_DIR / "fixtures" / "reputation_cache.json"

RDAP_TIMEOUT_SECONDS = 4.0
RDAP_MAX_BYTES = 262_144  # 256 KB strict cap

_HOST_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_IPV4_MECH_RE = re.compile(r"^ip4:(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?$", re.IGNORECASE)

# Spamhaus query-refusal / open-resolver return codes (NEVER a listing!)
SPAMHAUS_REFUSAL_CODES: frozenset[str] = frozenset({
    "127.255.255.252",  # typing error in DNSBL name
    "127.255.255.253",  # query via public/open resolver without DQS
    "127.255.255.254",  # query via public/open resolver refused
    "127.255.255.255",  # excessive queries rate-limited
})


def _truthy_env(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def _utc_now(now: datetime | None = None) -> datetime:
    if now is not None:
        return now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    txt = raw.strip()
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(txt)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ---------------------------------------------------------------- SSRF & RDAP helpers

def is_public_ip(ip_str: str) -> tuple[bool, str | None]:
    """Verify an IP literal is globally routable (blocks loopback/private/link-local/CGNAT/multicast/reserved)."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0].strip())
    except ValueError:
        return False, f"invalid IP address: {ip_str!r}"
    if (
        not ip.is_global
        or ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False, f"blocked non-public IP address: {ip}"
    return True, None


def load_rdap_bootstrap(path: Path | str | None = None) -> dict:
    """Load vendored IANA RDAP DNS bootstrap JSON. Returns {'map': {tld: base_url}, 'prefixes': tuple, 'error': ...}."""
    target = Path(path or os.environ.get(BOOTSTRAP_ENV) or DEFAULT_BOOTSTRAP)
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        services = raw.get("services")
        if not isinstance(services, list):
            return {"map": {}, "prefixes": (), "publication": None, "error": "invalid bootstrap services list"}
    except (OSError, ValueError) as exc:
        return {"map": {}, "prefixes": (), "publication": None, "error": f"could not read RDAP bootstrap: {exc}"}

    tld_map: dict[str, str] = {}
    prefixes: list[str] = []
    for entry in services:
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        https_urls = [u.strip() for u in urls if isinstance(u, str) and u.strip().lower().startswith("https://")]
        if not https_urls:
            continue
        chosen = https_urls[0] if https_urls[0].endswith("/") else https_urls[0] + "/"
        for u in https_urls:
            norm_u = u if u.endswith("/") else u + "/"
            if norm_u not in prefixes:
                prefixes.append(norm_u)
        for t in tlds:
            if isinstance(t, str) and t.strip():
                tld_map[t.strip().lower().lstrip(".")] = chosen
    return {
        "map": tld_map,
        "prefixes": tuple(prefixes),
        "publication": raw.get("publication"),
        "error": None,
    }


def load_reputation_cache(path: Path | str | None = None) -> dict:
    """Load offline reputation cache JSON; never raises."""
    target = Path(path or os.environ.get(REP_CACHE_ENV) or DEFAULT_REP_CACHE)
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"domains": {}, "captured_at": None, "error": "invalid reputation cache"}
        return {
            "domains": data.get("domains") if isinstance(data.get("domains"), dict) else {},
            "captured_at": data.get("captured_at"),
            "error": None,
        }
    except (OSError, ValueError) as exc:
        return {"domains": {}, "captured_at": None, "error": str(exc)}


def validate_rdap_url(url: str, allowed_prefixes: tuple[str, ...]) -> tuple[tuple[str, str] | None, str | None]:
    """Validate an RDAP URL against HTTPS-only, port 443, hostname syntax, and IANA bootstrap allowlist."""
    if not url or not isinstance(url, str):
        return None, "empty RDAP URL"
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https":
        return None, f"RDAP scheme must be https (got {parsed.scheme!r})"
    if parsed.username or parsed.password:
        return None, "RDAP URL credentials are not permitted"
    try:
        port = parsed.port
    except ValueError:
        return None, "invalid RDAP port"
    if port not in (None, 443):
        return None, f"RDAP port must be 443 (got {port})"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".localhost"):
        return None, f"blocked RDAP hostname: {host!r}"
    # Reject raw IP literals as RDAP hostnames
    try:
        ipaddress.ip_address(host)
        return None, f"IP literal RDAP hostnames are not permitted: {host}"
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or not all(_HOST_LABEL_RE.match(lbl) for lbl in labels) or labels[-1].isdigit():
        return None, f"invalid RDAP hostname: {host!r}"
    if not allowed_prefixes or not any(url.startswith(pref) for pref in allowed_prefixes):
        return None, "RDAP URL is outside the IANA bootstrap allowlist"
    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"
    return (host, req_path), None


def _default_addr_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str) and sockaddr[0] not in seen:
            seen.append(sockaddr[0])
    return seen


def fetch_rdap_json(
    url: str,
    *,
    allowed_prefixes: tuple[str, ...],
    addr_resolver=None,
    dialer=None,
    timeout: float = RDAP_TIMEOUT_SECONDS,
    max_bytes: int = RDAP_MAX_BYTES,
) -> tuple[dict | None, str | None]:
    """SSRF-hardened HTTPS RDAP client.

    - Respects FAILSAFE_OFFLINE=1 (zero sockets).
    - Restricts scheme to https, port to 443, and URL prefix to IANA bootstrap entries.
    - Pre-resolves DNS and blocks loopback, private, link-local, CGNAT, multicast, and reserved IPs.
    - Pins TCP connection to the validated IP while verifying TLS SNI + certificate against `host`
      (eliminates DNS-rebinding TOCTOU).
    - Disables HTTP redirects (any 3xx aborts immediately).
    - Enforces `timeout` (4.0 s) and `max_bytes` (256 KB) cap.
    """
    if collector.offline_mode():
        return None, "offline mode (RDAP network disabled)"
    validated, err = validate_rdap_url(url, allowed_prefixes)
    if err or not validated:
        return None, err or "invalid RDAP URL"
    host, req_path = validated

    resolve_fn = addr_resolver or _default_addr_resolver
    try:
        addrs = list(resolve_fn(host))
    except Exception as exc:
        return None, f"RDAP DNS resolution failed: {exc.__class__.__name__}"
    if not addrs:
        return None, "RDAP hostname did not resolve to any address"

    for ip_str in addrs:
        ok, ip_err = is_public_ip(ip_str)
        if not ok:
            return None, ip_err or f"blocked RDAP IP {ip_str}"

    pinned_ip = addrs[0]
    if dialer is not None:
        return dialer(host, pinned_ip, req_path, timeout, max_bytes)

    ctx = ssl.create_default_context()
    raw_sock = None
    tls_sock = None
    try:
        family = socket.AF_INET6 if ":" in pinned_ip else socket.AF_INET
        raw_sock = socket.socket(family, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        raw_sock.connect((pinned_ip, 443))
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        tls_sock.settimeout(timeout)

        req_bytes = (
            f"GET {req_path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Accept: application/rdap+json, application/json\r\n"
            "User-Agent: FailSafe-Audit/2.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(req_bytes)

        resp = http.client.HTTPResponse(tls_sock)
        resp.begin()
        if 300 <= resp.status < 400:
            return None, f"RDAP HTTP redirect blocked (HTTP {resp.status})"
        if resp.status == 404:
            return None, "domain not found in RDAP (HTTP 404)"
        if resp.status != 200:
            return None, f"RDAP server returned HTTP {resp.status}"

        body = resp.read(max_bytes + 1)
        if len(body) > max_bytes:
            return None, f"RDAP response exceeded {max_bytes} byte cap"
        parsed = json.loads(body.decode("utf-8", "replace"))
        if not isinstance(parsed, dict):
            return None, "RDAP response was not a JSON object"
        return parsed, None
    except Exception as exc:
        return None, f"RDAP fetch failed: {exc.__class__.__name__}"
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    continue


def extract_rdap_registration(rdap_doc: dict | None) -> str | None:
    """Extract ISO registration timestamp from an RFC 9083 RDAP domain object."""
    if not isinstance(rdap_doc, dict):
        return None
    events = rdap_doc.get("events")
    if not isinstance(events, list):
        return None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").strip().lower()
        date_str = ev.get("eventDate")
        if action == "registration" and isinstance(date_str, str) and date_str.strip():
            return date_str.strip()
    return None


# ---------------------------------------------------------------- Individual signals

def _dkim_bits(key: dict) -> int | None:
    """DKIM key length as produced by app/dkim.py (`key_bits`); tolerates a legacy `bits` field."""
    val = key.get("key_bits")
    if val is None:
        val = key.get("bits")
    return val if isinstance(val, int) else None


def _eval_domain_age(
    org_domain: str,
    *,
    now_dt: datetime,
    checked_iso: str,
    is_offline: bool,
    bootstrap: dict,
    rep_cache: dict,
    rdap_fetcher=None,
) -> dict:
    risk_days = _int_env(AGE_RISK_ENV, 30)
    fair_days = _int_env(AGE_FAIR_ENV, 180)
    tld = org_domain.rsplit(".", 1)[-1].lower() if "." in org_domain else ""
    base_url = (bootstrap.get("map") or {}).get(tld)

    cached_dom = (rep_cache.get("domains") or {}).get(org_domain) or {}
    reg_str: str | None = None
    source_str = "IANA RDAP bootstrap"

    if is_offline:
        if isinstance(cached_dom.get("registered_at"), str):
            reg_str = cached_dom["registered_at"]
            source_str = f"Offline RDAP cache ({cached_dom.get('rdap_source') or 'cached'})"
        elif not base_url:
            return {
                "key": "domain_age",
                "title": "Domain age (RDAP)",
                "status": "UNKNOWN",
                "label": RATING_LABELS["UNKNOWN"],
                "summary": f"No RDAP server published for .{tld} in IANA bootstrap.",
                "source": "IANA RDAP bootstrap (vendored)",
                "checked_at": checked_iso,
                "is_sample": False,
            }
        else:
            return {
                "key": "domain_age",
                "title": "Domain age (RDAP)",
                "status": "UNKNOWN",
                "label": RATING_LABELS["UNKNOWN"],
                "summary": "Offline mode — RDAP registration date not in offline cache.",
                "source": "Offline cache",
                "checked_at": rep_cache.get("captured_at") or checked_iso,
                "is_sample": False,
            }
    else:
        if not base_url:
            return {
                "key": "domain_age",
                "title": "Domain age (RDAP)",
                "status": "UNKNOWN",
                "label": RATING_LABELS["UNKNOWN"],
                "summary": f"No RDAP server published for .{tld} in IANA bootstrap.",
                "source": "IANA RDAP bootstrap",
                "checked_at": checked_iso,
                "is_sample": False,
            }
        rdap_url = f"{base_url}domain/{org_domain}"
        fetcher = rdap_fetcher or (
            lambda u: fetch_rdap_json(u, allowed_prefixes=bootstrap.get("prefixes") or ())
        )
        doc, err = fetcher(rdap_url)
        if err or not doc:
            return {
                "key": "domain_age",
                "title": "Domain age (RDAP)",
                "status": "UNKNOWN",
                "label": RATING_LABELS["UNKNOWN"],
                "summary": f"RDAP registration date unavailable ({err or 'no response'}).",
                "source": base_url.rstrip("/"),
                "checked_at": checked_iso,
                "is_sample": False,
            }
        reg_str = extract_rdap_registration(doc)
        source_str = rdap_url
        if not reg_str:
            return {
                "key": "domain_age",
                "title": "Domain age (RDAP)",
                "status": "UNKNOWN",
                "label": RATING_LABELS["UNKNOWN"],
                "summary": "Registry RDAP response omits registration eventDate.",
                "source": source_str,
                "checked_at": checked_iso,
                "is_sample": False,
            }

    reg_dt = _parse_iso(reg_str)
    if not reg_dt:
        return {
            "key": "domain_age",
            "title": "Domain age (RDAP)",
            "status": "UNKNOWN",
            "label": RATING_LABELS["UNKNOWN"],
            "summary": "Could not parse RDAP registration timestamp.",
            "source": source_str,
            "checked_at": checked_iso,
            "is_sample": False,
        }

    age_days = max(0, int((now_dt - reg_dt).total_seconds() // 86400))
    reg_date_short = reg_dt.strftime("%Y-%m-%d")
    if age_days < risk_days:
        st = "AT_RISK"
        msg = f"Newly created domain ({age_days} days old, registered {reg_date_short}; threshold <{risk_days}d)."
    elif age_days < fair_days:
        st = "FAIR"
        msg = f"Recently created domain ({age_days} days old, registered {reg_date_short}; <{fair_days}d)."
    else:
        years = age_days / 365.25
        age_lbl = f"{years:.1f} years" if years >= 2 else f"{age_days} days"
        st = "GOOD"
        msg = f"Established domain ({age_lbl} old, registered {reg_date_short})."

    return {
        "key": "domain_age",
        "title": "Domain age (RDAP)",
        "status": st,
        "label": RATING_LABELS[st],
        "summary": msg,
        "source": source_str,
        "checked_at": rep_cache.get("captured_at") if is_offline and cached_dom else checked_iso,
        "registered_at": _iso(reg_dt),
        "age_days": age_days,
        "is_sample": False,
    }


def load_tld_risk_feed(path: Path | str | None = None) -> dict:
    """Load optional versioned static TLD risk JSON. Requires provenance metadata; flags sample fixtures."""
    raw_path = str(path) if path is not None else os.environ.get(TLD_RISK_ENV, "").strip()
    if not raw_path:
        return {"configured": False, "error": None}
    target = Path(raw_path)
    try:
        doc = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"configured": True, "error": f"unreadable TLD risk file: {exc}"}
    if not isinstance(doc, dict):
        return {"configured": True, "error": "TLD risk file must be a JSON object"}

    source_name = str(doc.get("source_name") or "").strip()
    source_url = str(doc.get("source_url") or "").strip()
    published_at = str(doc.get("published_at") or "").strip()
    elevated = doc.get("elevated_tlds")
    if not source_name or not source_url or not published_at or not isinstance(elevated, list):
        return {
            "configured": True,
            "error": "TLD risk file requires source_name, source_url, published_at, and elevated_tlds list",
        }
    tlds = frozenset(
        str(item).strip().lower().lstrip(".")
        for item in elevated
        if isinstance(item, str) and item.strip()
    )
    norm_path = str(target).replace("\\", "/").lower()
    is_sample = bool(
        doc.get("sample")
        or "sample" in source_name.lower()
        or "tests/fixtures/" in norm_path
    )
    return {
        "configured": True,
        "source_name": source_name,
        "source_url": source_url,
        "published_at": published_at,
        "elevated_tlds": tlds,
        "is_sample": is_sample,
        "error": None,
    }


def _eval_tld_risk(org_domain: str, *, checked_iso: str, tld_risk_path: Path | str | None = None) -> dict:
    feed = load_tld_risk_feed(tld_risk_path)
    if not feed.get("configured"):
        return {
            "key": "tld_risk",
            "title": "TLD risk posture",
            "status": "UNKNOWN",
            "label": RATING_LABELS["UNKNOWN"],
            "summary": "No TLD risk feed configured (set FAILSAFE_TLD_RISK_FILE to a dated feed).",
            "source": "Not configured",
            "checked_at": checked_iso,
            "is_sample": False,
        }
    if feed.get("error"):
        return {
            "key": "tld_risk",
            "title": "TLD risk posture",
            "status": "UNKNOWN",
            "label": RATING_LABELS["UNKNOWN"],
            "summary": f"Configured TLD feed ignored ({feed['error']}).",
            "source": "Invalid feed",
            "checked_at": checked_iso,
            "is_sample": False,
        }

    tld = org_domain.rsplit(".", 1)[-1].lower() if "." in org_domain else ""
    is_sample = bool(feed.get("is_sample"))
    src = f"{feed['source_name']} ({feed['published_at']})"
    if is_sample:
        src = f"{src} · {SAMPLE_NOTICE}"

    if tld in feed["elevated_tlds"]:
        st = "FAIR"
        msg = f"TLD .{tld} appears in configured elevated-abuse list ({feed['source_name']}, {feed['published_at']})."
        if is_sample:
            msg = f"{msg} [{SAMPLE_NOTICE}]"
    else:
        st = "GOOD"
        msg = f"TLD .{tld} is not listed in {feed['source_name']} ({feed['published_at']})."
        if is_sample:
            msg = f"{msg} [{SAMPLE_NOTICE}]"

    return {
        "key": "tld_risk",
        "title": "TLD risk posture",
        "status": st,
        "label": RATING_LABELS[st],
        "summary": msg,
        "source": src,
        "source_url": feed["source_url"],
        "published_at": feed["published_at"],
        "checked_at": checked_iso,
        "is_sample": is_sample,
    }


def _classify_dbl(ips: list[str]) -> tuple[list[str], list[str]]:
    """Return (listed_codes, refusal_codes) for Spamhaus DBL A answers."""
    listed: list[str] = []
    refused: list[str] = []
    for ip in ips:
        clean = ip.strip()
        if clean in SPAMHAUS_REFUSAL_CODES or clean == "127.0.1.255":
            refused.append(clean)
        elif clean.startswith("127.0.1."):
            try:
                last = int(clean.rsplit(".", 1)[-1])
                if 2 <= last <= 199:
                    listed.append(clean)
            except ValueError:
                continue
    return listed, refused


def _classify_zen(ips: list[str]) -> tuple[list[str], list[str]]:
    """Return (listed_codes, refusal_codes) for Spamhaus ZEN A answers."""
    listed: list[str] = []
    refused: list[str] = []
    for ip in ips:
        clean = ip.strip()
        if clean in SPAMHAUS_REFUSAL_CODES:
            refused.append(clean)
        elif clean.startswith("127.0.0."):
            try:
                last = int(clean.rsplit(".", 1)[-1])
                if 2 <= last <= 11:
                    listed.append(clean)
            except ValueError:
                continue
    return listed, refused


def _candidate_ipv4s(scan: dict | None, domain: str, mx_addr_lookup) -> list[str]:
    ips: list[str] = []
    if mx_addr_lookup is not None:
        for addr in mx_addr_lookup(domain) or []:
            try:
                if isinstance(ipaddress.ip_address(addr), ipaddress.IPv4Address) and addr not in ips:
                    ips.append(addr)
            except ValueError:
                continue
    spf = (scan or {}).get("spf") or {}
    for mech in spf.get("mechanisms") or []:
        tok = mech.get("token") if isinstance(mech, dict) else str(mech)
        m = _IPV4_MECH_RE.match(str(tok or "").lstrip("+-~?"))
        if m:
            cand = m.group(1)
            try:
                ip_obj = ipaddress.ip_address(cand)
                if ip_obj.is_global and cand not in ips:
                    ips.append(cand)
            except ValueError:
                continue
    return ips[:4]


def _eval_blocklists(
    org_domain: str,
    scan: dict | None,
    *,
    checked_iso: str,
    is_offline: bool,
    enabled: bool,
    rep_cache: dict,
    dnsbl_lookup=None,
    mx_addr_lookup=None,
) -> dict:
    if not enabled:
        return {
            "key": "blocklists",
            "title": "DNS blocklists (DBL / ZEN)",
            "status": "UNKNOWN",
            "label": RATING_LABELS["UNKNOWN"],
            "summary": "Disabled by default (opt in with FAILSAFE_DNSBL_ENABLED=1; verify Spamhaus mirror terms).",
            "source": "Opt-in disabled",
            "checked_at": checked_iso,
            "is_sample": False,
        }

    if is_offline and dnsbl_lookup is None:
        cached_dom = (rep_cache.get("domains") or {}).get(org_domain) or {}
        cached_bl = cached_dom.get("dnsbl")
        if not isinstance(cached_bl, dict):
            return {
                "key": "blocklists",
                "title": "DNS blocklists (DBL / ZEN)",
                "status": "UNKNOWN",
                "label": RATING_LABELS["UNKNOWN"],
                "summary": "Offline mode — live DNSBL queries skipped and no cached DNSBL entry exists.",
                "source": "Offline cache",
                "checked_at": rep_cache.get("captured_at") or checked_iso,
                "is_sample": False,
            }
        dbl_ans = list(cached_bl.get("dbl") or [])
        zen_map = cached_bl.get("zen") if isinstance(cached_bl.get("zen"), dict) else {}

        def _cache_lookup(qname: str) -> tuple[list[str], str]:
            if qname.endswith(".dbl.spamhaus.org"):
                return (dbl_ans, "ok") if dbl_ans else ([], "nxdomain")
            for ip_k, codes in zen_map.items():
                rev = ".".join(reversed(ip_k.split("."))) + ".zen.spamhaus.org"
                if qname == rev:
                    return (list(codes), "ok") if codes else ([], "nxdomain")
            return [], "nxdomain"

        lookup_fn = _cache_lookup
    else:
        lookup_fn = dnsbl_lookup or collector.get_a_records

    dbl_q = f"{org_domain}.dbl.spamhaus.org"
    dbl_ips, dbl_status = lookup_fn(dbl_q)
    dbl_listed, dbl_refused = _classify_dbl(dbl_ips)

    zen_hits: list[str] = []
    zen_refused: list[str] = []
    zen_errors = 0
    cand_ips = _candidate_ipv4s(scan, org_domain, mx_addr_lookup)
    for ip_v4 in cand_ips:
        rev_ip = ".".join(reversed(ip_v4.split(".")))
        z_ips, z_st = lookup_fn(f"{rev_ip}.zen.spamhaus.org")
        if z_st not in ("ok", "nxdomain", "nodata"):
            zen_errors += 1
        z_listed, z_ref = _classify_zen(z_ips)
        for c in z_listed:
            zen_hits.append(f"{ip_v4} ({c})")
        zen_refused.extend(z_ref)

    if dbl_listed or zen_hits:
        parts = []
        if dbl_listed:
            parts.append(f"DBL {', '.join(dbl_listed)}")
        if zen_hits:
            parts.append(f"ZEN {', '.join(zen_hits)}")
        return {
            "key": "blocklists",
            "title": "DNS blocklists (DBL / ZEN)",
            "status": "AT_RISK",
            "label": RATING_LABELS["AT_RISK"],
            "summary": f"Listed in Spamhaus ({'; '.join(parts)}).",
            "source": "Spamhaus DBL / ZEN",
            "checked_at": checked_iso,
            "listed_codes": dbl_listed + zen_hits,
            "is_sample": False,
        }

    if dbl_refused or zen_refused:
        codes = sorted(set(dbl_refused + zen_refused))
        return {
            "key": "blocklists",
            "title": "DNS blocklists (DBL / ZEN)",
            "status": "UNKNOWN",
            "label": RATING_LABELS["UNKNOWN"],
            "summary": (
                f"DNSBL query refused by open resolver ({', '.join(codes)}) — not a blocklist hit; "
                "use a dedicated recursive resolver or Spamhaus DQS."
            ),
            "source": "Spamhaus DBL / ZEN",
            "checked_at": checked_iso,
            "refusal_codes": codes,
            "is_sample": False,
        }

    if dbl_status not in ("ok", "nxdomain", "nodata") or (cand_ips and zen_errors == len(cand_ips)):
        return {
            "key": "blocklists",
            "title": "DNS blocklists (DBL / ZEN)",
            "status": "UNKNOWN",
            "label": RATING_LABELS["UNKNOWN"],
            "summary": f"DNSBL lookup inconclusive ({dbl_status}).",
            "source": "Spamhaus DBL / ZEN",
            "checked_at": checked_iso,
            "is_sample": False,
        }

    checked_scope = f"domain + {len(cand_ips)} mail IP(s)" if cand_ips else "domain (DBL)"
    return {
        "key": "blocklists",
        "title": "DNS blocklists (DBL / ZEN)",
        "status": "GOOD",
        "label": RATING_LABELS["GOOD"],
        "summary": f"Not listed in Spamhaus DBL/ZEN ({checked_scope}).",
        "source": "Spamhaus DBL / ZEN",
        "checked_at": checked_iso,
        "is_sample": False,
    }


def _eval_dns_hygiene(
    domain: str,
    scan: dict | None,
    *,
    checked_iso: str,
    is_offline: bool,
    rep_cache: dict,
    ptr_lookup=None,
    mx_addr_lookup=None,
    tls_rpt_lookup=None,
    dnssec_lookup=None,
) -> dict:
    sc = scan or {}
    spf = sc.get("spf") or {}
    dkim = sc.get("dkim") or {}
    mx = sc.get("mx") or {}
    mta_sts = sc.get("mta_sts") or {}

    risk_notes: list[str] = []
    fair_notes: list[str] = []
    good_notes: list[str] = []

    # 1. DKIM key strength
    active_keys = [k for k in (dkim.get("found") or []) if isinstance(k, dict) and not k.get("revoked")]
    for k in active_keys:
        bits = _dkim_bits(k)
        ktype = str(k.get("key_type") or "rsa").lower()
        sel = k.get("selector") or "?"
        if ktype == "rsa" and isinstance(bits, int):
            if bits < 1024:
                risk_notes.append(f"DKIM selector '{sel}' uses weak {bits}-bit RSA key (<1024)")
            elif bits < 2048:
                fair_notes.append(f"DKIM selector '{sel}' uses {bits}-bit RSA key (2048-bit recommended)")
            else:
                good_notes.append(f"DKIM {bits}-bit")

    # 2. SPF lookup headroom / permerror
    lookups = spf.get("lookup_count")
    if spf.get("exceeds_lookup_limit") or spf.get("multiple_records") or spf.get("permerror") or (
        isinstance(lookups, int) and lookups > 10
    ):
        risk_notes.append(f"SPF permerror / lookup cap exceeded ({lookups if lookups is not None else '>10'} lookups)")
    elif spf.get("syntax_errors"):
        risk_notes.append("SPF record has syntax errors")
    elif isinstance(lookups, int) and lookups >= 9:
        fair_notes.append(f"Tight SPF lookup headroom ({lookups}/10 DNS lookups)")
    elif spf.get("found"):
        good_notes.append(f"SPF {lookups or 0}/10 lookups")

    # 3. MX / Null MX & PTR / MTA-STS / TLS-RPT / DNSSEC
    null_mx = bool(mx.get("null_mx"))
    mx_hosts = mx.get("hosts") or []
    if null_mx:
        good_notes.append("RFC 7505 Null MX")
    elif not mx_hosts:
        fair_notes.append("No MX or Null MX record published")
    else:
        good_notes.append(f"{len(mx_hosts)} MX host(s)")
        if mta_sts.get("found"):
            good_notes.append("MTA-STS")
        else:
            fair_notes.append("Missing MTA-STS (_mta-sts TXT)")

        # MX reverse DNS (PTR) — check when live or injected
        mx_ips = mx_addr_lookup(domain) if mx_addr_lookup is not None else collector.get_mx_addresses(domain, offline=is_offline)
        ipv4s = [ip for ip in (mx_ips or []) if ":" not in ip][:3]
        if ipv4s and (not is_offline or ptr_lookup is not None):
            p_fn = ptr_lookup or collector.get_ptr
            ptrs = [p_fn(ip) for ip in ipv4s]
            if all(ptrs):
                good_notes.append("MX PTR")
            else:
                fair_notes.append("One or more MX IPs lack reverse DNS (PTR)")

    cached_dom = (rep_cache.get("domains") or {}).get(organizational_domain(domain)) or {}
    # TLS-RPT (on mail-receiving domains)
    if not null_mx and mx_hosts:
        if tls_rpt_lookup is not None:
            tr = tls_rpt_lookup(domain)
            if tr.get("found"):
                good_notes.append("TLS-RPT")
            elif not tr.get("error"):
                fair_notes.append("Missing SMTP TLS-RPT (_smtp._tls TXT)")
        elif isinstance(sc.get("tls_rpt"), dict):
            tr = sc["tls_rpt"]
            if tr.get("found"):
                good_notes.append("TLS-RPT")
            elif not tr.get("error"):
                fair_notes.append("Missing SMTP TLS-RPT (_smtp._tls TXT)")
        elif is_offline:
            if cached_dom.get("tls_rpt_found") is True:
                good_notes.append("TLS-RPT")
            elif cached_dom.get("tls_rpt_found") is False:
                fair_notes.append("Missing SMTP TLS-RPT (_smtp._tls TXT)")
        else:
            tr = collector.get_tls_rpt(domain)
            if tr.get("found"):
                good_notes.append("TLS-RPT")
            elif not tr.get("error"):
                fair_notes.append("Missing SMTP TLS-RPT (_smtp._tls TXT)")

    # DNSSEC
    if dnssec_lookup is not None:
        ds = dnssec_lookup(domain)
        if ds.get("signed") is True:
            good_notes.append("DNSSEC")
        elif ds.get("signed") is False:
            fair_notes.append("Zone unsigned (no DNSSEC)")
    elif isinstance(sc.get("dnssec"), dict) and sc["dnssec"].get("signed") is not None:
        if sc["dnssec"].get("signed") is True:
            good_notes.append("DNSSEC")
        else:
            fair_notes.append("Zone unsigned (no DNSSEC)")
    elif is_offline:
        if cached_dom.get("dnssec_signed") is True:
            good_notes.append("DNSSEC")
        elif cached_dom.get("dnssec_signed") is False:
            fair_notes.append("Zone unsigned (no DNSSEC)")
    else:
        ds = collector.get_dnssec(domain)
        if ds.get("signed") is True:
            good_notes.append("DNSSEC")
        elif ds.get("signed") is False:
            fair_notes.append("Zone unsigned (no DNSSEC)")

    if risk_notes:
        st = "AT_RISK"
        summary = "; ".join(risk_notes)
    elif fair_notes:
        st = "FAIR"
        summary = "; ".join(fair_notes)
    else:
        st = "GOOD"
        summary = "Clean mail DNS hygiene (" + (", ".join(good_notes) if good_notes else "all checks passed") + ")."

    return {
        "key": "dns_hygiene",
        "title": "DNS & transport hygiene",
        "status": st,
        "label": RATING_LABELS[st],
        "summary": summary,
        "source": "Cached DNS snapshot" if is_offline else "Passive public DNS",
        "checked_at": sc.get("cached_at") or checked_iso,
        "is_sample": False,
    }


def _eval_bulk_sender(scan: dict | None, *, checked_iso: str, is_offline: bool) -> dict:
    sc = scan or {}
    spf = sc.get("spf") or {}
    dkim = sc.get("dkim") or {}
    dmarc = sc.get("dmarc") or {}
    mx = sc.get("mx") or {}

    if mx.get("null_mx"):
        return {
            "key": "bulk_sender",
            "title": "Bulk-sender baseline",
            "status": "GOOD",
            "label": RATING_LABELS["GOOD"],
            "summary": "Domain publishes RFC 7505 Null MX (explicitly declares it does not send mail).",
            "source": "DNS records (RFC 7505)",
            "checked_at": sc.get("cached_at") or checked_iso,
            "is_sample": False,
        }

    missing: list[str] = []
    spf_ok = bool(
        spf.get("found")
        and not spf.get("multiple_records")
        and not spf.get("exceeds_lookup_limit")
        and not spf.get("syntax_errors")
        and spf.get("all_qualifier") != "+"
    )
    if not spf_ok:
        missing.append("valid SPF")

    active_keys = [
        k for k in (dkim.get("found") or [])
        if isinstance(k, dict) and not k.get("revoked") and (_dkim_bits(k) is None or _dkim_bits(k) >= 1024)
    ]
    if not active_keys:
        missing.append("discoverable >=1024-bit DKIM selector")

    dmarc_ok = bool(
        dmarc.get("found")
        and not dmarc.get("error")
        and dmarc.get("effective_policy") in ("none", "quarantine", "reject")
        and (dmarc.get("rua") or [])
    )
    if not dmarc_ok:
        missing.append("DMARC record with rua= reporting")

    if not (mx.get("hosts") or []):
        missing.append("MX record")

    non_dns_note = (
        "Non-DNS requirements (spam rate <0.3%, RFC 8058 one-click List-Unsubscribe) "
        "cannot be observed from DNS."
    )
    if missing:
        st = "FAIR"
        summary = f"Missing DNS prerequisites for bulk receivers: {', '.join(missing)}. {non_dns_note}"
    else:
        st = "GOOD"
        summary = f"SPF, DKIM, DMARC (with rua), and MX published. {non_dns_note}"

    return {
        "key": "bulk_sender",
        "title": "Bulk-sender baseline",
        "status": st,
        "label": RATING_LABELS[st],
        "summary": summary,
        "source": "Cached DNS snapshot" if is_offline else "Google / Yahoo DNS baseline",
        "checked_at": sc.get("cached_at") or checked_iso,
        "is_sample": False,
    }


# ---------------------------------------------------------------- Public entrypoint

def assess_reputation(
    raw_domain: str,
    scan: dict | None = None,
    *,
    now: datetime | None = None,
    offline: bool | None = None,
    bootstrap_path: Path | str | None = None,
    cache_path: Path | str | None = None,
    tld_risk_path: Path | str | None = None,
    dnsbl_enabled: bool | None = None,
    rdap_fetcher=None,
    dnsbl_lookup=None,
    ptr_lookup=None,
    mx_addr_lookup=None,
    tls_rpt_lookup=None,
    dnssec_lookup=None,
) -> dict:
    """Compute sender reputation for `raw_domain`. Never raises; never modifies Protection verdict."""
    now_dt = _utc_now(now)
    checked_iso = _iso(now_dt)
    is_offline = collector.offline_mode() if offline is None else bool(offline)
    use_dnsbl = _truthy_env(DNSBL_ENV, False) if dnsbl_enabled is None else bool(dnsbl_enabled)

    domain, err = collector.normalize_domain(raw_domain)
    if err or not domain:
        return {
            "domain": str(raw_domain or ""),
            "org_domain": "",
            "rating": "UNKNOWN",
            "label": RATING_LABELS["UNKNOWN"],
            "summary": err or "Invalid domain",
            "checked_at": checked_iso,
            "offline": is_offline,
            "dnsbl_enabled": use_dnsbl,
            "has_sample_data": False,
            "sample_notice": None,
            "signals": [],
            "error": err or "invalid domain",
        }

    try:
        active_scan = scan if isinstance(scan, dict) else collector.collect(domain)
        if active_scan.get("error"):
            return {
                "domain": domain,
                "org_domain": organizational_domain(domain),
                "rating": "UNKNOWN",
                "label": RATING_LABELS["UNKNOWN"],
                "summary": f"DNS collection unavailable: {active_scan['error']}",
                "checked_at": checked_iso,
                "offline": is_offline,
                "dnsbl_enabled": use_dnsbl,
                "has_sample_data": False,
                "sample_notice": None,
                "signals": [],
                "error": active_scan["error"],
            }

        org_dom = organizational_domain(domain)
        bootstrap = load_rdap_bootstrap(bootstrap_path)
        rep_cache = load_reputation_cache(cache_path)

        signals = [
            _eval_domain_age(
                org_dom,
                now_dt=now_dt,
                checked_iso=checked_iso,
                is_offline=is_offline,
                bootstrap=bootstrap,
                rep_cache=rep_cache,
                rdap_fetcher=rdap_fetcher,
            ),
            _eval_tld_risk(org_dom, checked_iso=checked_iso, tld_risk_path=tld_risk_path),
            _eval_blocklists(
                org_dom,
                active_scan,
                checked_iso=checked_iso,
                is_offline=is_offline,
                enabled=use_dnsbl,
                rep_cache=rep_cache,
                dnsbl_lookup=dnsbl_lookup,
                mx_addr_lookup=mx_addr_lookup,
            ),
            _eval_dns_hygiene(
                domain,
                active_scan,
                checked_iso=checked_iso,
                is_offline=is_offline,
                rep_cache=rep_cache,
                ptr_lookup=ptr_lookup,
                mx_addr_lookup=mx_addr_lookup,
                tls_rpt_lookup=tls_rpt_lookup,
                dnssec_lookup=dnssec_lookup,
            ),
            _eval_bulk_sender(active_scan, checked_iso=checked_iso, is_offline=is_offline),
        ]

        known_statuses = [s["status"] for s in signals if s["status"] != "UNKNOWN"]
        if not known_statuses:
            rating = "UNKNOWN"
        elif "AT_RISK" in known_statuses:
            rating = "AT_RISK"
        elif "FAIR" in known_statuses:
            rating = "FAIR"
        else:
            rating = "GOOD"

        has_sample = any(bool(s.get("is_sample")) for s in signals)
        flagged = [s for s in signals if s["status"] in ("AT_RISK", "FAIR")]
        if rating == "AT_RISK":
            overall_summary = "At-risk infrastructure/reputation signal(s): " + "; ".join(
                s["summary"] for s in signals if s["status"] == "AT_RISK"
            )
        elif rating == "FAIR":
            overall_summary = "Deliverability / hygiene advisories: " + "; ".join(
                s["summary"] for s in flagged
            )
        elif rating == "GOOD":
            overall_summary = "All observable sender reputation and DNS hygiene signals are healthy."
        else:
            overall_summary = "Insufficient observable reputation signals."

        return {
            "domain": domain,
            "org_domain": org_dom,
            "rating": rating,
            "label": RATING_LABELS[rating],
            "summary": overall_summary,
            "checked_at": checked_iso,
            "offline": is_offline,
            "dnsbl_enabled": use_dnsbl,
            "spamhaus_note": SPAMHAUS_LICENSE_NOTE,
            "has_sample_data": has_sample,
            "sample_notice": SAMPLE_NOTICE if has_sample else None,
            "signals": signals,
            "error": None,
        }
    except Exception as exc:
        return {
            "domain": domain,
            "org_domain": organizational_domain(domain),
            "rating": "UNKNOWN",
            "label": RATING_LABELS["UNKNOWN"],
            "summary": f"Reputation check error: {exc}",
            "checked_at": checked_iso,
            "offline": is_offline,
            "dnsbl_enabled": use_dnsbl,
            "has_sample_data": False,
            "sample_notice": None,
            "signals": [],
            "error": f"reputation assessment failed: {exc}",
        }
