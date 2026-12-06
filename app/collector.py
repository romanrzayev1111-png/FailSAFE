"""DNS lookups: SPF, DKIM, DMARC, MX, MTA-STS.

Usage: python -m app.collector <domain>   (prints JSON)
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
from pathlib import Path

import dns.exception
import dns.resolver

from app.dkim import probe_selectors
from app.dmarc import analyze_dmarc
from app.spf import analyze_spf

# Query public resolvers, not the OS/router config: we want the world's view of the
# domain, and some home routers silently drop dnspython queries (3s timeout each).
# Override with FAILSAFE_NAMESERVERS="ip,ip" or FAILSAFE_NAMESERVERS=system.
PUBLIC_NAMESERVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
_ns_env = os.environ.get("FAILSAFE_NAMESERVERS", "").strip()
if _ns_env.lower() == "system":
    _resolver = dns.resolver.Resolver()
else:
    _resolver = dns.resolver.Resolver(configure=False)
    _resolver.nameservers = [s.strip() for s in _ns_env.split(",") if s.strip()] or PUBLIC_NAMESERVERS
_resolver.timeout = 3.0
_resolver.lifetime = 6.0

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# ---------------------------------------------------------------- offline demo mode
# FAILSAFE_OFFLINE=1: every lookup is answered from a cache file written by
# scripts/cache_demo.py, and no DNS query is ever sent. Results carry offline=True
# and cached_at so the UI can label them as cached, never as live.
OFFLINE_ENV = "FAILSAFE_OFFLINE"
CACHE_ENV = "FAILSAFE_CACHE"
DEFAULT_CACHE = Path(__file__).resolve().parent.parent / "fixtures" / "demo_cache.json"
_cache_state = {"key": None, "data": None}
_cache_lock = threading.Lock()


def offline_mode() -> bool:
    return os.environ.get(OFFLINE_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def cache_path() -> Path:
    return Path(os.environ.get(CACHE_ENV) or DEFAULT_CACHE)


def load_offline_cache() -> dict:
    """Parsed cache file ({} plus "error" if missing or unreadable). Reloaded when the file changes."""
    path = cache_path()
    try:
        key = (str(path), path.stat().st_mtime_ns)
    except OSError:
        return {"error": f"offline cache not found at {path}; run scripts/cache_demo.py while online"}
    with _cache_lock:
        if _cache_state["key"] != key:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or not isinstance(data.get("scans"), dict):
                    raise ValueError("missing 'scans'")
            except (OSError, ValueError) as exc:
                return {"error": f"offline cache at {path} is unreadable: {exc}"}
            _cache_state.update(key=key, data=data)
        return _cache_state["data"]


def offline_info() -> dict | None:
    """None when live; otherwise what the UI needs for its 'cached data' marker."""
    if not offline_mode():
        return None
    c = load_offline_cache()
    return {"captured_at": c.get("captured_at"), "domains": sorted(c.get("scans", {})), "error": c.get("error")}


def _collect_offline(domain: str) -> dict:
    c = load_offline_cache()
    if c.get("error"):
        return {"domain": domain, "error": c["error"], "offline": True}
    hit = c["scans"].get(domain)
    if not hit:
        known = ", ".join(sorted(c["scans"])) or "none"
        return {"domain": domain, "offline": True,
                "error": f"{domain} is not in the offline demo cache (cached: {known})"}
    out = json.loads(json.dumps(hit))  # deep copy so callers can't mutate the cache
    out.update(domain=domain, offline=True, cached_at=hit.get("cached_at") or c.get("captured_at"), error=None)
    return out


def get_txt(name: str) -> tuple[list[str], str]:
    """TXT lookup. Returns (records, status); never raises."""
    if offline_mode():
        return [], "error: offline mode (no DNS)"
    return get_live_txt(name)


def get_live_txt(name: str) -> tuple[list[str], str]:
    """Query DNS directly for domain ownership verification."""
    try:
        answer = _resolver.resolve(name, "TXT")
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answer], "ok"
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


def get_ptr(ip: str) -> str | None:
    """Reverse DNS name for an IP, or None. Never raises."""
    if offline_mode():
        return load_offline_cache().get("ptr", {}).get(ip)
    try:
        import dns.reversename
        answer = _resolver.resolve(dns.reversename.from_address(ip), "PTR", lifetime=3.0)
        return answer[0].target.to_text().rstrip(".") or None
    except Exception:
        return None


def get_addresses(name: str) -> list[str]:
    """A + AAAA addresses for a name (used to evaluate SPF a/mx mechanisms). Never raises."""
    if offline_mode():
        return list(load_offline_cache().get("addresses", {}).get(name.lower(), []))
    out = []
    for rtype in ("A", "AAAA"):
        try:
            out += [r.to_text() for r in _resolver.resolve(name, rtype, lifetime=3.0)]
        except Exception:
            pass
    return out


def get_mx_addresses(name: str, *, offline: bool = False) -> list[str]:
    """Addresses of every MX host, from the cache when offline. Never raises."""
    if offline or offline_mode():
        return list(load_offline_cache().get("mx_addresses", {}).get(name.lower(), []))
    try:
        hosts = [r.exchange.to_text().rstrip(".") for r in _resolver.resolve(name, "MX", lifetime=3.0)]
    except Exception:
        return []
    out = []
    for h in hosts[:10]:
        if h:
            out += get_addresses(h)
    return out


def get_mx(domain: str) -> dict:
    out = {"hosts": [], "null_mx": False, "status": None, "error": None}
    if offline_mode():
        out.update(status="error", error="offline mode (no DNS)")
        return out
    try:
        answer = _resolver.resolve(domain, "MX")
        out["hosts"] = sorted(
            ({"preference": r.preference, "exchange": r.exchange.to_text().rstrip(".")} for r in answer),
            key=lambda h: h["preference"],
        )
        out["null_mx"] = len(out["hosts"]) == 1 and out["hosts"][0]["exchange"] in ("", ".")
        out["status"] = "ok"
    except dns.resolver.NXDOMAIN:
        out["status"] = "nxdomain"
    except dns.resolver.NoAnswer:
        out["status"] = "nodata"
    except dns.exception.Timeout:
        out["status"], out["error"] = "timeout", "MX lookup timed out"
    except Exception as exc:
        out["status"], out["error"] = "error", f"MX lookup failed: {exc.__class__.__name__}"
    return out


def get_mta_sts(domain: str) -> dict:
    out = {"found": False, "record": None, "id": None, "error": None}
    records, status = get_txt(f"_mta-sts.{domain}")
    if status not in ("ok", "nxdomain", "nodata"):
        out["error"] = f"MTA-STS lookup failed: {status}"
        return out
    for rec in records:
        if rec.replace(" ", "").lower().startswith("v=stsv1"):
            out["found"], out["record"] = True, rec
            for part in rec.split(";"):
                if part.strip().lower().startswith("id="):
                    out["id"] = part.split("=", 1)[1].strip()
            break
    return out


def get_tls_rpt(domain: str, lookup=get_txt) -> dict:
    """SMTP TLS Reporting (_smtp._tls.<domain> TXT, RFC 8460). Never raises."""
    out = {"found": False, "record": None, "rua": [], "error": None}
    records, status = lookup(f"_smtp._tls.{domain}")
    if status not in ("ok", "nxdomain", "nodata"):
        out["error"] = f"TLS-RPT lookup failed: {status}"
        return out
    for rec in records:
        if rec.replace(" ", "").lower().startswith("v=tlsrptv1"):
            out["found"], out["record"] = True, rec
            for part in rec.split(";"):
                if part.strip().lower().startswith("rua="):
                    vals = [v.strip() for v in part.split("=", 1)[1].split(",") if v.strip()]
                    out["rua"].extend(vals)
            break
    return out


def get_dnssec(domain: str) -> dict:
    """Passive DNSSEC presence check (DNSKEY / DS). Never raises."""
    out = {"signed": None, "status": None, "error": None}
    if offline_mode():
        out.update(status="offline", error="offline mode (no DNS)")
        return out
    for rtype in ("DNSKEY", "DS"):
        try:
            ans = _resolver.resolve(domain, rtype, lifetime=3.0)
            if len(ans) > 0:
                out.update(signed=True, status="ok")
                return out
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            out["status"] = "unsigned"
        except dns.exception.Timeout:
            out.update(status="timeout", error="DNSSEC lookup timed out")
            return out
        except Exception as exc:
            out.update(status="error", error=f"DNSSEC lookup failed: {exc.__class__.__name__}")
            return out
    out["signed"] = False
    return out


def get_a_records(name: str) -> tuple[list[str], str]:
    """IPv4 A-record lookup returning (ips, status); never raises."""
    if offline_mode():
        return [], "offline"
    try:
        answer = _resolver.resolve(name, "A", lifetime=3.0)
        return [r.to_text() for r in answer], "ok"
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


def normalize_domain(raw) -> tuple[str | None, str | None]:
    """Clean user input into a hostname. Returns (domain, error).

    Strips scheme, path/query/fragment, user@, port, trailing dot and a leading
    "www." (mail policy lives on the bare domain): https://www.x.az/ -> x.az
    """
    try:
        d = str(raw).strip().lower()
        d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
        d = re.split(r"[/?#]", d, maxsplit=1)[0].split("@")[-1].split(":")[0].rstrip(".")
        if d.startswith("www.") and d.count(".") >= 2:
            d = d[4:]
        d = d.encode("idna").decode("ascii")
        labels = d.split(".")
        if len(d) > 253 or len(labels) < 2 or not all(_LABEL_RE.match(label) for label in labels):
            return None, f"invalid domain: {raw!r}"
        return d, None
    except Exception:
        return None, f"invalid domain: {raw!r}"


def collect(raw_domain) -> dict:
    domain, err = normalize_domain(raw_domain)
    if err:
        return {"domain": raw_domain, "error": err}
    if offline_mode():
        return _collect_offline(domain)
    try:
        return {
            "domain": domain,
            "spf": analyze_spf(domain, get_txt),
            "dmarc": analyze_dmarc(domain, get_txt),
            "dkim": probe_selectors(domain, get_txt),
            "mx": get_mx(domain),
            "mta_sts": get_mta_sts(domain),
            "tls_rpt": get_tls_rpt(domain, get_txt),
            "dnssec": get_dnssec(domain),
            "error": None,
        }
    except Exception as exc:
        return {"domain": domain, "error": f"collection failed: {exc}"}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python -m app.collector <domain>", file=sys.stderr)
        return 2
    result = collect(argv[0])
    print(json.dumps(result, indent=2))
    return 1 if result.get("error") else 0


if __name__ == "__main__":
    sys.exit(main())
