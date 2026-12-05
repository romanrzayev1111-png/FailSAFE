"""DMARC parser: p, sp, pct, rua, ruf, adkim, aspf, fo.

All public functions return plain dicts with an `error` key and never raise.
DNS access is injected as `lookup(name) -> (txt_records, status)`.
"""
from __future__ import annotations

from typing import Callable

TxtLookup = Callable[[str], "tuple[list[str], str]"]

POLICIES = ("none", "quarantine", "reject")
ALIGNMENT = ("r", "s")
FO_VALUES = {"0", "1", "d", "s"}

# No public-suffix-list dependency in the stack; cover the common multi-label suffixes.
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "net.nz", "co.jp", "ne.jp", "or.jp", "ac.jp",
    "co.za", "org.za", "co.in", "net.in", "org.in", "firm.in",
    "com.br", "net.br", "org.br", "com.mx", "com.ar", "com.tr", "com.cn",
    "com.hk", "com.sg", "com.my", "co.kr", "co.il", "com.az", "net.az", "org.az",
}


def is_dmarc_record(txt: str) -> bool:
    t = txt.strip().replace(" ", "").lower()
    return t.startswith("v=dmarc1;") or t == "v=dmarc1"


def organizational_domain(domain: str) -> str:
    labels = [part for part in domain.strip().rstrip(".").lower().split(".") if part]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def parse_dmarc(record) -> dict:
    """Parse one DMARC TXT record, applying RFC 7489 defaults."""
    out = {
        "tags": {}, "p": None, "sp": None, "pct": 100, "rua": [], "ruf": [],
        "adkim": "r", "aspf": "r", "fo": "0", "issues": [], "error": None,
    }
    try:
        if not isinstance(record, str) or not is_dmarc_record(record):
            out["error"] = "not a DMARC record (must start with v=DMARC1)"
            return out
        tags = {}
        for part in record.split(";"):
            part = part.strip()
            if not part:
                continue
            if "=" not in part:
                out["issues"].append(f"malformed tag '{part}' ignored")
                continue
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
        out["tags"] = tags

        p = tags.get("p", "").lower()
        if p in POLICIES:
            out["p"] = p
        elif "p" not in tags:
            out["issues"].append("required p= tag missing; receivers treat policy as none")
            out["p"] = "none"
        else:
            out["issues"].append(f"invalid p={tags['p']}; receivers treat policy as none")
            out["p"] = "none"

        sp = tags.get("sp")
        if sp is None:
            out["sp"] = out["p"]
        elif sp.lower() in POLICIES:
            out["sp"] = sp.lower()
        else:
            out["issues"].append(f"invalid sp={sp}; falling back to p")
            out["sp"] = out["p"]

        if "pct" in tags:
            try:
                pct = int(tags["pct"])
                if not 0 <= pct <= 100:
                    raise ValueError
                out["pct"] = pct
            except ValueError:
                out["issues"].append(f"invalid pct={tags['pct']}; using 100")

        for key in ("adkim", "aspf"):
            if key in tags:
                val = tags[key].lower()
                if val in ALIGNMENT:
                    out[key] = val
                else:
                    out["issues"].append(f"invalid {key}={tags[key]}; using r")

        if "fo" in tags:
            opts = [o.strip().lower() for o in tags["fo"].split(":") if o.strip()]
            bad = [o for o in opts if o not in FO_VALUES]
            if bad or not opts:
                out["issues"].append(f"invalid fo={tags['fo']}; using 0")
            else:
                out["fo"] = ":".join(opts)

        for key in ("rua", "ruf"):
            if key in tags:
                out[key] = [u.strip() for u in tags[key].split(",") if u.strip()]
                for uri in out[key]:
                    if not uri.lower().startswith(("mailto:", "https:")):
                        out["issues"].append(f"{key} URI '{uri}' is not mailto:/https:")
    except Exception as exc:
        out["error"] = f"parse failure: {exc}"
    return out


def _fetch(name: str, lookup: TxtLookup):
    """Return (dmarc_records, hard_error_or_None)."""
    try:
        records, status = lookup(name)
    except Exception as exc:
        return [], f"lookup failed: {exc}"
    if status == "ok":
        return [r for r in records if is_dmarc_record(r)], None
    if status in ("nxdomain", "nodata"):
        return [], None
    return [], f"DNS {status}"


def analyze_dmarc(domain: str, lookup: TxtLookup) -> dict:
    """Find the DMARC policy that applies to `domain`, falling back to the org domain."""
    domain = domain.strip().rstrip(".").lower()
    org = organizational_domain(domain)
    result = {
        "domain": domain,
        "org_domain": org,
        "found": False,
        "record": None,
        "source": None,  # "domain" | "organizational"
        "policy_domain": None,
        "p": None, "sp": None, "effective_policy": None, "pct": None,
        "rua": [], "ruf": [], "adkim": None, "aspf": None, "fo": None,
        "issues": [],
        "error": None,
    }
    try:
        candidates = [(domain, "domain")]
        if org != domain:
            candidates.append((org, "organizational"))
        for name, source in candidates:
            records, err = _fetch(f"_dmarc.{name}", lookup)
            if err:
                result["error"] = f"DMARC lookup for _dmarc.{name} failed: {err}"
                return result
            if len(records) > 1:
                result["issues"].append(
                    f"multiple DMARC records at _dmarc.{name}; receivers ignore all of them"
                )
                return result
            if not records:
                continue
            parsed = parse_dmarc(records[0])
            if parsed["error"]:
                result["error"] = parsed["error"]
                return result
            result.update({k: parsed[k] for k in ("p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo")})
            result.update({"found": True, "record": records[0], "source": source, "policy_domain": name})
            result["issues"].extend(parsed["issues"])
            result["effective_policy"] = parsed["p"] if source == "domain" else parsed["sp"]
            if source == "organizational":
                result["issues"].append(
                    f"no record at _dmarc.{domain}; inherited from organizational domain {org} (sp={parsed['sp']})"
                )
            _summarize(result)
            return result
        result["issues"].append("no DMARC record published; spoofed mail is not blocked by policy")
    except Exception as exc:
        result["error"] = f"DMARC analysis failed: {exc}"
    return result


def _summarize(result):
    if result["effective_policy"] == "none":
        result["issues"].append("policy is p=none: monitoring only, spoofed mail is delivered")
    if result["pct"] is not None and result["pct"] < 100 and result["effective_policy"] != "none":
        result["issues"].append(f"pct={result['pct']}: policy applies to only {result['pct']}% of failing mail")
    if not result["rua"]:
        result["issues"].append("no rua= address: no aggregate reports, sender inventory is blind")
