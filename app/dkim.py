"""DKIM selector brute-force.

Returns plain dicts with an `error` key and never raises.
DNS access is injected as `lookup(name) -> (txt_records, status)`.
"""
from __future__ import annotations

import base64
import binascii
import secrets
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key

TxtLookup = Callable[[str], "tuple[list[str], str]"]

DEFAULT_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2",
    "mail", "dkim", "zoho", "sendgrid", "mandrill", "smtp",
]


def _key_bits(value: str, key_type: str) -> int | None:
    if not value:
        return None
    try:
        key = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
        if key_type == "ed25519":
            return 256 if len(key) == 32 else None
        if key_type == "rsa":
            public_key = load_der_public_key(key)
            return public_key.key_size if isinstance(public_key, RSAPublicKey) else None
    except (binascii.Error, ValueError, UnsupportedAlgorithm):
        pass
    return None


def parse_dkim_record(record) -> dict:
    out = {"tags": {}, "key_type": None, "key_bits": None, "revoked": False, "testing": False, "error": None}
    try:
        if not isinstance(record, str):
            out["error"] = "record is not a string"
            return out
        tags = {}
        for part in record.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.strip().lower()] = "".join(v.split())
        if "p" not in tags and tags.get("v", "").upper() != "DKIM1":
            out["error"] = "not a DKIM key record"
            return out
        out["tags"] = {k: v for k, v in tags.items() if k != "p"}
        out["key_type"] = tags.get("k", "rsa").lower()
        out["key_bits"] = _key_bits(tags.get("p", ""), out["key_type"])
        out["revoked"] = tags.get("p", "") == ""
        out["testing"] = "y" in tags.get("t", "").lower().split(":")
    except Exception as exc:
        out["error"] = f"parse failure: {exc}"
    return out


def _probe(domain: str, selector: str, lookup: TxtLookup) -> dict:
    name = f"{selector}._domainkey.{domain}"
    entry = {"selector": selector, "name": name, "found": False, "status": None, "record": None}
    try:
        records, status = lookup(name)
    except Exception as exc:
        entry["status"] = f"error: {exc}"
        return entry
    entry["status"] = status
    if status != "ok":
        return entry
    for rec in records:
        parsed = parse_dkim_record(rec)
        if not parsed["error"]:
            entry.update({"found": True, "record": rec, "key_type": parsed["key_type"],
                          "key_bits": parsed["key_bits"], "revoked": parsed["revoked"], "testing": parsed["testing"]})
            break
    return entry


def probe_selectors(domain: str, lookup: TxtLookup, selectors=None) -> dict:
    selectors = list(selectors or DEFAULT_SELECTORS)
    result = {"domain": domain, "checked": selectors, "found": [], "dns_errors": [],
              "wildcard": False, "issues": [], "error": None}
    try:
        # A random selector that resolves means *._domainkey is a wildcard and
        # every "hit" below is that same wildcard record, not a real selector.
        canary = _probe(domain, "zz-canary-" + secrets.token_hex(4), lookup)
        result["wildcard"] = canary["found"]
        with ThreadPoolExecutor(max_workers=min(8, len(selectors)) or 1) as pool:
            probes = list(pool.map(lambda s: _probe(domain, s, lookup), selectors))
        for p in probes:
            if p["found"]:
                result["found"].append({k: p[k] for k in (
                    "selector", "name", "key_type", "key_bits", "revoked", "testing", "record",
                )})
            elif p["status"] not in ("ok", "nxdomain", "nodata"):
                result["dns_errors"].append({"selector": p["selector"], "status": p["status"]})
        if result["wildcard"]:
            revoked = canary.get("revoked")
            result["issues"].append(
                "wildcard *._domainkey record answers every selector"
                + (" with a revoked key: domain signals it sends no DKIM mail" if revoked else "")
            )
        if not result["found"]:
            result["issues"].append(
                "no DKIM key found at common selectors (domain may use a custom selector)"
            )
        for f in result["found"]:
            if f["revoked"] and not result["wildcard"]:
                result["issues"].append(f"selector {f['selector']} has a revoked (empty) key")
            if f["testing"]:
                result["issues"].append(f"selector {f['selector']} is in testing mode (t=y)")
    except Exception as exc:
        result["error"] = f"DKIM probe failed: {exc}"
    return result
