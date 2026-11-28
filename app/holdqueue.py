"""Reject hold queue: inbound DMARC-fail mail kept for review instead of being refused.

FailSafe never delivers mail. "Release" only records an approval to deliver the message to its original
recipient; the delivery step is disabled in this build (see README, Future plans item 1).

`parse_message` reads untrusted .eml bytes and always returns a result dict with an `error` field.
"""
from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr

MAX_EML_BYTES = 1024 * 1024          # one held message, raw
MAX_HEADER_CHARS = 998               # RFC 5322 line limit; longer values are cut
MAX_PREVIEW_CHARS = 4000             # plain-text body preview shown to the analyst
MAX_ATTACHMENTS_LISTED = 50
DEFAULT_RETENTION_DAYS = 30
MAX_RETENTION_DAYS = 90
STATUSES = ("held", "discarded", "release_approved")
DELIVERY_ENABLED = False             # product rule: FailSafe never sends real email

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_AR_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_AR_POLICY_RE = re.compile(r"\bp\s*=\s*(none|quarantine|reject)\b", re.I)
_AR_POLICY_PROP_RE = re.compile(r"\bpolicy\.dmarc\s*=\s*(none|quarantine|reject)\b", re.I)
_AR_HEADER_FROM_RE = re.compile(r"\bheader\.from\s*=\s*([A-Za-z0-9.-]+)", re.I)
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _clean(value, limit: int = MAX_HEADER_CHARS) -> str:
    text = _CTRL_RE.sub("", str(value or "")).replace("\r", " ").replace("\n", " ").strip()
    return text[:limit]


def _addr_domain(addr: str) -> str:
    dom = addr.rsplit("@", 1)[-1].strip().strip(">").lower().rstrip(".") if "@" in addr else ""
    return dom if _DOMAIN_RE.match(dom) else ""


def _header(msg, name: str) -> str:
    try:
        val = msg.get(name)
    except Exception:            # malformed header the email package cannot decode
        return ""
    return _clean(val) if val is not None else ""


def _all_headers(msg, name: str) -> list[str]:
    try:
        return [_clean(v) for v in (msg.get_all(name) or [])]
    except Exception:
        return []


def parse_auth_results(values: list[str]) -> dict:
    """First spf/dkim/dmarc result from the topmost Authentication-Results header (the receiving gateway's own)."""
    out = {"spf": "none", "dkim": "none", "dmarc": "none", "dmarc_policy": "", "ar_header_from": ""}
    if not values:
        return out
    top = values[0]
    seen: set[str] = set()
    for method, result in _AR_RE.findall(top):
        m = method.lower()
        if m not in seen:
            out[m] = result.lower()
            seen.add(m)
    pol = _AR_POLICY_PROP_RE.search(top) or _AR_POLICY_RE.search(top)
    if pol:
        out["dmarc_policy"] = pol.group(1).lower()
    hf = _AR_HEADER_FROM_RE.search(top)
    if hf:
        out["ar_header_from"] = hf.group(1).lower().rstrip(".")
    return out


def _recipient(msg) -> str:
    for name in ("Delivered-To", "X-Original-To", "Envelope-To", "To"):
        for _, addr in getaddresses(_all_headers(msg, name)):
            if _addr_domain(addr):
                return addr.strip().lower()
    return ""


def _attachments_and_preview(msg) -> tuple[list[dict], str]:
    """List attachments (name, declared type, size) and a plain-text preview. Nothing is executed or opened."""
    files: list[dict] = []
    preview = ""
    try:
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = (part.get_content_disposition() or "").lower()
            ctype = part.get_content_type()
            name = part.get_filename()
            if disp == "attachment" or name:
                if len(files) < MAX_ATTACHMENTS_LISTED:
                    payload = part.get_payload(decode=True) or b""
                    files.append({
                        "filename": _clean(name or "(unnamed)", 200),
                        "content_type": _clean(ctype, 100),
                        "size_bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    })
            elif ctype == "text/plain" and not preview:
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                try:
                    text = payload.decode(charset, errors="replace")
                except LookupError:
                    text = payload.decode("utf-8", errors="replace")
                preview = _CTRL_RE.sub("", text)[:MAX_PREVIEW_CHARS]
    except Exception:
        pass
    return files, preview


def parse_message(raw: bytes) -> dict:
    """Parse untrusted .eml bytes into the fields the hold queue stores. Never raises."""
    result = {"error": None}
    if not isinstance(raw, (bytes, bytearray)) or not raw.strip():
        return {"error": "empty message"}
    if len(raw) > MAX_EML_BYTES:
        return {"error": f"message larger than {MAX_EML_BYTES // 1024} KB"}
    try:
        msg = BytesParser(policy=policy.default).parsebytes(bytes(raw))
    except Exception as exc:
        return {"error": f"could not parse message: {type(exc).__name__}"}
    if not msg.keys():
        return {"error": "no headers found; upload a raw .eml message"}

    from_raw = _header(msg, "From")
    _, from_addr = parseaddr(from_raw)
    _, env_addr = parseaddr(_header(msg, "Return-Path"))
    auth = parse_auth_results(_all_headers(msg, "Authentication-Results"))
    rcpt = _recipient(msg)
    files, preview = _attachments_and_preview(msg)
    result.update({
        "header_from": from_raw,
        "from_domain": _addr_domain(from_addr) or auth["ar_header_from"],
        "envelope_from": _clean(env_addr, 320),
        "rcpt": rcpt,
        "rcpt_domain": _addr_domain(rcpt),
        "subject": _header(msg, "Subject"),
        "message_id": _header(msg, "Message-ID"),
        "sent_date": _header(msg, "Date"),
        "spf": auth["spf"],
        "dkim": auth["dkim"],
        "dmarc": auth["dmarc"],
        "dmarc_policy": auth["dmarc_policy"],
        "auth_results": (_all_headers(msg, "Authentication-Results") or [""])[0],
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(bytes(raw)).hexdigest(),
        "attachments": files,
        "preview": preview,
    })
    return result


def hold_decision(parsed: dict) -> str | None:
    """None when the message belongs in the hold queue, else the reason it does not."""
    if parsed.get("error"):
        return parsed["error"]
    if parsed.get("dmarc") != "fail":
        return (f"DMARC result is '{parsed.get('dmarc') or 'none'}', not 'fail': only mail that failed DMARC is held; "
                "deliver it normally")
    if not parsed.get("rcpt_domain"):
        return "no recipient address found (Delivered-To, X-Original-To or To)"
    return None


def header_list(raw: bytes | None, limit: int = 200) -> list[tuple[str, str]]:
    """All headers in order, cleaned for display. Empty when the raw message was already removed."""
    if not raw:
        return []
    try:
        msg = BytesParser(policy=policy.compat32).parsebytes(bytes(raw), headersonly=True)
        return [(_clean(k, 100), _clean(v)) for k, v in list(msg.items())[:limit]]
    except Exception:
        return []


def clamp_retention(value) -> int | None:
    try:
        days = int(value)
    except (TypeError, ValueError):
        return None
    return days if 1 <= days <= MAX_RETENTION_DAYS else None
