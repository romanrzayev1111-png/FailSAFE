"""TXT ownership checks and the dashboard's closed-loop SMTP demonstration."""
from __future__ import annotations

import asyncio
import secrets
import smtplib
import time
from dataclasses import dataclass
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from hmac import compare_digest

from aiosmtpd.smtp import SMTP

from app.collector import get_live_txt, get_txt, normalize_domain
from app.simulator import decide

CHALLENGE_TTL = 15 * 60
VERIFY_RECORD_PREFIX = "_failsafe-verify"
VERIFY_VALUE_PREFIX = "failsafe-verify="
DEMO_FROM = "audit@northwind.example"
DEMO_ENVELOPE = "delivery@transport.example"
DEMO_RECIPIENT = "capture@inbox.example"
DEMO_POLICIES = ("none", "quarantine", "reject")


@dataclass(frozen=True)
class Challenge:
    name: str
    value: str
    expires_at: float


def create_challenge(raw_domain: str) -> dict:
    if not isinstance(raw_domain, str):
        return {"challenge": None, "error": "Enter a DNS domain name."}
    raw = raw_domain.strip().lower().removesuffix(".")
    domain, error = normalize_domain(raw)
    if error or any(c in raw for c in "/?#@:"):
        return {"challenge": None, "error": "Enter a DNS domain name."}
    if raw.startswith("www.") and raw.count(".") >= 2:
        domain = f"www.{domain}"
    name = f"_failsafe.{domain}."
    if len(name) > 254:
        return {"challenge": None, "error": "Domain is too long for the TXT challenge."}
    return {"challenge": Challenge(name, "failsafe-verify=" + secrets.token_hex(24),
                                   time.monotonic() + CHALLENGE_TTL), "error": None}


def verify_challenge(challenge: Challenge, lookup=get_txt) -> dict:
    if time.monotonic() >= challenge.expires_at:
        return {"verified": False, "error": "Token expired. Generate a new token."}
    try:
        records, status = lookup(challenge.name)
        if status not in ("ok", "nodata", "nxdomain"):
            return {"verified": False, "error": f"DNS lookup failed ({status})."}
        matched = status == "ok" and any(
            compare_digest(challenge.value.encode(), record.encode()) for record in records
        )
    except Exception:
        return {"verified": False, "error": "DNS lookup failed."}
    if not matched:
        return {"verified": False, "error": "Matching TXT record was not found."}
    if time.monotonic() >= challenge.expires_at:
        return {"verified": False, "error": "Token expired. Generate a new token."}
    return {"verified": True, "error": None}


def make_domain_verify_token() -> str:
    """Generate a high-entropy TXT verification value for _failsafe-verify.<domain>."""
    return VERIFY_VALUE_PREFIX + secrets.token_hex(24)


def domain_verify_record_name(domain: str) -> str:
    return f"{VERIFY_RECORD_PREFIX}.{domain.strip().lower().rstrip('.')}."


def verify_domain_txt(domain: str, expected_token: str, lookup=None) -> dict:
    """Check whether `_failsafe-verify.<domain>` publishes `expected_token` via passive TXT lookup.

    Returns {"verified": bool, "status": str, "definitive_missing": bool, "record_name": str, "error": str | None}.
    `definitive_missing` is True only when DNS authoritatively answered (`ok`, `nodata`, `nxdomain`) without the token,
    preventing transient resolver timeouts from falsely marking a verified domain as `verification_lost`.
    """
    norm, err = normalize_domain((domain or "").strip())
    if err or not norm:
        return {"verified": False, "status": "invalid", "definitive_missing": False,
                "record_name": "", "error": "Enter a valid DNS domain name."}
    if not isinstance(expected_token, str) or not expected_token.strip():
        return {"verified": False, "status": "invalid", "definitive_missing": False,
                "record_name": "", "error": "Verification token is missing."}
    qname = domain_verify_record_name(norm)
    try:
        records, status = (lookup or get_live_txt)(qname)
    except Exception:
        return {"verified": False, "status": "error", "definitive_missing": False,
                "record_name": qname.rstrip("."), "error": "DNS lookup failed."}
    if status not in ("ok", "nodata", "nxdomain"):
        return {"verified": False, "status": status, "definitive_missing": False,
                "record_name": qname.rstrip("."), "error": f"DNS lookup failed ({status})."}
    clean_expected = expected_token.strip().encode("utf-8")
    matched = status == "ok" and any(
        compare_digest(clean_expected, (rec or "").strip().encode("utf-8"))
        for rec in (records or [])
    )
    if matched:
        return {"verified": True, "status": "ok", "definitive_missing": False,
                "record_name": qname.rstrip("."), "error": None}
    return {
        "verified": False,
        "status": status,
        "definitive_missing": True,
        "record_name": qname.rstrip("."),
        "error": f"Matching TXT token not found at {qname.rstrip('.')}.",
    }


def demo_preview(policy: str) -> dict:
    if policy not in DEMO_POLICIES:
        return {"error": "Select p=none, p=quarantine or p=reject."}
    return {
        "header_from": DEMO_FROM,
        "envelope_from": DEMO_ENVELOPE,
        "recipient": DEMO_RECIPIENT,
        "dmarc": "fail",
        "disposition": decide(False, policy)["label"],
        "error": None,
    }


class _DemoCapture:
    def __init__(self, expected: bytes) -> None:
        self.expected = expected
        self.captured = False

    async def handle_DATA(self, server, session, envelope):
        if (envelope.mail_from != DEMO_ENVELOPE or envelope.rcpt_tos != [DEMO_RECIPIENT]
                or envelope.original_content != self.expected):
            return "550 Only the built-in demo message can be captured"
        self.captured = True
        return "250 Demo message captured"


def _send_loopback(port: int, payload: bytes) -> None:
    with smtplib.SMTP("127.0.0.1", port, timeout=3) as smtp:
        smtp.sendmail(DEMO_ENVELOPE, [DEMO_RECIPIENT], payload)


async def run_local_demo(policy: str) -> dict:
    result = demo_preview(policy)
    if result["error"]:
        return result
    message = EmailMessage(policy=SMTP_POLICY)
    message["From"] = DEMO_FROM
    message["To"] = DEMO_RECIPIENT
    message["Subject"] = "FailSafe local demonstration"
    message.set_content("Synthetic message for the FailSafe local capture.")
    payload = message.as_bytes()
    handler = _DemoCapture(payload)
    try:
        server = await asyncio.get_running_loop().create_server(
            lambda: SMTP(handler, data_size_limit=4096, timeout=5), host="127.0.0.1", port=0,
        )
        async with server:
            port = server.sockets[0].getsockname()[1]
            await asyncio.to_thread(_send_loopback, port, payload)
    except (OSError, smtplib.SMTPException):
        return {**result, "captured": False, "error": "Local SMTP capture failed."}
    return {**result, "captured": handler.captured}
