import asyncio
from dataclasses import replace
from types import SimpleNamespace

import pytest

from app.smtp_demo import (
    DEMO_ENVELOPE,
    DEMO_FROM,
    DEMO_RECIPIENT,
    _DemoCapture,
    create_challenge,
    demo_preview,
    verify_challenge,
)


def test_txt_challenge_uses_its_exact_name_and_value():
    first = create_challenge("WWW.Example.com.")["challenge"]
    second = create_challenge("www.example.com")["challenge"]
    assert first.name == "_failsafe.www.example.com."
    assert first.value.startswith("failsafe-verify=")
    assert first.value != second.value
    assert create_challenge("www.www.example.com")["challenge"].name == "_failsafe.www.www.example.com."

    def lookup(name):
        assert name == first.name
        return ["unrelated record", first.value], "ok"

    assert verify_challenge(first, lookup) == {"verified": True, "error": None}
    assert verify_challenge(second, lookup)["verified"] is False
    assert "timed out" in verify_challenge(first, lambda _name: ([], "timed out"))["error"]
    assert "expired" in verify_challenge(replace(first, expires_at=0), lookup)["error"]


@pytest.mark.parametrize("bad", ["", "local", "https://example.com", "user@example.com"])
def test_invalid_ownership_domain_returns_an_error(bad):
    assert create_challenge(bad)["error"]


@pytest.mark.parametrize(("policy", "action"), [
    ("none", "Delivered to inbox"),
    ("quarantine", "Sent to spam / quarantine"),
    ("reject", "Rejected at SMTP"),
])
def test_demo_uses_synthetic_addresses(policy, action):
    result = demo_preview(policy)
    assert result["header_from"] == DEMO_FROM
    assert result["envelope_from"] == DEMO_ENVELOPE
    assert result["recipient"] == DEMO_RECIPIENT
    assert {address.rsplit(".", 1)[-1] for address in (DEMO_FROM, DEMO_ENVELOPE, DEMO_RECIPIENT)} == {"example"}
    assert result["dmarc"] == "fail"
    assert result["disposition"] == action


def test_capture_accepts_only_the_builtin_message():
    handler = _DemoCapture(b"built-in")
    envelope = SimpleNamespace(mail_from=DEMO_ENVELOPE, rcpt_tos=[DEMO_RECIPIENT], original_content=b"other")
    assert asyncio.run(handler.handle_DATA(None, None, envelope)).startswith("550")
    assert handler.captured is False

    envelope.original_content = b"built-in"
    envelope.rcpt_tos.append("elsewhere@example.org")
    assert asyncio.run(handler.handle_DATA(None, None, envelope)).startswith("550")
    assert handler.captured is False

    envelope.rcpt_tos = [DEMO_RECIPIENT]
    assert asyncio.run(handler.handle_DATA(None, None, envelope)).startswith("250")
    assert handler.captured is True
