"""Shared synthetic .eml fixtures (fixtures/automation/) for every Automation (SOAR) analyser (T10 contract).

    from tests.automation_fixtures import load, NAMES
    raw = load("display_name_spoof")       # bytes of fixtures/automation/02_display_name_spoof.eml

The EICAR fixture is assembled in memory from two halves, so no file in the repository holds the full EICAR
string (desktop antivirus would otherwise quarantine the checkout). EICAR is the industry test string, not malware.
"""
from __future__ import annotations

from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

DIR = Path(__file__).resolve().parent.parent / "fixtures" / "automation"

FILES = {
    "benign": "01_benign.eml",
    "display_name_spoof": "02_display_name_spoof.eml",
    "reply_to_mismatch": "03_reply_to_mismatch.eml",
    "return_path_mismatch": "04_return_path_mismatch.eml",
    "lookalike_sender": "05_lookalike_sender.eml",
    "benign_attachment": "06_benign_attachment.eml",
    "password_zip": "08_password_zip.eml",
    "url_mismatch": "09_url_mismatch.eml",
    "prompt_injection": "10_prompt_injection.eml",
}
NAMES = tuple(FILES) + ("eicar",)

# Context every fixture is written against: the receiving organisation.
ORG_DOMAINS = ["northwind.example"]
BRAND_NAMES = ["Northwind"]
INTERNAL_NAMES = ["Dana Whitfield"]

_EICAR_A = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$"
_EICAR_B = r"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def eicar_bytes() -> bytes:
    return (_EICAR_A + _EICAR_B).encode("ascii")


def _eicar_eml() -> bytes:
    m = EmailMessage(policy=SMTP)
    m["Return-Path"] = "<bounce@mailer.bulkblast.example>"
    m["Delivered-To"] = "finance@northwind.example"
    m["Received"] = ("from mailer.bulkblast.example (mailer.bulkblast.example [203.0.113.77]) by mx1.northwind.example "
                     "with ESMTPS id E7; Tue, 24 Nov 2026 09:13:58 +0000")
    m["Authentication-Results"] = ("mx1.northwind.example; spf=fail smtp.mailfrom=mailer.bulkblast.example; dkim=none; "
                                   "dmarc=fail (p=quarantine dis=quarantine) header.from=contoso-payroll.example")
    m["From"] = '"Contoso Payroll" <payroll@contoso-payroll.example>'
    m["To"] = "finance@northwind.example"
    m["Subject"] = "Remittance advice"
    m["Date"] = "Tue, 24 Nov 2026 09:13:58 +0000"
    m["Message-ID"] = "<eicar.0001@mailer.bulkblast.example>"
    m.set_content("SAMPLE DATA - synthetic FailSafe test message (fictional .example domains).\n\n"
                  "Remittance advice attached.\n")
    m.add_attachment(eicar_bytes(), maintype="application", subtype="octet-stream", filename="remittance.com")
    return m.as_bytes()


def load(name: str) -> bytes:
    if name == "eicar":
        return _eicar_eml()
    return (DIR / FILES[name]).read_bytes()
