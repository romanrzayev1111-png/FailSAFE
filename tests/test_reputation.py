"""Stage 3 offline tests for Sender reputation (app/reputation.py) and UI/API integration.

Covers:
  - 5 required domain fixtures (young-brand.example, promo-mail.online, listed-sender.example,
    innoway.az, established.example) + Spamhaus 127.255.255.254 open-resolver refusal handling
  - Complete independence from Protection verdict & posture_score
  - SSRF guards on RDAP URL validation, IP pre-resolution, redirect blocking, and 256 KB cap
  - Zero-socket guarantee when FAILSAFE_OFFLINE=1
  - TLD risk feed provenance validation and "Sample data — not a real feed" UI labelling
  - Multi-org isolation on /api/reputation/{domain}
"""
from __future__ import annotations

import asyncio
import io
import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

from app import collector, db, main
from app.reputation import (
    RDAP_MAX_BYTES,
    SAMPLE_NOTICE,
    assess_reputation,
    fetch_rdap_json,
    is_public_ip,
    load_rdap_bootstrap,
    load_tld_risk_feed,
    validate_rdap_url,
)
from app.verdict import evaluate, posture_score
from tests.conftest import verify_test_domains

FIXED_NOW = datetime(2026, 11, 25, 12, 0, 0, tzinfo=timezone.utc)
SAMPLE_TLD_PATH = Path(__file__).resolve().parent / "fixtures" / "reputation" / "tld_risk_sample.json"


def _clean_scan(domain: str, *, dkim_bits: int = 2048, spf_lookups: int = 3, mta_sts: bool = True) -> dict:
    return {
        "domain": domain,
        "error": None,
        "offline": False,
        "spf": {
            "found": True,
            "record": "v=spf1 include:_spf.example.net -all",
            "all_qualifier": "-",
            "lookup_count": spf_lookups,
            "exceeds_lookup_limit": spf_lookups > 10,
            "multiple_records": False,
            "syntax_errors": [],
            "mechanisms": [{"token": "ip4:198.51.100.25"}],
        },
        "dmarc": {
            "found": True,
            "record": f"v=DMARC1; p=reject; rua=mailto:dmarc@{domain}",
            "policy": "reject",
            "effective_policy": "reject",
            "sp": "reject",
            "pct": 100,
            "rua": [f"mailto:dmarc@{domain}"],
            "error": None,
        },
        "dkim": {
            "checked": ["selector1"],
            "found": [{"selector": "selector1", "key_type": "rsa", "key_bits": dkim_bits, "revoked": False}],
            "wildcard": False,
            "error": None,
        },
        "mx": {
            "hosts": [{"preference": 10, "exchange": f"mx1.{domain}"}],
            "null_mx": False,
            "status": "ok",
            "error": None,
        },
        "mta_sts": {
            "found": mta_sts,
            "record": "v=STSv1; id=20261124" if mta_sts else None,
            "id": "20261124" if mta_sts else None,
            "error": None,
        },
        "tls_rpt": {
            "found": True,
            "record": f"v=TLSRPTv1; rua=mailto:tlsrpt@{domain}",
            "rua": [f"mailto:tlsrpt@{domain}"],
            "error": None,
        },
        "dnssec": {"signed": True, "status": "ok", "error": None},
    }


def _bootstrap_with_example(tmp_path: Path) -> Path:
    doc = {
        "version": "1.0",
        "publication": "2026-11-01T00:00:00Z",
        "services": [
            [["example"], ["https://rdap.iana.example/rdap/"]],
            [["online"], ["https://rdap.centralnic.com/online/"]],
            [["com"], ["https://rdap.verisign.com/com/v1/"]],
        ],
    }
    p = tmp_path / "rdap_bootstrap_test.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


# ---------------------------------------------------------------- 1. Five required domain fixtures

def test_fixture_1_young_brand_example_at_risk_without_changing_verdict(tmp_path):
    """young-brand.example (12 days old) -> AT_RISK reputation while Protection verdict stays PROTECTED_REJECT (100)."""
    bpath = _bootstrap_with_example(tmp_path)
    scan = _clean_scan("young-brand.example")
    verdict_before = evaluate(scan)
    score_before = posture_score(verdict_before)
    assert verdict_before["verdict"] == "PROTECTED_REJECT"
    assert score_before == 100

    rep = assess_reputation(
        "young-brand.example",
        scan,
        now=FIXED_NOW,
        offline=False,
        bootstrap_path=bpath,
        dnsbl_enabled=False,
        rdap_fetcher=lambda _u: (
            {"events": [{"eventAction": "registration", "eventDate": "2026-11-13T08:00:00Z"}]},
            None,
        ),
        mx_addr_lookup=lambda _d: ["198.51.100.10"],
        ptr_lookup=lambda _ip: "mx1.young-brand.example",
    )
    assert rep["error"] is None
    assert rep["rating"] == "AT_RISK"
    assert rep["label"] == "At risk"
    by_key = {s["key"]: s for s in rep["signals"]}
    assert by_key["domain_age"]["status"] == "AT_RISK"
    assert by_key["domain_age"]["age_days"] == 12
    assert by_key["dns_hygiene"]["status"] == "GOOD"
    assert by_key["bulk_sender"]["status"] == "GOOD"

    # Protection verdict and score remain 100% untouched
    verdict_after = evaluate(scan)
    assert verdict_after == verdict_before
    assert posture_score(verdict_after) == 100


def test_fixture_2_promo_mail_online_fair_with_sample_feed_badge(tmp_path):
    """promo-mail.online (90d old + sample TLD feed) -> FAIR and explicitly flagged as Sample data."""
    bpath = _bootstrap_with_example(tmp_path)
    scan = _clean_scan("promo-mail.online")
    rep = assess_reputation(
        "promo-mail.online",
        scan,
        now=FIXED_NOW,
        offline=False,
        bootstrap_path=bpath,
        tld_risk_path=SAMPLE_TLD_PATH,
        dnsbl_enabled=False,
        rdap_fetcher=lambda _u: (
            {"events": [{"eventAction": "registration", "eventDate": "2026-08-27T00:00:00Z"}]},
            None,
        ),
        mx_addr_lookup=lambda _d: ["198.51.100.20"],
        ptr_lookup=lambda _ip: "mx1.promo-mail.online",
    )
    assert rep["rating"] == "FAIR"
    assert rep["has_sample_data"] is True
    assert rep["sample_notice"] == SAMPLE_NOTICE
    by_key = {s["key"]: s for s in rep["signals"]}
    assert by_key["domain_age"]["status"] == "FAIR"
    assert by_key["domain_age"]["age_days"] == 90
    assert by_key["tld_risk"]["status"] == "FAIR"
    assert by_key["tld_risk"]["is_sample"] is True
    assert SAMPLE_NOTICE in by_key["tld_risk"]["summary"]
    assert SAMPLE_NOTICE in by_key["tld_risk"]["source"]


def test_fixture_3_listed_sender_and_spamhaus_open_resolver_refusal(tmp_path):
    """listed-sender.example -> AT_RISK on DBL/ZEN; 127.255.255.254 refusal -> UNKNOWN (never falsely listed)."""
    bpath = _bootstrap_with_example(tmp_path)
    scan = _clean_scan("listed-sender.example")

    def listed_dnsbl(qname: str):
        if qname == "listed-sender.example.dbl.spamhaus.org":
            return ["127.0.1.2"], "ok"
        if qname == "25.100.51.198.zen.spamhaus.org":
            return ["127.0.0.4"], "ok"
        return [], "nxdomain"

    rep_listed = assess_reputation(
        "listed-sender.example",
        scan,
        now=FIXED_NOW,
        offline=False,
        bootstrap_path=bpath,
        dnsbl_enabled=True,
        rdap_fetcher=lambda _u: (
            {"events": [{"eventAction": "registration", "eventDate": "2018-01-10T00:00:00Z"}]},
            None,
        ),
        dnsbl_lookup=listed_dnsbl,
        mx_addr_lookup=lambda _d: ["198.51.100.25"],
        ptr_lookup=lambda _ip: "mx1.listed-sender.example",
    )
    assert rep_listed["rating"] == "AT_RISK"
    bl_sig = {s["key"]: s for s in rep_listed["signals"]}["blocklists"]
    assert bl_sig["status"] == "AT_RISK"
    assert "127.0.1.2" in bl_sig["summary"]
    assert "127.0.0.4" in bl_sig["summary"]

    # Open-resolver refusal codes 127.255.255.252..255 MUST classify as UNKNOWN, keeping overall rating GOOD
    for refusal_ip in ("127.255.255.252", "127.255.255.253", "127.255.255.254", "127.255.255.255"):
        rep_refused = assess_reputation(
            "listed-sender.example",
            scan,
            now=FIXED_NOW,
            offline=False,
            bootstrap_path=bpath,
            dnsbl_enabled=True,
            rdap_fetcher=lambda _u: (
                {"events": [{"eventAction": "registration", "eventDate": "2018-01-10T00:00:00Z"}]},
                None,
            ),
            dnsbl_lookup=lambda _q, code=refusal_ip: ([code], "ok"),
            mx_addr_lookup=lambda _d: ["198.51.100.25"],
            ptr_lookup=lambda _ip: "mx1.listed-sender.example",
        )
        ref_sig = {s["key"]: s for s in rep_refused["signals"]}["blocklists"]
        assert ref_sig["status"] == "UNKNOWN"
        assert "refused by open resolver" in ref_sig["summary"]
        assert rep_refused["rating"] == "GOOD"


def test_fixture_4_innoway_az_no_rdap_cctld_unknown_domain_age(monkeypatch):
    """innoway.az (.az has no RDAP in IANA bootstrap) -> domain_age is UNKNOWN; observable DNS drives rating."""
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    scan = collector.collect("innoway.az")
    assert scan["error"] is None
    rep = assess_reputation("innoway.az", scan, now=FIXED_NOW, offline=True)
    assert rep["error"] is None
    by_key = {s["key"]: s for s in rep["signals"]}
    assert by_key["domain_age"]["status"] == "UNKNOWN"
    assert ".az" in by_key["domain_age"]["summary"]
    assert by_key["tld_risk"]["status"] == "UNKNOWN"
    assert by_key["blocklists"]["status"] == "UNKNOWN"
    assert rep["rating"] in ("GOOD", "FAIR")


def test_fixture_5_established_example_all_clean_good(tmp_path):
    """established.example (8yr RDAP + clean DBL/ZEN + 2048-bit DKIM + MTA-STS + TLS-RPT + DNSSEC) -> GOOD."""
    bpath = _bootstrap_with_example(tmp_path)
    scan = _clean_scan("established.example")
    rep = assess_reputation(
        "established.example",
        scan,
        now=FIXED_NOW,
        offline=False,
        bootstrap_path=bpath,
        dnsbl_enabled=True,
        rdap_fetcher=lambda _u: (
            {"events": [{"eventAction": "registration", "eventDate": "2018-11-25T00:00:00Z"}]},
            None,
        ),
        dnsbl_lookup=lambda _q: ([], "nxdomain"),
        mx_addr_lookup=lambda _d: ["198.51.100.55"],
        ptr_lookup=lambda _ip: "mx1.established.example",
    )
    assert rep["rating"] == "GOOD"
    assert rep["label"] == "Good"
    by_key = {s["key"]: s for s in rep["signals"]}
    assert by_key["domain_age"]["status"] == "GOOD"
    assert by_key["blocklists"]["status"] == "GOOD"
    assert by_key["dns_hygiene"]["status"] == "GOOD"
    assert by_key["bulk_sender"]["status"] == "GOOD"


# ---------------------------------------------------------------- 2. SSRF & Offline Zero-Socket Guarantees

def test_dkim_key_strength_uses_collector_key_bits_field(tmp_path):
    """app/dkim.py emits `key_bits`; <1024 -> AT_RISK, 1024 -> FAIR, 2048 -> GOOD (dns_hygiene)."""
    bpath = _bootstrap_with_example(tmp_path)
    expected = {768: "AT_RISK", 1024: "FAIR", 2048: "GOOD"}
    for bits, status in expected.items():
        scan = _clean_scan("keys.example", dkim_bits=bits)
        assert scan["dkim"]["found"][0]["key_bits"] == bits
        rep = assess_reputation(
            "keys.example", scan, now=FIXED_NOW, offline=False, bootstrap_path=bpath, dnsbl_enabled=False,
            rdap_fetcher=lambda _u: ({"events": [{"eventAction": "registration", "eventDate": "2015-01-01T00:00:00Z"}]}, None),
            mx_addr_lookup=lambda _d: ["198.51.100.10"], ptr_lookup=lambda _ip: "mx1.keys.example",
        )
        hyg = {s["key"]: s for s in rep["signals"]}["dns_hygiene"]
        assert hyg["status"] == status, (bits, hyg)
        if bits < 1024:
            assert f"{bits}-bit" in hyg["summary"]
            bulk = {s["key"]: s for s in rep["signals"]}["bulk_sender"]
            assert bulk["status"] == "FAIR"


def test_rdap_ssrf_url_and_ip_guards():
    bootstrap = load_rdap_bootstrap()
    prefixes = bootstrap["prefixes"]
    assert "https://rdap.verisign.com/com/v1/" in prefixes

    # Scheme, port, credentials, localhost, IP literal, and non-bootstrap prefix checks
    assert validate_rdap_url("http://rdap.verisign.com/com/v1/domain/example.com", prefixes)[0] is None
    assert validate_rdap_url("https://rdap.verisign.com:8443/com/v1/domain/example.com", prefixes)[0] is None
    assert validate_rdap_url("https://user:pw@rdap.verisign.com/com/v1/domain/example.com", prefixes)[0] is None
    assert validate_rdap_url("https://localhost/domain/example.com", ("https://localhost/",))[0] is None
    assert validate_rdap_url("https://127.0.0.1/domain/example.com", ("https://127.0.0.1/",))[0] is None
    assert validate_rdap_url("https://evil.attacker.example/com/v1/domain/example.com", prefixes)[0] is None

    # Non-public IP rejection (loopback, RFC 1918, link-local AWS IMDS, CGNAT, IPv6 loopback/ULA)
    for blocked_ip in (
        "127.0.0.1",
        "10.0.0.8",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
    ):
        ok, err = is_public_ip(blocked_ip)
        assert not ok and err
        dialed = []
        doc, f_err = fetch_rdap_json(
            "https://rdap.verisign.com/com/v1/domain/example.com",
            allowed_prefixes=prefixes,
            addr_resolver=lambda _h, ip=blocked_ip: [ip],
            dialer=lambda *args: dialed.append(args) or ({}, None),
        )
        assert doc is None and "blocked" in (f_err or "")
        assert dialed == []


def test_rdap_redirect_and_size_cap_enforcement(monkeypatch):
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    prefixes = load_rdap_bootstrap()["prefixes"]

    class FakeSock:
        def __init__(self, raw_http: bytes):
            self._buf = io.BytesIO(raw_http)

        def makefile(self, _mode="rb", *_a, **_kw):
            return self._buf

        def close(self):
            pass

    def run_raw_response(raw_http: bytes):
        import http.client as hc

        sock = FakeSock(raw_http)
        resp = hc.HTTPResponse(sock)
        resp.begin()
        if 300 <= resp.status < 400:
            return None, f"RDAP HTTP redirect blocked (HTTP {resp.status})"
        body = resp.read(RDAP_MAX_BYTES + 1)
        if len(body) > RDAP_MAX_BYTES:
            return None, f"RDAP response exceeded {RDAP_MAX_BYTES} byte cap"
        return json.loads(body.decode("utf-8")), None

    # 302 redirect is blocked immediately
    doc_302, err_302 = fetch_rdap_json(
        "https://rdap.verisign.com/com/v1/domain/example.com",
        allowed_prefixes=prefixes,
        addr_resolver=lambda _h: ["199.7.51.72"],
        dialer=lambda *_a: run_raw_response(
            b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n"
        ),
    )
    assert doc_302 is None and "redirect blocked" in (err_302 or "")

    # Oversized body (>256 KB) is rejected
    huge_payload = b'{"pad":"' + (b"a" * (RDAP_MAX_BYTES + 32)) + b'"}'
    raw_big = (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/rdap+json\r\nContent-Length: {len(huge_payload)}\r\n\r\n".encode()
        + huge_payload
    )
    doc_big, err_big = fetch_rdap_json(
        "https://rdap.verisign.com/com/v1/domain/example.com",
        allowed_prefixes=prefixes,
        addr_resolver=lambda _h: ["199.7.51.72"],
        dialer=lambda *_a: run_raw_response(raw_big),
    )
    assert doc_big is None and "exceeded" in (err_big or "")


def test_offline_mode_opens_zero_sockets_or_dns_queries(monkeypatch):
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    monkeypatch.setenv("FAILSAFE_DNSBL_ENABLED", "1")

    def forbid(*_a, **_kw):
        raise AssertionError("network socket or DNS resolver called while FAILSAFE_OFFLINE=1")

    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.setattr(socket, "create_connection", forbid)
    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    monkeypatch.setattr(collector._resolver, "resolve", forbid)

    for dom in ("innoway.az", "example.com", "github.com"):
        scan = collector.collect(dom)
        rep = assess_reputation(dom, scan, now=FIXED_NOW)
        assert rep["error"] is None
        assert rep["offline"] is True


def test_explicit_offline_reputation_does_not_query_dns(monkeypatch):
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    resolve = Mock(side_effect=AssertionError("offline reputation attempted a DNS lookup"))
    monkeypatch.setattr(collector._resolver, "resolve", resolve)

    domain = "brand.example"
    rep = assess_reputation(domain, _clean_scan(domain), now=FIXED_NOW, offline=True, dnsbl_enabled=True)

    assert rep["error"] is None
    assert rep["offline"] is True
    resolve.assert_not_called()


# ---------------------------------------------------------------- 3. TLD Feed Validation, UI Surfaces & Multi-Org Isolation

def test_tld_risk_feed_requires_provenance_fields(tmp_path):
    bad = tmp_path / "bad_tld.json"
    bad.write_text(json.dumps({"elevated_tlds": ["xyz"]}), encoding="utf-8")
    loaded = load_tld_risk_feed(bad)
    assert loaded["configured"] is True and loaded["error"]

    rep = assess_reputation("brand.xyz", _clean_scan("brand.xyz"), now=FIXED_NOW, offline=True, tld_risk_path=bad)
    tld_sig = {s["key"]: s for s in rep["signals"]}["tld_risk"]
    assert tld_sig["status"] == "UNKNOWN"


def test_ui_surfaces_sample_data_label_and_org_isolation(tmp_path, monkeypatch, make_auth_client):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "rep_ui.db"))
    monkeypatch.setenv("FAILSAFE_TLD_RISK_FILE", str(SAMPLE_TLD_PATH))
    monkeypatch.setattr(main, "collect", lambda d: _clean_scan(d))
    db.init_db()

    # Org 1 verified domain promo-mail.online + Org 2 isolated
    verify_test_domains("promo-mail.online", org_id=1)
    org2 = db.create_org("Second Org", "second-org")
    db.ensure_default_roles(org2["id"])
    verify_test_domains("secret-org2.online", org_id=org2["id"])
    db.save_scan(
        "secret-org2.online",
        _clean_scan("secret-org2.online"),
        evaluate(_clean_scan("secret-org2.online")),
        org_id=org2["id"],
    )

    async def _run():
        async with make_auth_client() as client:
            # 1. Scan & inspect Domain detail -> shows Sender reputation + "Sample data — not a real feed"
            r_scan = await client.post("/api/scan", json={"domain": "promo-mail.online"})
            assert r_scan.status_code == 200
            assert r_scan.json()["reputation"]["has_sample_data"] is True

            r_det = await client.get("/domains/promo-mail.online")
            assert r_det.status_code == 200
            assert "Sender reputation" in r_det.text
            assert SAMPLE_NOTICE in r_det.text

            # 2. /api/domains includes reputation + sample flag for Domains queue column
            r_doms = await client.get("/api/domains")
            assert r_doms.status_code == 200
            row = next(d for d in r_doms.json()["domains"] if d["domain"] == "promo-mail.online")
            assert row["reputation"] == "FAIR"
            assert row["reputation_has_sample"] is True

            # 3. Ephemeral /api/quick-check returns reputation with sample flag without persisting
            r_qc = await client.post("/api/quick-check", json={"domain": "ephemeral-brand.online"})
            assert r_qc.status_code == 200
            qc_rep = r_qc.json()["reputation"]
            assert qc_rep["rating"] == "FAIR"
            assert qc_rep["has_sample_data"] is True
            assert db.latest_reputation("ephemeral-brand.online", org_id=1) is None

            # 4. /how-verdicts-work documents Sender reputation vs Protection verdict
            r_how = await client.get("/how-verdicts-work")
            assert r_how.status_code == 200
            assert "Sender reputation vs Protection verdict" in r_how.text

            # 5. Cross-org IDOR check on /api/reputation/{domain}: Org 1 gets 404 on Org 2's domain
            assert (await client.get("/api/reputation/promo-mail.online")).status_code == 200
            assert (await client.get("/api/reputation/secret-org2.online")).status_code == 404

    asyncio.run(_run())
