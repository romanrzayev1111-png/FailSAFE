import json
from pathlib import Path

import pytest

from app.dkim import probe_selectors
from app.dmarc import analyze_dmarc
from app.spf import analyze_spf
from app.verdict import (ENFORCED, MONITORED_ONLY, PARTIALLY_PROTECTED, SEVERITY_ORDER,
                         SPOOFABLE, evaluate)

FIX = json.loads((Path(__file__).parent / "fixtures" / "verdict_dns.json").read_text())


def fake_lookup(name):
    if name in FIX["timeout"]:
        return [], "timeout"
    if name in FIX["txt"]:
        return FIX["txt"][name], "ok"
    return [], "nxdomain"


def scan(domain):
    """Build a collector-shaped scan from fixture DNS (no network)."""
    mx = FIX["mx"].get(domain, {"status": "ok", "hosts": [{"preference": 10, "exchange": f"mx.{domain}"}],
                                "null_mx": False, "error": None})
    return {"domain": domain, "spf": analyze_spf(domain, fake_lookup),
            "dmarc": analyze_dmarc(domain, fake_lookup),
            "dkim": probe_selectors(domain, fake_lookup), "mx": mx,
            "mta_sts": {"found": False, "record": None, "id": None, "error": None}, "error": None}


def judge(domain):
    r = evaluate(scan(domain))
    assert r["error"] is None, r["error"]
    return r


def codes(r):
    return [f["code"] for f in r["reason_chain"]]


def drivers(r):
    return {f["code"] for f in r["reason_chain"] if f["drives_verdict"]}


@pytest.mark.parametrize("domain,verdict,driver", [
    ("enforced.test", ENFORCED, "DMARC_ENFORCED"),
    ("softall.test", ENFORCED, "SPF_SOFTFAIL"),
    ("mail.enforced.test", ENFORCED, "DMARC_ENFORCED"),
    ("monitored.test", MONITORED_ONLY, "DMARC_MONITOR_ONLY"),
    ("nodmarc.test", SPOOFABLE, "DMARC_MISSING"),
    ("nonenorua.test", SPOOFABLE, "DMARC_NONE_NO_RUA"),
    ("plusall.test", SPOOFABLE, "SPF_PLUS_ALL"),
    ("neutral-nodmarc.test", SPOOFABLE, "SPF_NEUTRAL_ALL"),
    ("neutral-none.test", SPOOFABLE, "SPF_NEUTRAL_ALL"),
    ("neutral.test", PARTIALLY_PROTECTED, "SPF_NEUTRAL_ALL"),
    ("noall-quarantine.test", PARTIALLY_PROTECTED, "SPF_NO_ALL"),
    ("noall-reject.test", PARTIALLY_PROTECTED, "SPF_NO_ALL"),
    ("badp.test", SPOOFABLE, "DMARC_MALFORMED"),
    ("nop.test", SPOOFABLE, "DMARC_MALFORMED"),
    ("twodmarc.test", SPOOFABLE, "DMARC_MULTIPLE"),
    ("quarantine.test", PARTIALLY_PROTECTED, "DMARC_QUARANTINE"),
    ("pct.test", PARTIALLY_PROTECTED, "DMARC_PCT_PARTIAL"),
    ("lookups.test", PARTIALLY_PROTECTED, "SPF_LOOKUP_LIMIT"),
    ("badinclude.test", PARTIALLY_PROTECTED, "SPF_INCLUDE_UNRESOLVED"),
    ("spnone.test", PARTIALLY_PROTECTED, "DMARC_SP_NONE"),
    ("nospf.test", PARTIALLY_PROTECTED, "SPF_MISSING"),
])
def test_verdicts(domain, verdict, driver):
    r = judge(domain)
    assert r["verdict"] == verdict
    assert driver in drivers(r), codes(r)


def test_enforced_has_no_problems():
    r = judge("enforced.test")
    assert all(f["severity"] == "info" for f in r["reason_chain"])
    assert not r["parked"]


def test_inherited_policy_is_explained():
    r = judge("mail.enforced.test")
    ev = next(f for f in r["reason_chain"] if f["code"] == "DMARC_INHERITED")["evidence"]
    assert "No DMARC record at _dmarc.mail.enforced.test" in ev
    assert "organizational domain enforced.test" in ev
    assert "v=DMARC1; p=reject; rua=mailto:dmarc@enforced.test" in ev
    assert "sp is absent, so sp defaults to p=reject" in ev


def test_inherited_policy_with_explicit_sp():
    r = judge("news.spset.test")
    ev = next(f for f in r["reason_chain"] if f["code"] == "DMARC_INHERITED")["evidence"]
    assert "sp=quarantine is set" in ev and r["verdict"] == PARTIALLY_PROTECTED


def test_evidence_quotes_triggering_record():
    r = judge("pct.test")
    f = next(f for f in r["reason_chain"] if f["code"] == "DMARC_PCT_PARTIAL")
    assert "v=DMARC1; p=reject; pct=25" in f["evidence"]
    r = judge("badinclude.test")
    f = next(f for f in r["reason_chain"] if f["code"] == "SPF_INCLUDE_UNRESOLVED")
    assert "include:gone.test" in f["evidence"] and "gone.test" in f["title"]


@pytest.mark.parametrize("domain", ["parked.test", "parkednull.test", "parkednodmarc.test"])
def test_parked_domain_flagged(domain):
    r = judge(domain)
    assert r["parked"] is True
    f = next(f for f in r["reason_chain"] if f["code"] == "DOMAIN_PARKED")
    assert f["severity"] == "high" and "p=reject" in f["fix"]


def test_parked_finding_is_separate_from_verdict():
    assert judge("parked.test")["verdict"] == PARTIALLY_PROTECTED
    assert judge("parkednull.test")["verdict"] == MONITORED_ONLY
    assert judge("parkednodmarc.test")["verdict"] == SPOOFABLE


def test_parked_with_reject_not_flagged():
    r = judge("parkedlocked.test")
    assert r["parked"] is True and r["verdict"] == ENFORCED
    assert "DOMAIN_PARKED" not in codes(r)


def test_findings_shape_and_order():
    for domain in ("nodmarc.test", "lookups.test", "parked.test", "monitored.test"):
        chain = judge(domain)["reason_chain"]
        ranks = [SEVERITY_ORDER[f["severity"]] for f in chain]
        assert ranks == sorted(ranks)
        for f in chain:
            assert set(f) >= {"code", "severity", "title", "evidence", "fix"}
            assert all(isinstance(f[k], str) and f[k] for k in ("code", "title", "evidence", "fix"))


@pytest.mark.parametrize("bad", [
    None, "x", {}, {"domain": "a.test", "error": "invalid domain"},
    {"domain": "a.test", "spf": {}, "dmarc": None, "error": None},
])
def test_bad_input_returns_error(bad):
    r = evaluate(bad)
    assert r["error"] and r["verdict"] is None


def test_dmarc_dns_failure_gives_no_verdict():
    r = evaluate(scan("slowdns.test"))
    assert "timeout" in r["error"] and r["verdict"] is None


@pytest.mark.parametrize("domain,code,policy", [
    ("neutral.test", "SPF_NEUTRAL_ALL", "reject"),
    ("noall-quarantine.test", "SPF_NO_ALL", "quarantine"),
])
def test_neutral_spf_under_enforcing_dmarc_explains_no_weight(domain, code, policy):
    r = judge(domain)
    f = next(f for f in r["reason_chain"] if f["code"] == code)
    assert f["severity"] == "medium" and f["drives_verdict"]
    assert "carries no weight" in f["title"] and "DKIM" in f["title"] and f"p={policy}" in f["title"]
    assert "ip4:192.0.2.1" in f["evidence"]


def test_neutral_spf_without_enforcement_is_high():
    f = next(f for f in judge("neutral-none.test")["reason_chain"] if f["code"] == "SPF_NEUTRAL_ALL")
    assert f["severity"] == "high" and f["drives_verdict"]


def test_pnone_with_spf_hardfail_and_dkim_is_not_overstated():
    r = judge("authnone.test")
    assert r["verdict"] == SPOOFABLE
    assert "Anyone can send" not in r["summary"]
    for phrase in ("SPF (-all) and DKIM configured", "p=none", "no action",
                   "depends on each receiver", "inconsistent", "no rua"):
        assert phrase in r["summary"], phrase
    f = next(f for f in r["reason_chain"] if f["code"] == "SPF_WITHOUT_ENFORCEMENT")
    assert f["severity"] == "medium"
    assert f["evidence"] == "authnone.test: v=spf1 include:_spf.vendor.test -all"
    assert f["explanation"] != r["summary"] and f["explanation"] not in r["summary"]
    assert "Today:" in f["explanation"] and "At p=quarantine:" in f["explanation"]
    assert "DMARC_NONE_NO_RUA" in drivers(r)


def test_pnone_with_rua_gets_finding_but_monitored_summary():
    r = judge("authnonerua.test")
    assert r["verdict"] == MONITORED_ONLY
    f = next(f for f in r["reason_chain"] if f["code"] == "SPF_WITHOUT_ENFORCEMENT")
    assert "no rua" not in f["explanation"]


@pytest.mark.parametrize("domain", ["nonenorua.test", "authnone-softall.test"])
def test_pnone_without_hardfail_and_dkim_keeps_strong_summary(domain):
    r = judge(domain)
    assert r["verdict"] == SPOOFABLE and r["summary"].startswith("Anyone can send")
    assert "SPF_WITHOUT_ENFORCEMENT" not in codes(r)
