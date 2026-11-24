import json
from pathlib import Path

import pytest

from app.dkim import probe_selectors
from app.dmarc import analyze_dmarc
from app.spf import analyze_spf
from app.verdict import (
    MONITORING,
    PROTECTED_QUARANTINE,
    PROTECTED_REJECT,
    SCORE_BANDS,
    SEVERITY_ORDER,
    SPOOFABLE,
    WEAK_ENFORCEMENT,
    evaluate,
    posture_score,
    reject_readiness,
)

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
    ("enforced.test", PROTECTED_REJECT, "DMARC_ENFORCED"),
    ("softall.test", PROTECTED_REJECT, "SPF_SOFTFAIL"),
    ("mail.enforced.test", PROTECTED_REJECT, "DMARC_ENFORCED"),
    ("monitored.test", MONITORING, "DMARC_MONITOR_ONLY"),
    ("nodmarc.test", SPOOFABLE, "DMARC_MISSING"),
    ("nonenorua.test", SPOOFABLE, "DMARC_NONE_NO_RUA"),
    ("plusall.test", SPOOFABLE, "SPF_PLUS_ALL"),
    ("neutral-nodmarc.test", SPOOFABLE, "SPF_NEUTRAL_ALL"),
    ("neutral-none.test", SPOOFABLE, "SPF_NEUTRAL_ALL"),
    ("neutral.test", PROTECTED_REJECT, "DMARC_ENFORCED"),
    ("noall-quarantine.test", PROTECTED_QUARANTINE, "DMARC_QUARANTINE"),
    ("noall-reject.test", PROTECTED_REJECT, "DMARC_ENFORCED"),
    ("badp.test", SPOOFABLE, "DMARC_MALFORMED"),
    ("nop.test", SPOOFABLE, "DMARC_MALFORMED"),
    ("twodmarc.test", SPOOFABLE, "DMARC_MULTIPLE"),
    ("quarantine.test", PROTECTED_QUARANTINE, "DMARC_QUARANTINE"),
    ("pct.test", WEAK_ENFORCEMENT, "DMARC_PCT_PARTIAL"),
    ("lookups.test", PROTECTED_REJECT, "DMARC_ENFORCED"),
    ("badinclude.test", PROTECTED_REJECT, "DMARC_ENFORCED"),
    ("spnone.test", WEAK_ENFORCEMENT, "DMARC_SP_NONE"),
    ("nospf.test", PROTECTED_REJECT, "DMARC_ENFORCED"),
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
    assert "sp=quarantine is set" in ev and r["verdict"] == PROTECTED_QUARANTINE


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
    assert judge("parked.test")["verdict"] == PROTECTED_QUARANTINE
    assert judge("parkednull.test")["verdict"] == MONITORING
    assert judge("parkednodmarc.test")["verdict"] == SPOOFABLE


def test_parked_with_reject_not_flagged():
    r = judge("parkedlocked.test")
    assert r["parked"] is True and r["verdict"] == PROTECTED_REJECT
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


@pytest.mark.parametrize("domain,code,expected_verdict,phrase", [
    ("neutral.test", "SPF_NEUTRAL_ALL", PROTECTED_REJECT, "SPF ends in ?all (neutral); DMARC still blocks forgeries"),
    ("noall-quarantine.test", "SPF_NO_ALL", PROTECTED_QUARANTINE, "SPF has no all mechanism (neutral); DMARC still blocks forgeries"),
])
def test_neutral_spf_under_enforcing_dmarc_stays_protected_with_low_finding(domain, code, expected_verdict, phrase):
    r = judge(domain)
    assert r["verdict"] == expected_verdict
    f = next(f for f in r["reason_chain"] if f["code"] == code)
    assert f["severity"] == "low" and not f["drives_verdict"]
    assert phrase in f["title"] and "tighten to ~all or -all for receivers that check SPF alone" in f["title"]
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
    assert r["verdict"] == MONITORING
    f = next(f for f in r["reason_chain"] if f["code"] == "SPF_WITHOUT_ENFORCEMENT")
    assert "no rua" not in f["explanation"]


@pytest.mark.parametrize("domain", ["nonenorua.test", "authnone-softall.test"])
def test_pnone_without_hardfail_and_dkim_keeps_strong_summary(domain):
    r = judge(domain)
    assert r["verdict"] == SPOOFABLE and r["summary"].startswith("Anyone can send")
    assert "SPF_WITHOUT_ENFORCEMENT" not in codes(r)


def test_quarantine_clean_copy_and_zero_penalty():
    r = judge("quarantine.test")
    assert r["verdict"] == PROTECTED_QUARANTINE
    assert "Forged mail is sent to spam" in r["summary"]
    assert "p=reject is the next step when the sender inventory is clean" in r["summary"]
    q_find = next(f for f in r["reason_chain"] if f["code"] == "DMARC_QUARANTINE")
    assert q_find["severity"] == "info" and q_find["drives_verdict"] is True
    assert posture_score(r) == SCORE_BANDS[PROTECTED_QUARANTINE][1] == 89


def test_permerror_and_plusall_and_bypass_gaps_under_enforcing_dmarc():
    def custom_scan(dom, txt_map, dkim_override=None):
        def lkp(name):
            return (txt_map[name], "ok") if name in txt_map else ([], "nxdomain")
        s = {
            "domain": dom,
            "spf": analyze_spf(dom, lkp),
            "dmarc": analyze_dmarc(dom, lkp),
            "dkim": dkim_override if dkim_override is not None else probe_selectors(dom, lkp),
            "mx": {"status": "ok", "hosts": [{"preference": 10, "exchange": f"mx.{dom}"}], "null_mx": False, "error": None},
            "mta_sts": {"found": False, "record": None, "id": None, "error": None},
            "error": None,
        }
        return s, evaluate(s)

    # 1. SPF >10 lookups (permerror) + p=reject -> PROTECTED_REJECT + High finding + Not yet
    r_lkp = judge("lookups.test")
    assert r_lkp["verdict"] == PROTECTED_REJECT
    f_lkp = next(f for f in r_lkp["reason_chain"] if f["code"] == "SPF_LOOKUP_LIMIT")
    assert f_lkp["severity"] == "high" and not f_lkp["drives_verdict"]
    assert posture_score(r_lkp) == 95
    assert r_lkp["reject_readiness"]["status"] == "not_yet"
    assert any("SPF" in x for x in r_lkp["reject_readiness"]["reasons"])

    # 2. SPF syntax error (permerror) + p=reject -> PROTECTED_REJECT + High finding + Not yet
    _s_syn, r_syn = custom_scan("syn.test", {
        "syn.test": ["v=spf1 unknownmech:foo -all"],
        "_dmarc.syn.test": ["v=DMARC1; p=reject; rua=mailto:d@syn.test"],
    })
    assert r_syn["verdict"] == PROTECTED_REJECT
    f_syn = next(f for f in r_syn["reason_chain"] if f["code"] == "SPF_SYNTAX_ERROR")
    assert f_syn["severity"] == "high" and not f_syn["drives_verdict"]
    assert r_syn["reject_readiness"]["status"] == "not_yet"

    # 3. +all + p=reject (root and nested +include) -> SPOOFABLE regardless of p=reject
    assert judge("plusall.test")["verdict"] == SPOOFABLE
    _s_inc, r_inc = custom_scan("incplus.test", {
        "incplus.test": ["v=spf1 include:open.vendor.test -all"],
        "open.vendor.test": ["v=spf1 +all"],
        "_dmarc.incplus.test": ["v=DMARC1; p=reject; rua=mailto:d@incplus.test"],
    })
    assert r_inc["verdict"] == SPOOFABLE and "SPF_PLUS_ALL" in drivers(r_inc)

    # 4. Weak enforcement via overly broad CIDR or <1024-bit factorable DKIM key
    _s_cidr, r_cidr = custom_scan("broad.test", {
        "broad.test": ["v=spf1 ip4:0.0.0.0/0 -all"],
        "_dmarc.broad.test": ["v=DMARC1; p=reject; rua=mailto:d@broad.test"],
    })
    assert r_cidr["verdict"] == WEAK_ENFORCEMENT and "SPF_BROAD_CIDR" in drivers(r_cidr)

    weak_dkim = {
        "domain": "weakdkim.test",
        "checked": ["default"],
        "found": [{"selector": "default", "name": "default._domainkey.weakdkim.test", "key_type": "rsa",
                   "key_bits": 512, "revoked": False, "testing": False, "record": "v=DKIM1; p=short"}],
        "wildcard": False,
        "error": None,
    }
    _s_dk, r_dk = custom_scan("weakdkim.test", {
        "weakdkim.test": ["v=spf1 -all"],
        "_dmarc.weakdkim.test": ["v=DMARC1; p=quarantine; rua=mailto:d@weakdkim.test"],
    }, dkim_override=weak_dkim)
    assert r_dk["verdict"] == WEAK_ENFORCEMENT and "DKIM_WEAK_KEY" in drivers(r_dk)


def test_reject_readiness_separate_indicator():
    # Already at clean p=reject
    s_enf = scan("enforced.test")
    r_enf = evaluate(s_enf)
    assert reject_readiness(r_enf, scan=s_enf)["status"] == "already_reject"

    # Protected quarantine without DKIM and without RUA -> Not yet (both reasons listed)
    s_q = scan("quarantine.test")
    r_q = evaluate(s_q)
    rr_no_data = reject_readiness(r_q, scan=s_q, inventory=None)
    assert rr_no_data["status"] == "not_yet" and rr_no_data["label"] == "Not yet"
    assert any("DKIM" in x for x in rr_no_data["reasons"])
    assert any("RUA" in x for x in rr_no_data["reasons"])

    # Clean RUA inventory with aligned DKIM & zero unauthorized/unknown -> Yes!
    clean_inv = {
        "policy_domains": ["quarantine.test"],
        "buckets": {
            "AUTHORIZED": {"senders": 2, "volume": 500},
            "FORWARDER": {"senders": 1, "volume": 20},
            "UNKNOWN": {"senders": 0, "volume": 0},
            "UNAUTHORIZED": {"senders": 0, "volume": 0},
        },
        "senders": [{"source_ip": "192.0.2.10", "bucket": "AUTHORIZED", "dkim_aligned": True, "volume": 500}],
        "error": None,
    }
    rr_yes = reject_readiness(r_q, scan=s_q, inventory=clean_inv)
    assert rr_yes == {"status": "ready", "label": "Yes", "reasons": []}

    # Dirty RUA inventory with unauthorized senders -> Not yet
    dirty_inv = {
        **clean_inv,
        "buckets": {**clean_inv["buckets"], "UNAUTHORIZED": {"senders": 2, "volume": 45}},
    }
    rr_dirty = reject_readiness(r_q, scan=s_q, inventory=dirty_inv)
    assert rr_dirty["status"] == "not_yet"
    assert any("2 unauthorized" in x for x in rr_dirty["reasons"])
