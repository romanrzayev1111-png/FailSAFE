import json
from pathlib import Path

import pytest

from app.dmarc import analyze_dmarc, organizational_domain, parse_dmarc

DNS = json.loads((Path(__file__).parent / "fixtures" / "dmarc_dns.json").read_text())


def fake_lookup(name):
    entry = DNS.get(name)
    if entry is None:
        return [], "nxdomain"
    return entry["txt"], entry["status"]


def run(domain):
    return analyze_dmarc(domain, fake_lookup)


def test_parses_all_tags():
    r = run("full.test")
    assert r["error"] is None and r["found"] and r["source"] == "domain"
    assert r["p"] == "reject" and r["sp"] == "quarantine" and r["pct"] == 50
    assert r["rua"] == ["mailto:agg@full.test", "mailto:agg@vendor.test"]
    assert r["ruf"] == ["mailto:forensic@full.test"]
    assert (r["adkim"], r["aspf"], r["fo"]) == ("s", "r", "1:d")
    assert r["effective_policy"] == "reject"


def test_defaults():
    r = run("minimal.test")
    assert r["p"] == "quarantine" and r["sp"] == "quarantine"
    assert r["pct"] == 100 and r["adkim"] == "r" and r["aspf"] == "r" and r["fo"] == "0"
    assert r["rua"] == [] and any("no rua" in i for i in r["issues"])


def test_subdomain_falls_back_to_org_domain_sp():
    r = run("mail.parent.test")
    assert r["found"] and r["source"] == "organizational"
    assert r["policy_domain"] == "parent.test"
    assert r["effective_policy"] == "quarantine"  # sp, not p


def test_fallback_without_sp_uses_p():
    r = run("deep.sub.nosp.test")
    assert r["policy_domain"] == "nosp.test" and r["effective_policy"] == "reject"


def test_subdomain_own_record_wins():
    r = run("own.parent.test")
    assert r["source"] == "domain" and r["effective_policy"] == "none"


def test_fallback_multi_label_suffix():
    r = run("news.brand.co.uk")
    assert r["org_domain"] == "brand.co.uk" and r["source"] == "organizational"


@pytest.mark.parametrize("domain,org", [
    ("example.com", "example.com"),
    ("a.b.example.com", "example.com"),
    ("shop.brand.co.uk", "brand.co.uk"),
    ("brand.co.uk", "brand.co.uk"),
])
def test_organizational_domain(domain, org):
    assert organizational_domain(domain) == org


def test_invalid_values_fall_back_with_issues():
    r = run("bad.test")
    assert r["error"] is None
    assert r["p"] == "none" and r["pct"] == 100 and r["adkim"] == "r"
    assert r["aspf"] == "s" and r["fo"] == "0"
    joined = " ".join(r["issues"])
    for word in ("p=block", "pct=150", "adkim=x", "fo=9"):
        assert word in joined


def test_multiple_records_treated_as_none():
    r = run("double.test")
    assert r["found"] is False and any("multiple" in i for i in r["issues"])


def test_no_record_anywhere():
    for d in ("nothing.test", "other.test"):
        r = run(d)
        assert r["found"] is False and r["error"] is None


def test_dns_timeout_sets_error():
    r = run("slow.test")
    assert "timeout" in r["error"]


def test_raising_lookup_never_propagates():
    def boom(name):
        raise RuntimeError("resolver exploded")
    assert "exploded" in analyze_dmarc("x.test", boom)["error"]


@pytest.mark.parametrize("bad", [None, 7, "", "p=reject", "v=DMARC2; p=reject"])
def test_parse_rejects_non_dmarc(bad):
    assert parse_dmarc(bad)["error"]


def test_parse_is_case_and_space_tolerant():
    p = parse_dmarc("v=DMARC1 ;P=Reject;  pct = 25 ;")
    assert p["error"] is None and p["p"] == "reject" and p["pct"] == 25
