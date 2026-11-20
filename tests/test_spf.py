import json
from pathlib import Path

import pytest

from app.spf import analyze_spf, parse_spf_record

DNS = json.loads((Path(__file__).parent / "fixtures" / "spf_dns.json").read_text())


def fake_lookup(name):
    entry = DNS.get(name)
    if entry is None:
        return [], "nxdomain"
    return entry["txt"], entry["status"]


def run(domain):
    return analyze_spf(domain, fake_lookup)


def test_counts_lookups_across_includes():
    r = run("good.test")
    assert r["error"] is None and r["found"]
    assert r["lookup_count"] == 4  # 2 includes + a + mx in vendor-b
    assert not r["exceeds_lookup_limit"]
    assert r["all_qualifier"] == "-all" and r["all_source"] == "good.test"
    assert r["failed_includes"] == []
    assert [c["domain"] for c in r["tree"]["children"]] == ["_spf.vendor-a.test", "_spf.vendor-b.test"]


def test_flags_more_than_ten_lookups():
    r = run("toomany.test")
    assert r["lookup_count"] == 12
    assert r["exceeds_lookup_limit"]
    assert any("exceeds the limit" in i for i in r["issues"])


@pytest.mark.parametrize("domain,qualifier,res", [
    ("plusall.test", "+all", "pass"),
    ("bareall.test", "+all", "pass"),
    ("neutral.test", "?all", "neutral"),
    ("softfail.test", "~all", "softfail"),
    ("good.test", "-all", "fail"),
    ("noall.test", None, None),
])
def test_all_qualifier(domain, qualifier, res):
    r = run(domain)
    assert r["all_qualifier"] == qualifier
    assert r["all_result"] == res


def test_flags_ptr_inside_include():
    r = run("ptr.test")
    assert r["uses_ptr"] and r["ptr_domains"] == ["ptr-vendor.test"]
    assert any("ptr" in i for i in r["issues"])


def test_flags_failed_includes_without_raising():
    r = run("broken.test")
    assert r["error"] is None
    reasons = {f["domain"]: f["reason"] for f in r["failed_includes"]}
    assert reasons == {
        "gone.test": "domain does not exist",
        "notspf.test": "no SPF record",
        "slow.test": "DNS timeout",
    }
    assert r["lookup_count"] == 3  # failed includes still cost a lookup


def test_redirect_supplies_all_and_counts_lookup():
    r = run("redirect.test")
    assert r["all_qualifier"] == "-all"
    assert r["all_source"] == "_spf.redirect-target.test"
    assert r["lookup_count"] == 2  # redirect + include


def test_redirect_ignored_when_all_present():
    r = run("redirect-ignored.test")
    assert r["all_qualifier"] == "~all" and r["lookup_count"] == 0


def test_failed_redirect_flagged():
    r = run("redirect-dead.test")
    assert r["failed_includes"][0]["type"] == "redirect"
    assert r["all_qualifier"] is None


def test_include_loop_terminates():
    r = run("loop-a.test")
    assert r["failed_includes"][0]["reason"] == "include loop detected"


def test_macro_include_not_followed():
    r = run("macro.test")
    assert "macro" in r["failed_includes"][0]["reason"]


def test_multiple_records_flagged():
    r = run("twospf.test")
    assert r["multiple_records"] and r["found"]


def test_missing_record_is_not_an_error():
    for d in ("nospf.test", "nxdomain.test"):
        r = run(d)
        assert r["found"] is False and r["error"] is None


def test_dns_failure_sets_error():
    r = run("dnsdown.test")
    assert r["found"] is False and "servfail" in r["error"]


def test_raising_lookup_never_propagates():
    def boom(name):
        raise RuntimeError("resolver exploded")
    r = analyze_spf("x.test", boom)
    assert r["error"] and "exploded" in r["error"]


@pytest.mark.parametrize("bad", [None, 42, "", "hello", "v=spf10 -all"])
def test_parse_rejects_non_spf(bad):
    assert parse_spf_record(bad)["error"]


def test_parse_mechanisms_and_unknown():
    p = parse_spf_record("v=spf1 ip4:1.2.3.0/24 -include:x.test a/24 foo:bar exp=e.test ~all")
    assert p["error"] is None
    assert [(m["qualifier"], m["name"]) for m in p["mechanisms"]] == [
        ("+", "ip4"), ("-", "include"), ("+", "a"), ("~", "all")]
    assert p["modifiers"] == {"exp": "e.test"}
    assert any("unknown mechanism" in i for i in p["issues"])
