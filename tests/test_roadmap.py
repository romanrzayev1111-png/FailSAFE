import json
from pathlib import Path

import pytest

from app.dkim import probe_selectors
from app.dmarc import analyze_dmarc
from app.roadmap import build_roadmap, executive_summary, inventory_matches
from app.rua import analyze_files
from app.spf import analyze_spf
from app.verdict import evaluate

FIX = json.loads((Path(__file__).parent / "fixtures" / "roadmap_dns.json").read_text())


def fake_lookup(name):
    val = FIX["txt"].get(name)
    if val is None:
        return [], "nxdomain"
    return (FIX["txt"][val] if isinstance(val, str) else val), "ok"


def scan(domain):
    mx = FIX["mx"].get(domain, {"status": "ok", "hosts": [{"preference": 10, "exchange": f"mx.{domain}"}],
                                "null_mx": False, "error": None})
    return {"domain": domain, "spf": analyze_spf(domain, fake_lookup), "dmarc": analyze_dmarc(domain, fake_lookup),
            "dkim": probe_selectors(domain, fake_lookup), "mx": mx,
            "mta_sts": {"found": False, "record": None, "id": None, "error": None}, "error": None}


def plan(domain, **kw):
    s = scan(domain)
    v = evaluate(s)
    assert v["error"] is None, v["error"]
    r = build_roadmap(v, scan=s, **kw)
    assert r["error"] is None, r["error"]
    return r


def kinds(r):
    return [s["kind"] for s in r["steps"]]


def values(r):
    return [rec["value"] for s in r["steps"] for rec in s["records"]]


def first_enforcement(r):
    return next(s for s in r["steps"] if s["kind"] in ("quarantine", "reject"))


# ---------------------------------------------------------------- inventory helper

def _rec(ip, count, dkim_ok, spf_ok, domain):
    dk = f"<dkim><domain>{domain}</domain><selector>default</selector><result>{'pass' if dkim_ok else 'fail'}</result></dkim>"
    sp = f"<spf><domain>{domain}</domain><result>{'pass' if spf_ok else 'fail'}</result></spf>"
    return (f"<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated>"
            f"<disposition>none</disposition><dkim>{'pass' if dkim_ok else 'fail'}</dkim><spf>{'pass' if spf_ok else 'fail'}</spf>"
            f"</policy_evaluated></row><identifiers><header_from>{domain}</header_from></identifiers>"
            f"<auth_results>{dk}{sp}</auth_results></record>")


def inventory(domain="pnone.test"):
    recs = [
        _rec("192.0.2.10", 900, True, True, domain),      # AUTHORIZED
        _rec("192.0.2.20", 30, True, False, domain),      # FORWARDER
        _rec("203.0.113.66", 40, False, False, domain),   # UNAUTHORIZED
        _rec("203.0.113.67", 12, False, False, domain),   # UNAUTHORIZED
    ]
    xml = (f"<feedback><report_metadata><org_name>rx.test</org_name><email>r@rx.test</email><report_id>1</report_id>"
           f"<date_range><begin>1700000000</begin><end>1700086399</end></date_range></report_metadata>"
           f"<policy_published><domain>{domain}</domain><p>none</p></policy_published>{''.join(recs)}</feedback>").encode()
    names = {"203.0.113.66": "bad1.spam.test", "192.0.2.10": "mail.pnone.test"}
    inv = analyze_files([("r.xml", xml)], rdns=names.get)
    assert inv["error"] is None
    return inv


# ---------------------------------------------------------------- required cases

def test_pnone_without_inventory_full_path_in_order():
    r = plan("pnone.test")
    assert kinds(r) == ["dmarc", "monitor", "quarantine", "quarantine", "reject"]
    assert [s["number"] for s in r["steps"]] == [1, 2, 3, 4, 5]
    assert values(r) == [
        "v=DMARC1; p=none; rua=mailto:dmarc@pnone.test; adkim=s",
        "v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@pnone.test; adkim=s",
        "v=DMARC1; p=quarantine; rua=mailto:dmarc@pnone.test; adkim=s",
        "v=DMARC1; p=reject; rua=mailto:dmarc@pnone.test; adkim=s",
    ]
    assert all(rec["name"] == "_dmarc.pnone.test" for s in r["steps"] for rec in s["records"])
    enf = first_enforcement(r)
    assert enf["number"] == 3 and len(enf["blockers"]) == 1
    assert enf["blockers"][0]["kind"] == "unknown"
    assert "cannot be known until" in enf["blockers"][0]["text"]
    assert r["blockers_known"] is False and r["inventory_used"] is False
    for s in r["steps"]:
        assert s["title"] and s["why"] and s["effort"] and s["wait"]["label"]


def test_pnone_with_inventory_names_unauthorized_senders():
    r = plan("pnone.test", inventory=inventory())
    assert r["inventory_used"] and r["blockers_known"]
    enf = first_enforcement(r)
    blockers = {b["source_ip"]: b for b in enf["blockers"]}
    assert set(blockers) == {"203.0.113.66", "203.0.113.67"}          # authorized + forwarder excluded
    assert blockers["203.0.113.66"]["rdns"] == "bad1.spam.test" and blockers["203.0.113.66"]["volume"] == 40
    assert blockers["203.0.113.67"]["rdns"] is None and blockers["203.0.113.67"]["volume"] == 12
    assert all(b["bucket"] == "UNAUTHORIZED" for b in enf["blockers"])
    assert "203.0.113.66 (bad1.spam.test): 40 message(s)" in blockers["203.0.113.66"]["text"]
    later = [s for s in r["steps"] if s["number"] > enf["number"]]
    assert later and all(not s["blockers"] for s in later)
    assert all(f"step {enf['number']}" in s["note"] for s in later)
    monitor = next(s for s in r["steps"] if s["kind"] == "monitor")
    assert "2 sender(s) still block" in monitor["note"]


def test_already_reject_is_nearly_empty():
    r = plan("enforced.test")
    assert r["steps"] == [] and r["timeline"]["label"] == "already complete"
    assert any("already enforces" in n for n in r["notes"])
    r = plan("rejectnorua.test")                       # like example.com: only the rua is missing
    assert kinds(r) == ["dmarc"]
    assert values(r) == ["v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@rejectnorua.test; adkim=s; aspf=s"]


def test_spf_lookup_limit_fixed_first():
    r = plan("lookups.test")
    assert r["steps"][0]["kind"] == "spf" and r["steps"][0]["number"] == 1
    s = r["steps"][0]
    assert "10-DNS-lookup" in s["title"]
    assert "11 DNS lookups" in s["note"] and "include:big.vendor.test = 8" in s["note"]
    assert s["records"][0]["name"] == "lookups.test"
    assert kinds(r)[1:] == ["monitor", "quarantine", "quarantine", "reject"]


# ---------------------------------------------------------------- other behaviour

def test_inventory_for_other_domain_is_ignored_unless_forced():
    inv = inventory("northwind.example")
    r = plan("pnone.test", inventory=inv)
    assert not r["inventory_used"] and "northwind.example" in r["notes"][0]
    assert first_enforcement(r)["blockers"][0]["kind"] == "unknown"
    r = plan("pnone.test", inventory=inv, force_inventory=True)
    assert r["inventory_used"] and "demonstration" in r["notes"][0]
    assert {b["source_ip"] for b in first_enforcement(r)["blockers"]} == {"203.0.113.66", "203.0.113.67"}


def test_inventory_matches_org_domain():
    assert inventory_matches("mail.pnone.test", {"policy_domains": ["pnone.test"]})
    assert not inventory_matches("pnone.test", {"policy_domains": ["other.test"]})
    assert not inventory_matches("pnone.test", None)


def test_dead_include_removed_exactly():
    s = plan("deadinclude.test")["steps"][0]
    assert s["kind"] == "spf"
    assert s["records"][0]["value"] == "v=spf1 include:_spf.vendor.test -all"
    assert "remove include:gone.test" in s["note"]


def test_plus_all_replaced():
    s = plan("plusall.test")["steps"][0]
    assert s["records"][0]["value"] == "v=spf1 include:_spf.vendor.test ~all"


def test_redirect_record_not_broken():
    s = plan("redir.test")["steps"][0]
    assert s["records"][0]["value"] == "v=spf1 redirect=_spf.redir-target.test"
    assert "redirect target" in s["note"]


def test_partial_quarantine_skips_completed_steps():
    r = plan("q25.test")
    assert kinds(r) == ["quarantine", "reject"]
    assert r["steps"][0]["title"] == "Ramp quarantine to 100%"
    assert r["steps"][0]["blockers"][0]["kind"] == "unknown"


def test_missing_dmarc_starts_with_publish():
    r = plan("nodmarc.test")
    assert r["steps"][0]["title"] == "Publish a DMARC record with a reporting address"
    assert r["steps"][0]["records"][0]["value"] == "v=DMARC1; p=none; rua=mailto:dmarc@nodmarc.test"


def test_dkim_step_before_dmarc_and_skipped_when_reports_show_dkim():
    r = plan("nodkim.test")
    assert kinds(r)[0] == "dkim" and kinds(r)[1] == "monitor"
    r = plan("nodkim.test", inventory=inventory("nodkim.test"))
    assert "dkim" not in kinds(r)


def test_parked_domain_locked_down_in_one_step():
    r = plan("parked.test")
    assert kinds(r) == ["dmarc"]
    assert r["steps"][0]["records"][0]["value"].startswith("v=DMARC1; p=reject; sp=reject")


@pytest.mark.parametrize("bad", [None, {}, {"error": "boom", "verdict": None}])
def test_bad_input_returns_error(bad):
    r = build_roadmap(bad)
    assert r["error"] and r["steps"] == []


def test_executive_summary_is_plain_language():
    s = scan("pnone.test")
    v = evaluate(s)
    r = build_roadmap(v, scan=s)
    text = " ".join(executive_summary(v, r))
    assert "depends on each recipient's provider" in text      # SPF -all + DKIM present: not overstated
    assert "5 steps" in text and "not yet known" in text
    n = len(v["reason_chain"])
    assert f"The audit recorded {n} findings:" in text and "serious issue" not in text
    assert "1 critical" in text and "1 medium" in text
    inv = inventory()
    r = build_roadmap(v, inventory=inv, scan=s)
    text = " ".join(executive_summary(v, r, inv))
    assert "52 from 2 unapproved source(s)" in text and "not yet known" not in text
    inv = inventory("northwind.example")                  # demo: forced, mismatched inventory
    r = build_roadmap(v, inventory=inv, scan=s, force_inventory=True)
    text = " ".join(executive_summary(v, r, inv))
    assert "messages sent as northwind.example" in text and "sent as pnone.test" not in text
