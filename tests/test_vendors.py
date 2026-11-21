"""Provider attribution: exact matches only, a label never an authorisation. No network."""
import pytest

from app.roadmap import build_roadmap
from app.rua import UNAUTHORIZED, analyze_files
from app.vendors import dkim_selector_hint, identify_sender, match_rdns, match_spf_include, spf_includes
from app.verdict import evaluate
from tests.test_roadmap import first_enforcement, scan

D = "pnone.test"


# ---------------------------------------------------------------- exact include matches

@pytest.mark.parametrize("include,name", [
    ("_spf.google.com", "Google Workspace"),
    ("spf.protection.outlook.com", "Microsoft 365"),
    ("sendgrid.net", "SendGrid"),
    ("SENDGRID.NET.", "SendGrid"),                       # case and trailing dot normalised
    ("servers.mcsv.net", "Mailchimp"),
    ("amazonses.com", "Amazon SES"),
    ("u123.wl045.sendgrid.net", "SendGrid"),             # declared wildcard
])
def test_spf_include_exact(include, name):
    hit = match_spf_include(include)
    assert hit and hit["name"] == name and hit["matched_by"] == "spf_include"


@pytest.mark.parametrize("include", [
    "evilsendgrid.net", "sendgrid.net.attacker.example", "spf.google.com", "google.com",
    "protection.outlook.com", "mcsv.net.evil.test", "", None,
])
def test_spf_include_near_miss_is_unknown(include):
    assert match_spf_include(include) is None


# ---------------------------------------------------------------- rDNS patterns

@pytest.mark.parametrize("ptr,name", [
    ("o1.outbound-mail.sendgrid.net", "SendGrid"),
    ("mail-sor-f41.google.com", "Google Workspace"),
    ("mail-eopbgr80041.outbound.protection.outlook.com", "Microsoft 365"),
    ("a8-12.smtp-out.amazonses.com", "Amazon SES"),
])
def test_rdns_pattern(ptr, name):
    hit = match_rdns(ptr)
    assert hit and hit["name"] == name and hit["matched_by"] == "rdns"


@pytest.mark.parametrize("ptr", [
    "o1.outbound-mail.sendgrid.net.attacker.example",   # suffix appended
    "o1.evilsendgrid.net",                              # label prefix, not a whole label
    "sendgrid.net",                                     # '*.' needs at least one label
    "smtp.google.com",                                  # 'mail-*' must start the first label
    "xmail-1.google.com",
])
def test_rdns_near_miss_does_not_match(ptr):
    assert match_rdns(ptr) is None


# ---------------------------------------------------------------- attribution rules

def test_unknown_sender_stays_unknown():
    assert identify_sender("host-1.dsl.isp.test", "brand.test", "pass") is None
    assert identify_sender(None, None, None) is None


def test_failing_spf_domain_does_not_attribute():
    assert identify_sender(None, "sendgrid.net", "fail") is None
    hit = identify_sender(None, "sendgrid.net", "pass")
    assert hit and hit["name"] == "SendGrid" and hit["matched_by"] == "spf_domain"


def test_rdns_wins_over_spf():
    hit = identify_sender("o1.outbound-mail.sendgrid.net", "amazonses.com", "pass")
    assert hit["name"] == "SendGrid" and hit["matched_by"] == "rdns"


def test_dkim_selector_is_hint_only():
    assert dkim_selector_hint("selector1")["name"] == "Microsoft 365"
    assert dkim_selector_hint("default") is None
    # identify_sender takes no DKIM input at all: a forwarder relays someone else's signature.
    import inspect
    assert "dkim" not in " ".join(inspect.signature(identify_sender).parameters)


def test_spf_includes_breakdown():
    spf = {"found": True, "tree": {"domain": D, "lookups": 0, "children": [
        {"domain": "_spf.google.com", "lookups": 1, "children": [
            {"domain": "_netblocks.google.com", "lookups": 0, "children": []}]},
        {"domain": "spf.example-unknown.test", "lookups": 0, "children": []}]},
        "failed_includes": [{"domain": "sendgrid.net", "reason": "timeout"}]}
    rows = spf_includes(spf)
    top = [r for r in rows if r["depth"] == 0]
    assert [(r["domain"], r["provider"], r["lookups"]) for r in top] == [
        ("_spf.google.com", "Google Workspace", 2), ("spf.example-unknown.test", None, 1)]
    failed = [r for r in rows if r["failed"]]
    assert failed[0]["provider"] == "SendGrid" and failed[0]["reason"] == "timeout"
    assert spf_includes(None) == [] and spf_includes({"found": False}) == []


# ---------------------------------------------------------------- inventory + roadmap

def _rec(ip, count, spf_domain, spf_ok):
    return (f"<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated>"
            f"<disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>"
            f"<identifiers><header_from>{D}</header_from></identifiers><auth_results>"
            f"<spf><domain>{spf_domain}</domain><result>{'pass' if spf_ok else 'fail'}</result></spf>"
            f"</auth_results></record>")


def _inventory():
    recs = [_rec("167.89.123.18", 38, D, False), _rec("203.0.113.67", 12, D, False)]
    xml = (f"<feedback><report_metadata><org_name>rx.test</org_name><email>r@rx.test</email><report_id>1</report_id>"
           f"<date_range><begin>1700000000</begin><end>1700086399</end></date_range></report_metadata>"
           f"<policy_published><domain>{D}</domain><p>none</p></policy_published>{''.join(recs)}</feedback>").encode()
    names = {"167.89.123.18": "o1.outbound-mail.sendgrid.net", "203.0.113.67": "host.unknown-isp.test"}
    inv = analyze_files([("r.xml", xml)], rdns=names.get)
    assert inv["error"] is None
    return inv


def test_provider_surfaces_in_inventory_but_bucket_unchanged():
    s = {x["source_ip"]: x for x in _inventory()["senders"]}
    sg, unk = s["167.89.123.18"], s["203.0.113.67"]
    assert sg["provider"] == "SendGrid" and sg["provider_category"] == "ESP"
    assert sg["provider_match"] == {"by": "rdns", "value": "o1.outbound-mail.sendgrid.net",
                                    "pattern": "*.outbound-mail.sendgrid.net"}
    assert sg["bucket"] == UNAUTHORIZED                    # recognised is not authorised
    assert unk["provider"] is None and unk["provider_match"] is None and unk["bucket"] == UNAUTHORIZED


def test_roadmap_blocker_names_provider():
    sc = scan(D)
    r = build_roadmap(evaluate(sc), scan=sc, inventory=_inventory())
    blockers = {b["source_ip"]: b for b in first_enforcement(r)["blockers"]}
    sg = blockers["167.89.123.18"]
    assert sg["provider"] == "SendGrid" and sg["bucket"] == UNAUTHORIZED
    assert sg["text"].startswith("SendGrid — 38 messages — not authorised in SPF")
    assert "authorize" in sg["action"]
    unk = blockers["203.0.113.67"]
    assert unk["provider"] is None and "SendGrid" not in unk["text"]
