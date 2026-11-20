import gzip
import io
import zipfile
from pathlib import Path

import pytest

from app import rua
from app.rua import (AUTHORIZED, FORWARDER, UNAUTHORIZED, UNKNOWN, analyze_file, analyze_files,
                     extract_documents, parse_report_xml)

DEMO = Path(__file__).resolve().parent.parent / "fixtures"
D = "brand.test"


def record(ip, count, pe_dkim="fail", pe_spf="fail", dkim=(), spf=(), env=None, reason=None, disp="none"):
    pe = f"<disposition>{disp}</disposition>"
    if pe_dkim is not None:
        pe += f"<dkim>{pe_dkim}</dkim>"
    if pe_spf is not None:
        pe += f"<spf>{pe_spf}</spf>"
    if reason:
        pe += f"<reason><type>{reason}</type></reason>"
    auth = "".join(f"<dkim><domain>{d}</domain><selector>{s}</selector><result>{r}</result></dkim>" for d, s, r in dkim)
    auth += "".join(f"<spf><domain>{d}</domain><result>{r}</result></spf>" for d, r in spf)
    env_xml = f"<envelope_from>{env}</envelope_from>" if env else ""
    return (f"<record><row><source_ip>{ip}</source_ip><count>{count}</count>"
            f"<policy_evaluated>{pe}</policy_evaluated></row>"
            f"<identifiers>{env_xml}<header_from>{D}</header_from></identifiers>"
            f"<auth_results>{auth}</auth_results></record>")


def report(records, org="receiver.test", rid="r1", begin=1700000000, end=1700086399, ns=""):
    return (f'<?xml version="1.0"?><feedback{ns}><report_metadata><org_name>{org}</org_name>'
            f"<email>dmarc@{org}</email><report_id>{rid}</report_id>"
            f"<date_range><begin>{begin}</begin><end>{end}</end></date_range></report_metadata>"
            f"<policy_published><domain>{D}</domain><adkim>r</adkim><aspf>r</aspf><p>none</p><pct>100</pct>"
            f"</policy_published>{''.join(records)}</feedback>").encode()


MIXED = [
    record("192.0.2.1", 500, "pass", "pass", dkim=[(D, "s1", "pass")], spf=[(D, "pass")]),
    record("192.0.2.2", 80, "pass", "fail", dkim=[(D, "k1", "pass")], spf=[("esp.test", "pass")], env="bounce.esp.test"),
    record("192.0.2.3", 40, "pass", "fail", dkim=[(D, "s1", "pass")], spf=[(D, "fail")]),
    record("192.0.2.4", 25, "fail", "fail", spf=[(D, "fail")]),
    record("192.0.2.5", 2, "fail", "fail", spf=[(D, "fail")]),
]


def by_ip(result):
    return {s["source_ip"]: s for s in result["senders"]}


def test_all_four_buckets():
    r = analyze_file(report(MIXED), "r.xml")
    assert r["error"] is None
    s = by_ip(r)
    assert s["192.0.2.1"]["bucket"] == AUTHORIZED
    assert s["192.0.2.2"]["bucket"] == AUTHORIZED      # third-party ESP: aligned DKIM + own SPF
    assert s["192.0.2.3"]["bucket"] == FORWARDER
    assert s["192.0.2.4"]["bucket"] == UNAUTHORIZED
    assert s["192.0.2.5"]["bucket"] == UNKNOWN          # too little volume to call
    assert {b: v["senders"] for b, v in r["buckets"].items()} == {
        AUTHORIZED: 2, FORWARDER: 1, UNAUTHORIZED: 1, UNKNOWN: 1}


def test_extracted_fields():
    s = by_ip(analyze_file(report(MIXED), "r.xml"))["192.0.2.2"]
    assert (s["spf_result"], s["spf_domain"]) == ("pass", "esp.test")
    assert (s["dkim_result"], s["dkim_domain"], s["dkim_selector"]) == ("pass", D, "k1")
    assert s["dispositions"] == {"none": 80} and s["volume"] == 80
    assert s["dkim_aligned"] and not s["spf_aligned"]


def test_aggregates():
    r = analyze_file(report(MIXED), "r.xml")
    assert r["total_volume"] == 647
    assert r["pass_volume"] == 620 and r["pass_rate"] == round(620 / 647, 4)
    assert r["buckets"][UNAUTHORIZED]["volume"] == 25
    assert [t["source_ip"] for t in r["top_senders"]][:2] == ["192.0.2.1", "192.0.2.2"]
    assert r["reporting_orgs"] == ["receiver.test"] and r["policy_domains"] == [D]
    assert r["date_range"] == {"begin": "2023-11-14T22:13:20Z", "end": "2023-11-15T22:13:19Z"}


def test_forwarder_by_receiver_reason():
    xml = report([record("192.0.2.9", 30, "fail", "fail", spf=[(D, "fail")], reason="mailing_list")])
    assert analyze_file(xml)["senders"][0]["bucket"] == FORWARDER


def test_foreign_dkim_signature_is_unknown_not_forwarder():
    xml = report([record("192.0.2.9", 300, "fail", "fail", dkim=[("evil.test", "x", "pass")], spf=[(D, "fail")])])
    s = analyze_file(xml)["senders"][0]
    assert s["bucket"] == UNKNOWN and "evil.test" in s["reason"]


def test_alignment_computed_when_policy_evaluated_missing():
    recs = [
        record("192.0.2.1", 10, None, None, dkim=[(f"mail.{D}", "s", "pass")], spf=[(D, "fail")]),   # relaxed DKIM
        record("192.0.2.2", 10, None, None, spf=[(f"bounce.{D}", "pass")], env=f"bounce.{D}"),        # relaxed SPF
    ]
    s = by_ip(analyze_file(report(recs)))
    assert s["192.0.2.1"]["bucket"] == FORWARDER and s["192.0.2.1"]["dkim_aligned"]
    assert s["192.0.2.2"]["bucket"] == AUTHORIZED


def test_records_for_same_ip_merge_into_one_sender():
    recs = [record("192.0.2.4", 20, spf=[(D, "fail")]), record("192.0.2.4", 15, spf=[(D, "fail")])]
    r = analyze_file(report(recs))
    assert len(r["senders"]) == 1 and r["senders"][0]["volume"] == 35 and r["senders"][0]["records"] == 2


def test_namespaced_report():
    r = analyze_file(report(MIXED, ns=' xmlns="urn:ietf:params:xml:ns:dmarc-2.0"'))
    assert r["error"] is None and len(r["senders"]) == 5


def test_gzipped_file():
    r = analyze_file(gzip.compress(report(MIXED)), "r.xml.gz")
    assert r["error"] is None and r["total_volume"] == 647


def test_zip_with_two_reports():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.xml", report(MIXED[:2], org="google.test", rid="a", begin=1700000000, end=1700086399))
        zf.writestr("b.xml.gz", gzip.compress(report(MIXED[3:], org="yahoo.test", rid="b", begin=1700086400, end=1700172799)))
    r = analyze_file(buf.getvalue(), "both.zip")
    assert r["error"] is None and r["errors"] == []
    assert len(r["reports"]) == 2 and r["reporting_orgs"] == ["google.test", "yahoo.test"]
    assert r["date_range"] == {"begin": "2023-11-14T22:13:20Z", "end": "2023-11-16T22:13:19Z"}
    assert r["total_volume"] == 500 + 80 + 25 + 2


@pytest.mark.parametrize("data", [
    b"<feedback><report_metadata><org_name>x</org_name>",   # truncated
    b"this is not xml at all",
    b"<feedback><record></feedback>",
    b"\x00\x01\x02garbage",
])
def test_malformed_xml_returns_error(data):
    r = analyze_file(data, "bad.xml")
    assert r["error"] and "bad.xml" in r["error"]
    assert r["senders"] == []


def test_not_a_dmarc_report():
    assert "not a DMARC aggregate report" in analyze_file(b"<html><body/></html>", "x.xml")["error"]


@pytest.mark.parametrize("payload", [
    b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><feedback>&lol2;</feedback>',
    b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><feedback>&xxe;</feedback>',
])
def test_entity_attacks_rejected(payload):
    r = parse_report_xml(payload, "evil.xml")
    assert r["report"] is None and "unsafe XML" in r["error"]


def test_corrupt_archives_return_error():
    assert "corrupt zip" in analyze_file(b"PK\x03\x04garbage", "x.zip")["error"]
    assert "corrupt gzip" in analyze_file(b"\x1f\x8bgarbage", "x.gz")["error"]
    assert "empty" in analyze_file(b"", "x.xml")["error"]


def test_decompression_bomb_is_capped(monkeypatch):
    monkeypatch.setattr(rua, "MAX_XML_BYTES", 1000)
    bomb = gzip.compress(b"<feedback>" + b" " * 100_000 + b"</feedback>")
    assert len(bomb) < 1000
    assert "size limit" in extract_documents(bomb, "bomb.gz")["error"]


def test_zip_with_one_bad_member_keeps_good_one():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("good.xml", report(MIXED))
        zf.writestr("bad.xml", b"<feedback")
    r = analyze_file(buf.getvalue(), "mix.zip")
    assert r["error"] is None and len(r["reports"]) == 1
    assert any("bad.xml" in e for e in r["errors"])


def test_rdns_lookup_used_and_failures_tolerated():
    def rdns(ip):
        if ip == "192.0.2.2":
            raise RuntimeError("boom")
        return "mail.brand.test" if ip == "192.0.2.1" else None
    s = by_ip(analyze_files([("r.xml", report(MIXED))], rdns=rdns))
    assert s["192.0.2.1"]["rdns"] == "mail.brand.test"
    assert s["192.0.2.2"]["rdns"] is None and s["192.0.2.3"]["rdns"] is None


def test_invalid_source_ip_is_unknown():
    r = analyze_file(report([record("not-an-ip", 50, spf=[(D, "fail")])]))
    assert r["senders"][0]["bucket"] == UNKNOWN and r["reports"][0]["warnings"]


@pytest.mark.parametrize("name", sorted(p.name for p in DEMO.glob("*!*")))
def test_demo_samples_have_the_promised_mix(name):
    r = analyze_file((DEMO / name).read_bytes(), name)
    assert r["error"] is None and r["errors"] == []
    assert {b: v["senders"] for b, v in r["buckets"].items()} == {
        AUTHORIZED: 3, FORWARDER: 1, UNAUTHORIZED: 2, UNKNOWN: 1}
    assert r["policy_domains"] == ["northwind.example"]


def test_three_demo_samples_exist():
    assert {p.suffix for p in DEMO.glob("*!*")} == {".zip", ".gz", ".xml"}
