import ast
import socket
from pathlib import Path

import pytest

from app.dmarc import analyze_dmarc
from app.simulator import ATTACKER_DOMAIN, decide, evaluate_spf, simulate
from app.spf import analyze_spf

DNS = {
    "_spf.vendor.test": ["v=spf1 ip4:198.51.100.0/24 -all"],
    # p=none, SPF -all
    "none.test": ["v=spf1 include:_spf.vendor.test -all"],
    "_dmarc.none.test": ["v=DMARC1; p=none"],
    # p=reject, SPF ~all
    "reject.test": ["v=spf1 include:_spf.vendor.test ~all"],
    "_dmarc.reject.test": ["v=DMARC1; p=reject; rua=mailto:d@reject.test"],
    # +all, even with p=reject
    "plusall.test": ["v=spf1 include:_spf.vendor.test +all"],
    "_dmarc.plusall.test": ["v=DMARC1; p=reject"],
    # no SPF record
    "nospf.test": ["google-site-verification=abc"],
    "_dmarc.nospf.test": ["v=DMARC1; p=quarantine; pct=50"],
    # extras
    "nodmarc.test": ["v=spf1 -all"],
    "listsattacker.test": ["v=spf1 ip4:203.0.113.47 -all"],
    "_dmarc.listsattacker.test": ["v=DMARC1; p=none"],
    "amx.test": ["v=spf1 a mx:mail.amx.test/24 ?all"],
    "_dmarc.amx.test": ["v=DMARC1; p=none"],
    "dead.test": ["v=spf1 include:gone.test -all"],
    "_dmarc.dead.test": ["v=DMARC1; p=reject"],
}


def lookup(name):
    return (DNS[name], "ok") if name in DNS else ([], "nxdomain")


def scan(domain):
    return {"domain": domain, "spf": analyze_spf(domain, lookup), "dmarc": analyze_dmarc(domain, lookup),
            "dkim": {"found": [], "error": None}, "mx": {"status": "ok", "hosts": []}, "error": None}


def run(domain, **kw):
    r = simulate(scan(domain), **kw)
    assert r["error"] is None, r["error"]
    return r


def actions(r):
    return {k: v["action"] for k, v in r["outcomes"].items()}


# ---------------------------------------------------------------- required cases

def test_pnone_delivered_today_blocked_by_fix():
    r = run("none.test")
    s = r["stages"]
    assert s["spf"]["published_result"] == "fail" and "-all" in s["spf"]["published_reason"]
    assert s["spf"]["checked_domain"] == ATTACKER_DOMAIN and not s["spf"]["aligned"]
    assert s["dkim"]["result"] == "none" and not s["dkim"]["aligned"]
    assert s["dmarc"]["result"] == "fail"
    assert actions(r) == {"current": "deliver", "quarantine": "quarantine", "reject": "reject"}
    assert r["outcomes"]["current"]["policy_label"] == "current: p=none"
    assert "dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=none.test" in r["authentication_results"]


def test_preject_rejected_today():
    r = run("reject.test")
    assert r["stages"]["spf"]["published_result"] == "softfail"
    assert actions(r) == {"current": "reject", "quarantine": "quarantine", "reject": "reject"}
    assert r["outcomes"]["current"]["smtp"].startswith("550 5.7.1")
    assert "dis=REJECT" in r["authentication_results"]


def test_plus_all_defeats_even_reject():
    r = run("plusall.test")
    s = r["stages"]
    assert s["spf"]["published_result"] == "pass" and "+all" in s["spf"]["published_reason"]
    assert r["attacker"]["envelope_from"] == "bounce@plusall.test"   # attacker switches to the target's domain
    assert s["spf"]["aligned"] and s["dmarc"]["result"] == "pass"
    assert actions(r) == {"current": "deliver", "quarantine": "deliver", "reject": "deliver"}
    assert "spf=pass" in r["authentication_results"] and "dmarc=pass" in r["authentication_results"]


def test_no_spf_record():
    r = run("nospf.test")
    s = r["stages"]
    assert s["spf"]["published_result"] == "none" and s["spf"]["published_record"] is None
    assert s["dmarc"]["result"] == "fail"
    cur = r["outcomes"]["current"]
    assert cur["action"] == "quarantine" and "pct=50" in cur["explanation"]
    assert cur["policy_label"] == "current: p=quarantine pct=50"


# ---------------------------------------------------------------- message + headers

def test_forged_message_shape():
    r = run("none.test")
    h = r["message"]["headers"]
    assert 'From: "none.test Accounts Receivable" <accounts@none.test>' in h
    assert f"Return-Path: <bounce@{ATTACKER_DOMAIN}>" in h
    assert "Subject: Updated remittance details for invoice INV-2026-0418" in h
    assert "[203.0.113.47]" in h and "Reply-To: accounts@payments-desk.example" in h
    assert "bank details have changed" in r["message"]["body"]
    assert r["simulation"] is True and r["sends_email"] is False


def test_attacker_ip_is_never_inside_the_spf():
    r = run("listsattacker.test")       # record authorizes the first candidate IP
    assert r["attacker"]["ip"] != "203.0.113.47"
    assert r["stages"]["spf"]["published_result"] == "fail"


def test_no_dmarc_record_delivered():
    r = run("nodmarc.test")
    assert r["outcomes"]["current"]["policy_label"] == "current: no DMARC record"
    assert r["outcomes"]["current"]["action"] == "deliver"
    assert "(no DMARC record)" in r["authentication_results"]


# ---------------------------------------------------------------- SPF evaluator

def test_a_and_mx_mechanisms_use_injected_lookups():
    spf = analyze_spf("amx.test", lookup)
    def addr(name):
        return ["203.0.113.47"] if name == "amx.test" else []

    assert evaluate_spf(spf, "203.0.113.47", addr_lookup=addr)["result"] == "pass"
    def mx(name):
        return ["203.0.113.10"] if name == "mail.amx.test" else []

    res = evaluate_spf(spf, "203.0.113.200", mx_lookup=mx)          # inside mx's /24
    assert res["result"] == "pass" and "mx:mail.amx.test/24" in res["reason"]
    assert evaluate_spf(spf, "192.0.2.1", addr_lookup=addr, mx_lookup=mx)["result"] == "neutral"


def test_dead_include_is_permerror():
    r = run("dead.test")
    assert r["stages"]["spf"]["published_result"] == "permerror"
    assert actions(r)["current"] == "reject"


def test_decide_pct_and_pass():
    assert decide(True, "reject")["action"] == "deliver"
    assert "only 25%" in decide(False, "reject", 25)["explanation"]


@pytest.mark.parametrize("bad", [None, {}, {"domain": "x.test", "error": "invalid domain"},
                                 {"domain": "x.test", "spf": {}, "dmarc": {"error": "DNS timeout"}}])
def test_bad_input_returns_error(bad):
    r = simulate(bad)
    assert r["error"] and r["outcomes"] is None


# ---------------------------------------------------------------- safety: nothing is sent

def test_simulator_imports_nothing_that_can_send():
    tree = ast.parse((Path(__file__).resolve().parent.parent / "app" / "simulator.py").read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add((node.module or "").split(".")[0])
    assert not names & {"smtplib", "socket", "ssl", "http", "urllib", "requests", "httpx", "asyncio", "subprocess"}


def test_simulation_opens_no_network_connection(monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("simulator tried to open a socket")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    s = scan("none.test")
    r = simulate(s)
    assert r["error"] is None and r["outcomes"]["current"]["action"] == "deliver"
