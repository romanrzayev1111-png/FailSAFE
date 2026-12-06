"""Lookalike engine: generation, two-phase check, assessment, marks, API and offline mode. No network."""
import base64
import json
import re
import time
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from app import lookalike
from app.collector import normalize_domain
from app.lookalike import apply_marks, assess, check, generate, scan

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "lookalike_dns.json").read_text(encoding="utf-8"))
FORBIDDEN = re.compile(r"phishing|malicious|attacker|fraud", re.I)


def ascii_of(name):
    return normalize_domain(name)[0]


def fake_resolver(zone=None, timeouts=None, calls=None, sleep_on_timeout=0.0):
    """resolver(name, rtype) answering from the fixture zone; names in `timeouts` time out."""
    zone = {ascii_of(k): v for k, v in (zone or FIXTURE["zone"]).items()}
    timeouts = {ascii_of(t) for t in (FIXTURE["_timeout"] if timeouts is None else timeouts)}

    def resolve(name, rtype):
        if calls is not None:
            calls.append((name, rtype))
        if name.startswith("_dmarc."):
            rec = zone.get(name[7:], {}).get("_dmarc")
            return ([rec], "ok") if rec else ([], "nxdomain")
        if name in timeouts:
            if sleep_on_timeout:
                time.sleep(sleep_on_timeout)
            return [], "timeout"
        if name not in zone:
            return [], "nxdomain"
        recs = zone[name].get(rtype)
        return (list(recs), "ok") if recs else ([], "nodata")
    return resolve


def techniques(domain, **kw):
    return {(c["technique"], c["domain"]) for c in generate(domain, **kw)["candidates"]}


@pytest.fixture(autouse=True)
def tmp_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "lookalike.db"))
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CACHE", str(tmp_path / "missing-cache.json"))


# ---------------------------------------------------------------- generation

@pytest.mark.parametrize("domain,technique,expected", [
    ("innoway.az", "omission", "inoway.az"),
    ("innoway.az", "repetition", "innooway.az"),
    ("innoway.az", "transposition", "inonway.az"),
    ("innoway.az", "replacement", "innowqy.az"),          # q is next to a
    ("innoway.az", "insertion", "innowsay.az"),           # s is next to a
    ("innoway.az", "vowel_swap", "innowey.az"),
    ("innoway.az", "plural", "innoways.az"),
    ("innoway.az", "hyphenation", "inno-way.az"),
    ("innoway.az", "ascii_homoglyph", "inn0way.az"),
    ("innoway.az", "ascii_homoglyph", "1nnoway.az"),
    ("innoway.az", "ascii_homoglyph", "innovvay.az"),
    ("modern.com", "ascii_homoglyph", "modem.com"),       # rn -> m
    ("amazon.com", "ascii_homoglyph", "arnazon.com"),     # m -> rn
    ("cloud.az", "ascii_homoglyph", "doud.az"),           # cl -> d
    ("innoway.az", "idn_homoglyph", "innоway.az"),   # Cyrillic o
    ("innoway.az", "idn_homoglyph", "innowаy.az"),   # Cyrillic a
    ("innoway.az", "idn_homoglyph", "ınnoway.az"),   # Azerbaijani dotless i
    ("innoway.az", "idn_homoglyph", "innowəy.az"),   # Azerbaijani schwa for a
    ("paypal.com", "idn_homoglyph", "рaypal.com"),   # Cyrillic p
    ("innoway.az", "tld_swap", "innoway.com"),
    ("innoway.az", "tld_swap", "innoway.com.az"),
    ("innoway.az", "tld_swap", "innoway-az.com"),
    ("innoway.az", "keyword", "innoway-login.az"),
    ("innoway.az", "keyword", "secure-innoway.com"),
])
def test_each_technique_on_a_known_input(domain, technique, expected):
    assert (technique, expected) in techniques(domain, limit=1000)


@pytest.mark.parametrize("base,uni", [
    ("innoway.az", "inn\u043eway.az"), ("innoway.az", "\u0456nnoway.az"), ("paypal.com", "pay\u0440al.com"),
    ("innoway.az", "\u0131nnoway.az"), ("innoway.az", "inn\u00f6way.az"), ("innoway.az", "innow\u0259y.az"),
    ("cisco.com", "\u00e7isco.com"), ("cisco.com", "ci\u015fco.com"), ("google.com", "\u011foogle.com"),
    ("uber.com", "\u00fcber.com"),
])
def test_punycode_round_trip(base, uni):
    c = {c["domain"]: c for c in generate(base, limit=1000)["candidates"]}[uni]
    assert c["technique"] == "idn_homoglyph"
    assert c["ascii"].startswith("xn--") and c["ascii"].isascii()
    assert c["ascii"].encode("ascii").decode("idna") == uni
    assert normalize_domain(uni)[0] == c["ascii"]


def test_idn_only_single_substitutions():
    for c in generate("innoway.az", limit=1000)["candidates"]:
        if c["technique"] == "idn_homoglyph":
            label = c["domain"].split(".")[0]
            assert sum(not ch.isascii() for ch in label) == 1


def test_limit_and_ranking():
    full = generate("innoway.az", limit=1000)["candidates"]
    ten = generate("innoway.az", limit=10)["candidates"]
    assert len(ten) == 10 and [c["ascii"] for c in ten] == [c["ascii"] for c in full[:10]]
    tiers = [lookalike.RANK[c["technique"]][0] for c in full]
    assert tiers == sorted(tiers)
    order = [c["technique"] for c in full]
    first = {t: order.index(t) for t in set(order)}
    assert first["idn_homoglyph"] < first["ascii_homoglyph"] < first["tld_swap"] < first["omission"] < first["keyword"]
    assert [c["rank"] for c in full] == list(range(len(full)))
    assert len(generate("innoway.az")["candidates"]) <= 300


def test_original_duplicates_and_invalid_names_excluded():
    g = generate("https://www.Innoway.az/contact")
    names = [c["ascii"] for c in g["candidates"]]
    assert g["org_domain"] == "innoway.az" and "innoway.az" not in names
    assert len(names) == len(set(names))
    for n in names:
        assert normalize_domain(n) == (n, None)
        assert not any(part.startswith("-") or part.endswith("-") for part in n.split("."))
    assert generate("sub.mail.innoway.az")["org_domain"] == "innoway.az"
    bad = generate("not a domain!")
    assert bad["error"] and bad["candidates"] == []


# ---------------------------------------------------------------- check

def cand(name, technique="ascii_homoglyph", detail="test", rank=0):
    return {"domain": name, "ascii": ascii_of(name), "technique": technique, "detail": detail, "rank": rank}


GENERATED = {c["ascii"]: c for c in generate("northwind.example", limit=1000)["candidates"]}


def checked_by_name(names, **kw):
    """Candidates carry their real technique when generate() produces them (e.g. tld_swap)."""
    items = [dict(cand(n, rank=i), technique=GENERATED.get(ascii_of(n), {}).get("technique", "ascii_homoglyph"))
             for i, n in enumerate(names)]
    res = check(items, resolver=fake_resolver(**kw), concurrency=4)
    assert res["error"] is None
    return {r["domain"]: r for r in res["checked"]}


def test_check_statuses_nxdomain_a_only_mx_null_mx_and_timeout():
    r = checked_by_name(["nothere.example", "northwind.com", "n0rthwind.example", "northwlnd.example",
                         "northvvind.example"])
    assert r["nothere.example"]["status"] == "does not resolve" and not r["nothere.example"]["resolves"]
    assert r["northwind.com"]["status"] == "resolves" and r["northwind.com"]["a"] == ["203.0.113.5"]
    assert r["northwind.com"]["mx"] == [] and r["northwind.com"]["spf"] is None
    mx = r["n0rthwind.example"]
    assert mx["mx"] == [{"preference": 10, "exchange": "mail.n0rthwind.example", "usable": True,
                         "unusable_reason": None, "note": None}] and mx["spf"] == "v=spf1 mx -all"
    nul = r["northwlnd.example"]
    assert nul["null_mx"] and nul["spf"] == "v=spf1 -all" and not nul["spf_authorizes"]
    to = r["northvvind.example"]
    assert to["status"] == "check_failed" and "timeout" in to["error"]


def test_phase_two_only_for_resolving_names_and_nxdomain_short_circuits():
    calls = []
    check([cand("nothere.example"), cand("northwind.com")], resolver=fake_resolver(calls=calls), concurrency=1)
    assert [c for c in calls if c[0] == "nothere.example"] == [("nothere.example", "NS")]
    assert ("northwind.com", "TXT") in calls and ("_dmarc.northwind.com", "TXT") in calls


def test_slow_candidate_is_marked_check_failed_and_the_check_still_succeeds():
    res = check([cand("northvvind.example"), cand("northwind.com")],
                resolver=fake_resolver(sleep_on_timeout=3), concurrency=2, timeout=0.1)
    assert res["error"] is None
    by = {r["domain"]: r for r in res["checked"]}
    assert by["northvvind.example"]["status"] == "check_failed"
    assert by["northwind.com"]["status"] == "resolves"


def test_check_never_raises_on_a_broken_resolver():
    def boom(name, rtype):
        raise RuntimeError("resolver bug")
    res = check([cand("northwind.com")], resolver=boom)
    assert res["error"] is None and res["checked"][0]["status"] == "check_failed"


# ---------------------------------------------------------------- assess

NAMES = ["n0rthwind.example", "nоrthwind.example", "northwind.com", "northwlnd.example", "northwind-pay.example",
         "nortwind.example", "northwinds.example", "northwind.net", "northwind.org", "nothere.example",
         "northvvind.example", "northwind.info", "northwnd.example", "northwind.biz", "northwindexample.com"]


def assessed():
    original = checked_by_name(["northwind.example"])["northwind.example"]
    checked = checked_by_name(NAMES)
    res = assess(original, list(checked.values()))
    assert res["error"] is None
    return {r["domain"]: r for r in res["results"]}, res


def test_only_resolving_candidates_are_assessed():
    by, _ = assessed()
    assert "nothere.example" not in by and "northvvind.example" not in by
    assert len(by) == 13


def test_likely_yours_same_ns_and_own_mx_but_not_shared_google():
    by, _ = assessed()
    assert by["northwind-pay.example"]["likely_yours"]            # same NS set, order ignored
    assert "same name servers" in by["northwind-pay.example"]["why"]
    assert by["nortwind.example"]["likely_yours"]                 # MX mail.northwind.example
    assert "mail.northwind.example" in by["nortwind.example"]["why"]
    assert not by["northwinds.example"]["likely_yours"]           # Google MX alone does not count
    assert not by["n0rthwind.example"]["likely_yours"]            # its own MX host is under n0rthwind, not northwind


def test_risk_mapping():
    by, res = assessed()
    risk = {d: r["risk"] for d, r in by.items()}
    assert risk == {
        "n0rthwind.example": "HIGH",          # MX + SPF
        "nоrthwind.example": "HIGH",     # MX + SPF ~all
        "northwinds.example": "HIGH",         # Google MX, not yours
        "northwind.org": "HIGH",              # SPF authorizes senders, no MX
        "northwind.com": "MEDIUM",            # web only
        "northwlnd.example": "LOW",           # null MX + -all: locked down
        "northwind-pay.example": "LOW",       # same NS: likely yours
        "nortwind.example": "LOW",            # own MX: likely yours
        "northwind.net": "LOW",               # resolves, nothing else
        "northwind.info": "LOW",              # MarkMonitor NS: defensive
        "northwnd.example": "LOW",            # MarkMonitor MX: defensive
        "northwind.biz": "HIGH",              # look-alike provider names do not count
        "northwindexample.com": "MEDIUM",     # web only
    }
    assert by["northwlnd.example"]["locked_down"] and not by["northwlnd.example"]["mail_ready"]
    assert by["northwind.com"]["web"] and not by["northwind.com"]["mail_ready"]
    order = [RISK for RISK in (r["risk"] for r in res["results"])]
    assert order == sorted(order, key=lambda x: lookalike.RISK_ORDER[x])


def test_why_sentences_use_the_evidence():
    by, _ = assessed()
    assert by["n0rthwind.example"]["why"].startswith("Resembles northwind.example (test)")
    assert "mail.n0rthwind.example" in by["n0rthwind.example"]["why"]
    assert "203.0.113.5" in by["northwind.com"]["why"]
    assert "v=spf1 include:sender.example -all" in by["northwind.org"]["why"]
    assert "null MX" in by["northwlnd.example"]["why"]


def test_markmonitor_ns_and_mx_are_defensive_low_but_keep_the_evidence_risk():
    by, _ = assessed()
    ns, mx = by["northwind.info"], by["northwnd.example"]
    assert ns["defensive"] and ns["defensive_evidence"] == {"provider": "MarkMonitor", "host": "ns1.markmonitor.com",
                                                            "record": "NS"}
    assert mx["defensive"] and mx["defensive_evidence"]["record"] == "MX"
    for r in (ns, mx):
        assert r["risk"] == "LOW" and r["risk_unmarked"] == "HIGH" and r["mail_ready"]
        assert not r["likely_yours"]                                  # a separate flag
    assert mx["why"] == ("Resembles northwind.example; its mail servers are at MarkMonitor (bh.markmonitor.com), "
                         "a brand-protection registrar, so this is most likely a defensive registration by the brand owner.")
    assert "name servers are at MarkMonitor (ns1.markmonitor.com)" in ns["why"]


def test_unlisted_and_look_alike_providers_are_not_defensive():
    by, _ = assessed()
    biz = by["northwind.biz"]                     # ns1.notmarkmonitor.com, mx.markmonitor.com.example
    assert not biz["defensive"] and biz["defensive_evidence"] is None and biz["risk"] == "HIGH"
    assert not by["northwinds.example"]["defensive"]                  # Google MX


def test_defensive_excluded_from_high_and_counted():
    _, res = assessed()
    counts = apply_marks({"results": res["results"], "counts": {}}, {})["counts"]
    assert counts["defensive"] == 2 and counts["high"] == 5
    assert counts["high"] == sum(r["risk_unmarked"] == "HIGH" and not r["defensive"] for r in res["results"])
    still = apply_marks({"results": res["results"], "counts": {}}, {ascii_of("northwind.info"): None})
    assert {r["domain"]: r["risk"] for r in still["results"]}["northwind.info"] == "LOW"


def test_same_name_note_only_for_an_identical_label_on_another_tld():
    by, _ = assessed()
    note = "The same name on another TLD often belongs to an unrelated organization; confirm ownership before acting."
    for d in ("northwind.com", "northwind.org", "northwind.net", "northwind.info", "northwind.biz"):
        assert by[d]["why"].endswith(" " + note), d
    for d in ("northwindexample.com", "n0rthwind.example", "northwinds.example", "northwind-pay.example"):
        assert note not in by[d]["why"], d
    assert by["northwind.com"]["risk"] == "MEDIUM" and by["northwind.org"]["risk"] == "HIGH"   # risk unchanged


def test_marks_stay_listed_flagged_and_do_not_count_as_high():
    by, res = assessed()
    result = {"results": res["results"], "counts": {"unresolved": 1, "check_failed": 1}}
    before = apply_marks(result, {})
    assert before["counts"]["high"] == 5 and before["counts"]["defensive"] == 2
    marked = apply_marks(result, {ascii_of("n0rthwind.example"): {"mark": "owned", "note": "ours"},
                                  ascii_of("northwinds.example"): {"mark": "known", "note": None}})
    rows = {r["domain"]: r for r in marked["results"]}
    assert len(rows) == 13
    assert rows["n0rthwind.example"]["mark"] == "owned" and rows["n0rthwind.example"]["risk"] == "LOW"
    assert rows["n0rthwind.example"]["risk_unmarked"] == "HIGH" and rows["n0rthwind.example"]["mark_note"] == "ours"
    assert marked["counts"]["high"] == 3 and marked["counts"]["marked"] == 2
    assert apply_marks(marked, {})["counts"]["high"] == 5            # unmarking restores the computed risk


def test_wording_rule_over_every_why_and_the_whole_output():
    by, res = assessed()
    for r in res["results"]:
        assert not FORBIDDEN.search(r["why"]), r["why"]
    full = scan("northwind.example", resolver=fake_resolver(), concurrency=8)
    assert full["error"] is None
    assert not FORBIDDEN.search(json.dumps(full, ensure_ascii=False))
    for d in ("innoway.az", "paypal.com"):
        assert not FORBIDDEN.search(json.dumps(generate(d, limit=1000), ensure_ascii=False))


# ---------------------------------------------------------------- scan

def test_scan_shape_counts_and_unresolved_top():
    out = scan("www.northwind.example", resolver=fake_resolver(), concurrency=8)
    assert out["error"] is None and out["domain"] == "northwind.example" and out["offline"] is False
    assert out["generated"] >= out["checked"] > 100
    names = {r["domain"] for r in out["results"]}
    assert {"n0rthwind.example", "northwind.com", "northwind.org"} <= names
    assert out["counts"]["high"] == sum(r["risk"] == "HIGH" for r in out["results"])
    assert out["counts"]["unresolved"] == out["checked"] - len(out["results"]) - out["counts"]["check_failed"]
    assert out["counts"]["check_failed"] == 1                         # northvvind.example timed out
    top = out["unresolved_top"]
    assert len(top) == 10 and [t["rank"] for t in top] == sorted(t["rank"] for t in top)
    assert top[0]["technique"] == "idn_homoglyph"
    assert isinstance(out["scan_ms"], int)


def test_scan_rejects_invalid_input():
    out = scan("not a domain!", resolver=fake_resolver())
    assert out["error"] and out["results"] == []


# ---------------------------------------------------------------- API + offline

import asyncio  # noqa: E402

from httpx import ASGITransport, AsyncClient  # noqa: E402

from app import db  # noqa: E402


def api(calls):
    from app import main
    from tests.conftest import authenticate_client, verify_test_domains

    verify_test_domains("northwind.example", "innoway.az")

    async def go():
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
            authenticate_client(client)
            out = []
            for method, path, body in calls:
                r = await client.request(method, path, json=body) if body is not None else await client.request(method, path)
                out.append((r.status_code, r.json()))
            return out
    return asyncio.run(go())


@pytest.fixture
def fake_scan(monkeypatch):
    from app import main
    db.init_db()
    monkeypatch.setattr(main, "lookalike_scan",
                        lambda d: scan(d, resolver=fake_resolver(), concurrency=8))


def test_api_validation():
    db.init_db()
    res = api([
        ("POST", "/api/lookalike", {"domain": "not a domain!"}),
        ("POST", "/api/lookalike", {}),
        ("GET", "/api/lookalike/northwind.example", None),
        ("POST", "/api/lookalike/mark", {"domain": "northwind.example", "candidate": "n0rthwind.example", "mark": "mine"}),
        ("POST", "/api/lookalike/mark", {"domain": "northwind.example", "candidate": "bad name!", "mark": "owned"}),
        ("POST", "/api/lookalike/mark", {"domain": "northwind.example", "candidate": "n0rthwind.example",
                                         "mark": "owned", "note": "x" * 201}),
        ("POST", "/api/lookalike/mark", {"domain": "northwind.example", "candidate": "northwind.example", "mark": "owned"}),
        ("DELETE", "/api/lookalike/mark", {"domain": "northwind.example", "candidate": "n0rthwind.example"}),
    ])
    assert [c for c, _ in res] == [400, 400, 404, 400, 400, 400, 400, 404]
    assert all(body["error"] for _, body in res)
    assert "owned" in res[3][1]["error"] and "candidate" in res[4][1]["error"]


def test_api_scan_store_mark_and_unmark(fake_scan):
    res = api([
        ("POST", "/api/lookalike", {"domain": "https://www.northwind.example/"}),
        ("POST", "/api/lookalike/mark", {"domain": "northwind.example", "candidate": "N0rthwind.example",
                                         "mark": "owned", "note": " our typo domain "}),
        ("GET", "/api/lookalike/northwind.example", None),
        ("DELETE", "/api/lookalike/mark", {"domain": "northwind.example", "candidate": "n0rthwind.example"}),
        ("GET", "/api/lookalike/sub.northwind.example", None),
    ])
    (c1, fresh), (c2, mark), (c3, stored), (c4, unmark), (c5, again) = res
    assert c1 == 200 and fresh["error"] is None and fresh["domain"] == "northwind.example"
    assert fresh["counts"]["high"] == 5 and fresh["counts"]["defensive"] == 2
    assert c2 == 200 and mark == {"domain": "northwind.example", "candidate": "n0rthwind.example", "mark": "owned",
                                  "note": "our typo domain", "error": None}
    row = next(r for r in stored["results"] if r["ascii"] == "n0rthwind.example")
    assert c3 == 200 and row["mark"] == "owned" and row["risk"] == "LOW" and stored["counts"]["high"] == 4
    assert stored["stored_at"]
    assert c4 == 200 and unmark["mark"] is None
    assert c5 == 200 and again["counts"]["high"] == 5


def _write_cache(tmp_path, monkeypatch, scans):
    path = tmp_path / "lookalike_cache.json"
    path.write_text(json.dumps({"captured_at": "2026-11-21T08:00:00Z", "scans": scans}), encoding="utf-8")
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CACHE", str(path))
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")


def test_offline_serves_the_cache_with_markers_and_never_queries_dns(tmp_path, monkeypatch):
    live = scan("northwind.example", resolver=fake_resolver(), concurrency=8)
    live["cached_at"] = "2026-11-21T08:00:05Z"
    _write_cache(tmp_path, monkeypatch, {"northwind.example": live})
    monkeypatch.setattr(lookalike, "dns_resolver", lambda *a, **k: pytest.fail("offline mode queried DNS"))
    out = scan("northwind.example")
    assert out["error"] is None and out["offline"] is True and out["cached_at"] == "2026-11-21T08:00:05Z"
    assert out["counts"] == live["counts"] and len(out["results"]) == len(live["results"])
    db.init_db()
    (code, body), = api([("POST", "/api/lookalike", {"domain": "northwind.example"})])
    assert code == 200 and body["offline"] is True and body["cached_at"]


def test_offline_uncached_domain_is_a_clear_error_not_a_result(tmp_path, monkeypatch):
    _write_cache(tmp_path, monkeypatch, {})
    out = scan("innoway.az")
    assert out["error"] and "not in the offline lookalike cache" in out["error"]
    assert out["results"] == [] and out["counts"]["high"] == 0 and out["offline"] is True
    db.init_db()
    (code, body), = api([("POST", "/api/lookalike", {"domain": "innoway.az"})])
    assert code == 404 and "not in the offline lookalike cache" in body["error"]


def test_offline_missing_cache_file(monkeypatch):
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    out = scan("northwind.example")
    assert out["error"] and "cache_lookalike.py" in out["error"] and out["results"] == []


# ---------------------------------------------------------------- junk MX

JUNK_ZONE = {
    "northwind.example": {"NS": ["ns1.dnshost.example."], "MX": ["10 mail.northwind.example."]},
    "mail.northwind.example": {"A": ["185.15.58.10"]},
    "n0rthwind.example": {"NS": ["ns9.example."], "MX": ["0 ~."], "A": ["198.18.0.1"]},            # "~"
    "northwlnd.example": {"NS": ["ns9.example."], "MX": ["10 localhost."]},                        # localhost
    "nortwind.example": {"NS": ["ns9.example."], "MX": ["10 mx.loop.example."]},                  # 127.0.0.1
    "mx.loop.example": {"A": ["127.0.0.1"], "AAAA": ["::1"]},
    "northwinds.example": {"NS": ["ns9.example."], "MX": ["10 mx.lan.example."]},                 # 10.0.0.5
    "mx.lan.example": {"A": ["10.0.0.5"]},
    "northvvind.example": {"NS": ["ns9.example."], "MX": ["10 mx.gone.example."]},                # does not resolve
    "northwnd.example": {"NS": ["ns9.example."], "MX": ["10 192.0.2.25."]},                       # IP literal
    "northwind.org": {"NS": ["ns9.example."], "MX": ["10 mx.shared.example."]},                   # valid public MX
    "northwind.net": {"NS": ["ns9.example."], "MX": ["20 mx.shared.example."]},                   # shares the host
    "mx.shared.example": {"A": ["185.15.58.99"]},
    "pypal-like.example": {"NS": ["ns9.example."], "MX": ["0 ~."], "TXT": ["v=spf1 include:sender.example ~all"]},
}
JUNK = ["n0rthwind.example", "northwlnd.example", "nortwind.example", "northwinds.example", "northvvind.example",
        "northwnd.example", "northwind.org", "northwind.net", "pypal-like.example"]


def junk_assessed(calls=None):
    resolve = fake_resolver(zone=JUNK_ZONE, timeouts=[], calls=calls)
    original = check([cand("northwind.example")], resolver=resolve)["checked"][0]
    chk = check([cand(n, rank=i) for i, n in enumerate(JUNK)], resolver=resolve, concurrency=4)
    res = assess(original, chk["checked"])
    assert res["error"] is None
    return {r["domain"]: r for r in res["results"]}


@pytest.mark.parametrize("name,reason", [
    ("n0rthwind.example", "not a valid hostname"),
    ("northwlnd.example", "localhost"),
    ("nortwind.example", "resolves only to 127.0.0.1"),
    ("northwinds.example", "resolves only to 10.0.0.5"),
    ("northvvind.example", "does not resolve"),
    ("northwnd.example", "an IP address"),
])
def test_junk_mx_is_not_mail_ready(name, reason):
    r = junk_assessed()[name]
    assert not r["mail_ready"] and r["risk_unmarked"] != "HIGH"
    mx = r["mx"][0]
    assert mx["usable"] is False and reason in mx["unusable_reason"]
    assert "cannot receive mail" in r["why"] and mx["exchange"] in r["why"]          # junk MX stays visible


def test_junk_mx_why_sentence_and_web_risk():
    by = junk_assessed()
    assert by["northwlnd.example"]["why"] == "Resembles northwind.example (test), but its MX (localhost) cannot receive mail."
    assert by["n0rthwind.example"]["risk"] == "MEDIUM" and "DNS points to 198.18.0.1" in by["n0rthwind.example"]["why"]
    assert by["northwlnd.example"]["risk"] == "LOW"


def test_valid_public_mx_is_mail_ready_and_spf_still_counts():
    by = junk_assessed()
    for name in ("northwind.org", "northwind.net"):
        assert by[name]["mail_ready"] and by[name]["risk"] == "HIGH" and by[name]["mx"][0]["usable"] is True
    spf_only = by["pypal-like.example"]           # junk MX, but SPF authorizes senders: still mail-ready
    assert spf_only["mail_ready"] and spf_only["risk"] == "HIGH"
    assert "Its MX (~) cannot receive mail." in spf_only["why"] and "has MX ~" not in spf_only["why"]


def test_shared_mx_hosts_are_resolved_once():
    calls = []
    junk_assessed(calls)
    for rtype in ("A", "AAAA"):
        assert calls.count(("mx.shared.example", rtype)) == 1
    assert ("~", "A") not in calls and ("localhost", "A") not in calls and ("192.0.2.25", "A") not in calls


def test_mx_lookup_failure_counts_as_usable():
    from app.lookalike import mx_host_status
    assert mx_host_status("mx.slow.example", lambda n, t: ([], "timeout"))[0] is True
    assert mx_host_status("mx.public.example", lambda n, t: (["8.8.8.8"], "ok") if t == "A" else ([], "nodata")) == (True, None)
    assert mx_host_status("mx.mixed.example", lambda n, t: (["10.0.0.1"], "ok") if t == "A" else (["2a00:1450::1"], "ok"))[0] is True


def test_wording_rule_with_junk_mx():
    for r in junk_assessed().values():
        assert not FORBIDDEN.search(r["why"]), r["why"]
def test_ct_provider_caches_and_limits_requests(monkeypatch):
    from collections import OrderedDict

    calls = []

    def transport(url, timeout, limit):
        calls.append(url)
        assert timeout == lookalike.CT_TIMEOUT and limit == lookalike.CT_RESPONSE_LIMIT
        return 200, {}, json.dumps([{"id": 17, "name_value": "*.northwind.net\nnot-related.example"}]).encode()

    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CT_PROVIDER", "crtsh")
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CT_DOMAINS", "northwind.example, another.example")
    monkeypatch.setattr(lookalike, "_ct_cache", OrderedDict())
    monkeypatch.setattr(lookalike, "_next_ct_request", 0.0)
    monkeypatch.setattr(lookalike, "ct_transport", transport)
    result = lookalike._live_certificates("northwind.example")
    assert result["results"][0]["certificates"] == [{"id": "17", "name": "northwind.net", "wildcard": True}]
    assert lookalike._live_certificates("northwind.example") == result
    assert "rate limited" in lookalike._live_certificates("another.example")["error"]
    monkeypatch.setenv("FAILSAFE_OFFLINE", "1")
    assert "not checked" in lookalike._live_certificates("northwind.example")["error"]
    assert len(calls) == 1
    url = urlsplit(calls[0])
    assert (url.scheme, url.hostname) == ("https", "crt.sh") and parse_qs(url.query)["q"] == ["%northwind%"]


def _ct_ready(monkeypatch):
    from collections import OrderedDict

    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CT_PROVIDER", "crtsh")
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CT_DOMAINS", "northwind.example")
    monkeypatch.setattr(lookalike, "_ct_cache", OrderedDict())
    monkeypatch.setattr(lookalike, "_next_ct_request", 0.0)


def test_ct_throttling_honours_retry_after(monkeypatch):
    _ct_ready(monkeypatch)
    monkeypatch.setattr(lookalike, "ct_transport", lambda *a: (429, {"retry-after": "120"}, b""))
    before = lookalike.time.monotonic()
    assert lookalike._live_certificates("northwind.example") == {"results": [],
                                                                  "error": "certificate transparency unavailable"}
    assert lookalike._next_ct_request >= before + 120


def _raise(exc):
    def transport(*a):
        raise exc
    return transport


@pytest.mark.parametrize("answer", [
    lambda *a: (200, {}, b"x" * (lookalike.CT_RESPONSE_LIMIT + 1)),      # too large
    lambda *a: (200, {}, b"{not json"),                                   # broken JSON
    lambda *a: (200, {}, b'{"rows": []}'),                                # not a list
    lambda *a: (302, {"location": "https://elsewhere.example/"}, b""),    # a redirect is never followed
    _raise(OSError("connection refused")),                                # network failure / timeout
    _raise(ValueError("certificate transparency response exceeded budget")),   # deadline in the transport
])
def test_ct_failures_say_unavailable_and_never_raise(monkeypatch, answer):
    _ct_ready(monkeypatch)
    monkeypatch.setattr(lookalike, "ct_transport", answer)
    assert lookalike._live_certificates("northwind.example") == {"results": [],
                                                                  "error": "certificate transparency unavailable"}


def test_ct_opener_ignores_proxy_variables_and_refuses_redirects(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    proxied = lambda opener: [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler) and h.proxies]  # noqa: E731
    assert proxied(urllib.request.build_opener())               # the stdlib default would use the variable
    assert not proxied(lookalike._build_ct_opener())            # the CT opener never does
    handlers = lookalike._build_ct_opener().handlers
    redirect = [h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    assert redirect and all(isinstance(h, lookalike._NoRedirect) for h in redirect)
    assert redirect[0].redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example/") is None
    assert "httpx" not in vars(lookalike)


@pytest.mark.parametrize(("provider", "error"), [
    (None, "certificate transparency not checked"),
    ("unknown", "unsupported certificate transparency provider"),
    ("https://other.example/", "unsupported certificate transparency provider"),
])
def test_ct_provider_rejects_disabled_or_unsupported_configuration(monkeypatch, provider, error):
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.delenv("FAILSAFE_LOOKALIKE_CT_PROVIDER", raising=False)
    if provider is not None:
        monkeypatch.setenv("FAILSAFE_LOOKALIKE_CT_PROVIDER", provider)
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CT_DOMAINS", "northwind.example")
    monkeypatch.setattr(lookalike, "ct_transport", lambda *a, **k: pytest.fail("live CT must not run"))
    assert lookalike._live_certificates("northwind.example") == {"results": [], "error": error}


def test_subdomain_candidate_and_dns_rate_limit(monkeypatch):
    rows = lookalike.generate("northwind.example")["candidates"]
    assert any(row["ascii"] == "north.wind.example" and row["technique"] == "subdomain" for row in rows)
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setattr(lookalike, "_next_dns_query", 20.0)
    monkeypatch.setattr(lookalike.time, "monotonic", lambda: 10.0)
    monkeypatch.setattr(lookalike.collector._resolver, "resolve", lambda *a, **k: pytest.fail("DNS budget exhausted"))
    assert lookalike.dns_resolver(timeout=1)("northwind.example", "A") == ([], "rate limited")


def test_passive_dkim_evidence_does_not_assert_a_website():
    base, variant = "northwind.example", "northwidn.example"
    public_key = base64.b64encode(bytes(range(32))).decode()
    zone = {
        base: {"NS": ["ns.owner.example."]},
        variant: {"A": ["192.0.2.25"], "MX": ["0 ."], "TXT": ["v=spf1 -all"]},
    }
    resolve_domain = fake_resolver(zone=zone)

    def resolve(name, rtype):
        if name == f"default._domainkey.{variant}" and rtype == "TXT":
            return [f"v=DKIM1; k=ed25519; p={public_key}"], "ok"
        return resolve_domain(name, rtype)

    out = scan(base, resolver=resolve)
    assert out["error"] is None
    row, = out["results"]
    assert row["dkim_key_seen"] and row["sending_dns_evidence"]
    assert row["can_receive_email"] is False and row["web_available"] is None
    assert not row["locked_down"] and "mail-signing setup" in row["why"]


def test_one_nxdomain_answer_means_the_name_does_not_exist_even_if_another_lookup_timed_out():
    """C1 live acceptance: public resolvers often time out on NS while A/AAAA/MX already answer NXDOMAIN."""
    answers = {"NS": "timeout", "A": "nxdomain", "AAAA": "nxdomain", "MX": "timeout"}
    r = lookalike._phase1({"ascii": "akm-invoice.example", "domain": "akm-invoice.example"},
                          lambda name, rtype: ([], answers[rtype]))
    assert r["status"] == "does not resolve" and r["error"] is None
    every_lookup_failed = lookalike._phase1({"ascii": "slow.example", "domain": "slow.example"},
                                            lambda name, rtype: ([], "timeout"))
    assert every_lookup_failed["status"] == "check_failed" and "NS timeout" in every_lookup_failed["error"]
    exists_without_records = lookalike._phase1({"ascii": "empty.example", "domain": "empty.example"},
                                               lambda name, rtype: ([], "nodata" if rtype != "MX" else "timeout"))
    assert exists_without_records["status"] == "check_failed"     # no proof either way: never reported as safe


def test_dns_timeout_leaves_room_for_slow_public_resolvers():
    assert lookalike.DEFAULT_TIMEOUT >= 5


def test_failed_mail_lookups_are_never_reported_as_no_mail():
    """C1 live acceptance: a timed-out MX/TXT lookup must not lower the risk or claim 'no mail records'."""
    def resolver(answers):
        return lambda name, rtype: answers.get(rtype, ([], "nodata"))

    org = {"ascii": "northwind.example", "domain": "northwind.example", "ns": ["ns1.northwind.example"], "mx": []}
    cand = {"ascii": "northwlnd.example", "domain": "northwlnd.example", "technique": "replacement",
            "detail": "'l' for 'i'", "rank": 1}
    unknown = check([cand], resolver({"NS": (["ns1.other.example."], "ok"), "MX": ([], "timeout"),
                                      "TXT": ([], "timeout")}), 1, 1)["checked"]
    r = assess(org, unknown)["results"][0]
    assert r["mail_checked"] is False and r["risk"] == "MEDIUM"
    assert "could not be checked" in r["why"] and "no address or usable mail" not in r["why"]
    assert not FORBIDDEN.search(r["why"])
    known = check([cand], resolver({"NS": (["ns1.other.example."], "ok")}), 1, 1)["checked"]
    r = assess(org, known)["results"][0]
    assert r["mail_checked"] is True and r["risk"] == "LOW"          # checked and really empty


def test_a_timed_out_lookup_is_retried_once(monkeypatch):
    monkeypatch.delenv("FAILSAFE_OFFLINE", raising=False)
    monkeypatch.setattr(lookalike, "_next_dns_query", 0.0)
    calls = []

    def flaky(name, rtype, lifetime):
        calls.append(rtype)
        if len(calls) == 1:
            raise lookalike.dns.exception.Timeout()
        raise lookalike.dns.resolver.NXDOMAIN()

    monkeypatch.setattr(lookalike.collector._resolver, "resolve", flaky)
    assert lookalike.dns_resolver(timeout=1)("gone.example", "A") == ([], "nxdomain")
    assert calls == ["A", "A"]


def test_three_letter_brand_is_searched_in_ct_and_two_letters_are_refused(monkeypatch):
    calls = []

    def transport(url, timeout, limit):
        calls.append(parse_qs(urlsplit(url).query)["q"])
        return 200, {}, json.dumps([{"id": 5, "name_value": "akm-online.example\nmakmal.example\nmy-akm.example"}]).encode()

    _ct_ready(monkeypatch)
    monkeypatch.setenv("FAILSAFE_LOOKALIKE_CT_DOMAINS", "akm.az, ab.az")
    monkeypatch.setattr(lookalike, "ct_transport", transport)
    found = {r["domain"] for r in lookalike._live_certificates("akm.az")["results"]}
    assert calls == [["%akm%"]]
    assert {"akm-online.example", "my-akm.example"} <= found and "makmal.example" not in found
    assert lookalike._live_certificates("ab.az") == {"results": [], "error": "certificate transparency query too broad"}
    assert len(calls) == 1


def test_short_brands_match_only_whole_name_parts():
    from app.lookalike import _contains_brand
    assert _contains_brand("akm-online.com", "akm") and _contains_brand("pay.akm.net", "akm")
    assert not _contains_brand("makmal.az", "akm") and not _contains_brand("takma-bank.az", "akm")
    assert _contains_brand("mynorthwind.net", "northwind")      # four letters or more: any part of a label
    assert not _contains_brand("ab-online.com", "ab")           # below the CT minimum
