"""T10 analyser contract: parser, Signal, run_analyzer (timeouts and crashes), TriageResult, lookalike stub.

Offline: synthetic fixtures from fixtures/automation/. No DNS, no network.
"""
from __future__ import annotations

import time

import pytest

from app.automation import contract as c
from tests.automation_fixtures import NAMES, ORG_DOMAINS, eicar_bytes, load


@pytest.mark.parametrize("name", NAMES)
def test_every_fixture_parses_without_error_and_failed_authentication(name):
    pm = c.parse_message(load(name))
    assert pm.error is None, name
    assert pm.rcpt_domain == "northwind.example"
    assert pm.auth["dmarc"] == "fail" and pm.auth_failed()
    assert len(pm.sha256) == 64 and pm.size > 0
    assert "SAMPLE DATA" in pm.body_text


def test_parser_fields_for_specific_fixtures():
    spoof = c.parse_message(load("display_name_spoof"))
    assert spoof.from_display == "Dana Whitfield (CEO)" and spoof.from_domain == "freemail.example"
    rt = c.parse_message(load("reply_to_mismatch"))
    assert rt.reply_to == ["fabrikam.billing.team@freemail.example"]
    rp = c.parse_message(load("return_path_mismatch"))
    assert rp.return_path_domain == "bulk-sender.example" and rp.from_domain == "northwind.example"
    assert rp.auth["mailfrom_domain"] == "bulk-sender.example"
    benign = c.parse_message(load("benign"))
    assert len(benign.received) == 2 and benign.auth["dkim_domain"] == "fabrikam.example"
    att = c.parse_message(load("benign_attachment"))
    assert [a.filename for a in att.attachments] == ["delivery-schedule.txt"]
    assert att.attachments[0].data.startswith(b"SAMPLE DATA")
    zp = c.parse_message(load("password_zip"))
    assert zp.attachments[0].data[:2] == b"PK" and zp.attachments[0].declared_type == "application/zip"
    ei = c.parse_message(load("eicar"))
    assert ei.attachments[0].data == eicar_bytes()


def test_urls_are_extracted_with_visible_text_and_never_fetched(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("network used"))
    pm = c.parse_message(load("url_mismatch"))
    html = [u for u in pm.urls if u.source == "html"]
    assert html[0].url.startswith("http://login.northwind-secure.example/")
    assert html[0].text == "https://portal.northwind.example/documents"
    text = c.parse_message(load("benign")).urls
    assert [u.url for u in text] == ["https://www.fabrikam.example/news/november"]


def test_forged_lower_authentication_results_is_ignored():
    # A sender can add its own Authentication-Results below the gateway's; only the topmost one counts.
    forged = load("display_name_spoof").replace(
        b"From:", b"Authentication-Results: evil.example; spf=pass; dkim=pass; dmarc=pass\r\nFrom:", 1)
    pm = c.parse_message(forged)
    assert pm.auth["dmarc"] == "fail" and pm.auth["spf"] == "softfail"
    assert c.parse_auth_results(["mx; dmarc=fail", "evil; dmarc=pass"])["dmarc"] == "fail"


@pytest.mark.parametrize("raw", [b"", b"   ", None, "text", b"\x00\xff\xfe garbage",
                                 "Subject: \udcff".encode("utf-8", "surrogateescape"),
                                 b"From: a\r\nX: " + b"y" * 5000 + b"\r\n\r\nbody"])
def test_parser_never_raises_on_bad_input(raw):
    pm = c.parse_message(raw)
    assert isinstance(pm, c.ParsedMessage)
    assert pm.error is None or isinstance(pm.error, str)


def test_parser_rejects_oversized_message():
    pm = c.parse_message(b"Subject: x\r\n\r\n" + b"a" * (c.MAX_MESSAGE_BYTES + 1))
    assert pm.error and "larger" in pm.error


def test_summary_has_no_bodies_or_attachment_bytes():
    s = c.parse_message(load("eicar")).summary()
    flat = repr(s)
    assert "EICAR" not in flat and "SAMPLE DATA" not in flat
    assert s["attachments"][0]["filename"] == "remittance.com"


# ---------------------------------------------------------------- Signal

def test_signal_validates_and_never_carries_raw_bytes():
    s = c.Signal(analyser="x", name="n", severity="nope", score_delta=999, confidence=7, evidence=b"\x00binary",
                 explanation="a\nb\x07")
    assert s.severity == "info" and s.score_delta == 100 and s.confidence == 1.0
    assert s.evidence == "<7 bytes withheld>" and s.explanation == "a b"
    assert c.Signal.from_dict(s.to_dict()) == s
    assert len(c.Signal("x", "n", evidence="e" * 5000).evidence) == c.MAX_EVIDENCE_CHARS


def test_not_analysed_is_explicit():
    s = c.not_analysed("url", "service unavailable")
    assert s.not_analysed and s.score_delta == 0 and s.confidence == 0.0
    assert "not treated as safe" in s.explanation


# ---------------------------------------------------------------- run_analyzer

class _Ok:
    name = "ok"
    timeout_seconds = 2

    def analyze(self, msg, ctx):
        return [c.Signal(self.name, "found", "medium", 10, 0.9, "evidence", "explained")]


class _Slow:
    name = "slow"
    timeout_seconds = 0.2

    def analyze(self, msg, ctx):
        time.sleep(2)
        return []


class _Crash:
    name = "crash"
    timeout_seconds = 1

    def analyze(self, msg, ctx):
        raise RuntimeError("boom")


class _Bad:
    name = "bad"
    timeout_seconds = 1

    def analyze(self, msg, ctx):
        return [{"name": "dict, not Signal"}]


class _Empty:
    name = "empty"
    timeout_seconds = 1

    def analyze(self, msg, ctx):
        return []


def test_run_analyzer_ok_timeout_crash_invalid_and_empty():
    pm = c.parse_message(load("benign"))
    ctx = c.AnalysisContext(org_domains=ORG_DOMAINS)
    assert isinstance(_Ok(), c.Analyzer)
    ok = c.run_analyzer(_Ok(), pm, ctx)
    assert ok.status == "ok" and ok.findings == 1 and ok.signals[0].analyser == "ok"
    t0 = time.monotonic()
    slow = c.run_analyzer(_Slow(), pm, ctx)
    assert time.monotonic() - t0 < 1.5
    assert slow.status == "timeout" and slow.signals[0].not_analysed
    crash = c.run_analyzer(_Crash(), pm, ctx)
    assert crash.status == "failed" and crash.signals[0].not_analysed and "RuntimeError" in crash.error
    bad = c.run_analyzer(_Bad(), pm, ctx)
    assert bad.status == "failed" and bad.signals[0].not_analysed
    empty = c.run_analyzer(_Empty(), pm, ctx)
    assert empty.status == "ok" and empty.signals[0].name == "no_findings" and empty.findings == 0
    assert set(ok.to_dict()) >= {"analyser", "status", "duration_ms", "findings", "signals"}


# ---------------------------------------------------------------- TriageResult

def test_triage_result_validates_verdict_and_action():
    r = c.TriageResult("phishing", 150, [], "block", "why")
    assert r.score == 100 and r.to_dict()["verdict"] == "phishing"
    with pytest.raises(ValueError):
        c.TriageResult("maybe", 10, [], "block", "")
    with pytest.raises(ValueError):
        c.TriageResult("clean", 10, [], "deliver", "")


# ---------------------------------------------------------------- lookalike_score stub

@pytest.mark.parametrize("domain,min_score", [
    ("northwlnd.example", 85), ("n0rthwind.example", 85), ("northwind.example.co", 0),
    ("northwind-payroll.example", 60), ("northwind.test", 80), ("xn--nrthwind-7fg.example", 0),
])
def test_lookalike_stub_scores(domain, min_score):
    r = c.lookalike_score(domain, 0, org_domains=ORG_DOMAINS)
    assert r["error"] is None and r["score"] >= min_score, r
    if r["score"]:
        assert r["closest"] == "northwind.example" and r["reasons"]


def test_lookalike_own_and_unrelated_domains_score_zero():
    assert c.lookalike_score("northwind.example", 0, org_domains=ORG_DOMAINS)["score"] == 0
    assert c.lookalike_score("mail.northwind.example", 0, org_domains=ORG_DOMAINS)["score"] == 0
    assert c.lookalike_score("fabrikam.example", 0, org_domains=ORG_DOMAINS)["score"] == 0
    assert c.lookalike_score("", 0, org_domains=ORG_DOMAINS)["error"]
    assert c.lookalike_score("x.example", 0, org_domains=[])["score"] == 0
