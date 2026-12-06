"""T12 header analysis: one fixture test per signal (each with a plain-language explanation) + the standalone tab.

Offline: fixtures from fixtures/automation/ and small in-memory variants. No DNS, no network.
"""
from __future__ import annotations

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth, db, main
from app.automation import contract
from app.automation.header import HeaderAnalyzer, headers_to_eml
from tests.appsettings import setting
from tests.automation_fixtures import BRAND_NAMES, INTERNAL_NAMES, NAMES, ORG_DOMAINS, load
from tests.conftest import session_password_hash

CTX = contract.AnalysisContext(org_id=0, org_domains=ORG_DOMAINS, brand_names=BRAND_NAMES, internal_names=INTERNAL_NAMES,
                               known_sender_domains={"fabrikam.example", "contoso-logistics.example"})

# Credentials come from tests/appsettings.test.json (git-ignored), never from the code.
FAKE_PW = setting("imap_password")
TEST_SECRET_KEY = setting("secret_key")



def _signals(raw: bytes, ctx=CTX) -> dict[str, contract.Signal]:
    run = contract.run_analyzer(HeaderAnalyzer(), contract.parse_message(raw), ctx)
    assert run.status == "ok"
    for s in run.signals:
        assert s.analyser == "header" and len(s.explanation) > 20, s       # every signal is explained
    return {s.name: s for s in run.signals}


def _edit(name: str, old: bytes, new: bytes) -> bytes:
    raw = load(name)
    assert old in raw, old
    return raw.replace(old, new, 1)


@pytest.mark.parametrize("name", NAMES)
def test_every_fixture_runs_and_reports_the_failed_dmarc(name):
    s = _signals(load(name))
    assert s["auth_dmarc"].severity == "high" and "DMARC failed" in s["auth_dmarc"].explanation


def test_auth_results_and_alignment():
    s = _signals(load("benign"))
    assert s["auth_spf"].score_delta == 10 and s["auth_dkim"].score_delta == 10
    assert "lists.partners-forum.example" in s["spf_unaligned"].explanation
    soft = _signals(load("reply_to_mismatch"))
    assert soft["auth_spf"].score_delta == 10 and soft["auth_dkim"].evidence == "dkim=none"
    aligned = _signals(_edit("benign", b"dkim=fail", b"dkim=pass"))
    assert aligned["dkim_aligned_pass"].score_delta < 0 and "auth_dkim" not in aligned


def test_return_path_mismatch_is_high_for_own_domain_and_medium_otherwise():
    own = _signals(load("return_path_mismatch"))["return_path_mismatch"]
    assert own.severity == "high" and "your own domain northwind.example" in own.explanation
    other = _signals(load("benign"))["return_path_mismatch"]
    assert other.severity == "medium" and "legitimately" in other.explanation


def test_reply_to_mismatch():
    s = _signals(load("reply_to_mismatch"))["reply_to_mismatch"]
    assert s.severity == "high" and "fabrikam.billing.team@freemail.example" in s.evidence
    assert "reply_to_mismatch" not in _signals(load("benign"))


def test_display_name_impersonation_of_person_and_brand():
    person = _signals(load("display_name_spoof"))["display_name_impersonation"]
    assert "a person in your organisation (Dana Whitfield)" in person.explanation
    brand = _signals(load("lookalike_sender"))["display_name_impersonation"]
    assert "your organisation's name (Northwind)" in brand.explanation
    own = _signals(load("return_path_mismatch"))           # "Northwind HR" from the org's own domain is not impersonation
    assert "display_name_impersonation" not in own


def test_display_name_showing_another_address():
    raw = _edit("display_name_spoof", b'"Dana Whitfield (CEO)"', b'"ceo@northwind.example"')
    s = _signals(raw)["display_name_address"]
    assert "ceo@northwind.example" in s.explanation and "dana.whitfield.ceo@freemail.example" in s.explanation


def test_received_chain_missing_too_long_and_backwards():
    raw = load("display_name_spoof")
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    no_received = []
    skip = False
    for ln in lines:
        if ln.startswith(b"Received:"):
            skip = True
            continue
        if skip and ln[:1] in (b" ", b"\t"):
            continue
        skip = False
        no_received.append(ln)
    s = _signals(b"\r\n".join(no_received) + b"\r\n\r\n" + body)
    assert "received_missing" in s and "cannot be traced" in s["received_missing"].explanation

    many = b"".join(b"Received: from h%d.example by h%d.example; Tue, 24 Nov 2026 09:%02d:00 +0000\r\n" % (i, i + 1, 59 - i)
                    for i in range(17))
    assert "received_hops" in _signals(many + raw)

    backwards = (b"Received: from a.example by mx1.northwind.example; Tue, 24 Nov 2026 09:00:00 +0000\r\n"
                 b"Received: from b.example by a.example; Tue, 24 Nov 2026 11:00:00 +0000\r\n")
    s = _signals(backwards + raw)["received_time_order"]
    assert "go backwards" in s.explanation


def test_message_id_missing_and_unrelated():
    raw = load("reply_to_mismatch")
    start = raw.index(b"Message-ID:")
    end = raw.index(b"\r\n", start) + 2
    assert "message_id_missing" in _signals(raw[:start] + raw[end:])
    s = _signals(raw[:start] + b"Message-ID: <abc@unrelated-host.example>\r\n" + raw[end:])["message_id_domain"]
    assert "unrelated-host.example" in s.explanation


def test_first_time_sender_uses_the_known_sender_list():
    assert "first_time_sender" in _signals(load("display_name_spoof"))
    assert "first_time_sender" not in _signals(load("reply_to_mismatch"))    # fabrikam.example seen before


def test_sender_lookalike_uses_lookalike_score():
    s = _signals(load("lookalike_sender"))["sender_lookalike"]
    assert s.severity == "high" and "northwind.example" in s.explanation and "confirm" in s.explanation
    for word in ("phishing", "malicious", "attacker", "fraud"):
        assert word not in s.explanation.lower()
    assert "sender_lookalike" not in _signals(load("reply_to_mismatch"))


def test_pasted_headers_become_a_message():
    text = "Authentication-Results: mx; spf=fail; dkim=none; dmarc=fail\nFrom: A <a@x.example>\nReply-To: b@y.example\n\nbody ignored"
    pm = contract.parse_message(headers_to_eml(text))
    assert pm.error is None and pm.reply_to == ["b@y.example"] and pm.text_parts in ([], [""])


# ---------------------------------------------------------------- standalone tab (HTTP)

@pytest.fixture
def org_users(tmp_path, monkeypatch):
    monkeypatch.setenv("FAILSAFE_DB_PATH", str(tmp_path / "header.db"))
    monkeypatch.setenv("FAILSAFE_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("FAILSAFE_MONITOR", "0")
    db.init_db()
    org = db.create_org("Northwind Traders", "northwind-org")
    db.upsert_verified_domain(org["id"], "northwind.example", seeded_demo=False)
    users = {}
    for r in db.list_roles(org["id"]):
        name = "Dana Whitfield" if r["slug"] == "org_owner" else r["name"]
        u, err = db.create_org_user(org["id"], f"{r['slug']}@northwind.example", name, session_password_hash(),
                                    role_id=r["id"], must_change_password=False)
        assert err is None
        users[r["slug"]] = u
    return org, users


def _client(uid):
    c = AsyncClient(transport=ASGITransport(app=main.app), base_url="http://127.0.0.1:8765")
    raw, csrf, _ = auth.create_session(uid)
    c.cookies.set(auth.AUTH_COOKIE_NAME, raw)
    c.headers["X-CSRF-Token"] = csrf
    return c


def test_header_tab_paste_upload_permissions_and_audit(org_users):
    org, users = org_users

    async def go():
        for slug, user in users.items():
            perms = db.user_permissions(user["id"])
            async with _client(user["id"]) as c:
                page = await c.get("/automation/analyse/header")
                api = await c.post("/api/automation/analyse/header", json={"text": "From: a@b.example"})
                want = 200 if "analysis.submit" in perms else 403
                assert api.status_code == want, slug
                assert page.status_code == 302 and page.headers["location"] == "/automation/workflow", slug   # v14 A6: a workflow node now
        async with _client(users["org_owner"]["id"]) as owner:
            hdrs = load("display_name_spoof").split(b"\r\n\r\n")[0].decode()
            r = await owner.post("/api/automation/analyse/header", json={"text": hdrs})
            j = r.json()
            names = {s["name"] for s in j["run"]["signals"]}
            assert r.status_code == 200 and {"display_name_impersonation", "auth_dmarc"} <= names   # org user "Dana Whitfield"
            assert j["points"] > 40
            up = await owner.post("/api/automation/analyse/header",
                                  files={"file": ("m.eml", load("lookalike_sender"), "message/rfc822")})
            assert up.status_code == 200 and "sender_lookalike" in {s["name"] for s in up.json()["run"]["signals"]}
            assert (await owner.post("/api/automation/analyse/header", json={"text": "  "})).status_code == 400
            assert (await owner.post("/api/automation/analyse/nope", json={"text": "x"})).status_code == 404
            assert (await owner.get("/automation/analyse/nope")).status_code == 404
            nav = (await owner.get("/automation/cases")).text
            assert 'href="/automation/analyse/' not in nav and 'href="/automation/playbooks"' not in nav

    asyncio.run(go())
    entries = [a for a in db.list_audit_log(org["id"], limit=100) if a["action"] == "analysis.header"]
    assert entries and all("Dana" not in repr(a.get("detail")) for a in entries)   # hash and counts only
    assert db.list_automation_cases(org["id"]) == []                               # standalone: nothing stored


def test_mailing_list_reassurance_needs_a_signature_from_the_from_domain():
    s = _signals(load("benign"))["mailing_list"]
    assert s.score_delta < 0 and "mailing list" in s.explanation
    stripped = load("benign").replace(b"List-Id:", b"X-Old-List:")
    assert "mailing_list" not in _signals(stripped)
    forged = load("benign").replace(b"header.d=fabrikam.example", b"header.d=other-signer.example")
    assert "mailing_list" not in _signals(forged)
