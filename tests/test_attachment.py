import asyncio
import hashlib
import io
import zipfile

import pytest

from app.automation import attachment, contract, sandbox
from tests.appsettings import setting
from tests.automation_fixtures import load
from tests.test_automation_sandbox import _audits, _client, _upload
from tests.test_automation_sandbox import orgs as orgs  # noqa: PLC0414


def inspect(name, data):
    msg = contract.parse_message(sandbox.file_to_eml(name, data))
    return attachment.make_analyzer().analyze(msg, contract.AnalysisContext())


def zipped(name, content):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, content)
    return stream.getvalue()


@pytest.mark.parametrize("limit,value", [("MAX_DEPTH", 1), ("MAX_MEMBERS", 1), ("MAX_EXPANDED", 48)])
def test_archive_limits(monkeypatch, limit, value):
    monkeypatch.setattr(attachment, limit, value)
    signals = inspect("box.zip", zipped("inner.zip", zipped("note.txt", b"x" * 128)))
    assert any(s.not_analysed and "limit" in (s.evidence + s.explanation) for s in signals)


def test_signatures_and_fixture_signals():
    assert {"archived_executable", "extension_mismatch"} <= {s.name for s in inspect("a.zip", zipped("notes.pdf", b"MZ sample"))}
    assert "double_extension" in {s.name for s in inspect("notes.pdf.exe", b"MZ sample")}
    assert "pdf_active_action" in {s.name for s in inspect("notes.pdf", b"%PDF-1.4 /JavaScript")}
    for fixture, expected in [("eicar", "eicar"), ("password_zip", "encrypted_archive"), ("benign_attachment", "file_hash")]:
        assert expected in {s.name for s in inspect("mail.eml", load(fixture))}


def test_recorded_hash_reputation(monkeypatch):
    digest = hashlib.sha256(b"synthetic").hexdigest()
    monkeypatch.setenv("FAILSAFE_MALWAREBAZAAR_KEY", setting("sandbox_token"))
    monkeypatch.setattr(attachment, "_next_query", 0)
    calls = []

    def recorded(value, key):
        calls.append(value)
        return {"query_status": "ok", "data": [{"sha256_hash": digest}]}

    monkeypatch.setattr(attachment, "_query_hash", recorded)
    assert attachment._intel(digest, True).not_checked
    assert attachment._intel(digest, False).severity == "critical"
    assert attachment._intel(digest, False).not_checked
    assert calls == [digest]


def test_attachment_roles_audit_and_scope(orgs):
    a, b, users, owner_b, _ = orgs

    async def go():
        from app import db

        for slug, user in users.items():
            perms = db.user_permissions(user["id"])
            expected = 200 if "analysis.submit" in perms else 403
            before = len(_audits(a["id"], "sandbox.submit"))
            async with _client(user["id"]) as client:
                old_tab = await client.get("/automation/analyse/attachment")        # v14 A6: a workflow node now
                assert old_tab.status_code == 302 and old_tab.headers["location"] == "/automation/workflow", slug
                result = await client.post("/api/automation/analyse/attachment", **_upload("hello.txt", b"hello"))
                assert result.status_code == expected, slug
            entries = _audits(a["id"], "sandbox.submit")
            assert len(entries) - before == int(expected == 200 and "sandbox.submit" in perms)
            if entries:
                assert entries[0]["detail"] == {"sha256": hashlib.sha256(b"hello").hexdigest()}
        case_id, _ = db.add_automation_case(a["id"], contract.parse_message(load("benign_attachment")).summary(),
                                             source="test", held_message_id=None)
        async with _client(owner_b["id"]) as client:
            result = await client.get(f"/api/automation/cases/{case_id}/runs")
            assert result.status_code == 404
        assert _audits(a["id"], "analysis.attachment") and not _audits(b["id"], "analysis.attachment")

    asyncio.run(go())


@pytest.mark.parametrize("name,data,expected,severity", [
    ("invoice.exe", b"MZ" + b"\x00" * 64, "executable_attachment", "high"),          # review fix: bare program
    ("run.js", b"var s = 1;", "script_attachment", "high"),
    ("payload.ps1", b"Write-Output 1", "script_attachment", "high"),
    ("document.lnk", b"L\x00\x00\x00", "script_attachment", "high"),
    ("disk.iso", b"\x00" * 64, "risky_file_type", "medium"),
])
def test_programs_and_scripts_are_findings_on_their_own(name, data, expected, severity):
    found = {s.name: s.severity for s in inspect(name, data)}
    assert found.get(expected) == severity


def test_script_inside_an_archive_is_found_and_plain_documents_stay_quiet():
    assert "script_attachment" in {s.name for s in inspect("files.zip", zipped("start.vbs", b"x"))}
    quiet = {s.name for s in inspect("report.pdf", b"%PDF-1.4 hello")}
    assert not quiet & {"executable_attachment", "script_attachment", "risky_file_type"}


def test_yara_engines_are_interchangeable_and_missing_engine_is_not_analysed(monkeypatch):
    import sys

    from tests.automation_fixtures import eicar_bytes

    engines = [m for m in ("yara", "yara_x") if __import__("importlib").util.find_spec(m)]
    for engine in engines:                       # whichever engine is installed must load the same rule file
        if engine == "yara_x":
            monkeypatch.setitem(sys.modules, "yara", None)
        rules = attachment.load_rules()
        assert rules is not None, engine
        assert rules(eicar_bytes()) == ["EICAR_Test_File_v1"] and rules(b"harmless text") == []
        monkeypatch.delitem(sys.modules, "yara", raising=False)
    monkeypatch.setitem(sys.modules, "yara", None)
    monkeypatch.setitem(sys.modules, "yara_x", None)
    assert attachment.load_rules() is None
    signals = inspect("notes.txt", b"plain text")
    assert any(s.not_analysed and "yara" in s.evidence.lower() for s in signals)


def test_with_a_yara_engine_a_harmless_attachment_is_released():
    if attachment.load_rules() is None:
        pytest.skip("no YARA engine installed (yara-python or yara-x)")
    from app.automation import playbook

    ctx = contract.AnalysisContext(org_id=0, org_domains=["northwind.example"], brand_names=["northwind"],
                                   internal_names=["Dana Whitfield"], known_sender_domains=set())
    run = playbook.run_playbook(playbook.load_default(), contract.parse_message(load("benign_attachment")), ctx)
    assert (run.triage.verdict, run.triage.recommended_action) == ("false_positive", "release"), run.breakdown
