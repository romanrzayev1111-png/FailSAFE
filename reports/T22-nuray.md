# T22 report

Author: Nuray (CAPEv2 sandbox adapter, Attachment sandbox tab, tests, setup guide).

```
=== REPORT ===
DONE:
- app/automation/sandbox.py: adapter to a self-hosted CAPEv2 sandbox on a separate isolated VM (REST API only; FailSafe never opens or runs a file)
- off by default; configured only from the environment (FAILSAFE_SANDBOX_URL / _TOKEN / _WAIT_SECONDS / _HTTP_TIMEOUT / _MAX_MB / _MAX_FILES); URL must be http(s) with no credentials, so no user can point the server elsewhere (no SSRF through the UI)
- flow: find an earlier report by SHA-256 (no resubmission) -> submit -> poll status -> JSON report; every answer size-capped and shape-checked
- report -> Signals: sandbox score >= 8 critical +60 (explanation says the sandbox observed the behaviour; evidence lists the CAPE signatures that drove the score), >= 5 high +35, >= 2 medium +15, below 2 "no harmful behaviour observed, not proof of safety" 0; processes, defanged network IOCs and dropped files (name + sha256) as 0-point context, so nothing is counted twice
- sandbox off, misconfigured or unreachable -> not_checked; report not ready in time, failed task, refused token, error or unreadable answer -> not_analysed (never released automatically)
- interface for T21 (Raul): sandbox.analyse_attachments(attachments, ctx, analyzer=None) -> list[Signal]; also SandboxAnalyzer (Analyzer protocol, make_analyzer()) and map_report(); app/automation/attachment.py not created or touched
- AI hook only: sandbox.analyst_summary_input(signals) returns text-only findings for a later summary; it calls no model (provider not decided)
- new permission sandbox.submit (default: Org owner, Security engineer; backfilled to existing orgs' system roles)
- standalone tab Automation > Attachment sandbox (/automation/analyse/sandbox): upload any file, or an .eml to check all its attachments; needs analysis.submit AND sandbox.submit, checked server-side on page and API; one audit entry "sandbox.submit" per file sent (sha256, size, task id; no file name, no content) in the submitter's org; nothing else stored
- generic tab options so the T21 attachment tab can reuse or absorb this tab: ANALYSER_TABS "input": "file" (any file is wrapped into a message) and "perm" (extra permission)
- docs/SANDBOX_SETUP.md: dedicated host, guest snapshot reverted after every run, no or controlled egress (sinkhole), one-way network isolation from FailSafe, who may submit, retention and privacy, how to connect FailSafe, checklist, scoring table
FILES:
- new: app/automation/sandbox.py, tests/test_automation_sandbox.py, fixtures/automation/sandbox/cape_report_benign.json, fixtures/automation/sandbox/cape_report_eicar.json (synthetic, .example domains, RFC 5737 addresses), docs/SANDBOX_SETUP.md, reports/T22-nuray.md
- SHARED files changed (please review): app/rbac.py (sandbox.submit: ALL_PERMISSIONS, group text, security_engineer default, BACKFILL_PERMISSIONS), app/main.py (import, ANALYSER_TABS "sandbox", _tool_input file input + MAX_TOOL_FILE_BYTES, extra-permission check in the two tab routes, sandbox.submit audit loop), app/templates/automation_tool.html (file-only form, null-safe text field), app/templates/_shell_open.html (sidebar link), .env.example (FAILSAFE_SANDBOX_* with empty token), tests/appsettings.py + tests/appsettings.test.example.json (new key sandbox_token), docs/AUTOMATION.md (tab, analyser, API and role rows), CLAUDE.md (tree lines)
VERIFIED:
- python -m pytest -q -> 652 passed, 2 failed (both already failing on the base branch, see ISSUES); tests/test_automation_sandbox.py -> 39 passed, fully offline (fake CAPE answering from recorded synthetic reports; benign + EICAR only)
- ruff check on changed files -> all checks passed (app/main.py keeps its one pre-existing I001)
- bandit -q -r app -x app/static -> Low 5 / Medium 8 / High 0, same as the base branch; 0 findings in sandbox.py
- pip-audit -r requirements.txt -> no known vulnerabilities; no new dependency (standard-library urllib)
- secrets: tests/test_appsettings.py passed; the API token in tests comes from tests/appsettings.test.json; staged diffs checked
- security tests: permission matrix over the 6 default roles plus a custom role with analysis.submit but no sandbox.submit (403); cross-org audit isolation; EICAR bytes never reach evidence or the API response
- live app on an isolated test DB with a local fake CAPE API (recorded reports, runs nothing): tab loads, text file -> no detections, EICAR .eml -> critical +60 with its signatures, read_only and soc_analyst 403, security_engineer 200, audit rows hash-only in the right org, no server errors
ISSUES:
- visual browser check done by hand (Nuray): an .eml with an attachment shows sandbox_no_detections and sandbox_processes, the sidebar link works, no errors; breakpoints 1280 and 2560 px not checked
- CAPE endpoints follow the CAPEv2 apiv2 layout but were not tried against a real CAPE (no sandbox VM yet); verify per docs/SANDBOX_SETUP.md section 5
- a CAPE analysis takes minutes, one run waits FAILSAFE_SANDBOX_WAIT_SECONDS (15): the first run of a new file usually ends "not ready" (not_analysed -> review); a rerun finds the report by hash. Background waiting belongs to Phase 2
- the playbook does not run the sandbox yet (KNOWN_ANALYSERS unchanged); Phase 2: T21 calls sandbox.analyse_attachments() and the caller audits analyzer.submissions
- pre-existing, not from T22: tests/test_automation_header.py::test_received_chain_missing_too_long_and_backwards and ::test_message_id_missing_and_unrelated fail on Linux because fixtures/automation/*.eml are stored with LF endings and the tests search for CRLF (they pass on Windows, where git converts to CRLF); a .gitattributes rule such as "*.eml eol=crlf" would fix it
- T24 (sender_domain tab) lives on another branch: expect a small merge conflict in ANALYSER_TABS and the sidebar when both reach main
NEXT: T21 (Raul) calls the sandbox from the attachment analyser; Phase 2 playbook integration and background waiting for slow reports; AI summary of sandbox findings once the team picks the provider; Phase 3 workflow-map nodes and shadow-mode evaluation
=== END ===
```

## Review (Aslan, 2026-12-03)

Reviewed on `aslan/T22-attachment-dynamic-review`, on top of Nuray's commits (hers are unchanged).

- **Accepted as built:** the adapter only talks to the sandbox's REST API, and its URL is set only in the environment.
  Responses are size-capped, network indicators are defanged, and evidence never contains file content.
  `sandbox.submit` is a separate permission checked together with `analysis.submit`. Each submission is audit-logged
  by hash only. The test token comes from the git-ignored settings file.
- **Fixed:** the task card says "timeouts → not analysed", but an HTTP request that timed out was classed as
  "unreachable" and reported as `not_checked` (0 points, no review). A configured sandbox that stops answering is now
  `not_analysed`. Connection refused, DNS failure and the sandbox switched off are still `not_checked`. Regression test:
  `test_request_timeout_is_not_analysed_not_not_checked`.
- **Fixed:** `.gitattributes` now keeps `*.eml` fixtures at CRLF on every OS, so the two header tests noted above also
  pass on Linux.
- **Merged** the new `main` (T10–T15, T24 and the QA fixes) into the review branch. Conflicts in `ANALYSER_TABS`, the
  sidebar and `docs/AUTOMATION.md` were resolved by keeping both the Sender domain and Attachment sandbox entries.
- Full suite: 677 passed. ruff and bandit: 0 findings in `sandbox.py`.
