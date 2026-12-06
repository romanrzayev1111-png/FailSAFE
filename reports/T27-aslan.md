=== REPORT ===
DONE: slow sandbox reports are checked in the background: a task not ready during a case run is remembered (automation_sandbox_pending) and the case history says sandbox_waiting
DONE: background job (only when a sandbox is configured, every FAILSAFE_SANDBOX_CHECK_SECONDS, default 60): report ready -> the playbook runs again on the case (trigger sandbox.report, audited as automation.sandbox_report); case already closed -> history note only; failed analysis -> sandbox_failed; no report after 6 hours -> sandbox_expired, case stays in review; sandbox unreachable -> tasks keep waiting
DONE: inside a playbook run the sandbox waits at most 5 s, so the attachment analyser can no longer time out (and lose its static findings) while a slow sandbox works
FILES: app/automation/sandbox.py, app/db.py, app/main.py, tests/test_automation_sandbox_background.py, .env.example, docs/AUTOMATION.md, reports/T27-aslan.md
VERIFIED: python -m pytest -q -> 757 passed (9 new, stateful fake CAPE API, recorded EICAR report: wait and remember, report arrives and the case is re-scored to block without a second submission, closed case only noted, failed analysis, unreachable sandbox, expiry after 6 h, no sandbox configured, organisation scoping, wait fits the analyser budget); ruff check . -> all checks passed; bandit -> 13 findings, all pre-existing; tests/test_appsettings.py -> passed
ISSUES: no real CAPE sandbox was used (none exists yet); a manual re-run while a report is still pending submits nothing new only once the task has finished (the search by hash finds finished tasks only)
NEXT: T28 Microsoft Graph and Gmail intake
=== END ===
