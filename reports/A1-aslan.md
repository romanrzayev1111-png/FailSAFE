=== REPORT ===
TASK: A1 mailbox intake (v14 Pair A; Roman's card, built by Aslan on the user's request)
BRANCH: aslan/A1-mailbox-intake
DONE: read-only mailbox access is the default for IMAP, Microsoft 365 and Gmail (FAILSAFE_INTAKE_READ_ONLY=1): FailSafe never flags, marks read, relabels, moves or deletes mail; a poll looks at the last FAILSAFE_INTAKE_LOOKBACK_DAYS days (default 7) and downloads only messages it has not taken before
DONE: FailSafe remembers every taken mailbox message (new table automation_mailbox_refs: created, duplicate or rejected), so a message becomes a case once; a message that could not be stored is retried
DONE: dedupe by Message-ID for mailbox sources: same Message-ID, sender domain, recipient and subject is a duplicate even when the provider rewrote headers; SHA-256 dedupe stays; an analyst upload is always a new case
DONE: release on a read-only mailbox is recorded and says to move the message back by hand; FAILSAFE_INTAKE_READ_ONLY=0 keeps the managed mode (mark read, release moves the original)
DONE: Mailbox connection panel on Automation > Cases (automation.manage): source, account, folder, access mode, look-back, last result, and Test connection (POST /api/automation/intake/test) which signs in and opens the folder read-only without reading a message; audited as automation.mailbox_test
DONE: safe error reasons: provider refusals and missing folders are shown in plain words; anything else only as the exception type, never a server answer or a credential
DECISIONS: the existing T11/T28 connectors (IMAP over TLS, Graph, Gmail), poll scheduler, verified-domain check and case creation already covered most of A1, so A1 extends them instead of adding a new module; Junk folder is chosen with the existing FAILSAFE_INTAKE_IMAP_FOLDER / _GRAPH_FOLDER / _GMAIL_LABEL; mail rejected under p=reject never reaches a mailbox, so catching it (FailSafe as MX) is documented as phase 2
FILES: app/automation/intake.py, app/automation/cloud_intake.py, app/db.py, app/main.py, app/templates/automation_cases.html, .env.example, docs/AUTOMATION.md, tests/test_automation_mailbox_intake.py, tests/test_automation_cases.py, tests/test_automation_cloud_intake.py, tests/test_automation_playbooks.py, reports/A1-aslan.md
CHANGED TEST EXPECTATIONS: three older tests of the managed mode (flag as seen, release moves the original) now set FAILSAFE_INTAKE_READ_ONLY=0 because read-only is the new default; the refused-sign-in test now expects the plain reason ("refused the credentials") instead of only the exception type
TESTS: python -m pytest -q -> 831 passed (11 new); ruff check . -> all checks passed; bandit -> 13 findings, all pre-existing; pip-audit -> no known vulnerabilities; tests/test_appsettings.py -> passed
SECURITY: credentials only from the environment; the connection test and errors never show a password, token or server answer; permission matrix (owner/engineer 200, others 403), another organisation's mailbox 403, audit entry per test; read-only mode cannot change the mailbox
DEMO: fresh demo (port 8777): API 124/124, browser 76/76, roles 24/24, 0 server errors; the Cases page shows the Mailbox connection panel
RISKS: not yet tried against a real mailbox provider (needs the team's test domain from Pair B's B1 and an app password or OAuth app); IMAP SEARCH SINCE has day granularity, so the look-back window is at least one full day
NEXT: A4 workflow map (live canvas, edit mode), A5 case reports, A6 Automation cleanup
=== END ===
