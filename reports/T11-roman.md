# T11 report

```
=== REPORT ===
DONE:
- intake rules: only mail that failed SPF, DKIM or DMARC and is addressed to a verified org domain
- IMAPS quarantine-mailbox poller (credentials only from env, TLS verified, UID-validated, background task + 'check now'), Mailbox protocol for later Graph/Gmail/milter
- cases stored on top of the hold queue (raw mail stored once, retention reused), hold-queue 'Open as Automation case', hold queue defers decisions to the case
- Cases tab: queue with status filters, verdict, score, analyst assignment, history, headers, preview, human decision (block/release/review)
- per-org intake switch, /api/automation/stats for Pair C (blocked/released/reviewed, engine-vs-human FP/FN)
FILES: app/automation/intake.py, app/db.py, app/main.py, app/templates/automation_cases.html, app/templates/_shell_open.html, app/templates/hold_queue.html, app/static/failsafe.css, .env.example, tests/test_automation_cases.py, tests/test_rbac_orgs.py
VERIFIED: pytest tests/test_automation_cases.py -> 21 passed (mocked IMAP, permission matrix, IDOR); full suite -> 502 passed. python -m pytest -q -> 601 passed (full suite at the end of T15); ruff check on changed files -> All checks passed; headless Chrome browser check of every Automation page -> loads, works, no console errors
ISSUES: Microsoft Graph / Gmail API intake documented as later options, not built; tests/test_rbac_orgs.py now expects the new Automation sidebar link instead of /planned/automation
NEXT: T12 header analysis
=== END ===
```
