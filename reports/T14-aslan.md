# T14 report

```
=== REPORT ===
DONE:
- versioned JSON playbooks (default + per-org copy, new version on every save), validation
- engine: analysers in parallel with timeout + retry, not-installed analysers (Pair B) shown but never forced to pass, transparent scoring rules R1-R8, AI can never block or release alone
- shadow mode by default (decide + log), live actions: block keeps evidence 90 days, release moves the original back via the mailbox (IMAP COPY), review; human override with audit flag
- runs stored per case, Playbooks page with rules, shadow-mode FP/FN evaluation, recent runs, JSON editor, AI settings
- mailing-list reassurance signal so the benign forwarded fixture is released, not reviewed
FILES: app/automation/playbook.py, app/automation/playbooks/default.json, app/automation/header.py, app/db.py, app/main.py, app/templates/automation_playbooks.html, app/templates/automation_cases.html, app/templates/_shell_open.html, app/static/failsafe.css, tests/test_automation_playbooks.py, tests/test_automation_header.py, tests/test_automation_cases.py
VERIFIED: pytest tests/test_automation_playbooks.py -> 41 passed (rules, fixtures, timeout/retry, shadow vs live, mocked mailbox release, permissions, IDOR); full suite -> 599 passed. python -m pytest -q -> 608 passed (full suite on the top branch); ruff check on changed files -> All checks passed; headless Chrome browser check of every Automation page -> loads, works, no console errors
ISSUES: eicar and password_zip fixtures go to review until Pair B's attachment analyser adds a critical finding; SOC analyst role still has no automation permissions (earlier deliberate decision) - an admin can grant them
NEXT: T15 workflow map + shadow-mode evaluation with real traffic
=== END ===
```
