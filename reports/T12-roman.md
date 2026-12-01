# T12 report

```
=== REPORT ===
DONE:
- app/automation/header.py: auth results + alignment, mailing-list reassurance, Return-Path and Reply-To mismatch, display-name impersonation (people, brand), address in display name, Received chain (missing/too long/backwards), Message-ID, first-time sender, sender lookalike
- Header analysis tab (/automation/analyse/header): paste headers or upload .eml, nothing stored, audit with hash only
- generic standalone-tab registry ANALYSER_TABS for Pair B's tabs
FILES: app/automation/header.py, app/main.py, app/db.py, app/templates/automation_tool.html, app/templates/_shell_open.html, tests/test_automation_header.py
VERIFIED: pytest tests/test_automation_header.py -> 22 passed (one fixture test per signal); full suite -> 523 passed. python -m pytest -q -> 601 passed (full suite at the end of T15); ruff check on changed files -> All checks passed; headless Chrome browser check of every Automation page -> loads, works, no console errors
ISSUES: lookalike_score uses the stub until Pair C's T31 lands
NEXT: T13 content analysis + AI
=== END ===
```
