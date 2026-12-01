# T15 report

```
=== REPORT ===
DONE:
- Workflow map tab: playbook view and per-case run view (intake -> parse -> analysers in parallel with status, duration, findings, points -> score -> decide -> act), run selector
- clicking an analyser node opens that case's findings for the analyser; Cases dialog links to the map
- README, docs/AUTOMATION.md, ARCHITECTURE.md, FAILSAFE_TEAM_WORKFLOW.md and CLAUDE.md updated for the team; screenshots added
FILES: app/templates/automation_workflow.html, app/main.py, app/templates/automation_cases.html, app/templates/_shell_open.html, app/static/failsafe.css, tests/test_automation_workflow.py, README.md, CLAUDE.md, FAILSAFE_TEAM_WORKFLOW.md, docs/*, requirements-optional.txt
VERIFIED: pytest tests/test_automation_workflow.py -> 2 passed; full suite -> 601 passed; browser check (headless Chrome, 9 pages) -> no console errors. python -m pytest -q -> 601 passed (full suite at the end of T15); ruff check on changed files -> All checks passed; headless Chrome browser check of every Automation page -> loads, works, no console errors
ISSUES: bandit -r app -> 13 findings, all pre-existing on main (0 new; the automation SQL builders are marked nosec B608 with a reason); pip-audit -r requirements.txt -> no known vulnerabilities; 7 ruff errors already on main in files not touched (collector.py, dmarc.py, lookalike.py, main.py import order, two tests)
NEXT: Pair B: T21-T24 analysers plug into the engine; Phase 3: run shadow mode on real traffic and switch to live when FP/FN rates are acceptable
=== END ===
```
