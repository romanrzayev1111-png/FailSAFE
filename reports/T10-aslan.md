# T10 report

```
=== REPORT ===
DONE:
- app/automation/contract.py: ParsedMessage + one safe .eml parser (size limits, topmost Authentication-Results only, URLs with visible link text, attachments as in-memory bytes)
- Signal (validated, text-only evidence), not_analysed(), Analyzer protocol, AnalysisContext, run_analyzer (deadline, crash/timeout/invalid result -> not analysed), TriageResult
- lookalike_score(domain, org_id, *, org_domains) agreed signature: uses app.lookalike.lookalike_score once Pair C adds it, offline stub until then
- new permissions triage.decide and analysis.submit (backfilled once for existing orgs)
- 10 shared synthetic fixtures in fixtures/automation/ + tests/automation_fixtures.py (EICAR assembled in memory)
- docs/AUTOMATION_CONTRACT.md
FILES: app/automation/__init__.py, app/automation/contract.py, app/rbac.py, docs/AUTOMATION_CONTRACT.md, fixtures/automation/*.eml, tests/automation_fixtures.py, tests/test_automation_contract.py
VERIFIED: pytest tests/test_automation_contract.py -> 33 passed; full suite -> 481 passed. python -m pytest -q -> 601 passed (full suite at the end of T15); ruff check on changed files -> All checks passed; headless Chrome browser check of every Automation page -> loads, works, no console errors
ISSUES: Pairs B and C were not available to review the contract PR; ask them to review before merging
NEXT: T11, T12, T13 (Phase 1)
=== END ===
```
