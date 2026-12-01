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
VERIFIED: pytest tests/test_automation_contract.py -> 33 passed; full suite -> 481 passed. python -m pytest -q -> 608 passed (full suite on the top branch); ruff check on changed files -> All checks passed; headless Chrome browser check of every Automation page -> loads, works, no console errors
ISSUES: Roman pushed a separate T10 draft (origin/aslan/T10-analyser-contract); the team kept this one (branch aslan/T10-analyser-contract-v2) after adding the safety parts the draft had: not_checked signal, payload guard on evidence, TriageResult invariants, timeout cap, MIME-part limit, mailto links, StubAnalyzer. Pairs B and C should review the contract PR before merging
NEXT: T11, T12, T13 (Phase 1)
=== END ===
```
