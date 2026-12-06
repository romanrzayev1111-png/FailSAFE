=== REPORT ===
TASK: review follow-ups for Pair C (#41 monitor fix, #42 C1, #43 C2), fixed by Aslan
BRANCH: aslan/pairc-followups
DONE: the certificate transparency lookup (C1) uses the standard library (urllib) instead of httpx, which is not in requirements.txt; same limits as before: fixed allow-listed endpoint, proxy variables ignored, redirects refused, at most 1 MiB, one overall deadline, Retry-After honoured; every failure says "certificate transparency unavailable" and never raises
DONE: the monitor timeout (monitor isolation fix) covers only the network scan; the database write starts after the scan was accepted and is awaited to the end, so a write can no longer land after the scan was reported as "timed out"
DONE: the lookalike CSV export (C2) needs report.export like the PDF export (same data, same permission); the Export CSV button is shown only to people who may export
FILES: app/lookalike.py, app/monitor.py, app/main.py, app/templates/_lookalike_results.html, tests/test_lookalike.py, tests/test_lookalike_ui.py, tests/test_monitor.py, reports/pairc-followups-aslan.md
CHANGED TEST EXPECTATIONS: the CT tests fake ct_transport instead of httpx.stream; the role matrix expects 403 on the CSV export for roles without report.export (read-only auditor, system admin)
TESTS: python -m pytest -q -> 865 passed (9 new: CT throttling with Retry-After, six CT failure cases, proxy variables and redirects refused, slow database write not reported as timed out); ruff -> all checks passed; bandit -> 13, all pre-existing; pip-audit -> no known vulnerabilities; tests/test_appsettings.py -> passed
SECURITY: no new route; the CT request stays opt-in (FAILSAFE_LOOKALIKE_CT_PROVIDER and FAILSAFE_LOOKALIKE_CT_DOMAINS), no network in tests; export permission tightened
DEMO: fresh demo (port 8777): Pair C 17/17, API 124/124, browser 56/56, roles 18/18, workflow map 8/8, reports 6/6, 0 server errors; owner sees Export CSV and Export PDF and the CSV downloads; the auditor sees no export button and the CSV export answers 403
RISKS: none known; the live CT check still waits for the team's acceptance domain and provider approval
NEXT: C1 live acceptance; Pair B sidebar rename (Lookalike domains) and breach-notice removal (B3)
=== END ===
