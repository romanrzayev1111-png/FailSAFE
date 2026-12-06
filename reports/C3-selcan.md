=== REPORT ===

TASK: C3 — Move periodic posture reports and integrations.

BRANCH: `selcan/C3-move-integrations-reports` targets `main` and includes monitor isolation commit `9541677`. Review the monitor isolation draft first. C3 is independent of C1 and C2. The current remote base `dc9b40e` includes Pair A PR #40.

DONE: Moved the posture PDF list and schedule controls to Reports. Moved Telegram and webhook controls to Team & access. Added guarded redirects for the legacy page URLs. Preserved the existing integration PUT, channel test, and periodic PDF download URLs.

DECISIONS: The two forms share an audited PATCH operation that updates only submitted fields. Creating or editing a channel therefore preserves cadence settings. The Reports listing requires report.view and PDF downloads also require report.export. Both configuration forms retain integration.manage.

FILES: `app/db.py`, `app/main.py`, `app/static/integration-settings.js`, `app/templates/account.html`, `app/templates/how_verdicts_work.html`, `app/templates/integrations.html`, `app/templates/periodic_reports.html`, `app/templates/report.html`, `tests/test_posture_schedule.py`, `tests/test_rbac_orgs.py` and this report.

CHANGED TEST EXPECTATIONS: Authorized legacy page requests redirect. Default-role coverage verifies destination access, partial configuration, PDF IDOR and audit events.

TESTS: Normal-environment full pytest finished with 820 passed and 1 skipped in 177.43 seconds. Focused posture schedule, roles, organization isolation and application settings checks passed (25).

SECURITY: Ruff passed. Bandit reported 0 high, 8 medium and 5 low findings on unchanged lines. pip-audit found no known vulnerabilities. Offline verification used a temporary database and synthetic content.

DEMO: Offline Edge at 1440 px verified the Reports and Team & access entry points, downloaded a synthetic PDF and saved a schedule and a channel. No console errors or horizontal document overflow were observed. The local screenshots are `.pytest_cache/c3-periodic-reports.png` and `.pytest_cache/c3-team-integrations.png`.

VERIFIED: Full and focused tests, dependency checks, offline smoke, staged paths, whitespace and secrets review passed.

ISSUES / RISKS: Pair C links belong under Brand protection pending final Pair A/B sidebar coordination. This branch leaves the shared sidebar and Pair A's Automation group untouched. The existing sidebar links continue through guarded redirects. Breach alert removal awaits Raul and Nuray's agreement under B3.

NEXT: Coordinate final navigation and breach alert ownership with Pairs A and B.

=== END ===
