=== REPORT ===
DONE: Added the shared lookalike scoring helper for verified organisation domains, including adjacent-character swaps.
DONE: Added passive Certificate Transparency and domain activity discovery from recorded snapshots, with source and web observation evidence.
DONE: Extended scheduled lookalike activity history for MX, SPF, DMARC and observed web availability, and documented the persisted event interface for T33.
DONE: Added Brand protection navigation, verified-domain watch status, risk trends, and activity history. Reused the audited scan and ownership actions.
FILES: app/db.py, app/lookalike.py, app/main.py, app/monitor.py, app/templates/_lookalike_results.html, app/templates/_shell_open.html, app/templates/lookalike.html, docs/AUTOMATION_CONTRACT.md, fixtures/automation/lookalike-discovery.json, tests/test_lookalike_ui.py, tests/test_lookalike_watch.py, reports/T31-sevinc.md
VERIFIED: 197 targeted pytest checks passed, including permissions for all six default roles and organisation isolation for scoring, scans, marks, and trends.
VERIFIED: 687 full-suite pytest checks passed using the existing virtual environment, an isolated database, external networking blocked, and loopback available to the synthetic SMTP test.
VERIFIED: Ruff passed for the changed Python files, all seven appsettings checks passed, and git diff --check passed.
VERIFIED: An authenticated offline Chrome smoke test exercised the watch list, cached scan, passive discovery evidence, risk trends, and ownership marking with no console errors.
ISSUES: Bandit and pip-audit are missing from the virtual environment. No live provider, messaging, webhook, or email service was contacted during feature verification.
NEXT: Complete the security checks before publishing for review. Selcan's authorization for T32 was confirmed by the implementer. T32 and T33 await verification against the Pair C task card. T33 uses the documented event interface.
=== END ===
