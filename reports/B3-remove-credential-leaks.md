=== REPORT ===
TASK: B3
BRANCH: raul/B3-remove-credential-leaks
DONE: Remove Credential leaks routes, navigation, template, permission, environment flag, breach alerts, periodic report section, documentation, and synthetic fixtures.
DECISIONS: Drop obsolete storage at schema initialisation and remove the obsolete grant from all roles. Retain existing audit history.
FILES: .env.example, README.md, app/db.py, app/leak_monitor.py, app/main.py, app/posture_schedule.py, app/rbac.py, app/templates/_shell_open.html, app/templates/credential_leaks.html, app/templates/how_verdicts_work.html, docs/ALERTS_AND_REPORTS.md, docs/LEAK_MONITORING.md, docs/screenshots/credential-leaks.png, tests/test_leak_monitor.py, tests/test_pair_c_integration.py, tests/test_posture_schedule.py, tests/test_rbac_orgs.py, tests/test_ui_overview.py, tests/test_ui_v2.py, this report.
CHANGED TEST EXPECTATIONS: Retired endpoints return 404 for all six default roles. The idempotent migration removes legacy data and grants. Three remaining alerts produce six deliveries across Telegram and webhook.
TESTS: 850 passed, 1 skipped. Ruff, credential checks, and diff checks passed. Bandit reported no high findings and eight existing medium findings.
SECURITY: Remaining permissions, organisation scoping, notification delivery and audit logging retain their previous behaviour.
DEMO: Passed in Brave as testadmin. The Credential leaks link is absent from the sidebar and its row is absent from the How verdicts work table. The standalone Lookalike link and Automation Workflow map remain. ASGI tests cover the retired routes.
RISKS: pip-audit could not reach PyPI. GitHub HTTPS is unreachable from this workspace. The base is 41c33d1, the last verified upstream main.
NEXT: When B4 lands, merge updated main and remove the empty sidebar group if needed, preserving the standalone Lookalike domains link. Publish the draft PR when GitHub access is restored.
=== END ===
