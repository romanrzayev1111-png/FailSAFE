=== REPORT ===
DONE: Implemented default-off, synthetic verified-domain breach notifications with minimal aggregate metadata.
DONE: Added the Credential leaks page, leak.view permission, audit events, tenant-scoped lookup, and the notification source for T33.
DONE: Documented retention, privacy, and pending production provider verification. Task owner: Selcan. Implemented by Sevinc with Selcan's authorization.
FILES: app/db.py, app/leak_monitor.py, app/main.py, app/rbac.py, app/templates/_shell_open.html, app/templates/credential_leaks.html, docs/LEAK_MONITORING.md, fixtures/automation/breach-notifications.json, tests/test_leak_monitor.py, reports/T32-selcan.md
VERIFIED: 14 targeted pytest checks passed, including appsettings. The full suite passed all 685 tests with external networking blocked.
VERIFIED: Ruff and the diff checks passed. Bandit reported five low and eight medium findings inherited from the base. pip-audit found no known vulnerabilities in requirements.txt.
VERIFIED: Offline Chrome rendered the synthetic notice and password reset and MFA guidance. Route tests confirmed default-off behavior, six-role permissions, isolation, and duplicate prevention.
ISSUES: Live provider verification is pending. Notification delivery is handled through T33.
NEXT: Implement T33 using the persisted organisation-scoped notification IDs.
=== END ===
