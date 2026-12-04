=== REPORT ===
DONE: Added per-organisation Telegram and webhook preferences, environment-only delivery configuration, integration.manage, and a test-message action.
DONE: Added alert rules for verdict regressions, newly active lookalikes, breach notifications and automation phishing spikes. Audited delivery attempts and outcomes, and deduplicated per organisation, channel and event.
DONE: Scheduled weekly and monthly UTC posture PDFs using organisation-scoped verdict, drift, sender inventory, automation, lookalike and breach records. Added authorised downloads and opt-in delivery for newly generated PDFs.
FILES: app/db.py, app/main.py, app/monitor.py, app/posture_schedule.py, app/rbac.py, app/templates/_shell_open.html, app/templates/integrations.html, app/templates/periodic_reports.html, docs/ALERTS_AND_REPORTS.md, tests/test_posture_schedule.py, tests/test_rbac_orgs.py, reports/T33-sevinc.md
VERIFIED: 23 targeted pytest checks passed, including appsettings, the six default roles, PDF download isolation, fake-clock scheduling, duplicate prevention, and mocked success and failure outcomes.
VERIFIED: All 693 full-suite pytest checks passed with external networking blocked and loopback available for the synthetic SMTP test.
VERIFIED: Ruff and diff checks passed. Bandit reported the same five low and eight medium findings as the base branch. pip-audit found no known vulnerabilities in requirements.txt.
VERIFIED: Offline Chrome rendered the integration controls and weekly and monthly PDF download links. Browser smoke used a temporary synthetic database. Delivery tests used mock transports. No actual email, Telegram or webhook messages were sent.
ISSUES: Production endpoint delivery was not exercised. The branch depends on T32 and uses the lookalike event types shared with T31. Combined-branch verification remains pending.
NEXT: Review the local T33 commit and its T32 dependency before publishing.
=== END ===
