=== REPORT ===
DONE: Added per-organisation Telegram and webhook preferences, environment-only delivery configuration, integration.manage, and a test-message action.
DONE: Added alert rules for verdict regressions, newly active lookalikes, breach notifications and automation phishing spikes. Audited delivery attempts and outcomes, and deduplicated per organisation, channel and event.
DONE: Scheduled weekly and monthly UTC posture PDFs using organisation-scoped verdict, drift, sender inventory, automation, lookalike and breach records. Added authorised downloads and opt-in delivery for newly generated PDFs.
FILES: app/db.py, app/main.py, app/monitor.py, app/posture_schedule.py, app/rbac.py, app/templates/_shell_open.html, app/templates/integrations.html, app/templates/periodic_reports.html, docs/ALERTS_AND_REPORTS.md, tests/test_pair_c_integration.py, tests/test_posture_schedule.py, tests/test_rbac_orgs.py, reports/T33-sevinc.md
VERIFIED: 23 targeted pytest checks passed, including appsettings, the six default roles, PDF download isolation, fake-clock scheduling, duplicate prevention, and mocked success and failure outcomes.
VERIFIED: All 693 full-suite pytest checks passed with external networking blocked and loopback available for the synthetic SMTP test.
VERIFIED: Ruff and diff checks passed. Bandit reported the same five low and eight medium findings as the base branch. pip-audit found no known vulnerabilities in requirements.txt.
VERIFIED: Offline Chrome rendered the integration controls and weekly and monthly PDF download links. Browser smoke used a temporary synthetic database. Delivery tests used mock transports. No actual email, Telegram or webhook messages were sent.
VERIFIED: Applied T31's changes to an isolated checkout of T33 and its T32 dependency. Existing sorted imports resolved the only overlapping patch context. All 704 combined pytest checks passed with external networking blocked. The integration test verified scoring, persisted lookalike and breach alerts, delivery deduplication and cross-org PDF isolation.
VERIFIED: Offline Chrome rendered candidate history, Credential leaks, integration settings and periodic report download links from the combined checkout. Ruff passed for the changed Python files. Combined Bandit findings matched the prior audit, and pip-audit found no known vulnerabilities.
ISSUES: Production endpoint delivery and live provider discovery were outside the offline verification run. The task branches were kept separate.
NEXT: Review the local T33 commit and its T32 dependency before publishing.
=== END ===
