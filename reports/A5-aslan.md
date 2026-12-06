=== REPORT ===
TASK: A5 case reports (v14 Pair A, Roman + Aslan; built by Aslan)
BRANCH: aslan/A5-case-reports (stacked on aslan/A4-workflow-map, PR #38, which is stacked on #37)
DONE: report builder app/automation/report.py: summary (TP / FP / REVIEW, verdict, score, rule, why, engine action, shadow mode), recommended actions for the outcome and the evidence, IOC table (type, defanged value, where found, VirusTotal / sandbox reputation or "not checked"), timeline of the run (node, result, branch, start, duration, points), findings per node with evidence and explanation, analyst decision and note
DONE: IOCs come from the run's IOC node; when the workflow has no IOC node (or the run is older) they are collected from the stored message
DONE: Case reports page /automation/reports with filters (verdict incl. "not analysed", received from / until, sender domain with subdomains) and GET /api/automation/reports
DONE: report page /automation/reports/{id} and GET /api/automation/cases/{id}/report; PDF (fpdf2) and JSON export with ?format=pdf|json (report.export), audited as automation.report_export
DONE: sidebar link "Case reports" in the Automation group (A6 tidies the group)
DECISIONS: one module for the report (pure: no database, no network); the page and the PDF show only defanged indicators, the JSON keeps the raw value next to the defanged one for tools; exports need both automation.view and report.export, so the SOC analyst (no automation access) cannot export case data
FILES: app/automation/report.py, app/db.py (list_case_reports), app/main.py, app/templates/automation_reports.html, app/templates/automation_report.html, app/templates/_shell_open.html, app/static/failsafe.css, docs/AUTOMATION.md, CLAUDE.md, tests/test_automation_case_reports.py, reports/A5-aslan.md
CHANGED TEST EXPECTATIONS: none
TESTS: python -m pytest -q -> 845 passed (7 new: a TP report lists every IOC of the message and every node finding, report without a run, reputation lines and flagged-IOC action, PDF with characters the core fonts cannot print, list filters and report page (defanged only), export permissions/audit/IDOR, IOC fallback without an IOC node); ruff -> all checks passed; bandit -> 13, all pre-existing; tests/test_appsettings.py -> passed
SECURITY: view needs automation.view, export also report.export (owner, engineer, SOC admin yes; read-only no; analyst and sys admin no access); another organisation's case 404 everywhere; filter values validated (dates, outcome, domain characters; LIKE wildcards escaped); every export audited; Jinja autoescaping on the page; no clickable indicator
DEMO: fresh demo (port 8777): API 124/124, browser 76/76, roles 24/24, workflow map 8/8, case reports 6/6 (list, TP filter, report page without clickable IOCs, PDF download, auditor without export), 0 server errors; the PDF was rendered and checked page by page
RISKS: reports always show the latest run; earlier runs stay visible on the workflow map and in the case
NEXT: A6 Automation cleanup
=== END ===
