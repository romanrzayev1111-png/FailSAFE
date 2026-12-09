=== REPORT ===
DONE: The demo portfolio now has four real domains only: innoway.az, paypal.com, bakcell.com, pashabank.az (posture from the recorded public DNS cache), plus the fictional northwind.example used by the sample DMARC reports and the sample emails.
DONE: Recorded live lookalike scans for bakcell.com (160 names) and pashabank.az (231 names) in fixtures/lookalike_cache.json; the existing innoway.az and paypal.com entries are unchanged. demo.ps1 seeds a lookalike check for all four domains.
DONE: demo.ps1 turns mail intake on (shadow mode on) for the demo organisation only, so "Load demo messages" works on a fresh demo. Before, it returned 409 "mail intake is off" until someone ticked the intake box. Real organisations keep intake off by default.
FILES: scripts/demo.ps1, fixtures/lookalike_cache.json, reports/demo-domains-aslan.md
VERIFIED: python -m pytest -q -> 882 passed; tests/test_appsettings.py -> 7 passed; diff has no credential.
VERIFIED: demo.ps1 on a fresh demo: /domains lists the four domains; detail and lookalike results load for each; Overview, Senders, Monitoring, Reports, Automation pages, Integrations and Quick check return 200; Load demo messages creates 9 cases with verdicts (phishing, suspicious, false positive); case reports and the workflow map open.
ISSUES: The posture data for the four domains is the recorded cache from 2026-11-20; a live Quick check today may differ if a domain changed its DNS since then.
NEXT: none
=== END ===
