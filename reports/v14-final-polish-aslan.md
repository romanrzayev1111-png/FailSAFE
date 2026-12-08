# v14 final polish (Aslan)

Last pass before the presentation: a check of every v14 task card (A1–A6, B1–B4, C1–C3) against `main`, fixes for
what was still open, and a full QA crawl.

=== REPORT ===
DONE: a DMARC failure is scored once: the header analysis counts it (auth_dmarc, 15 points); the sender-domain finding "enforced_domain_failed" stays as evidence with 0 points (it added another 15 for the same failure)
DONE: /planned/integrations, the last "Planned" placeholder, now redirects to Team & access -> Integrations (C3: old URLs redirect); the permission check before the redirect is unchanged
DONE: scripts/live.ps1: live start for real domains (real DNS, live TXT verification, crt.sh for the domains in -CtDomains, default akm.az) on live.db, which it never resets, so a domain's TXT value stays the same between runs (demo.ps1 resets its domains on every start)
DONE: demo.ps1 on-stage checklist lists the Lookalike domains, Cases (Load demo messages), Workflow map and case Reports pages
DONE: README: rows for B1-B4 and C1-C3, new locations of Lookalike domains, Integrations and Periodic posture reports, the live start script, the live CT status, and a known limitation: live mailbox intake and the external APIs are tested only with recorded responses
FILES: app/automation/sender_domain.py, app/main.py, scripts/demo.ps1, scripts/live.ps1 (new), README.md, tests/test_automation_sender_domain.py, tests/test_ui_v2.py, tests/test_rbac_orgs.py, reports/v14-final-polish-aslan.md
VERIFIED: pytest 882 passed; ruff clean; bandit 13 (all pre-existing); pip-audit no known vulnerabilities; tests/test_appsettings.py passed; no credential in the diff. Fresh demo (port 8777): Pair C 17/17, API 124/124, browser 56/56, roles 18/18, workflow map 8/8, reports 6/6, upload 26/26, hold queue columns 2/2; new crawl of every sidebar link and detail page for all 6 roles at 1280/1440/2560 px: 363/363 with no console errors, failed requests, page overflow or server errors. live.ps1 on a throwaway database: first-run admin login, forced password change, add akm.az (TXT value shown), Verify now -> 422 "Matching TXT token not found at _failsafe-verify.akm.az.", every main page 200
ISSUES: the live end-to-end test from the v14 plan (own domain with a mailbox, DMARC p=quarantine, spoofed test mail -> Junk -> case -> workflow -> report) is not run: the team has no domain with a mailbox FailSafe can read yet; akm.az stays unverified until the organisers publish the TXT record; crt.sh refuses the broad '%akm%' search, so CT shows "unavailable" for akm.az
NEXT: organisers publish _failsafe-verify.akm.az (value from live.ps1's Domains page), then Verify now and Scan now in live.ps1; for the presentation use demo.ps1 for the seeded story and live.ps1 for akm.az
=== END ===
