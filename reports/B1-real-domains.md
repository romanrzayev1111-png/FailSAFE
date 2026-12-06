=== REPORT ===
TASK: B1
BRANCH: raul/B1-real-domains
DONE: Use live TXT resolution for ownership checks and periodically recheck verified domains, including domains without watches.
DONE: Show DNS setup help, retry, and last-checked time. Pause the watch when verification is lost and expose app.db.is_verified(domain, org) for mailbox intake.
DECISIONS: FAILSAFE_DEMO_MODE=1 enables demo seeding. Startup in normal mode resets legacy demo verification to pending.
FILES: .env.example, app/auth.py, app/collector.py, app/db.py, app/main.py, app/monitor.py, app/smtp_demo.py, app/templates/domains.html, scripts/demo.ps1, tests/conftest.py, tests/test_rbac_orgs.py, this report.
CHANGED TEST EXPECTATIONS: Mock ownership DNS, exercise missing TXT, lost and restored ownership, and revoke seeded verification when demo mode is off.
TESTS: 858 passed, 1 skipped. Ruff, credential checks, and diff checks passed. Bandit reported no high findings and eight existing medium findings.
SECURITY: Existing route permissions, organisation scoping, and audit events cover add, verify, and remove. Pair A can use the ownership predicate before connecting and polling a mailbox.
DEMO: Passed in Brave as testadmin. Synthetic Domains rows displayed Pending TXT, Not found yet, and Verification lost. Verify now, Retry verification, and Last checked were visible as appropriate. Clicking Retry verification against mocked DNS kept the Not found yet status and advanced Last checked. Live DNS acceptance awaits the approved domain.
RISKS: pip-audit could not reach PyPI. GitHub HTTPS is unreachable from this workspace. The panel instruction still says Verify DNS while the button says Verify now or Retry verification.
NEXT: Verify with the approved domain and open the draft PR when GitHub access is restored.
=== END ===
