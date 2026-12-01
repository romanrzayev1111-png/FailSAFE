# T24 report

Author: Nuray (sender domain analyser, tab, tests). Review fixes: Aslan (merge with the team stack, test settings,
badge colour, docs, this report).

```
=== REPORT ===
DONE:
- app/automation/sender_domain.py: sender domain analyser plugged into the playbook engine (make_analyzer)
- uses FailSafe's own audit engine for the From domain's DMARC posture: spoofable +10, monitoring only +5, enforcing domain whose mail failed DMARC +15, weak enforcement +3, protected -5
- uses sender reputation: young domain +25, recent +10, established -5, TLD on the risk feed +10, blocklisted +35 (blocklists opt-in)
- uncommon TLD hint +5 (reserved .example/.test names never count)
- lookalike and first-seen shown with 0 points, because header analysis already scores them (no double counting)
- unavailable parts (offline, no DNS, not configured) are listed in one not_checked signal, so they never block a release
- standalone tab /automation/analyse/sender_domain: type a domain or e-mail address, or upload an .eml (permission analysis.submit)
- review: merged aslan/team-workflow-docs (team rules, git-ignored test settings, bandit fixes); test key now from tests/appsettings.test.json
- review: tool badge colour follows the most serious finding, not only the total (a high lookalike worth 0 points showed green)
- review: docs/AUTOMATION.md, CLAUDE.md tree and README module tour describe the new analyser
FILES: app/automation/sender_domain.py, app/main.py, app/templates/_shell_open.html, app/templates/automation_tool.html, tests/conftest.py, tests/test_automation_sender_domain.py, tests/test_automation_playbooks.py, docs/AUTOMATION.md, CLAUDE.md, README.md, reports/T24-nuray.md
VERIFIED: python -m pytest -q → 634 passed; ruff on changed files → all checks passed; bandit -r app → 13 findings, all already on main, 0 new; pip-audit → no known vulnerabilities; secret check (tests/test_appsettings.py + diff) → clean; headless Chrome on the tab (github.com, a lookalike, invalid input) and the Playbooks page → works, no console errors
ISSUES: in a live (online) run every case now does the DNS audit and an RDAP lookup for the sender domain, which adds up to a few seconds per message (offline demo: instant, shown as not checked); enforced_domain_failed (+15) partly overlaps header analysis' auth_dmarc (+15) for the same DMARC failure. It is extra evidence (the owner enforces), but the team should agree on the weight during shadow-mode evaluation
NEXT: T21 attachment static and T23 URL analysis (Raul), T22 sandbox adapter (Nuray); Phase 3 shadow-mode evaluation
=== END ===
```
