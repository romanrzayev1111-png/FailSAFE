=== REPORT ===
DONE: Added static attachment inspection to the playbook and the Attachment analysis tab. Inspects signatures, misleading names, SHA-256, PE import hashes, ZIP members, VBA, PDF action names and versioned YARA rules. Known EICAR and reputation hits trigger R1.
DONE: Reused T22 for isolated sandbox analysis. The standalone tab checks sandbox.submit before sending a file. Each new submission writes its hash to the submitting organisation's audit log, including playbook submissions.
FILES: app/automation/attachment.py, app/automation/rules/attachment-v1.yar, app/automation/sandbox.py, app/main.py, app/templates/_shell_open.html, requirements-optional.txt, tests/test_attachment.py, tests/test_automation_playbooks.py, reports/T21-raul.md
VERIFIED: The baseline passed all 704 tests. The task suite passed 710 tests without oletools, yara-python or pefile. The six attachment tests also passed with optional libraries available. Ruff and the credential tests passed. Bandit reported the existing five low and eight medium findings. pip-audit found no known vulnerabilities in requirements.txt.
VERIFIED: Headless Chromium submitted the encrypted ZIP mail fixture through the standalone page, displayed findings and reported no console errors. Tests exercised expansion, member and depth limits, role permissions, cross-org access, hash-only auditing and offline hash reputation.
ISSUES: ZIP is the supported archive container. Recognised RAR, 7-Zip and gzip inputs report incomplete analysis. PDF inspection identifies action names in the file bytes. Live intelligence and live CAPE submissions were not used. The existing sandbox tab is retained pending Aslan's decision.
NEXT: Aslan reviews this draft. T23 proceeds independently from main.
=== END ===

The opt-in MalwareBazaar lookup requires FAILSAFE_MALWAREBAZAAR_KEY and an online analysis context. Requests send SHA-256 only to the fixed HTTPS API, with a three-second timeout and a process-wide limit of one request per 15 seconds. The community service is subject to fair-use terms. Commercial use may require a subscription. [MalwareBazaar API](https://bazaar.abuse.ch/api/)
