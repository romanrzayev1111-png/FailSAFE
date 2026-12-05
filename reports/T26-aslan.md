=== REPORT ===
DONE: the attachment analyser runs the YARA rules with yara-python when installed, otherwise with yara-x (VirusTotal's successor, same rule file, ready-made packages for Python 3.14 on Windows); one-second timeout per file with either engine
DONE: requirements-optional.txt lists yara-x (pip install -r requirements-optional.txt works on Python 3.14 Windows again)
FILES: app/automation/attachment.py, requirements-optional.txt, tests/test_attachment.py, tests/test_automation_playbooks.py, reports/T26-aslan.md
VERIFIED: python -m pytest -q -> 748 passed (2 new: both engines match EICAR and nothing else, missing engine is not_analysed; with an engine installed the harmless attachment fixture is released); ruff on changed files -> all checks passed; pip-audit -r requirements-optional.txt -> no known vulnerabilities
ISSUES: none. Without any YARA engine the behaviour is unchanged (not_analysed, the case goes to review)
NEXT: none
=== END ===
