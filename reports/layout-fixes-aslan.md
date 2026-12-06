=== REPORT ===
DONE: Cases page: the AI analyst checkbox labels wrap again (the wrap rule was left on the old Playbooks panel #pb-ai when A6 moved AI settings to Cases); the whole page scrolled sideways at 1280 and 1440 px (scrollWidth 1460 at 1280); now it fits
DONE: Hold queue table: the sender domain under the From name is cut with an ellipsis (full name on hover), as on the Cases page; before, long domains ran into the To column
FILES: app/static/failsafe.css, app/templates/automation_cases.html (css cache version), app/templates/hold_queue.html, tests/test_automation_cases.py, reports/layout-fixes-aslan.md
VERIFIED: python -m pytest -q -> 877 passed; tests/test_appsettings.py -> 7 passed; headless Chrome on the demo at 1280 and 1440 px: Cases page scrollWidth equals the viewport, no hold queue cell text past its cell, upload controls (B2) on hold queue, cases and senders: 13/13 checks
ISSUES: none (found while checking B2 #46; neither problem came from B2)
NEXT: none
=== END ===
