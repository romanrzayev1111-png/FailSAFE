=== REPORT ===
TASK: QA fixes after A2/A3
BRANCH: aslan/qa-fixes-origin
DONE: write requests (POST/PUT/PATCH/DELETE) from another site are refused on every route: browser Sec-Fetch-Site "cross-site", an Origin that is not this server's host (Host or X-Forwarded-Host), or Origin "null" -> 403 "cross-site request refused"; before this a foreign Origin with a valid CSRF token was accepted
DONE: analysis tabs report an analyser that only returned "not checked" findings (e.g. the AI analyst when it is off) as status not_checked instead of ok
DECISIONS: requests without an Origin header (scripts) still pass this check and need the CSRF token as before; the status change is made only in the analysis tab response, not in run_analyzer, because the playbook retries every run whose status is not ok
FILES: app/auth.py, app/automation/contract.py, app/main.py, docs/DEPLOYMENT.md, tests/test_auth.py, tests/test_automation_content_ai.py, reports/qa-fixes-origin-aslan.md
CHANGED TEST EXPECTATIONS: none
TESTS: python -m pytest -q -> 820 passed (11 new: same-origin rule x10, cross-site writes refused with a valid CSRF token; content tab AI status); ruff check . -> all checks passed; bandit -> 13 findings, all pre-existing; tests/test_appsettings.py -> passed
SECURITY: CSRF defence in depth; deployment note: a reverse proxy must pass the original host (nginx proxy_set_header Host $host)
DEMO: fresh demo (port 8777): API pass 124/124, browser pass 76/76, roles 24/24, 0 server errors (outdated QA expectations updated: analysers now installed, audit API path, the 403 the browser logs for refused roles)
RISKS: a reverse proxy that rewrites Host without X-Forwarded-Host would refuse writes until configured as documented
NEXT: README refresh, then A5 case reports
=== END ===
