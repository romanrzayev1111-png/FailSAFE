=== REPORT ===
TASK: C1 live acceptance (lookalike discovery against the team's real domain), run by Aslan
BRANCH: aslan/C1-live-acceptance
DONE: live run of the real lookalike engine against akm.az (the hackathon domain the team uses), live DNS from the public resolvers, crt.sh enabled (approved by Aslan)
DONE: result of the final two runs (identical): 110 candidates checked, 14 resolve (9 HIGH, 3 MEDIUM, 2 LOW), 95 do not resolve, 1 check failed (akm.net: NS timeout and SERVFAIL)
DONE: HIGH (can send or receive email): akm.com, akm.io, akm.info, akm.xyz, ikm.az, amm.az, akj.az, akk.az, akm-online.com; MEDIUM (web address only): akm.org, okm.az, aim.az; LOW (null MX and 'v=spf1 -all', set up to send and receive no email): akm.co, akmaz.com
DONE: fixed three problems the live run showed (they did not appear with cached data): (1) the 2 s DNS timeout made about a third of real names "check failed"; now 5 s per query and one retry of a timed-out query; (2) a name whose A/AAAA/MX already answered NXDOMAIN was "check failed" when NS timed out; one NXDOMAIN now proves the name does not exist; (3) a resolving name whose MX or TXT lookup timed out was rated LOW with "no usable mail records"; it is now MEDIUM and says its mail records could not be checked (scan again later)
DECISIONS: certificate transparency stays off for akm.az: the brand "akm" has 3 letters and the existing rule refuses a crt.sh query that broad ("certificate transparency query too broad"); the DNS check is the acceptance evidence. akm.az is not verified in FailSafe (that needs a TXT record in akm.az's DNS), so the run used the engine (app.lookalike.scan) directly instead of the page
FILES: app/lookalike.py, tests/test_lookalike.py, reports/C1-live-acceptance-aslan.md
CHANGED TEST EXPECTATIONS: none; four new tests (NXDOMAIN wins over a timeout, failed mail lookups are never reported as "no mail", a timed-out lookup is retried once, DNS timeout at least 5 s)
TESTS: python -m pytest -q -> 869 passed; ruff -> all checks passed; bandit -> 13, all pre-existing; pip-audit -> no known vulnerabilities; tests/test_appsettings.py -> passed
SECURITY: read-only DNS queries only; no route or permission change; no network in tests; the wording rule holds (resolves / does not resolve)
DEMO: fresh demo (port 8777): Pair C 17/17, API 124/124, browser 56/56, roles 18/18, workflow map 8/8, reports 6/6, 0 server errors
RISKS: a full scan now takes about 35 s live instead of about 20 s (monitoring allows 180 s); results for other domains depend on public resolver load
NEXT: verify akm.az in FailSafe (TXT record) to run it from the Lookalike domains page and the monitor; Pair B sidebar rename and breach-notice removal (B3)
=== END ===
