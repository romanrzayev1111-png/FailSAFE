=== REPORT ===
DONE: certificate transparency (crt.sh) now searches brands of 3 letters or more (was 4), so akm.az can use it; 2-letter brands are still refused as too broad
DONE: for brands shorter than 4 letters a CT name counts as containing the brand only when the brand is a whole hyphen-separated part of a label (akm-online.com, pay.akm.net), not inside another word (makmal.az)
FILES: app/lookalike.py, tests/test_lookalike.py, reports/ct-three-letter-brands-aslan.md
VERIFIED: python -m pytest -q -> 871 passed; ruff check (changed files) -> clean; bandit -q -r app -x app/static -> 13 pre-existing; pytest tests/test_appsettings.py -> 7 passed
ISSUES: crt.sh answered HTTP 502 / timed out for every query during this work (also for exact names and long control names), so the live akm.az CT search could not be confirmed yet; FailSafe shows "certificate transparency unavailable" as designed. A "%akm%" substring query may stay slow on crt.sh even when it is up; the 8 s CT timeout keeps that safe.
NEXT: retry the live CT search for akm.az when crt.sh is back; akm.az still needs its FailSafe TXT verification
=== END ===
