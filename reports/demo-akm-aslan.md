=== REPORT ===
DONE: akm.az added to the demo portfolio (Demo-verified, seeded) with its recorded public DNS
DONE: akm.az lookalike check seeded in the demo (110 names checked, 9 high, 3 medium, 2 low)
DONE: akm.az added to the default domain list of scripts/cache_demo.py
FILES: fixtures/demo_cache.json, fixtures/lookalike_cache.json, scripts/demo.ps1, scripts/cache_demo.py, reports/demo-akm-aslan.md
VERIFIED: python -m pytest -q -> 882 passed; scripts\demo.ps1 starts, akm.az appears in Domains and on the Lookalike page with evidence
ISSUES: live mode still needs the akm.az TXT ownership record before akm.az can be added there
NEXT: none
=== END ===
