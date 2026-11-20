# Project: Email Authentication & Anti-Brand-Spoofing Audit Tool
24-hour hackathon. Solo developer. A working demo is the only goal.

## Git rules
- Commit as the repo owner. NEVER add "Co-Authored-By: Claude",
  "Generated with Claude Code", session links, or any attribution trailer
  to commit messages or PR descriptions. Plain messages only.
- Short imperative subject lines ("add spf lookup counter"). No body unless asked.
- Commit after every step that works. Never commit broken code.

## Stack - fixed, do not deviate
Python 3.11+, FastAPI, uvicorn, dnspython, sqlite3 (stdlib), Jinja2,
Tailwind via CDN, Chart.js via CDN, defusedxml, pytest.

## Hard rules
- NEVER add: React, npm, any build step, Docker, SQLAlchemy, Alembic,
  Celery, Redis, auth/login, cloud deploy config.
- NEVER refactor a module that already works. Add, don't restructure.
- One file per concern (see tree below). Do not invent new modules unasked.
- Any function parsing untrusted input (DNS strings, RUA XML, uploaded files)
  must return a result object with an `error` field on failure - never raise
  to the caller.
- Parse RUA XML with defusedxml only. Never stdlib ElementTree on uploads.
- No network calls in tests. Use fixtures in tests/fixtures/.

## Tree
app/__init__.py    package marker (enables python -m app.collector)
app/main.py        FastAPI routes
app/db.py          sqlite3 schema + queries
app/collector.py   DNS lookups: SPF, DKIM, DMARC, MX, MTA-STS
app/spf.py         SPF parser: recursion, 10-lookup limit, qualifiers, ptr
app/dmarc.py       DMARC parser: p, sp, pct, rua, ruf, adkim, aspf, fo
app/dkim.py        selector brute-force
app/verdict.py     decision tree -> verdict + reason chain
app/rua.py         RUA XML -> sender inventory + classification
app/roadmap.py     verdict + sender inventory -> ordered fix steps
app/simulator.py   forged From: -> would a DMARC receiver accept it?
app/templates/     scan.html, report.html, senders.html, dashboard.html
fixtures/          cached scan JSON + sample RUA files for the demo
tests/             test_spf.py, test_dmarc.py, test_rua.py
pytest.ini         pytest config (testpaths, pythonpath)

## Build order - do not skip ahead
1. collector.py + spf.py + dmarc.py + dkim.py  (+ tests)
2. verdict.py  (4 verdicts: SPOOFABLE, PARTIALLY_PROTECTED,
   MONITORED_ONLY, ENFORCED - each with a written reason chain)
3. main.py single-domain scan endpoint + scan.html
4. rua.py + senders.html   <-- CORE FEATURE, not optional
5. roadmap.py + report.html (roadmap must name the unknown senders
   from step 4 that block moving to p=reject)
6. simulator.py
7. dashboard.html + multi-domain batch scan

## Definition of done per step
It runs, I can see it in the browser, I committed it.

## Reporting
End every completed task by printing a block in this exact format:

=== REPORT ===
DONE: <what was built, one line per item>
FILES: <files created or changed>
VERIFIED: <commands run and their result>
ISSUES: <anything broken, skipped, or uncertain - write "none" if none>
NEXT: <what the build order says comes next>
=== END ===
