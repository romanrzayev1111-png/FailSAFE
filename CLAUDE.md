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
defusedxml, pytest, nicegui (UI at /), fpdf2 (PDF export),
cryptography (DKIM key length), aiosmtpd (loopback SMTP demo), tzdata.
- Styling: app/static/failsafe.css (plain CSS, served locally) is the one
  design system for the Jinja pages and the NiceGUI app. Tailwind is no longer
  loaded by any page; its vendored copy stays in app/static/vendor/.
- Chart.js: vendored in app/static/vendor/; the CDN copy is used online, the
  local copy offline. NiceGUI serves its own Vue/Quasar assets locally.

## Hard rules
- NEVER add: React, npm, any build step, SQLAlchemy, Alembic,
  Celery, Redis, auth/login, cloud deploy config.
- Docker is allowed only as the documented optional deployment path in
  docs/DEPLOYMENT.md; the app must still run without it.
- NEVER add a new CDN. Every asset must work with the network unplugged
  (FAILSAFE_OFFLINE=1): serve it locally or vendor it in app/static/vendor/.
- The product never sends real email. The simulator builds messages in memory;
  smtp_demo.py talks only to its own 127.0.0.1 listener.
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
app/dashboard.py   NiceGUI app mounted at / (tabs: DNS, RUA, red team, roadmap)
app/dashboard.css  Quasar overrides on top of failsafe.css
app/lookalike_ui.py  NiceGUI "Lookalike Domains" tab (embeds /lookalike?embed=1)
app/db.py          sqlite3 schema + queries (scans, inventories, history, change events)
app/collector.py   DNS lookups: SPF, DKIM, DMARC, MX, MTA-STS
app/spf.py         SPF parser: recursion, 10-lookup limit, qualifiers, ptr
app/dmarc.py       DMARC parser: p, sp, pct, rua, ruf, adkim, aspf, fo
app/dkim.py        selector brute-force
app/verdict.py     decision tree -> verdict + reason chain
app/rua.py         RUA XML -> sender inventory + classification
app/roadmap.py     verdict + sender inventory -> ordered fix steps
app/simulator.py   forged From: -> would a DMARC receiver accept it?
app/monitor.py     scheduled watches (per-domain interval, claim lock, backoff),
                   drift detection, posture report
app/pdf_report.py  downloadable PDF audit report (fpdf2)
app/smtp_demo.py   TXT ownership challenge + loopback-only SMTP demo
app/holdqueue.py   reject hold queue: .eml parsing, hold decision (inbound DMARC-fail mail);
                   release is recorded only, never delivered
app/lookalike.py   lookalike domains: generate, two-phase DNS check, risk assessment
                   (python -m app.lookalike <domain>)
app/static/        failsafe.css (design system), vendor/ (Chart.js, Tailwind)
app/static/brand/  logo + wordmark, favicons (favicon.ico 16/32/48), header mark and wordmark
app/templates/     scan.html, report.html, senders.html, dashboard.html, lookalike.html,
                   _top.html, _offline.html, _alerts.html, _lookalike_results.html (partials), hold_queue.html
docs/              brand/ (README banner, verdict/bucket badges, palette), screenshots/
fixtures/          demo_cache.json (offline DNS cache), lookalike_cache.json
                   (offline lookalike scans) + sample RUA files, holdqueue/*.eml (demo held mail)
scripts/           cache_demo.py (refresh offline cache), seed_drift.py (demo drift),
                   cache_lookalike.py (refresh offline lookalike cache),
                   seed_lookalike.py (demo lookalike drift)
tests/             test_spf.py, test_dmarc.py, test_dkim.py, test_rua.py,
                   test_verdict.py, test_roadmap.py, test_simulator.py,
                   test_collector.py, test_db.py, test_dashboard.py,
                   test_nicegui_dashboard.py, test_smtp_demo.py, test_monitor.py,
                   test_watches.py, test_lookalike.py (fake DNS in
                   tests/fixtures/lookalike_dns.json), test_lookalike_ui.py,
                   test_lookalike_watch.py, test_holdqueue.py
pytest.ini         pytest config (testpaths, pythonpath)

## Environment
FAILSAFE_OFFLINE=1            serve cached data (demo_cache.json, lookalike_cache.json); no DNS
FAILSAFE_DB_PATH / FAILSAFE_DB  SQLite file (default ./failsafe.db)
FAILSAFE_MONITOR=0            disable the monitoring scheduler
FAILSAFE_MONITOR_INTERVAL     default seconds between runs of a watch (3600; demo uses 10)
FAILSAFE_MONITOR_TICK         seconds between checks for due watches (15)
FAILSAFE_LOOKALIKE_INTERVAL   min seconds between scheduled lookalike scans of a watch (86400)
FAILSAFE_LOOKALIKE_CACHE      path of the offline lookalike cache (default fixtures/lookalike_cache.json)

## Lookalike wording
Say a name "resolves" / "does not resolve", never "registered". Say it resembles the
domain and can send or receive email. Never "phishing", "malicious", "attacker" or
"fraud" in output (tests/test_lookalike.py enforces this).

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
