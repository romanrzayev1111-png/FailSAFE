=== REPORT ===
DONE: Added the URL analyser and URL analysis tab for pasted URLs and mail uploads. Compares visible link hosts with destinations, normalizes HTTP(S) links, flags internationalized and mixed-script labels, organisation lookalikes, IP literals, shortening services and recently registered domains. Displays defanged evidence.
DONE: Added optional URLhaus reputation with a fixed HTTPS endpoint, bounded reads, a timeout, no redirect following and a process-wide rate limit. Domain age reuses the reputation module and its cache. Live RDAP requires FAILSAFE_URL_RDAP=1 and an online context.
FILES: app/automation/url.py, app/main.py, app/templates/_shell_open.html, tests/test_url.py, tests/test_automation_playbooks.py, reports/T23-raul.md
VERIFIED: All 716 tests passed on the standalone branch. The targeted URL, playbook and credential suite passed 61 tests. Ruff passed. Bandit reported the existing five low and eight medium findings. pip-audit found no known vulnerabilities in requirements.txt.
VERIFIED: Tests blocked actual DNS and socket connections for the mismatch fixture, exercised a loopback URL using a recorded feed transport, asserted the destination and request path, and covered provider failures, redirects and cross-organisation isolation. Headless Chromium submitted a pasted URL and displayed findings with no console errors.
ISSUES: Live URLhaus and RDAP requests were not used for verification. A merge simulation with T21 identified one shared assertion in tests/test_automation_playbooks.py. After both tasks merge, the expected status is ok for both attachment and url. Application changes merged cleanly in the simulation.
NEXT: Aslan reviews the draft. Nuray can build T25 summaries on the merged analyser signals.
=== END ===

URLhaus is disabled unless FAILSAFE_URLHAUS_KEY is present and the analysis context permits network access. Enabling it sends the normalized URL, including its query string, to the fixed URLhaus lookup endpoint. The host never visits the message destination. The response timeout is three seconds. FailSafe limits requests to one per 15 seconds per process. The lookup documentation does not publish a numeric per-URL allowance. The five-minute guidance applies to database dump downloads. Community API access is governed by abuse.ch fair use, and commercial use may require a paid subscription. [Lookup API](https://urlhaus-api.abuse.ch/) · [Community access and download limits](https://urlhaus.abuse.ch/api/)

## Review (Aslan, 2026-12-05)

Reviewed on `aslan/T23-url-analysis-review`, on top of Raul's commits (his are unchanged).

- **Accepted as built:** links are extracted from text and HTML, normalised and judged without ever being opened:
  visible-text vs destination mismatch, punycode and mixed-script labels, lookalikes of the organisation's domains
  (T31's `lookalike_score`), IP-address links, URL shorteners and young domains (`app/reputation.py`). Evidence is
  defanged. The optional URLhaus lookup has a fixed HTTPS endpoint, no redirects, a 3 s timeout and a rate limit,
  and is off unless `FAILSAFE_URLHAUS_KEY` is set. Tests block all sockets.
- **Fixed:** any message with an e-mail link (`mailto:`, common in signatures) got a `not_analysed` finding and was
  forced to review. `mailto:`, `tel:` and `sms:` links are now skipped (they are not web destinations).
- **Fixed:** a link showing `example.com` that pointed to `www.example.com` (or the org's own subdomain) was a "high"
  mismatch (+25). The check now compares organisations (`organizational_domain`); a different site is still "high".
- **Fixed:** the sidebar link had no icon.
- **Merged `main`** (with T21): the shared playbook test now expects both `attachment` and `url` to run, and the
  Playbooks-page test no longer expects a "not installed" analyser.
- **Noted (not changed):** when URLhaus is enabled it receives the full URL, query string included (documented in
  the PR). Query strings can carry personal tokens; confirm this is acceptable before enabling it for a real company.
- Full suite with T21 and T23 together: 732 passed.
