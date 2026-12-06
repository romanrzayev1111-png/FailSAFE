=== REPORT ===

TASK: C1 — Lookalike discovery and defensive monitoring.

BRANCH: `sevinc/C1-lookalike-discovery` depends on `sevinc/fix-monitor-test-isolation` at `9541677`, based on `b2c2942`. Review the baseline first. A future stacked C1 PR can target the baseline branch until it lands.

DONE: Reused the existing candidate generators and added split-label candidates. Bounded DNS queries, cached observations within a scan and added evidence from a small set of DKIM selectors. Added an opt-in fixed-endpoint CT lookup with a response cap, cache and provider cooldown. Recorded certificate evidence separately from passive website observations and DNS addresses. Added first-seen and last-change timestamps, the Ignore disposition and monitoring events from manual and scheduled scans.

DECISIONS: Scan the exact verified organizational domain. Verify again when writing and persist the scan and its events in one SQLite transaction. Keep cached demo observations separate from live monitoring baselines. Allow CT through `FAILSAFE_LOOKALIKE_CT_DOMAINS` for operator-approved verified domains and search the fixed crt.sh endpoint without following redirects. The client applies a conservative process-wide cooldown and backs off on provider throttling. [Provider rate-limit announcement](https://groups.google.com/g/crtsh/c/NZJntKrBdmg)

FILES: `.env.example`, `app/db.py`, `app/lookalike.py`, `app/main.py`, `app/monitor.py`, `app/templates/_lookalike_results.html`, `tests/test_lookalike.py`, `tests/test_lookalike_ui.py`, `tests/test_lookalike_watch.py` and this report.

CHANGED TEST EXPECTATIONS: Manual scans emit events when observations change. Scheduled lookalike fixtures verify the domain before discovery. DNS-only evidence describes an address record. The role matrix covers Ignore, and new tests cover CT response parsing and throttling, DNS rate limits, verification of the scan base, passive DKIM evidence and candidate timestamps.

TESTS: Full pytest with the normal environment passed (825 passed, 1 skipped in 184.95 seconds). Focused application settings, lookalike engine, lookalike UI, watch, RBAC, Pair C integration and baseline monitor checks passed (166).

SECURITY: Ruff passed. Bandit reported zero high, eight medium and five low on unchanged lines. pip-audit found no known vulnerabilities. Smoke and automated tests used synthetic evidence. The C1 change retains the existing automation scoring signature.

DEMO: Offline Edge at 1440 px ran the synthetic scan, applied Ignore and opened Monitoring. There were no JavaScript console errors or horizontal document overflow. The inspected local screenshot is `.pytest_cache/c1-offline-lookalike.png`. Windows briefly held the temporary browser cache open after the assertions passed. The temporary profile was removed afterward.

RISKS: Authorized live acceptance is pending a team-approved test domain and CT provider approval. CT and DNS throttles and caches are process-local. CT results and DKIM selector checks are bounded samples. Website availability is unknown without passive activity evidence. A candidate missing from the previous scan can lose its carried-forward timestamps when rediscovered. The optional newly registered-domain feed is absent pending a suitable source.

VERIFIED: Synthetic migration from the baseline marks schema preserved existing dispositions and verified org isolation across two initializations. A mocked HTTP 429 verified that the CT cooldown honors Retry-After across allowlisted domains. Git diff whitespace and explicit staged-path review passed.

ISSUES: Live acceptance and the optional feed remain pending.

NEXT: Obtain approval and evidence for the live acceptance run. Wait for approval before C2.

=== END ===
